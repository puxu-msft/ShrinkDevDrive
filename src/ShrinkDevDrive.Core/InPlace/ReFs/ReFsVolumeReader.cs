using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text;

namespace ShrinkDevDrive.Core.InPlace.ReFs;

/// <summary>
/// Read-only ReFS 3.14 on-disk metadata parser and full Merkle checksum verifier.
/// </summary>
public sealed class ReFsVolumeReader
{
    public const ulong PrimarySuperblockLcn = 0x1E;

    // Physical-addressed system table IDs (all other system tables use VLCN via Container Table)
    public const ulong ContainerTablePrimaryId = 0x0B;
    public const ulong ContainerTableSecondaryId = 0x0C;
    public const ulong SmallAllocatorTableId = 0x22;
    public const ulong MediumAllocatorTableId = 0x21;
    public const ulong ContainerAllocatorTableId = 0x20;
    public const ulong ContainerIndexTableId = 0x0E;

    private const int BatchChunkPages = 64;
    private const int ParallelChecksumMinBatch = 16;

    private readonly IVirtualBlockDevice _device;
    private readonly IHostOffsetResolvableDevice? _hostOffsetResolver;
    private readonly ulong _partitionOffsetBytes;
    private readonly ulong _partitionLengthBytes;

    public ReFsVolumeReader(IVirtualBlockDevice device, ulong partitionOffsetBytes, ulong partitionLengthBytes)
    {
        _device = device ?? throw new ArgumentNullException(nameof(device));
        _hostOffsetResolver = device as IHostOffsetResolvableDevice;
        _partitionOffsetBytes = partitionOffsetBytes;
        _partitionLengthBytes = partitionLengthBytes;
    }

    internal readonly struct ContainerAddressLookup
    {
        private readonly IReadOnlyDictionary<ulong, ReFsContainerMapping>? _fullMap;
        private readonly List<ReFsCompactContainerEntry>? _sortedCompact;
        private readonly Dictionary<ulong, ulong>? _fallbackCompactMap;

        public ContainerAddressLookup(IReadOnlyDictionary<ulong, ReFsContainerMapping> fullMap)
        {
            _fullMap = fullMap;
            _sortedCompact = null;
            _fallbackCompactMap = null;
        }

        public ContainerAddressLookup(List<ReFsCompactContainerEntry> entries, bool isSortedByCid)
        {
            _fullMap = null;
            if (isSortedByCid)
            {
                _sortedCompact = entries;
                _fallbackCompactMap = null;
            }
            else
            {
                _sortedCompact = null;
                var span = CollectionsMarshal.AsSpan(entries);
                var dict = new Dictionary<ulong, ulong>(span.Length);
                for (var i = 0; i < span.Length; i++)
                {
                    dict[span[i].ContainerId] = span[i].PhysicalStartCluster;
                }
                _fallbackCompactMap = dict;
            }
        }

        public bool TryGetPhysicalStartCluster(ulong containerId, out ulong physicalStartCluster)
        {
            if (_sortedCompact is not null)
            {
                var span = CollectionsMarshal.AsSpan(_sortedCompact);
                var lo = 0;
                var hi = span.Length - 1;
                while (lo <= hi)
                {
                    var mid = lo + ((hi - lo) >> 1);
                    var midCid = span[mid].ContainerId;
                    if (midCid == containerId)
                    {
                        physicalStartCluster = span[mid].PhysicalStartCluster;
                        return true;
                    }
                    if (midCid < containerId)
                    {
                        lo = mid + 1;
                    }
                    else
                    {
                        hi = mid - 1;
                    }
                }
                physicalStartCluster = 0;
                return false;
            }

            if (_fallbackCompactMap is not null)
            {
                return _fallbackCompactMap.TryGetValue(containerId, out physicalStartCluster);
            }

            if (_fullMap is not null && _fullMap.TryGetValue(containerId, out var mapping))
            {
                physicalStartCluster = mapping.PhysicalStartCluster;
                return true;
            }

            physicalStartCluster = 0;
            return false;
        }
    }

    private enum ContainerExtractionMode
    {
        None = 0,
        FullMappings = 1,
        CompactEntries = 2
    }

    private struct LevelWorkItem
    {
        public ReFsPageReference Ref;
        public int? ParentLevel;
        public int OriginalIndex;
        public ulong SortKey;
    }

    private readonly struct ChecksumVerifyOutcome
    {
        public readonly bool IsValid;
        public readonly string? Note;
        public readonly ReFsChecksumFailure? Failure;

        public ChecksumVerifyOutcome(bool isValid, string? note, ReFsChecksumFailure? failure)
        {
            IsValid = isValid;
            Note = note;
            Failure = failure;
        }
    }

    public ReFsVbr ReadPrimaryVbr() => ReadVbrAtVolumeOffset(0);

    public ReFsVbr ReadBackupVbr(ReFsVbr primaryVbr)
    {
        var sectorSize = primaryVbr.BytesPerSector;
        // Backup VBR sits at the last sector of the volume (TotalSectors - 1) or partition end
        var lastSectorOffset = (primaryVbr.TotalSectors - 1) * sectorSize;
        if (lastSectorOffset + sectorSize > _partitionLengthBytes)
        {
            lastSectorOffset = _partitionLengthBytes - sectorSize;
        }
        return ReadVbrAtVolumeOffset(lastSectorOffset);
    }

    private ReFsVbr ReadVbrAtVolumeOffset(ulong volumeOffsetBytes)
    {
        var raw = new byte[512];
        ReadVolumeBytes(volumeOffsetBytes, raw);

        var sig = Encoding.ASCII.GetString(raw, 3, 4);
        var fsrs = Encoding.ASCII.GetString(raw, 0x10, 4);
        var length = BinaryPrimitives.ReadUInt16LittleEndian(raw.AsSpan(0x14, 2));
        var storedChecksum = BinaryPrimitives.ReadUInt16LittleEndian(raw.AsSpan(0x16, 2));
        var computedChecksum = length >= 0x18 && length <= 512
            ? ReFsChecksums.ComputeVbrChecksum(raw, length)
            : (ushort)0;

        var totalSectors = BinaryPrimitives.ReadUInt64LittleEndian(raw.AsSpan(0x18, 8));
        var bytesPerSector = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(0x20, 4));
        var sectorsPerCluster = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(0x24, 4));
        var major = raw[0x28];
        var minor = raw[0x29];
        var serial = BinaryPrimitives.ReadUInt64LittleEndian(raw.AsSpan(0x38, 8));
        var bytesPerContainer = BinaryPrimitives.ReadUInt64LittleEndian(raw.AsSpan(0x40, 8));

        return new ReFsVbr(
            SectorOffsetInVolume: bytesPerSector > 0 ? volumeOffsetBytes / bytesPerSector : volumeOffsetBytes / 512,
            Signature: sig,
            FsrsSignature: fsrs,
            Length: length,
            StoredChecksum: storedChecksum,
            ComputedChecksum: computedChecksum,
            TotalSectors: totalSectors,
            BytesPerSector: bytesPerSector,
            SectorsPerCluster: sectorsPerCluster,
            MajorVersion: major,
            MinorVersion: minor,
            VolumeSerialNumber: serial,
            BytesPerContainer: bytesPerContainer,
            RawBytes: raw);
    }

    public ReFsVolumeSnapshot ReadSnapshot(
        bool traverseAllTrees = true,
        int maxPagesPerTree = int.MaxValue,
        IReadOnlySet<int>? onlyRootIndices = null,
        bool strictChecksumMode = false)
        => ReadSnapshotInternal(
            traverseAllTrees: traverseAllTrees,
            maxPagesPerTree: maxPagesPerTree,
            onlyRootIndices: onlyRootIndices,
            strictChecksumMode: strictChecksumMode,
            compactContainerTables: false);

    internal ReFsVolumeSnapshot ReadSnapshotInternal(
        bool traverseAllTrees = true,
        int maxPagesPerTree = int.MaxValue,
        IReadOnlySet<int>? onlyRootIndices = null,
        bool strictChecksumMode = false,
        bool compactContainerTables = false,
        ulong? retainRawForTargetContainers = null,
        IReadOnlySet<int>? collectPagesForRoots = null,
        IReadOnlySet<int>? collectVisitedPhysicalLcnsForRoots = null,
        ReFsVbr? preReadPrimaryVbr = null)
    {
        var diagnostics = new List<string>();
        var failures = new List<ReFsChecksumFailure>();
        var verifiedCount = 0;

        var primaryVbr = preReadPrimaryVbr ?? ReadPrimaryVbr();
        if (!primaryVbr.IsValidSignature)
        {
            throw new InvalidDataException($"Partition at 0x{_partitionOffsetBytes:X} is not a valid ReFS volume (sig='{primaryVbr.Signature}', fsrs='{primaryVbr.FsrsSignature}').");
        }
        TrackVbrChecksum("PrimaryVBR", primaryVbr, ref verifiedCount, failures);

        var backupVbr = ReadBackupVbr(primaryVbr);
        TrackVbrChecksum("BackupVBR", backupVbr, ref verifiedCount, failures);

        var totalClusters = primaryVbr.TotalClusters;
        var primarySupb = ReadSuperblock("PrimarySUPB", PrimarySuperblockLcn, primaryVbr, strictChecksumMode);
        var backupSupb1 = ReadSuperblock("BackupSUPB1", totalClusters - 2, primaryVbr, strictChecksumMode);
        var backupSupb2 = ReadSuperblock("BackupSUPB2", totalClusters - 3, primaryVbr, strictChecksumMode);

        TrackSuperblockChecksum(primarySupb, ref verifiedCount, failures);
        TrackSuperblockChecksum(backupSupb1, ref verifiedCount, failures);
        TrackSuperblockChecksum(backupSupb2, ref verifiedCount, failures);

        // SR-05: Independently cross-verify all three Superblocks agree on their Checkpoint LCN pointers
        var allSupbsConsistent = primarySupb.IsSelfChecksumValid
            && backupSupb1.IsSelfChecksumValid
            && backupSupb2.IsSelfChecksumValid
            && primarySupb.CheckpointLcns.Count >= 2
            && primarySupb.CheckpointLcns.SequenceEqual(backupSupb1.CheckpointLcns)
            && primarySupb.CheckpointLcns.SequenceEqual(backupSupb2.CheckpointLcns);

        if (!allSupbsConsistent)
        {
            diagnostics.Add(
                $"Superblock checkpoint pointer mismatch or invalid SUPB checksum: " +
                $"Primary=[{string.Join(",", primarySupb.CheckpointLcns.Select(x => $"0x{x:X}"))}], " +
                $"Backup1=[{string.Join(",", backupSupb1.CheckpointLcns.Select(x => $"0x{x:X}"))}], " +
                $"Backup2=[{string.Join(",", backupSupb2.CheckpointLcns.Select(x => $"0x{x:X}"))}].");
        }

        // Verify distinct non-zero CHKP#0 and CHKP#1 LCNs within volume bounds
        if (primarySupb.CheckpointLcns.Count >= 2)
        {
            var c0 = primarySupb.CheckpointLcns[0];
            var c1 = primarySupb.CheckpointLcns[1];
            if (c0 == 0 || c1 == 0 || c0 == c1 || c0 >= totalClusters || c1 >= totalClusters)
            {
                allSupbsConsistent = false;
                diagnostics.Add($"Invalid or aliased Checkpoint LCNs in SUPB: CHKP#0=0x{c0:X}, CHKP#1=0x{c1:X} (TotalClusters=0x{totalClusters:X}).");
            }
        }

        var visitedSystemTreeBands = new HashSet<ulong>();
        var visitedNonRebuiltBands = new HashSet<ulong>();
        var cpc = primaryVbr.ClustersPerContainer;
        if (cpc > 0)
        {
            visitedSystemTreeBands.Add(0); // Primary VBR / Band 0
            visitedNonRebuiltBands.Add(0);
            visitedSystemTreeBands.Add(primarySupb.PhysicalLcn / cpc);
            visitedSystemTreeBands.Add(backupSupb1.PhysicalLcn / cpc);
            visitedSystemTreeBands.Add(backupSupb2.PhysicalLcn / cpc);
            visitedNonRebuiltBands.Add(primarySupb.PhysicalLcn / cpc);
            visitedNonRebuiltBands.Add(backupSupb1.PhysicalLcn / cpc);
            visitedNonRebuiltBands.Add(backupSupb2.PhysicalLcn / cpc);
        }

        // Read & independently verify all Checkpoints referenced across all 3 SUPBs
        var checkpoints = new List<ReFsCheckpoint>();
        var seenChkpLcns = new HashSet<ulong>();
        var allSupbChkpRefs = primarySupb.CheckpointLcns
            .Concat(backupSupb1.CheckpointLcns)
            .Concat(backupSupb2.CheckpointLcns);

        var slotCounter = 0;
        foreach (var lcn in allSupbChkpRefs)
        {
            if (lcn == 0 || lcn >= totalClusters || !seenChkpLcns.Add(lcn))
            {
                continue;
            }
            var chkp = ReadCheckpoint(slotCounter++, lcn, primaryVbr, strictChecksumMode);
            TrackCheckpointChecksum(chkp, ref verifiedCount, failures);
            checkpoints.Add(chkp);
            if (cpc > 0)
            {
                visitedSystemTreeBands.Add(chkp.PhysicalLcn / cpc);
                visitedNonRebuiltBands.Add(chkp.PhysicalLcn / cpc);
            }
        }

        if (checkpoints.Count == 0)
        {
            throw new InvalidDataException("Primary SUPB does not reference any valid Checkpoint LCNs.");
        }

        var activeChkp = checkpoints
            .OrderByDescending(c => c.IsSelfChecksumValid)
            .ThenByDescending(c => c.VirtualClock)
            .First();

        var collectedTreePages = collectPagesForRoots is { Count: > 0 }
            ? new Dictionary<int, List<ReFsBPlusPage>>(collectPagesForRoots.Count)
            : null;
        var treeVisitedPhysicalLcns = collectVisitedPhysicalLcnsForRoots is { Count: > 0 }
            ? new Dictionary<int, List<ulong>>(collectVisitedPhysicalLcnsForRoots.Count)
            : null;

        // First parse Container Tables (Root #7 & Root #8, physical-addressed) so we can translate VLCN -> PLCN
        var containerTable7 = new List<ReFsContainerMapping>();
        var containerTable8 = new List<ReFsContainerMapping>();
        List<ReFsCompactContainerEntry>? compactCt7 = null;
        List<ReFsCompactContainerEntry>? compactCt8 = null;
        List<ReFsCompactContainerEntry>? sharedCompactScratch = null;
        Dictionary<ulong, (byte[] RawKey, byte[] RawValue)>? retainedRawRows = null;
        var treeAudits = new List<ReFsTreeAudit>();
        var emptyLookup = new ContainerAddressLookup(new Dictionary<ulong, ReFsContainerMapping>(0));

        var containerRootIndices = new List<int>(2);
        for (var i = 0; i < activeChkp.Roots.Count; i++)
        {
            if (i == 7 || i == 8)
            {
                containerRootIndices.Add(i);
            }
        }

        var expectedContainerCapacity = primaryVbr.TotalContainers <= int.MaxValue
            ? (int)Math.Min(primaryVbr.TotalContainers, 2_000_000UL)
            : 0;

        if (compactContainerTables && containerRootIndices.Count > 0)
        {
            sharedCompactScratch = new List<ReFsCompactContainerEntry>(expectedContainerCapacity);
        }

        Func<ulong, uint, bool>? retainRawContainerRowFilter = null;
        if (compactContainerTables && retainRawForTargetContainers.HasValue && cpc > 0)
        {
            var keepTarget = retainRawForTargetContainers.Value;
            var oldLastBand = primaryVbr.TotalContainers > 0 ? primaryVbr.TotalContainers - 1 : 0;
            var chkp0Band = primarySupb.CheckpointLcns.Count > 0 ? primarySupb.CheckpointLcns[0] / cpc : ulong.MaxValue;
            var chkp1Band = primarySupb.CheckpointLcns.Count > 1 ? primarySupb.CheckpointLcns[1] / cpc : ulong.MaxValue;
            retainRawContainerRowFilter = (band, f14) =>
                band < keepTarget
                || band == oldLastBand
                || band == chkp0Band
                || band == chkp1Band
                || f14 != 0x2000u;
        }

        foreach (var rootIdx in containerRootIndices)
        {
            var root = activeChkp.Roots[rootIdx];
            if (root.PageRef.IsEmpty)
            {
                continue;
            }

            List<ReFsBPlusPage>? ctPages = collectPagesForRoots?.Contains(rootIdx) == true ? [] : null;
            List<ulong>? ctPlcns = collectVisitedPhysicalLcnsForRoots?.Contains(rootIdx) == true ? [] : null;

            if (compactContainerTables)
            {
                var compactList = new List<ReFsCompactContainerEntry>(expectedContainerCapacity);
                var captureRaw = rootIdx == 7 && retainRawContainerRowFilter is not null
                    ? (retainedRawRows ??= new Dictionary<ulong, (byte[] RawKey, byte[] RawValue)>())
                    : null;

                var audit = TraverseTreeCore(
                    root.RootIndex,
                    root.PageRef,
                    isPhysicalAddressed: true,
                    primaryVbr,
                    emptyLookup,
                    collectedPages: ctPages,
                    collectPages: ctPages is not null,
                    containerMode: ContainerExtractionMode.CompactEntries,
                    fullContainerOutput: null,
                    compactContainerOutput: compactList,
                    sharedCompactScratch: sharedCompactScratch,
                    retainRawRowFilter: rootIdx == 7 ? retainRawContainerRowFilter : null,
                    retainedRawRows: captureRaw,
                    visitedSystemTreeBands,
                    visitedNonRebuiltBands: null,
                    visitedPhysicalLcns: ctPlcns,
                    ref verifiedCount,
                    failures,
                    maxPagesPerTree,
                    strictChecksumMode);
                treeAudits.Add(audit);

                if (ctPages is not null) collectedTreePages![rootIdx] = ctPages;
                if (ctPlcns is not null) treeVisitedPhysicalLcns![rootIdx] = ctPlcns;

                if (rootIdx == 7) compactCt7 = compactList;
                else if (rootIdx == 8) compactCt8 = compactList;
            }
            else
            {
                var fullList = new List<ReFsContainerMapping>(expectedContainerCapacity);
                var audit = TraverseTreeCore(
                    root.RootIndex,
                    root.PageRef,
                    isPhysicalAddressed: true,
                    primaryVbr,
                    emptyLookup,
                    collectedPages: ctPages,
                    collectPages: ctPages is not null,
                    containerMode: ContainerExtractionMode.FullMappings,
                    fullContainerOutput: fullList,
                    compactContainerOutput: null,
                    sharedCompactScratch: null,
                    retainRawRowFilter: null,
                    retainedRawRows: null,
                    visitedSystemTreeBands,
                    visitedNonRebuiltBands: null,
                    visitedPhysicalLcns: ctPlcns,
                    ref verifiedCount,
                    failures,
                    maxPagesPerTree,
                    strictChecksumMode);
                treeAudits.Add(audit);

                if (ctPages is not null) collectedTreePages![rootIdx] = ctPages;
                if (ctPlcns is not null) treeVisitedPhysicalLcns![rootIdx] = ctPlcns;

                if (rootIdx == 7) containerTable7 = fullList;
                else if (rootIdx == 8) containerTable8 = fullList;
            }
        }

        bool tablesMatch;
        bool compactSortedByCid = false;
        ContainerAddressLookup containerLookup;

        if (compactContainerTables)
        {
            compactCt7 ??= [];
            compactCt8 ??= [];
            tablesMatch = CompareCompactContainerTables(
                CollectionsMarshal.AsSpan(compactCt7),
                CollectionsMarshal.AsSpan(compactCt8),
                primaryVbr.TotalContainers,
                cpc,
                out compactSortedByCid);
            if (!tablesMatch)
            {
                diagnostics.Add($"Container Table #7 ({compactCt7.Count} rows) and #8 ({compactCt8.Count} rows) differ in entries or critical flags.");
            }
            var primaryCompact = compactCt7.Count > 0 ? compactCt7 : compactCt8;
            var primarySorted = compactCt7.Count > 0 ? compactSortedByCid : IsMonotonicAscendingCid(CollectionsMarshal.AsSpan(compactCt8));
            containerLookup = new ContainerAddressLookup(primaryCompact, primarySorted);
            // Release CT8 and scratch immediately after comparison
            compactCt8 = null;
            sharedCompactScratch = null;
        }
        else
        {
            tablesMatch = CompareContainerTables(containerTable7, containerTable8);
            if (!tablesMatch)
            {
                diagnostics.Add($"Container Table #7 ({containerTable7.Count} rows) and #8 ({containerTable8.Count} rows) differ in entries or critical flags.");
            }
            var primaryContainerList = containerTable7.Count > 0 ? containerTable7 : containerTable8;
            var containerMap = new Dictionary<ulong, ReFsContainerMapping>(primaryContainerList.Count);
            foreach (var entry in primaryContainerList)
            {
                containerMap[entry.ContainerId] = entry;
            }
            containerLookup = new ContainerAddressLookup(containerMap);
        }

        // Rebuilt roots are #1, #2, #7, #8, #11, #12; all other roots (#0, #3, #4, #5, #6, #9, #10, ...) are non-rebuilt live trees!
        static bool IsRebuiltSystemRoot(int rootIndex) => rootIndex is 1 or 2 or 7 or 8 or 11 or 12;

        if (traverseAllTrees)
        {
            foreach (var root in activeChkp.Roots)
            {
                if (root.RootIndex == 7 || root.RootIndex == 8 || root.PageRef.IsEmpty)
                {
                    continue;
                }
                if (onlyRootIndices is not null && !onlyRootIndices.Contains(root.RootIndex))
                {
                    continue;
                }

                var isPhysical = root.RootIndex == 12;
                List<ReFsBPlusPage>? retainedPages = collectPagesForRoots?.Contains(root.RootIndex) == true ? [] : null;
                List<ulong>? treePlcns = collectVisitedPhysicalLcnsForRoots?.Contains(root.RootIndex) == true ? [] : null;

                // Stream non-rebuilt trees without keeping every 16 KiB page in RAM (SR-04 bounded memory traversal!)
                var audit = TraverseTreeCore(
                    root.RootIndex,
                    root.PageRef,
                    isPhysical,
                    primaryVbr,
                    containerLookup,
                    collectedPages: retainedPages,
                    collectPages: retainedPages is not null,
                    containerMode: ContainerExtractionMode.None,
                    fullContainerOutput: null,
                    compactContainerOutput: null,
                    sharedCompactScratch: null,
                    retainRawRowFilter: null,
                    retainedRawRows: null,
                    visitedSystemTreeBands,
                    visitedNonRebuiltBands: IsRebuiltSystemRoot(root.RootIndex) ? null : visitedNonRebuiltBands,
                    visitedPhysicalLcns: treePlcns,
                    ref verifiedCount,
                    failures,
                    maxPagesPerTree,
                    strictChecksumMode);
                treeAudits.Add(audit);

                if (retainedPages is not null) collectedTreePages![root.RootIndex] = retainedPages;
                if (treePlcns is not null) treeVisitedPhysicalLcns![root.RootIndex] = treePlcns;
            }
        }

        treeAudits.Sort((a, b) => a.RootIndex.CompareTo(b.RootIndex));

        var completeness = ReFsAuditCompleteness.ValidComplete;
        if (failures.Count > 0
            || !tablesMatch
            || !allSupbsConsistent
            || treeAudits.Any(t => t.Completeness == ReFsAuditCompleteness.Invalid))
        {
            completeness = ReFsAuditCompleteness.Invalid;
        }
        else if (!traverseAllTrees
            || onlyRootIndices is not null
            || treeAudits.Any(t => t.Completeness == ReFsAuditCompleteness.Incomplete))
        {
            completeness = ReFsAuditCompleteness.Incomplete;
        }

        return new ReFsVolumeSnapshot(
            PartitionOffsetBytes: _partitionOffsetBytes,
            PartitionLengthBytes: _partitionLengthBytes,
            PrimaryVbr: primaryVbr,
            BackupVbr: backupVbr,
            PrimarySuperblock: primarySupb,
            BackupSuperblock1: backupSupb1,
            BackupSuperblock2: backupSupb2,
            Checkpoints: checkpoints,
            ActiveCheckpoint: activeChkp,
            Trees: treeAudits,
            ContainerTable7: containerTable7,
            ContainerTable8: containerTable8,
            ContainerTablesMatch: tablesMatch,
            TotalChecksumsVerified: verifiedCount,
            TotalChecksumsFailed: failures.Count,
            ChecksumFailures: failures,
            DiagnosticNotes: diagnostics,
            VisitedSystemTreeBands: visitedSystemTreeBands,
            Completeness: completeness,
            VisitedNonRebuiltSystemBands: visitedNonRebuiltBands,
            AllSuperblocksConsistent: allSupbsConsistent)
        {
            CompactContainerTable7 = compactCt7,
            CompactContainerTable7SortedByCid = compactSortedByCid,
            RetainedRawContainerRows = retainedRawRows,
            CollectedTreePages = collectedTreePages,
            TreeVisitedPhysicalLcns = treeVisitedPhysicalLcns
        };
    }

    public ReFsSuperblock ReadSuperblock(string role, ulong physicalLcn, ReFsVbr vbr, bool strictChecksumMode = false)
    {
        // Superblock occupies 1 cluster (4 KiB on 4K-cluster volumes, 64 KiB on 64K-cluster volumes).
        var supbSize = (int)vbr.BytesPerCluster;
        var raw = new byte[supbSize];
        ReadVolumeBytes(checked(physicalLcn * vbr.BytesPerCluster), raw);

        var header = ParsePageHeader(raw);
        var guid = new Guid(raw.AsSpan(0x50, 16));
        var unk60 = BinaryPrimitives.ReadUInt64LittleEndian(raw.AsSpan(0x60, 8));
        var virtualClock = BinaryPrimitives.ReadUInt64LittleEndian(raw.AsSpan(0x68, 8));
        var chkpOff = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(0x70, 4));
        var chkpCount = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(0x74, 4));
        var selfOff = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(0x78, 4));
        var selfLen = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(0x7C, 4));

        var chkpLcns = new List<ulong>();
        if (chkpOff >= 0x80 && chkpCount <= 16 && chkpOff + chkpCount * 8 <= (uint)raw.Length)
        {
            for (var i = 0; i < (int)chkpCount; i++)
            {
                chkpLcns.Add(BinaryPrimitives.ReadUInt64LittleEndian(raw.AsSpan((int)chkpOff + i * 8, 8)));
            }
        }

        var selfDesc = ParsePageReference(raw, (int)selfOff, (int)selfLen);
        var (ok, algo, skip) = VerifySelfChecksum(raw, (int)selfOff, (int)selfLen, selfDesc, allowDiagnosticProbeFallback: !strictChecksumMode);

        return new ReFsSuperblock(
            Role: role,
            PhysicalLcn: physicalLcn,
            PageSizeBytes: supbSize,
            Header: header,
            SuperblockGuid: guid,
            Unknown60: unk60,
            VirtualClock: virtualClock,
            CheckpointsOffset: chkpOff,
            CheckpointsCount: chkpCount,
            SelfDescriptorOffset: selfOff,
            SelfDescriptorLength: selfLen,
            CheckpointLcns: chkpLcns,
            SelfDescriptor: selfDesc,
            IsSelfChecksumValid: ok,
            MatchedAlgorithm: algo,
            MatchedSkipRange: skip,
            RawBytes: raw);
    }

    public ReFsCheckpoint ReadCheckpoint(int slotIndex, ulong physicalLcn, ReFsVbr vbr, bool strictChecksumMode = false)
    {
        // In ReFS 3.14 (4K clusters), CHKP occupies 1 cluster (4 KiB; Lcn1..Lcn3 are 0).
        var chkpSize = (int)vbr.BytesPerCluster;
        var raw = new byte[chkpSize];
        ReadVolumeBytes(checked(physicalLcn * vbr.BytesPerCluster), raw);

        var header = ParsePageHeader(raw);
        var major = BinaryPrimitives.ReadUInt16LittleEndian(raw.AsSpan(0x54, 2));
        var minor = BinaryPrimitives.ReadUInt16LittleEndian(raw.AsSpan(0x56, 2));
        var selfOff = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(0x58, 4));
        var selfLen = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(0x5C, 4));
        var virtualClock = BinaryPrimitives.ReadUInt64LittleEndian(raw.AsSpan(0x60, 8));
        var allocClock = BinaryPrimitives.ReadUInt64LittleEndian(raw.AsSpan(0x68, 8));

        var absSelfOff = ResolveChkpSelfDescriptorOffset(raw, selfOff, physicalLcn);
        var selfDesc = ParsePageReference(raw, absSelfOff, (int)selfLen);
        var (ok, algo, skip) = VerifySelfChecksum(raw, absSelfOff, (int)selfLen, selfDesc, allowDiagnosticProbeFallback: !strictChecksumMode);

        var roots = ParseCheckpointRoots(raw);

        return new ReFsCheckpoint(
            SlotIndex: slotIndex,
            PhysicalLcn: physicalLcn,
            PageSizeBytes: chkpSize,
            Header: header,
            MajorVersion: major,
            MinorVersion: minor,
            SelfDescriptorOffset: (uint)absSelfOff,
            SelfDescriptorLength: selfLen,
            VirtualClock: virtualClock,
            AllocatorClock: allocClock,
            SelfDescriptor: selfDesc,
            IsSelfChecksumValid: ok,
            MatchedAlgorithm: algo,
            MatchedSkipRange: skip,
            Roots: roots,
            RawBytes: raw);
    }

    public ulong TranslateVlcnToPlcn(ulong vlcn, ReFsVbr vbr, IReadOnlyDictionary<ulong, ReFsContainerMapping> containerMap)
    {
        var containerId = vlcn >> vbr.ContainerShift;
        var offsetInContainer = vlcn & vbr.ContainerClusterMask;
        if (!containerMap.TryGetValue(containerId, out var mapping))
        {
            throw new KeyNotFoundException($"Container ID 0x{containerId:X} (from VLCN 0x{vlcn:X}) not found in Container Table.");
        }
        return mapping.PhysicalStartCluster + offsetInContainer;
    }

    private static ulong TranslateVlcnToPlcn(ulong vlcn, ReFsVbr vbr, in ContainerAddressLookup lookup)
    {
        var containerId = vlcn >> vbr.ContainerShift;
        var offsetInContainer = vlcn & vbr.ContainerClusterMask;
        if (!lookup.TryGetPhysicalStartCluster(containerId, out var physicalStartCluster))
        {
            throw new KeyNotFoundException($"Container ID 0x{containerId:X} (from VLCN 0x{vlcn:X}) not found in Container Table.");
        }
        return physicalStartCluster + offsetInContainer;
    }

    public ReFsBPlusPage ReadBPlusPage(
        ReFsPageReference pageRef,
        bool isPhysicalAddressed,
        ReFsVbr vbr,
        IReadOnlyDictionary<ulong, ReFsContainerMapping> containerMap,
        out ReFsChecksumFailure? failure,
        bool strictChecksumMode = false)
    {
        var lookup = new ContainerAddressLookup(containerMap);
        var clustersPerPage = (int)vbr.ClustersPerMetadataPage;
        var pageSize = (int)vbr.MetadataPageSizeBytes;
        var resolvedPlcns = new ulong[clustersPerPage];
        var rented = ArrayPool<byte>.Shared.Rent(pageSize);
        try
        {
            var raw = rented.AsSpan(0, pageSize);
            ResolveAndReadPageBytes(pageRef, isPhysicalAddressed, vbr, lookup, raw, resolvedPlcns);
            var verify = VerifyExternalChecksum(
                $"MSB+@{pageRef.Lcn0:X}",
                pageRef.Lcn0,
                raw,
                pageRef,
                allowDiagnosticProbeFallback: !strictChecksumMode);
            failure = verify.Failure;
            return ParseFullBPlusPage(pageRef, isPhysicalAddressed, raw, resolvedPlcns, verify.IsValid, verify.Note);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private void ResolveAndReadPageBytes(
        ReFsPageReference pageRef,
        bool isPhysicalAddressed,
        ReFsVbr vbr,
        in ContainerAddressLookup lookup,
        Span<byte> raw,
        Span<ulong> resolvedPlcns)
    {
        var clustersPerPage = (int)vbr.ClustersPerMetadataPage;
        var clusterSize = (int)vbr.BytesPerCluster;
        var isContiguous = true;

        for (var i = 0; i < clustersPerPage; i++)
        {
            var lcn = i switch
            {
                0 => pageRef.Lcn0,
                1 => pageRef.Lcn1,
                2 => pageRef.Lcn2,
                3 => pageRef.Lcn3,
                _ => 0UL
            };
            if (lcn == 0 && i > 0)
            {
                lcn = checked(pageRef.Lcn0 + (ulong)i);
            }

            var plcn = isPhysicalAddressed ? lcn : TranslateVlcnToPlcn(lcn, vbr, lookup);
            if (plcn >= vbr.TotalClusters)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(pageRef),
                    $"Resolved physical LCN 0x{plcn:X} (cluster slot {i} of page 0x{pageRef.Lcn0:X}) exceeds volume TotalClusters 0x{vbr.TotalClusters:X}.");
            }

            resolvedPlcns[i] = plcn;
            if (i > 0 && plcn != resolvedPlcns[i - 1] + 1)
            {
                isContiguous = false;
            }
        }

        if (isContiguous)
        {
            ReadVolumeBytes(checked(resolvedPlcns[0] * vbr.BytesPerCluster), raw);
        }
        else
        {
            for (var i = 0; i < clustersPerPage; i++)
            {
                ReadVolumeBytes(checked(resolvedPlcns[i] * vbr.BytesPerCluster), raw.Slice(i * clusterSize, clusterSize));
            }
        }
    }

    private static ReFsBPlusPage ParseFullBPlusPage(
        ReFsPageReference pageRef,
        bool isPhysicalAddressed,
        ReadOnlySpan<byte> raw,
        ulong[] resolvedPlcns,
        bool ckValid,
        string? ckNote)
    {
        var firstPlcn = resolvedPlcns.Length > 0 ? resolvedPlcns[0] : 0UL;
        var header = ParsePageHeader(raw);
        var structuralErrors = new List<string>();

        // Table Descriptor Header starts at 0x50
        var headerDataOffset = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(0x50, 4));
        var nodeBaseLong = 0x50L + headerDataOffset;
        if (nodeBaseLong < 0x50 || nodeBaseLong + 0x28 > raw.Length)
        {
            structuralErrors.Add($"Invalid B+ page nodeBase=0x{nodeBaseLong:X} (headerDataOffset=0x{headerDataOffset:X}, pageSize={raw.Length}).");
            return new ReFsBPlusPage(
                VirtualOrPhysicalLcn: pageRef.Lcn0,
                ResolvedPhysicalLcn: firstPlcn,
                IsPhysicalAddressed: isPhysicalAddressed,
                Header: header,
                TableHeaderDataOffset: headerDataOffset,
                TableDescriptorBytes: [],
                TreeLevel: 0,
                NodeFlags: 0,
                DataAreaStart: 0,
                DataAreaEnd: 0,
                FreeDataBytes: 0,
                RowOffsetsStart: 0,
                RowCount: 0,
                RowOffsetsEnd: 0,
                IsChecksumValid: ckValid,
                ChecksumNote: ckNote ?? structuralErrors[0],
                Rows: [],
                ResolvedPhysicalLcns: resolvedPlcns,
                StructuralErrors: structuralErrors);
        }

        var nodeBase = (int)nodeBaseLong;
        var tableDesc = raw.Slice(0x50, (int)headerDataOffset).ToArray();
        var dataAreaStart = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x00, 4));
        var dataAreaEnd = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x04, 4));
        var freeDataBytes = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x08, 4));
        var treeLevel = raw[nodeBase + 0x0C];
        var nodeFlags = raw[nodeBase + 0x0D];
        var rowOffsetsStart = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x10, 4));
        var rowCount = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x14, 4));
        // SR-13 fix: ReFS 3.14 NodeHeader stores RowOffsetsEnd at nodeBase + 0x20 (bytes +0x18..+0x1F are reserved u64).
        var rowOffsetsEnd = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x20, 4));

        var nodeSpanLen = (uint)(raw.Length - nodeBase);
        if (rowOffsetsStart > nodeSpanLen)
        {
            structuralErrors.Add($"Invalid RowOffsetsStart=0x{rowOffsetsStart:X} exceeding node size 0x{nodeSpanLen:X} at LCN 0x{pageRef.Lcn0:X}.");
        }
        var maxRowCount = rowOffsetsStart <= nodeSpanLen ? (nodeSpanLen - rowOffsetsStart) / 4 : 0u;
        if (rowCount > maxRowCount)
        {
            structuralErrors.Add($"RowCount={rowCount} exceeds maxRowCount={maxRowCount} at LCN 0x{pageRef.Lcn0:X}.");
        }
        var safeRowCount = Math.Min(rowCount, maxRowCount);
        var rows = new List<ReFsBPlusRow>((int)safeRowCount);

        for (var i = 0; i < (int)safeRowCount; i++)
        {
            var entryPos = nodeBase + (int)rowOffsetsStart + i * 4;
            if (entryPos + 4 > raw.Length)
            {
                structuralErrors.Add($"RowOffset entry {i} out of page bounds at LCN 0x{pageRef.Lcn0:X}.");
                break;
            }
            var rawEntry = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(entryPos, 4));
            var rowRelOffset = (int)(rawEntry & 0xFFFFu);
            var rowAbs = nodeBase + rowRelOffset;
            if (rowAbs < nodeBase + 0x20 || rowAbs + 0x0E > raw.Length)
            {
                structuralErrors.Add($"Row {i} offset 0x{rowRelOffset:X} out of bounds at LCN 0x{pageRef.Lcn0:X}.");
                continue;
            }

            var rowLen = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(rowAbs + 0x00, 4));
            var keyOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x04, 2));
            var keyLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x06, 2));
            var rowFlags = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x08, 2));
            var valOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x0A, 2));
            var valLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x0C, 2));

            var isDeleted = (rowFlags & 0x0004u) != 0;

            if (rowLen == 0 || rowAbs + rowLen > (uint)raw.Length)
            {
                structuralErrors.Add($"Row {i} length 0x{rowLen:X} exceeds page bounds at LCN 0x{pageRef.Lcn0:X}.");
                continue;
            }

            byte[] keyBytes = [];
            if (keyLen > 0)
            {
                if (rowAbs + keyOff + keyLen > raw.Length)
                {
                    structuralErrors.Add($"Row {i} key [0x{keyOff:X}+0x{keyLen:X}] exceeds page bounds at LCN 0x{pageRef.Lcn0:X}.");
                    continue;
                }
                keyBytes = raw.Slice(rowAbs + keyOff, keyLen).ToArray();
            }

            byte[] valBytes = [];
            if (valLen > 0)
            {
                if (rowAbs + valOff + valLen > raw.Length)
                {
                    structuralErrors.Add($"Row {i} value [0x{valOff:X}+0x{valLen:X}] exceeds page bounds at LCN 0x{pageRef.Lcn0:X}.");
                    continue;
                }
                valBytes = raw.Slice(rowAbs + valOff, valLen).ToArray();
            }

            rows.Add(new ReFsBPlusRow(
                RowIndex: i,
                RowOffsetInNode: rowRelOffset,
                RawOffsetEntry: rawEntry,
                RowLength: rowLen,
                RowFlags: rowFlags,
                IsDeleted: isDeleted,
                Key: keyBytes,
                Value: valBytes));
        }

        return new ReFsBPlusPage(
            VirtualOrPhysicalLcn: pageRef.Lcn0,
            ResolvedPhysicalLcn: firstPlcn,
            IsPhysicalAddressed: isPhysicalAddressed,
            Header: header,
            TableHeaderDataOffset: headerDataOffset,
            TableDescriptorBytes: tableDesc,
            TreeLevel: treeLevel,
            NodeFlags: nodeFlags,
            DataAreaStart: dataAreaStart,
            DataAreaEnd: dataAreaEnd,
            FreeDataBytes: freeDataBytes,
            RowOffsetsStart: rowOffsetsStart,
            RowCount: rowCount,
            RowOffsetsEnd: rowOffsetsEnd,
            IsChecksumValid: ckValid,
            ChecksumNote: ckNote,
            Rows: rows,
            ResolvedPhysicalLcns: resolvedPlcns,
            StructuralErrors: structuralErrors);
    }

    internal ReFsTreeAudit TraverseTree(
        int rootIndex,
        ReFsPageReference rootRef,
        bool isPhysicalAddressed,
        ReFsVbr vbr,
        IReadOnlyDictionary<ulong, ReFsContainerMapping> containerMap,
        List<ReFsBPlusPage>? collectedPages,
        bool collectPages,
        HashSet<ulong> visitedSystemTreeBands,
        HashSet<ulong>? visitedNonRebuiltBands,
        ref int verifiedCount,
        List<ReFsChecksumFailure> globalFailures,
        int maxPages,
        bool strictChecksumMode)
    {
        var lookup = new ContainerAddressLookup(containerMap);
        return TraverseTreeCore(
            rootIndex,
            rootRef,
            isPhysicalAddressed,
            vbr,
            lookup,
            collectedPages,
            collectPages,
            ContainerExtractionMode.None,
            fullContainerOutput: null,
            compactContainerOutput: null,
            sharedCompactScratch: null,
            retainRawRowFilter: null,
            retainedRawRows: null,
            visitedSystemTreeBands,
            visitedNonRebuiltBands,
            visitedPhysicalLcns: null,
            ref verifiedCount,
            globalFailures,
            maxPages,
            strictChecksumMode);
    }

    private ReFsTreeAudit TraverseTreeCore(
        int rootIndex,
        ReFsPageReference rootRef,
        bool isPhysicalAddressed,
        ReFsVbr vbr,
        ContainerAddressLookup containerLookup,
        List<ReFsBPlusPage>? collectedPages,
        bool collectPages,
        ContainerExtractionMode containerMode,
        List<ReFsContainerMapping>? fullContainerOutput,
        List<ReFsCompactContainerEntry>? compactContainerOutput,
        List<ReFsCompactContainerEntry>? sharedCompactScratch,
        Func<ulong, uint, bool>? retainRawRowFilter,
        Dictionary<ulong, (byte[] RawKey, byte[] RawValue)>? retainedRawRows,
        HashSet<ulong> visitedSystemTreeBands,
        HashSet<ulong>? visitedNonRebuiltBands,
        List<ulong>? visitedPhysicalLcns,
        ref int verifiedCount,
        List<ReFsChecksumFailure> globalFailures,
        int maxPages,
        bool strictChecksumMode)
    {
        var errors = new List<string>();
        var visited = new HashSet<ulong>();
        var enqueued = new HashSet<ulong>();

        var currentLevel = new List<(ReFsPageReference Ref, int? ParentLevel)>();
        if (!rootRef.IsEmpty)
        {
            currentLevel.Add((rootRef, null));
            enqueued.Add(rootRef.Lcn0);
        }

        var totalPages = 0;
        var internalPages = 0;
        var leafPages = 0;
        var liveRows = 0;
        var deletedRows = 0;
        var ckPassed = 0;
        var ckFailed = 0;
        ulong tableIdLow = 0;
        ulong tableIdHigh = 0;
        byte[] rootDesc = [];
        var cpc = vbr.ClustersPerContainer;
        var pageSize = (int)vbr.MetadataPageSizeBytes;
        var clustersPerPage = (int)vbr.ClustersPerMetadataPage;
        var hitCap = false;
        var remainingPendingAfterCap = 0;
        var isFirstPage = true;

        var slab = ArrayPool<byte>.Shared.Rent(pageSize * BatchChunkPages);
        var chunkPlcns = new ulong[BatchChunkPages * clustersPerPage];
        var chunkReadErrors = new Exception?[BatchChunkPages];
        var chunkVerifyResults = new ChecksumVerifyOutcome[BatchChunkPages];

        try
        {
            while (currentLevel.Count > 0)
            {
                if (maxPages > 0 && totalPages >= maxPages)
                {
                    hitCap = true;
                    remainingPendingAfterCap = currentLevel.Count;
                    break;
                }

                var levelProcessCount = currentLevel.Count;
                if (maxPages > 0 && totalPages + levelProcessCount > maxPages)
                {
                    levelProcessCount = maxPages - totalPages;
                    hitCap = true;
                    remainingPendingAfterCap = currentLevel.Count - levelProcessCount;
                }

                // Deduplicate & validate refs in logical order, then sort by physical host offset / PLCN for sequential I/O!
                var workItems = new List<LevelWorkItem>(levelProcessCount);
                for (var idx = 0; idx < levelProcessCount; idx++)
                {
                    var (pRef, pLevel) = currentLevel[idx];
                    if (pRef.IsEmpty)
                    {
                        errors.Add($"Root #{rootIndex}: encountered empty child page reference.");
                        continue;
                    }
                    if (!visited.Add(pRef.Lcn0))
                    {
                        errors.Add($"Root #{rootIndex}: cycle or duplicate page reference to LCN 0x{pRef.Lcn0:X}.");
                        continue;
                    }

                    var sortKey = ResolvePageSortKey(pRef.Lcn0, isPhysicalAddressed, vbr, containerLookup);
                    workItems.Add(new LevelWorkItem
                    {
                        Ref = pRef,
                        ParentLevel = pLevel,
                        OriginalIndex = idx,
                        SortKey = sortKey
                    });
                }

                if (workItems.Count > 1)
                {
                    workItems.Sort((a, b) =>
                    {
                        var cmp = a.SortKey.CompareTo(b.SortKey);
                        return cmp != 0 ? cmp : a.OriginalIndex.CompareTo(b.OriginalIndex);
                    });
                }

                var levelCollectedPages = collectPages && collectedPages is not null ? new ReFsBPlusPage?[levelProcessCount] : null;
                var levelFullContainers = containerMode == ContainerExtractionMode.FullMappings ? new List<ReFsContainerMapping>?[levelProcessCount] : null;
                var useFlatCompactScratch = containerMode == ContainerExtractionMode.CompactEntries;
                var levelCompactScratch = useFlatCompactScratch ? (sharedCompactScratch ?? new List<ReFsCompactContainerEntry>()) : null;
                levelCompactScratch?.Clear();
                var levelCompactRanges = useFlatCompactScratch ? new (int Start, int Count)[levelProcessCount] : null;
                var levelChildSlots = new List<(ReFsPageReference Ref, byte ParentLevel)>?[levelProcessCount];
                var levelErrors = new List<string>?[levelProcessCount];
                var levelFailures = new ReFsChecksumFailure?[levelProcessCount];

                for (var chunkStart = 0; chunkStart < workItems.Count; chunkStart += BatchChunkPages)
                {
                    var chunkLen = Math.Min(BatchChunkPages, workItems.Count - chunkStart);

                    // Phase 1: Sequential I/O in ascending host-file / PLCN order into pooled 1 MiB slab
                    for (var k = 0; k < chunkLen; k++)
                    {
                        var item = workItems[chunkStart + k];
                        chunkReadErrors[k] = null;
                        try
                        {
                            ResolveAndReadPageBytes(
                                item.Ref,
                                isPhysicalAddressed,
                                vbr,
                                containerLookup,
                                slab.AsSpan(k * pageSize, pageSize),
                                chunkPlcns.AsSpan(k * clustersPerPage, clustersPerPage));
                        }
                        catch (Exception ex)
                        {
                            chunkReadErrors[k] = ex;
                        }
                    }

                    // Phase 2: Pure-CPU checksum verification (parallel across cores for large levels!)
                    var allowProbe = !strictChecksumMode;
                    if (chunkLen >= ParallelChecksumMinBatch)
                    {
                        Parallel.For(0, chunkLen, k =>
                        {
                            if (chunkReadErrors[k] is not null)
                            {
                                return;
                            }
                            var item = workItems[chunkStart + k];
                            chunkVerifyResults[k] = VerifyExternalChecksum(
                                $"MSB+@{item.Ref.Lcn0:X}",
                                item.Ref.Lcn0,
                                slab.AsSpan(k * pageSize, pageSize),
                                item.Ref,
                                allowDiagnosticProbeFallback: allowProbe);
                        });
                    }
                    else
                    {
                        for (var k = 0; k < chunkLen; k++)
                        {
                            if (chunkReadErrors[k] is not null)
                            {
                                continue;
                            }
                            var item = workItems[chunkStart + k];
                            chunkVerifyResults[k] = VerifyExternalChecksum(
                                $"MSB+@{item.Ref.Lcn0:X}",
                                item.Ref.Lcn0,
                                slab.AsSpan(k * pageSize, pageSize),
                                item.Ref,
                                allowDiagnosticProbeFallback: allowProbe);
                        }
                    }

                    // Phase 3: Parse & validate pages on calling thread, storing outputs at OriginalIndex for logical ordering
                    for (var k = 0; k < chunkLen; k++)
                    {
                        var item = workItems[chunkStart + k];
                        var origIdx = item.OriginalIndex;

                        if (chunkReadErrors[k] is { } readEx)
                        {
                            (levelErrors[origIdx] ??= []).Add($"Root #{rootIndex}: failed reading LCN 0x{item.Ref.Lcn0:X}: {readEx.Message}");
                            continue;
                        }

                        var plcnsSpan = chunkPlcns.AsSpan(k * clustersPerPage, clustersPerPage);
                        if (cpc > 0)
                        {
                            for (var c = 0; c < clustersPerPage; c++)
                            {
                                var plcn = plcnsSpan[c];
                                var band = plcn / cpc;
                                visitedSystemTreeBands.Add(band);
                                visitedNonRebuiltBands?.Add(band);
                                visitedPhysicalLcns?.Add(plcn);
                            }
                        }
                        else if (visitedPhysicalLcns is not null)
                        {
                            for (var c = 0; c < clustersPerPage; c++)
                            {
                                visitedPhysicalLcns.Add(plcnsSpan[c]);
                            }
                        }

                        var verify = chunkVerifyResults[k];
                        if (verify.Failure is not null)
                        {
                            ckFailed++;
                            levelFailures[origIdx] = verify.Failure;
                        }
                        else
                        {
                            ckPassed++;
                            verifiedCount++;
                        }

                        var raw = slab.AsSpan(k * pageSize, pageSize);
                        totalPages++;

                        if (levelCollectedPages is not null)
                        {
                            var plcnArray = plcnsSpan.ToArray();
                            var page = ParseFullBPlusPage(item.Ref, isPhysicalAddressed, raw, plcnArray, verify.IsValid, verify.Note);
                            if (page.StructuralErrors is { Count: > 0 })
                            {
                                var errList = levelErrors[origIdx] ??= [];
                                foreach (var se in page.StructuralErrors)
                                {
                                    errList.Add($"Root #{rootIndex}: {se}");
                                }
                            }
                            if (item.ParentLevel.HasValue && page.TreeLevel >= item.ParentLevel.Value)
                            {
                                (levelErrors[origIdx] ??= []).Add($"Root #{rootIndex}: child LCN 0x{item.Ref.Lcn0:X} TreeLevel ({page.TreeLevel}) >= parent TreeLevel ({item.ParentLevel.Value}).");
                            }
                            if (isFirstPage && origIdx == 0)
                            {
                                tableIdLow = page.Header.TableIdLow;
                                tableIdHigh = page.Header.TableIdHigh;
                                rootDesc = page.TableDescriptorBytes;
                            }

                            levelCollectedPages[origIdx] = page;
                            if (page.TreeLevel == 0)
                            {
                                leafPages++;
                                foreach (var row in page.Rows)
                                {
                                    if (row.IsDeleted) deletedRows++;
                                    else liveRows++;
                                }
                                if (levelFullContainers is not null)
                                {
                                    var list = new List<ReFsContainerMapping>(page.Rows.Count);
                                    ExtractFullContainerRowsFromSpan(raw, item.Ref.Lcn0, list);
                                    levelFullContainers[origIdx] = list;
                                }
                                else if (levelCompactScratch is not null && levelCompactRanges is not null)
                                {
                                    var start = levelCompactScratch.Count;
                                    ExtractCompactContainerRowsFromSpan(raw, cpc, levelCompactScratch, retainRawRowFilter, retainedRawRows);
                                    levelCompactRanges[origIdx] = (start, levelCompactScratch.Count - start);
                                }
                            }
                            else
                            {
                                internalPages++;
                                var children = new List<(ReFsPageReference Ref, byte ParentLevel)>(page.Rows.Count);
                                foreach (var row in page.Rows)
                                {
                                    if (row.IsDeleted)
                                    {
                                        deletedRows++;
                                        continue;
                                    }
                                    liveRows++;
                                    if (row.Value.Length < 0x28)
                                    {
                                        (levelErrors[origIdx] ??= []).Add($"Root #{rootIndex}: internal page LCN 0x{item.Ref.Lcn0:X} row {row.RowIndex} has short child value length ({row.Value.Length} < 40).");
                                        continue;
                                    }
                                    var childRef = ParsePageReference(row.Value, 0, row.Value.Length);
                                    if (childRef.IsEmpty)
                                    {
                                        (levelErrors[origIdx] ??= []).Add($"Root #{rootIndex}: internal page LCN 0x{item.Ref.Lcn0:X} row {row.RowIndex} has empty child page reference.");
                                        continue;
                                    }
                                    children.Add((childRef, page.TreeLevel));
                                }
                                levelChildSlots[origIdx] = children;
                            }
                        }
                        else
                        {
                            // Zero-allocation streaming parse path!
                            List<ReFsContainerMapping>? dummyFull = null;
                            ref var fullSlotRef = ref (levelFullContainers is not null ? ref levelFullContainers[origIdx] : ref dummyFull);
                            var compactStart = levelCompactScratch?.Count ?? 0;
                            ParseStreamingPage(
                                rootIndex,
                                item.Ref,
                                item.ParentLevel,
                                isRootSlot: isFirstPage && origIdx == 0,
                                raw,
                                cpc,
                                containerMode,
                                retainRawRowFilter,
                                retainedRawRows,
                                ref tableIdLow,
                                ref tableIdHigh,
                                ref rootDesc,
                                ref internalPages,
                                ref leafPages,
                                ref liveRows,
                                ref deletedRows,
                                ref levelErrors[origIdx],
                                ref levelChildSlots[origIdx],
                                ref fullSlotRef,
                                levelCompactScratch);
                            if (levelCompactScratch is not null && levelCompactRanges is not null)
                            {
                                var added = levelCompactScratch.Count - compactStart;
                                if (added > 0)
                                {
                                    levelCompactRanges[origIdx] = (compactStart, added);
                                }
                            }
                        }
                    }
                }

                isFirstPage = false;

                // Commit level outputs in exact logical OriginalIndex order!
                var nextLevel = new List<(ReFsPageReference Ref, int? ParentLevel)>();
                if (levelCompactScratch is not null && levelCompactRanges is not null && levelCompactScratch.Count > 0 && compactContainerOutput is not null)
                {
                    var totalLevelCompact = 0;
                    for (var idx = 0; idx < levelProcessCount; idx++)
                    {
                        totalLevelCompact += levelCompactRanges[idx].Count;
                    }
                    if (totalLevelCompact > 0)
                    {
                        var dstBase = compactContainerOutput.Count;
                        CollectionsMarshal.SetCount(compactContainerOutput, dstBase + totalLevelCompact);
                        var dstSpan = CollectionsMarshal.AsSpan(compactContainerOutput);
                        var srcSpan = CollectionsMarshal.AsSpan(levelCompactScratch);
                        var writePos = dstBase;
                        for (var idx = 0; idx < levelProcessCount; idx++)
                        {
                            var (start, count) = levelCompactRanges[idx];
                            if (count > 0)
                            {
                                srcSpan.Slice(start, count).CopyTo(dstSpan.Slice(writePos, count));
                                writePos += count;
                            }
                        }
                    }
                }

                for (var idx = 0; idx < levelProcessCount; idx++)
                {
                    if (levelFailures[idx] is { } f)
                    {
                        globalFailures.Add(f);
                    }
                    if (levelErrors[idx] is { } errs)
                    {
                        errors.AddRange(errs);
                    }
                    if (levelCollectedPages is not null && levelCollectedPages[idx] is { } cp)
                    {
                        collectedPages!.Add(cp);
                    }
                    if (levelFullContainers is not null && levelFullContainers[idx] is { } fc)
                    {
                        fullContainerOutput!.AddRange(fc);
                    }
                    if (levelChildSlots[idx] is { } children)
                    {
                        var parentLcn = currentLevel[idx].Ref.Lcn0;
                        foreach (var (childRef, parentTreeLevel) in children)
                        {
                            if (!enqueued.Add(childRef.Lcn0))
                            {
                                errors.Add($"Root #{rootIndex}: duplicate/aliased child reference to LCN 0x{childRef.Lcn0:X} from parent 0x{parentLcn:X}.");
                                continue;
                            }
                            nextLevel.Add((childRef, parentTreeLevel));
                        }
                    }
                }

                if (hitCap)
                {
                    remainingPendingAfterCap += nextLevel.Count;
                    break;
                }

                currentLevel = nextLevel;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(slab);
        }

        ReFsAuditCompleteness treeCompleteness;
        if (ckFailed > 0 || errors.Count > 0)
        {
            treeCompleteness = ReFsAuditCompleteness.Invalid;
        }
        else if (hitCap && remainingPendingAfterCap > 0)
        {
            errors.Add($"Root #{rootIndex}: tree traversal incomplete (capped at {maxPages} pages with {remainingPendingAfterCap} queued).");
            treeCompleteness = ReFsAuditCompleteness.Incomplete;
        }
        else
        {
            treeCompleteness = ReFsAuditCompleteness.ValidComplete;
        }

        return new ReFsTreeAudit(
            RootIndex: rootIndex,
            TableIdLow: tableIdLow,
            TableIdHigh: tableIdHigh,
            IsPhysicalAddressed: isPhysicalAddressed,
            RootLcn: rootRef.Lcn0,
            TotalPagesVisited: totalPages,
            InternalPages: internalPages,
            LeafPages: leafPages,
            LiveRows: liveRows,
            DeletedRows: deletedRows,
            ChecksumPassed: ckPassed,
            ChecksumFailed: ckFailed,
            RootTableDescriptorBytes: rootDesc,
            Errors: errors,
            Completeness: treeCompleteness);
    }

    private ulong ResolvePageSortKey(
        ulong lcn0,
        bool isPhysicalAddressed,
        ReFsVbr vbr,
        in ContainerAddressLookup containerLookup)
    {
        ulong plcn0;
        if (isPhysicalAddressed)
        {
            plcn0 = lcn0;
        }
        else
        {
            var cid = lcn0 >> vbr.ContainerShift;
            if (!containerLookup.TryGetPhysicalStartCluster(cid, out var physStart))
            {
                return ulong.MaxValue;
            }
            plcn0 = physStart + (lcn0 & vbr.ContainerClusterMask);
        }

        if (_hostOffsetResolver is not null && plcn0 < vbr.TotalClusters)
        {
            var volOff = plcn0 * vbr.BytesPerCluster;
            if (volOff < _partitionLengthBytes
                && _hostOffsetResolver.TryGetHostFileOffset(_partitionOffsetBytes + volOff, out var hostOffset))
            {
                return hostOffset;
            }
        }

        return plcn0;
    }

    private static void ParseStreamingPage(
        int rootIndex,
        ReFsPageReference pageRef,
        int? parentLevel,
        bool isRootSlot,
        ReadOnlySpan<byte> raw,
        uint cpc,
        ContainerExtractionMode containerMode,
        Func<ulong, uint, bool>? retainRawRowFilter,
        Dictionary<ulong, (byte[] RawKey, byte[] RawValue)>? retainedRawRows,
        ref ulong tableIdLow,
        ref ulong tableIdHigh,
        ref byte[] rootDesc,
        ref int internalPages,
        ref int leafPages,
        ref int liveRows,
        ref int deletedRows,
        ref List<string>? pageErrors,
        ref List<(ReFsPageReference Ref, byte ParentLevel)>? childSlot,
        ref List<ReFsContainerMapping>? fullContainerSlot,
        List<ReFsCompactContainerEntry>? compactScratchOutput)
    {
        var headerDataOffset = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(0x50, 4));
        var nodeBaseLong = 0x50L + headerDataOffset;
        if (isRootSlot)
        {
            tableIdLow = BinaryPrimitives.ReadUInt64LittleEndian(raw.Slice(0x40, 8));
            tableIdHigh = BinaryPrimitives.ReadUInt64LittleEndian(raw.Slice(0x48, 8));
        }

        if (nodeBaseLong < 0x50 || nodeBaseLong + 0x28 > raw.Length)
        {
            (pageErrors ??= []).Add($"Root #{rootIndex}: Invalid B+ page nodeBase=0x{nodeBaseLong:X} (headerDataOffset=0x{headerDataOffset:X}, pageSize={raw.Length}).");
            if (parentLevel.HasValue && 0 >= parentLevel.Value)
            {
                (pageErrors ??= []).Add($"Root #{rootIndex}: child LCN 0x{pageRef.Lcn0:X} TreeLevel (0) >= parent TreeLevel ({parentLevel.Value}).");
            }
            leafPages++;
            return;
        }

        var nodeBase = (int)nodeBaseLong;
        if (isRootSlot)
        {
            rootDesc = raw.Slice(0x50, (int)headerDataOffset).ToArray();
        }

        var treeLevel = raw[nodeBase + 0x0C];
        var rowOffsetsStart = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x10, 4));
        var rowCount = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x14, 4));

        var nodeSpanLen = (uint)(raw.Length - nodeBase);
        if (rowOffsetsStart > nodeSpanLen)
        {
            (pageErrors ??= []).Add($"Root #{rootIndex}: Invalid RowOffsetsStart=0x{rowOffsetsStart:X} exceeding node size 0x{nodeSpanLen:X} at LCN 0x{pageRef.Lcn0:X}.");
        }
        var maxRowCount = rowOffsetsStart <= nodeSpanLen ? (nodeSpanLen - rowOffsetsStart) / 4 : 0u;
        if (rowCount > maxRowCount)
        {
            (pageErrors ??= []).Add($"Root #{rootIndex}: RowCount={rowCount} exceeds maxRowCount={maxRowCount} at LCN 0x{pageRef.Lcn0:X}.");
        }
        var safeRowCount = (int)Math.Min(rowCount, maxRowCount);

        if (parentLevel.HasValue && treeLevel >= parentLevel.Value)
        {
            (pageErrors ??= []).Add($"Root #{rootIndex}: child LCN 0x{pageRef.Lcn0:X} TreeLevel ({treeLevel}) >= parent TreeLevel ({parentLevel.Value}).");
        }

        if (treeLevel == 0)
        {
            leafPages++;
            List<ReFsContainerMapping>? fullList = containerMode == ContainerExtractionMode.FullMappings
                ? (fullContainerSlot = new List<ReFsContainerMapping>(safeRowCount))
                : null;
            List<ReFsCompactContainerEntry>? compactList = containerMode == ContainerExtractionMode.CompactEntries
                ? compactScratchOutput
                : null;

            for (var i = 0; i < safeRowCount; i++)
            {
                var entryPos = nodeBase + (int)rowOffsetsStart + i * 4;
                if (entryPos + 4 > raw.Length)
                {
                    (pageErrors ??= []).Add($"Root #{rootIndex}: RowOffset entry {i} out of page bounds at LCN 0x{pageRef.Lcn0:X}.");
                    break;
                }
                var rawEntry = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(entryPos, 4));
                var rowRelOffset = (int)(rawEntry & 0xFFFFu);
                var rowAbs = nodeBase + rowRelOffset;
                if (rowAbs < nodeBase + 0x20 || rowAbs + 0x0E > raw.Length)
                {
                    (pageErrors ??= []).Add($"Root #{rootIndex}: Row {i} offset 0x{rowRelOffset:X} out of bounds at LCN 0x{pageRef.Lcn0:X}.");
                    continue;
                }

                var rowLen = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(rowAbs + 0x00, 4));
                var keyOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x04, 2));
                var keyLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x06, 2));
                var rowFlags = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x08, 2));
                var valOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x0A, 2));
                var valLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x0C, 2));

                if (rowLen == 0 || rowAbs + rowLen > (uint)raw.Length)
                {
                    (pageErrors ??= []).Add($"Root #{rootIndex}: Row {i} length 0x{rowLen:X} exceeds page bounds at LCN 0x{pageRef.Lcn0:X}.");
                    continue;
                }
                if (keyLen > 0 && rowAbs + keyOff + keyLen > raw.Length)
                {
                    (pageErrors ??= []).Add($"Root #{rootIndex}: Row {i} key [0x{keyOff:X}+0x{keyLen:X}] exceeds page bounds at LCN 0x{pageRef.Lcn0:X}.");
                    continue;
                }
                if (valLen > 0 && rowAbs + valOff + valLen > raw.Length)
                {
                    (pageErrors ??= []).Add($"Root #{rootIndex}: Row {i} value [0x{valOff:X}+0x{valLen:X}] exceeds page bounds at LCN 0x{pageRef.Lcn0:X}.");
                    continue;
                }

                var isDeleted = (rowFlags & 0x0004u) != 0;
                if (isDeleted)
                {
                    deletedRows++;
                    continue;
                }
                liveRows++;

                if (compactList is not null && keyLen >= 8 && valLen >= 16)
                {
                    var keySpan = raw.Slice(rowAbs + keyOff, keyLen);
                    var valSpan = raw.Slice(rowAbs + valOff, valLen);
                    var cid = BinaryPrimitives.ReadUInt64LittleEndian(keySpan);
                    var tailOff = valLen - 16;
                    var physStart = BinaryPrimitives.ReadUInt64LittleEndian(valSpan.Slice(tailOff, 8));
                    var physLen = BinaryPrimitives.ReadUInt64LittleEndian(valSpan.Slice(tailOff + 8, 8));
                    var hasF14 = valLen >= 0x18;
                    var f14 = hasF14 ? BinaryPrimitives.ReadUInt32LittleEndian(valSpan.Slice(0x14, 4)) : 0u;

                    compactList.Add(new ReFsCompactContainerEntry(cid, physStart, physLen, valLen, f14, hasF14));
                    if (retainRawRowFilter is not null && retainedRawRows is not null && cpc > 0)
                    {
                        var band = physStart / cpc;
                        if (retainRawRowFilter(band, f14))
                        {
                            retainedRawRows[cid] = (keySpan.ToArray(), valSpan.ToArray());
                        }
                    }
                }
                else if (fullList is not null && keyLen >= 8 && valLen >= 16)
                {
                    var keySpan = raw.Slice(rowAbs + keyOff, keyLen);
                    var valSpan = raw.Slice(rowAbs + valOff, valLen);
                    var cid = BinaryPrimitives.ReadUInt64LittleEndian(keySpan);
                    var tailOff = valLen - 16;
                    var physStart = BinaryPrimitives.ReadUInt64LittleEndian(valSpan.Slice(tailOff, 8));
                    var physLen = BinaryPrimitives.ReadUInt64LittleEndian(valSpan.Slice(tailOff + 8, 8));
                    var secondary = valLen >= 24 ? BinaryPrimitives.ReadUInt64LittleEndian(valSpan.Slice(tailOff - 8, 8)) : 0UL;

                    fullList.Add(new ReFsContainerMapping(
                        ContainerId: cid,
                        PhysicalStartCluster: physStart,
                        PhysicalLengthClusters: physLen,
                        SecondaryStartOrFlags: secondary,
                        RowValueLength: valLen,
                        RawKey: keySpan.ToArray(),
                        RawValue: valSpan.ToArray()));
                }
            }
        }
        else
        {
            internalPages++;
            var children = new List<(ReFsPageReference Ref, byte ParentLevel)>(safeRowCount);
            for (var i = 0; i < safeRowCount; i++)
            {
                var entryPos = nodeBase + (int)rowOffsetsStart + i * 4;
                if (entryPos + 4 > raw.Length)
                {
                    (pageErrors ??= []).Add($"Root #{rootIndex}: RowOffset entry {i} out of page bounds at LCN 0x{pageRef.Lcn0:X}.");
                    break;
                }
                var rawEntry = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(entryPos, 4));
                var rowRelOffset = (int)(rawEntry & 0xFFFFu);
                var rowAbs = nodeBase + rowRelOffset;
                if (rowAbs < nodeBase + 0x20 || rowAbs + 0x0E > raw.Length)
                {
                    (pageErrors ??= []).Add($"Root #{rootIndex}: Row {i} offset 0x{rowRelOffset:X} out of bounds at LCN 0x{pageRef.Lcn0:X}.");
                    continue;
                }

                var rowLen = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(rowAbs + 0x00, 4));
                var keyOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x04, 2));
                var keyLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x06, 2));
                var rowFlags = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x08, 2));
                var valOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x0A, 2));
                var valLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x0C, 2));

                if (rowLen == 0 || rowAbs + rowLen > (uint)raw.Length)
                {
                    (pageErrors ??= []).Add($"Root #{rootIndex}: Row {i} length 0x{rowLen:X} exceeds page bounds at LCN 0x{pageRef.Lcn0:X}.");
                    continue;
                }
                if (keyLen > 0 && rowAbs + keyOff + keyLen > raw.Length)
                {
                    (pageErrors ??= []).Add($"Root #{rootIndex}: Row {i} key [0x{keyOff:X}+0x{keyLen:X}] exceeds page bounds at LCN 0x{pageRef.Lcn0:X}.");
                    continue;
                }
                if (valLen > 0 && rowAbs + valOff + valLen > raw.Length)
                {
                    (pageErrors ??= []).Add($"Root #{rootIndex}: Row {i} value [0x{valOff:X}+0x{valLen:X}] exceeds page bounds at LCN 0x{pageRef.Lcn0:X}.");
                    continue;
                }

                var isDeleted = (rowFlags & 0x0004u) != 0;
                if (isDeleted)
                {
                    deletedRows++;
                    continue;
                }
                liveRows++;

                if (valLen < 0x28)
                {
                    (pageErrors ??= []).Add($"Root #{rootIndex}: internal page LCN 0x{pageRef.Lcn0:X} row {i} has short child value length ({valLen} < 40).");
                    continue;
                }

                var childRef = ParsePageReference(raw, rowAbs + valOff, valLen);
                if (childRef.IsEmpty)
                {
                    (pageErrors ??= []).Add($"Root #{rootIndex}: internal page LCN 0x{pageRef.Lcn0:X} row {i} has empty child page reference.");
                    continue;
                }

                children.Add((childRef, treeLevel));
            }
            childSlot = children;
        }
    }

    private static void ExtractFullContainerRowsFromSpan(ReadOnlySpan<byte> raw, ulong pageLcn, List<ReFsContainerMapping> output)
    {
        _ = pageLcn;
        var headerDataOffset = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(0x50, 4));
        var nodeBaseLong = 0x50L + headerDataOffset;
        if (nodeBaseLong < 0x50 || nodeBaseLong + 0x28 > raw.Length) return;
        var nodeBase = (int)nodeBaseLong;
        if (raw[nodeBase + 0x0C] != 0) return;

        var rowOffsetsStart = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x10, 4));
        var rowCount = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x14, 4));
        var nodeSpanLen = (uint)(raw.Length - nodeBase);
        if (rowOffsetsStart > nodeSpanLen) return;
        var safeRowCount = (int)Math.Min(rowCount, (nodeSpanLen - rowOffsetsStart) / 4);

        for (var i = 0; i < safeRowCount; i++)
        {
            var entryPos = nodeBase + (int)rowOffsetsStart + i * 4;
            if (entryPos + 4 > raw.Length) break;
            var rowAbs = nodeBase + (int)(BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(entryPos, 4)) & 0xFFFFu);
            if (rowAbs < nodeBase + 0x20 || rowAbs + 0x0E > raw.Length) continue;
            var rowLen = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(rowAbs + 0x00, 4));
            var keyOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x04, 2));
            var keyLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x06, 2));
            var rowFlags = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x08, 2));
            var valOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x0A, 2));
            var valLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x0C, 2));
            if ((rowFlags & 0x0004u) != 0 || rowLen == 0 || rowAbs + rowLen > (uint)raw.Length) continue;
            if (keyLen < 8 || valLen < 16 || rowAbs + keyOff + keyLen > raw.Length || rowAbs + valOff + valLen > raw.Length) continue;

            var keySpan = raw.Slice(rowAbs + keyOff, keyLen);
            var valSpan = raw.Slice(rowAbs + valOff, valLen);
            var cid = BinaryPrimitives.ReadUInt64LittleEndian(keySpan);
            var tailOff = valLen - 16;
            var physStart = BinaryPrimitives.ReadUInt64LittleEndian(valSpan.Slice(tailOff, 8));
            var physLen = BinaryPrimitives.ReadUInt64LittleEndian(valSpan.Slice(tailOff + 8, 8));
            var secondary = valLen >= 24 ? BinaryPrimitives.ReadUInt64LittleEndian(valSpan.Slice(tailOff - 8, 8)) : 0UL;
            output.Add(new ReFsContainerMapping(cid, physStart, physLen, secondary, valLen, keySpan.ToArray(), valSpan.ToArray()));
        }
    }

    private static void ExtractCompactContainerRowsFromSpan(
        ReadOnlySpan<byte> raw,
        uint cpc,
        List<ReFsCompactContainerEntry> output,
        Func<ulong, uint, bool>? retainRawRowFilter,
        Dictionary<ulong, (byte[] RawKey, byte[] RawValue)>? retainedRawRows)
    {
        var headerDataOffset = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(0x50, 4));
        var nodeBaseLong = 0x50L + headerDataOffset;
        if (nodeBaseLong < 0x50 || nodeBaseLong + 0x28 > raw.Length) return;
        var nodeBase = (int)nodeBaseLong;
        if (raw[nodeBase + 0x0C] != 0) return;

        var rowOffsetsStart = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x10, 4));
        var rowCount = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x14, 4));
        var nodeSpanLen = (uint)(raw.Length - nodeBase);
        if (rowOffsetsStart > nodeSpanLen) return;
        var safeRowCount = (int)Math.Min(rowCount, (nodeSpanLen - rowOffsetsStart) / 4);

        for (var i = 0; i < safeRowCount; i++)
        {
            var entryPos = nodeBase + (int)rowOffsetsStart + i * 4;
            if (entryPos + 4 > raw.Length) break;
            var rowAbs = nodeBase + (int)(BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(entryPos, 4)) & 0xFFFFu);
            if (rowAbs < nodeBase + 0x20 || rowAbs + 0x0E > raw.Length) continue;
            var rowLen = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(rowAbs + 0x00, 4));
            var keyOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x04, 2));
            var keyLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x06, 2));
            var rowFlags = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x08, 2));
            var valOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x0A, 2));
            var valLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x0C, 2));
            if ((rowFlags & 0x0004u) != 0 || rowLen == 0 || rowAbs + rowLen > (uint)raw.Length) continue;
            if (keyLen < 8 || valLen < 16 || rowAbs + keyOff + keyLen > raw.Length || rowAbs + valOff + valLen > raw.Length) continue;

            var keySpan = raw.Slice(rowAbs + keyOff, keyLen);
            var valSpan = raw.Slice(rowAbs + valOff, valLen);
            var cid = BinaryPrimitives.ReadUInt64LittleEndian(keySpan);
            var tailOff = valLen - 16;
            var physStart = BinaryPrimitives.ReadUInt64LittleEndian(valSpan.Slice(tailOff, 8));
            var physLen = BinaryPrimitives.ReadUInt64LittleEndian(valSpan.Slice(tailOff + 8, 8));
            var hasF14 = valLen >= 0x18;
            var f14 = hasF14 ? BinaryPrimitives.ReadUInt32LittleEndian(valSpan.Slice(0x14, 4)) : 0u;
            output.Add(new ReFsCompactContainerEntry(cid, physStart, physLen, valLen, f14, hasF14));

            if (retainRawRowFilter is not null && retainedRawRows is not null && cpc > 0)
            {
                var band = physStart / cpc;
                if (retainRawRowFilter(band, f14))
                {
                    retainedRawRows[cid] = (keySpan.ToArray(), valSpan.ToArray());
                }
            }
        }
    }

    public static ReFsPageHeader ParsePageHeader(ReadOnlySpan<byte> page)
    {
        var sig = Encoding.ASCII.GetString(page.Slice(0, 4));
        var fixedFlags = BinaryPrimitives.ReadUInt32LittleEndian(page.Slice(4, 4));
        var seq = BinaryPrimitives.ReadUInt64LittleEndian(page.Slice(8, 8));
        var volSig = new Guid(page.Slice(0x10, 16));
        var lcn0 = BinaryPrimitives.ReadUInt64LittleEndian(page.Slice(0x20, 8));
        var lcn1 = BinaryPrimitives.ReadUInt64LittleEndian(page.Slice(0x28, 8));
        var lcn2 = BinaryPrimitives.ReadUInt64LittleEndian(page.Slice(0x30, 8));
        var lcn3 = BinaryPrimitives.ReadUInt64LittleEndian(page.Slice(0x38, 8));
        var tidLow = BinaryPrimitives.ReadUInt64LittleEndian(page.Slice(0x40, 8));
        var tidHigh = BinaryPrimitives.ReadUInt64LittleEndian(page.Slice(0x48, 8));

        return new ReFsPageHeader(sig, fixedFlags, seq, volSig, lcn0, lcn1, lcn2, lcn3, tidLow, tidHigh);
    }

    public static ReFsPageReference ParsePageReference(ReadOnlySpan<byte> buffer, int offset, int length)
    {
        if (offset < 0 || offset + 0x28 > buffer.Length)
        {
            return new ReFsPageReference(0, 0, 0, 0, 0, 0, 0, 0, 0, [], []);
        }

        var safeLen = length >= 0x28 && offset + length <= buffer.Length ? length : Math.Min(0x48, buffer.Length - offset);
        var slice = buffer.Slice(offset, safeLen);

        var lcn0 = BinaryPrimitives.ReadUInt64LittleEndian(slice.Slice(0x00, 8));
        var lcn1 = BinaryPrimitives.ReadUInt64LittleEndian(slice.Slice(0x08, 8));
        var lcn2 = BinaryPrimitives.ReadUInt64LittleEndian(slice.Slice(0x10, 8));
        var lcn3 = BinaryPrimitives.ReadUInt64LittleEndian(slice.Slice(0x18, 8));
        var flags = BinaryPrimitives.ReadUInt16LittleEndian(slice.Slice(0x20, 2));
        var ckType = slice[0x22];
        var ckOff = slice[0x23];
        var ckLen = BinaryPrimitives.ReadUInt16LittleEndian(slice.Slice(0x24, 2));
        var ckAlloc = BinaryPrimitives.ReadUInt16LittleEndian(slice.Slice(0x26, 2));

        // Note: in ReFS v3, ChecksumOffsetInRef is often relative to 0x20 or 0x00; commonly checksum data starts at 0x28 (or ckOff).
        var dataStart = ckOff >= 0x28 && ckOff + ckLen <= safeLen ? ckOff : 0x28;
        byte[] ckBytes = [];
        if (ckLen > 0 && dataStart + ckLen <= safeLen)
        {
            ckBytes = slice.Slice(dataStart, ckLen).ToArray();
        }

        return new ReFsPageReference(
            Lcn0: lcn0,
            Lcn1: lcn1,
            Lcn2: lcn2,
            Lcn3: lcn3,
            Flags: flags,
            ChecksumType: ckType,
            ChecksumOffsetInRef: ckOff,
            ChecksumLength: ckLen,
            ChecksumAllocatedLength: ckAlloc,
            StoredChecksum: ckBytes,
            RawBytes: slice.ToArray());
    }

    private static int ResolveChkpSelfDescriptorOffset(ReadOnlySpan<byte> raw, uint selfOffField, ulong expectedLcn0)
    {
        // Try absolute offset first, then offset relative to 0x50 (CHKP body start)
        if (selfOffField >= 0x50 && selfOffField + 0x28 <= (uint)raw.Length)
        {
            var lcnAtAbs = BinaryPrimitives.ReadUInt64LittleEndian(raw.Slice((int)selfOffField, 8));
            if (lcnAtAbs == expectedLcn0)
            {
                return (int)selfOffField;
            }
        }
        var relTo50 = 0x50 + (int)selfOffField;
        if (relTo50 + 0x28 <= raw.Length)
        {
            var lcnAtRel = BinaryPrimitives.ReadUInt64LittleEndian(raw.Slice(relTo50, 8));
            if (lcnAtRel == expectedLcn0)
            {
                return relTo50;
            }
        }
        return (int)selfOffField;
    }

    private static List<ReFsCheckpointRootEntry> ParseCheckpointRoots(ReadOnlySpan<byte> raw)
    {
        // Verified ReFS 3.14 CHKP layout:
        // 0x90: PointerListCount (u32, typically 13 = 0x0D)
        // 0x94: PointerListOffset (u32, absolute offset e.g. 0xA8)
        // 0x98: PointerListLength (u32, e.g. 0x38)
        // At PointerListOffset: PointerListCount x u32 absolute offsets pointing to 0x30-byte PageReferences.
        var roots = new List<ReFsCheckpointRootEntry>();
        if (raw.Length >= 0xA0)
        {
            var count = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(0x90, 4));
            var listOff = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(0x94, 4));
            if (count >= 10 && count <= 32 && listOff >= 0x9C && listOff + count * 4 <= (uint)raw.Length)
            {
                var offsets = new uint[count];
                var valid = true;
                for (var i = 0; i < (int)count; i++)
                {
                    offsets[i] = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice((int)listOff + i * 4, 4));
                    if (offsets[i] < listOff + count * 4 || offsets[i] + 0x28 > (uint)raw.Length)
                    {
                        valid = false;
                        break;
                    }
                    if (i > 0 && offsets[i] <= offsets[i - 1])
                    {
                        valid = false;
                        break;
                    }
                }

                if (valid)
                {
                    for (var i = 0; i < (int)count; i++)
                    {
                        var abs = (int)offsets[i];
                        var len = i + 1 < (int)count ? (int)(offsets[i + 1] - offsets[i]) : 0x30;
                        var pr = ParsePageReference(raw, abs, len);
                        roots.Add(new ReFsCheckpointRootEntry(i, (uint)abs, (uint)len, pr));
                    }
                    return roots;
                }
            }
        }

        return roots;
    }

    private static (bool IsValid, ReFsChecksumAlgorithm Algorithm, bool SkipRange) VerifySelfChecksum(
        ReadOnlySpan<byte> page,
        int selfDescriptorOffset,
        int selfDescriptorLength,
        ReFsPageReference selfDesc,
        bool allowDiagnosticProbeFallback = true)
    {
        if (selfDesc.StoredChecksum.Length == 0 || selfDescriptorOffset < 0 || selfDescriptorOffset + selfDescriptorLength > page.Length)
        {
            return (false, ReFsChecksumAlgorithm.Unknown, false);
        }

        // Verified on Windows 11 ReFS 3.14 (Build 26300):
        // Self-checksummed pages (SUPB, CHKP) zero out the entire SelfDescriptor [selfOff .. selfOff + selfLen)
        // and compute standard CRC-32C (init=0xFFFFFFFF, xorout=0xFFFFFFFF) over the full 4 KiB page.
        var defaultAlgo = ReFsChecksums.ResolveDefaultAlgorithm(selfDesc.ChecksumType, selfDesc.StoredChecksum.Length);
        if (defaultAlgo != ReFsChecksumAlgorithm.Unknown)
        {
            Span<byte> computed = stackalloc byte[32];
            var written = ReFsChecksums.ComputePageChecksum(
                defaultAlgo,
                page,
                computed,
                excludeOffset: selfDescriptorOffset,
                excludeLength: selfDescriptorLength,
                skipRangeInsteadOfZeroFill: false);
            if (computed.Slice(0, written).SequenceEqual(selfDesc.StoredChecksum))
            {
                return (true, defaultAlgo, false);
            }
        }

        // Only allow diagnostic probe fallback in non-destructive read-only probe mode (SR-12).
        if (allowDiagnosticProbeFallback)
        {
            var ckAbsOffset = selfDescriptorOffset + 0x28;
            var probe = ReFsChecksums.ProbeMatchingVariant(page, selfDesc.StoredChecksum, ckAbsOffset, selfDesc.StoredChecksum.Length);
            if (probe is not null)
            {
                return (true, probe.Algorithm, probe.SkipRangeInsteadOfZeroFill);
            }
        }

        return (false, defaultAlgo, false);
    }

    private static ChecksumVerifyOutcome VerifyExternalChecksum(
        string context,
        ulong lcn,
        ReadOnlySpan<byte> page,
        ReFsPageReference pageRef,
        bool allowDiagnosticProbeFallback = true)
    {
        var stored = pageRef.StoredChecksum;
        if (stored.Length == 0)
        {
            var f = new ReFsChecksumFailure(context, lcn, pageRef.ChecksumType, "", "", "Empty stored checksum");
            return new ChecksumVerifyOutcome(false, "Empty stored checksum", f);
        }

        var defaultAlgo = ReFsChecksums.ResolveDefaultAlgorithm(pageRef.ChecksumType, stored.Length);
        if (defaultAlgo != ReFsChecksumAlgorithm.Unknown)
        {
            Span<byte> computed = stackalloc byte[32];
            var written = ReFsChecksums.ComputePageChecksum(defaultAlgo, page, computed);
            if (computed.Slice(0, written).SequenceEqual(stored))
            {
                return new ChecksumVerifyOutcome(true, null, null);
            }

            if (allowDiagnosticProbeFallback)
            {
                var probe = ReFsChecksums.ProbeMatchingVariant(page, stored);
                if (probe is not null)
                {
                    return new ChecksumVerifyOutcome(true, $"Matched alternate variant {probe.Algorithm}", null);
                }
            }

            return new ChecksumVerifyOutcome(false, "Checksum mismatch", new ReFsChecksumFailure(
                context,
                lcn,
                pageRef.ChecksumType,
                Convert.ToHexString(stored),
                Convert.ToHexString(computed.Slice(0, written)),
                null));
        }

        if (allowDiagnosticProbeFallback)
        {
            var probeFallback = ReFsChecksums.ProbeMatchingVariant(page, stored);
            if (probeFallback is not null)
            {
                return new ChecksumVerifyOutcome(true, $"Matched variant {probeFallback.Algorithm}", null);
            }
        }

        return new ChecksumVerifyOutcome(false, "Unknown checksum type", new ReFsChecksumFailure(
            context,
            lcn,
            pageRef.ChecksumType,
            Convert.ToHexString(stored),
            "N/A",
            null));
    }

    private static bool IsMonotonicAscendingCid(ReadOnlySpan<ReFsCompactContainerEntry> entries)
    {
        for (var i = 1; i < entries.Length; i++)
        {
            if (entries[i].ContainerId <= entries[i - 1].ContainerId)
            {
                return false;
            }
        }
        return true;
    }

    internal static bool CompareCompactContainerTables(
        ReadOnlySpan<ReFsCompactContainerEntry> t7,
        ReadOnlySpan<ReFsCompactContainerEntry> t8,
        ulong totalContainers,
        uint cpc,
        out bool t7SortedByCid)
    {
        t7SortedByCid = true;
        if (t7.Length != t8.Length)
        {
            t7SortedByCid = IsMonotonicAscendingCid(t7);
            return false;
        }

        HashSet<ulong>? seenCidsFallback = null;
        var useBitset = cpc > 0 && totalContainers > 0 && totalContainers <= 16_777_216UL;
        var seenBandsBitset = useBitset ? new ulong[(totalContainers + 63) / 64] : null;
        HashSet<ulong>? seenStartsFallback = null;

        ulong prevCid = 0;
        for (var i = 0; i < t7.Length; i++)
        {
            ref readonly var a = ref t7[i];
            ref readonly var b = ref t8[i];

            if (a.ContainerId != b.ContainerId
                || a.PhysicalStartCluster != b.PhysicalStartCluster
                || a.PhysicalLengthClusters != b.PhysicalLengthClusters
                || a.RowValueLength != b.RowValueLength
                || (a.HasFlags14 && b.HasFlags14 && a.Flags14 != b.Flags14))
            {
                t7SortedByCid = IsMonotonicAscendingCid(t7);
                return false;
            }

            if (seenCidsFallback is null)
            {
                if (i > 0 && a.ContainerId <= prevCid)
                {
                    t7SortedByCid = false;
                    if (a.ContainerId == prevCid)
                    {
                        return false;
                    }
                    seenCidsFallback = new HashSet<ulong>(t7.Length);
                    for (var j = 0; j < i; j++)
                    {
                        seenCidsFallback.Add(t7[j].ContainerId);
                    }
                    if (!seenCidsFallback.Add(a.ContainerId))
                    {
                        return false;
                    }
                }
                prevCid = a.ContainerId;
            }
            else if (!seenCidsFallback.Add(a.ContainerId))
            {
                return false;
            }

            var physStart = a.PhysicalStartCluster;
            if (seenBandsBitset is not null && physStart % cpc == 0)
            {
                var band = physStart / cpc;
                if (band < totalContainers)
                {
                    var wordIdx = (int)(band >> 6);
                    var mask = 1UL << (int)(band & 63);
                    if ((seenBandsBitset[wordIdx] & mask) != 0)
                    {
                        return false;
                    }
                    seenBandsBitset[wordIdx] |= mask;
                    continue;
                }
            }

            seenStartsFallback ??= new HashSet<ulong>();
            if (!seenStartsFallback.Add(physStart))
            {
                return false;
            }
        }

        return true;
    }

    internal static bool CompareContainerTables(
        IReadOnlyList<ReFsContainerMapping> t7,
        IReadOnlyList<ReFsContainerMapping> t8)
    {
        if (t7.Count != t8.Count)
        {
            return false;
        }
        HashSet<ulong>? seenCids = null;
        var seenStarts = new HashSet<ulong>(t7.Count);
        ulong prevCid = 0;
        for (var i = 0; i < t7.Count; i++)
        {
            var a = t7[i];
            var b = t8[i];
            if (seenCids is null)
            {
                if (i > 0 && a.ContainerId <= prevCid)
                {
                    if (a.ContainerId == prevCid) return false;
                    seenCids = new HashSet<ulong>(t7.Count);
                    for (var j = 0; j < i; j++) seenCids.Add(t7[j].ContainerId);
                    if (!seenCids.Add(a.ContainerId)) return false;
                }
                prevCid = a.ContainerId;
            }
            else if (!seenCids.Add(a.ContainerId))
            {
                return false;
            }

            if (!seenStarts.Add(a.PhysicalStartCluster))
            {
                return false;
            }
            if (a.ContainerId != b.ContainerId
                || a.PhysicalStartCluster != b.PhysicalStartCluster
                || a.PhysicalLengthClusters != b.PhysicalLengthClusters
                || a.RowValueLength != b.RowValueLength)
            {
                return false;
            }
            if (a.RawValue.Length >= 0x18 && b.RawValue.Length >= 0x18)
            {
                var f14a = BinaryPrimitives.ReadUInt32LittleEndian(a.RawValue.AsSpan(0x14, 4));
                var f14b = BinaryPrimitives.ReadUInt32LittleEndian(b.RawValue.AsSpan(0x14, 4));
                if (f14a != f14b)
                {
                    return false;
                }
            }
        }
        return true;
    }

    private static void TrackVbrChecksum(string role, ReFsVbr vbr, ref int verified, List<ReFsChecksumFailure> failures)
    {
        if (vbr.IsChecksumValid)
        {
            verified++;
        }
        else
        {
            failures.Add(new ReFsChecksumFailure(
                role,
                vbr.SectorOffsetInVolume,
                0,
                $"0x{vbr.StoredChecksum:X4}",
                $"0x{vbr.ComputedChecksum:X4}",
                null));
        }
    }

    private static void TrackSuperblockChecksum(ReFsSuperblock supb, ref int verified, List<ReFsChecksumFailure> failures)
    {
        if (supb.IsSelfChecksumValid)
        {
            verified++;
        }
        else
        {
            failures.Add(new ReFsChecksumFailure(
                supb.Role,
                supb.PhysicalLcn,
                supb.SelfDescriptor.ChecksumType,
                Convert.ToHexString(supb.SelfDescriptor.StoredChecksum),
                "MISMATCH",
                null));
        }
    }

    private static void TrackCheckpointChecksum(ReFsCheckpoint chkp, ref int verified, List<ReFsChecksumFailure> failures)
    {
        if (chkp.IsSelfChecksumValid)
        {
            verified++;
        }
        else
        {
            failures.Add(new ReFsChecksumFailure(
                $"CHKP#{chkp.SlotIndex}",
                chkp.PhysicalLcn,
                chkp.SelfDescriptor.ChecksumType,
                Convert.ToHexString(chkp.SelfDescriptor.StoredChecksum),
                "MISMATCH",
                null));
        }
    }

    private void ReadVolumeBytes(ulong volumeOffsetBytes, Span<byte> destination)
    {
        if (volumeOffsetBytes > _partitionLengthBytes || (ulong)destination.Length > _partitionLengthBytes - volumeOffsetBytes)
        {
            throw new ArgumentOutOfRangeException(
                nameof(volumeOffsetBytes),
                $"Volume read [0x{volumeOffsetBytes:X}, 0x{volumeOffsetBytes + (ulong)destination.Length:X}) exceeds partition length 0x{_partitionLengthBytes:X}.");
        }
        _device.Read(_partitionOffsetBytes + volumeOffsetBytes, destination);
    }
}
