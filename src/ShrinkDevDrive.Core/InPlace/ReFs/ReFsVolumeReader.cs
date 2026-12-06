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

    // SR-04: Canonical ReFS 3.14 Checkpoint 13-slot layout:
    // Required non-empty roots: Object(#0), MediumAlloc(#1), ContainerAlloc(#2), Schema(#3),
    // ParentChild(#4), ContainerTable#1(#7), ContainerTable#2(#8), IntegrityState(#11), SmallAlloc(#12).
    // Valid optionally-empty roots: #5, #6, #9, and ContainerIndex(#10, must be 0 rows when cleanly dismounted).
    public const int ExpectedCheckpointRootCount = 13;
    public static readonly IReadOnlySet<int> RequiredCheckpointRootIndices = new HashSet<int> { 0, 1, 2, 3, 4, 7, 8, 11, 12 };
    public static readonly IReadOnlySet<int> OptionalCheckpointRootIndices = new HashSet<int> { 5, 6, 9, 10 };

    private const int BatchChunkPages = 64;
    private const int ParallelChecksumMinBatch = 16;
    private const int LeafBatchWindowCapacity = 16_384; // Strictly O(1) bounded (~900 KiB) while preserving single-sweep host-offset locality
    private const int MaxExactAliasTrackingPages = 65_536;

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

    private readonly struct BandSink
    {
        private readonly BandBitSet? _bitSet;
        private readonly HashSet<ulong>? _hashSet;

        public BandSink(BandBitSet? bitSet)
        {
            _bitSet = bitSet;
            _hashSet = null;
        }

        public BandSink(HashSet<ulong>? hashSet)
        {
            _bitSet = null;
            _hashSet = hashSet;
        }

        public void Add(ulong band)
        {
            _bitSet?.Add(band);
            _hashSet?.Add(band);
        }
    }

    private sealed class DfsFrame
    {
        public readonly ulong ParentLcn;
        public readonly byte ParentLevel;
        public readonly List<ReFsPageReference> Children;
        public int NextChildIndex;

        public DfsFrame(ulong parentLcn, byte parentLevel, List<ReFsPageReference> children)
        {
            ParentLcn = parentLcn;
            ParentLevel = parentLevel;
            Children = children;
            NextChildIndex = 0;
        }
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

        // Verify distinct non-zero CHKP#0 and CHKP#1 LCNs with full 4-cluster reservation bounds (SR-05)
        if (primarySupb.CheckpointLcns.Count >= 2)
        {
            var c0 = primarySupb.CheckpointLcns[0];
            var c1 = primarySupb.CheckpointLcns[1];
            if (c0 == 0 || c1 == 0
                || c0 + 4 > totalClusters || c1 + 4 > totalClusters
                || Math.Abs((long)c0 - (long)c1) < 4)
            {
                allSupbsConsistent = false;
                diagnostics.Add($"Invalid, out-of-bounds, or overlapping 4-cluster Checkpoint LCNs in SUPB: CHKP#0=0x{c0:X}, CHKP#1=0x{c1:X} (TotalClusters=0x{totalClusters:X}).");
            }
        }

        // SR-04: Compact fixed-memory BandBitSet (128 KiB for 64 TiB = 1M bands) replaces unbounded HashSet<ulong>
        var visitedSystemTreeBands = new BandBitSet(primaryVbr.TotalContainers);
        var visitedNonRebuiltBands = new BandBitSet(primaryVbr.TotalContainers);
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

        // Read & independently verify all Checkpoints referenced across all 3 SUPBs (Active AND Standby!)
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
                // Unified 4-cluster CHKP reservation span tracking (SR-05)
                var chkpSpanEnd = Math.Min(totalClusters, chkp.PhysicalLcn + 4);
                for (var cl = chkp.PhysicalLcn; cl < chkpSpanEnd; cl++)
                {
                    visitedSystemTreeBands.Add(cl / cpc);
                    visitedNonRebuiltBands.Add(cl / cpc);
                }
            }
        }

        if (checkpoints.Count == 0)
        {
            throw new InvalidDataException("Primary SUPB does not reference any valid Checkpoint LCNs.");
        }

        // SR-04: Validate BOTH Active CHKP and Standby CHKP have exact 13-slot structure and all required non-empty roots!
        var allCheckpointsStructurallyValid = true;
        if (checkpoints.Count < 2)
        {
            allCheckpointsStructurallyValid = false;
            diagnostics.Add($"Expected at least 2 distinct Checkpoints (Active + Standby), found {checkpoints.Count}.");
        }
        foreach (var chkp in checkpoints)
        {
            if (!chkp.IsSelfChecksumValid)
            {
                allCheckpointsStructurallyValid = false;
            }
            if (chkp.Roots.Count != ExpectedCheckpointRootCount)
            {
                allCheckpointsStructurallyValid = false;
                diagnostics.Add($"CHKP#{chkp.SlotIndex}@0x{chkp.PhysicalLcn:X} has {chkp.Roots.Count} root slot(s) (expected exact {ExpectedCheckpointRootCount}).");
                continue;
            }
            foreach (var reqIdx in RequiredCheckpointRootIndices)
            {
                if (chkp.Roots[reqIdx].PageRef.IsEmpty)
                {
                    allCheckpointsStructurallyValid = false;
                    diagnostics.Add($"CHKP#{chkp.SlotIndex}@0x{chkp.PhysicalLcn:X} is missing required non-empty Root #{reqIdx}.");
                }
            }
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

        // Track rebuilt-tree cluster set during full 13-tree audit for O(1) cross-tree ownership collision detection (SR-06 & SR-07)
        var trackCrossTreeConflicts = traverseAllTrees && onlyRootIndices is null;
        HashSet<ulong>? rebuiltTreePhysicalLcnSet = trackCrossTreeConflicts ? new HashSet<ulong>(131_072) : null;
        BandBitSet? rebuiltTreeBandFilter = trackCrossTreeConflicts ? new BandBitSet(primaryVbr.TotalContainers) : null;
        HashSet<ulong>? crossOwnerClusterConflicts = trackCrossTreeConflicts ? new HashSet<ulong>() : null;
        var crossBandSegmentedErrors = new List<string>();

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

        var sysBandSink = new BandSink(visitedSystemTreeBands);
        var nonRebuiltBandSink = new BandSink(visitedNonRebuiltBands);
        var nullBandSink = default(BandSink);

        foreach (var rootIdx in containerRootIndices)
        {
            var root = activeChkp.Roots[rootIdx];
            if (root.PageRef.IsEmpty)
            {
                treeAudits.Add(MakeMissingRequiredRootAudit(rootIdx, isPhysicalAddressed: true));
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
                    sysBandSink,
                    nonRebuiltBandSink: nullBandSink,
                    visitedPhysicalLcns: ctPlcns,
                    rebuiltPhysicalLcnCollector: rebuiltTreePhysicalLcnSet,
                    rebuiltBandFilterCollector: rebuiltTreeBandFilter,
                    rebuiltConflictLookup: null,
                    rebuiltBandFilterLookup: null,
                    crossOwnerConflicts: null,
                    crossBandSegmentedErrors: crossBandSegmentedErrors,
                    checkCrossBandSegmented: true,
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
                    sysBandSink,
                    nonRebuiltBandSink: nullBandSink,
                    visitedPhysicalLcns: ctPlcns,
                    rebuiltPhysicalLcnCollector: rebuiltTreePhysicalLcnSet,
                    rebuiltBandFilterCollector: rebuiltTreeBandFilter,
                    rebuiltConflictLookup: null,
                    rebuiltBandFilterLookup: null,
                    crossOwnerConflicts: null,
                    crossBandSegmentedErrors: crossBandSegmentedErrors,
                    checkCrossBandSegmented: true,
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

        // Rebuilt roots are #1, #2, #7, #8, #11, #12; all other roots (#0, #3, #4, #5, #6, #9, #10) are non-rebuilt live trees!
        static bool IsRebuiltSystemRoot(int rootIndex) => rootIndex is 1 or 2 or 7 or 8 or 11 or 12;

        if (traverseAllTrees)
        {
            // Traverse rebuilt roots (#1, #2, #11, #12) FIRST so rebuiltTreePhysicalLcnSet is complete before streaming non-rebuilt roots!
            var orderedRoots = activeChkp.Roots
                .Where(r => r.RootIndex != 7 && r.RootIndex != 8)
                .OrderByDescending(r => IsRebuiltSystemRoot(r.RootIndex))
                .ThenBy(r => r.RootIndex)
                .ToList();

            var fixedChecked = false;
            foreach (var root in orderedRoots)
            {
                if (onlyRootIndices is not null && !onlyRootIndices.Contains(root.RootIndex))
                {
                    continue;
                }

                var isRebuilt = IsRebuiltSystemRoot(root.RootIndex);
                if (!isRebuilt && !fixedChecked && rebuiltTreePhysicalLcnSet is not null && crossOwnerClusterConflicts is not null)
                {
                    fixedChecked = true;
                    CheckFixedSystemClustersAgainstRebuilt(
                        totalClusters,
                        primarySupb,
                        backupSupb1,
                        backupSupb2,
                        checkpoints,
                        rebuiltTreePhysicalLcnSet,
                        crossOwnerClusterConflicts);
                }

                var isPhysical = root.RootIndex == 12;
                if (root.PageRef.IsEmpty)
                {
                    if (RequiredCheckpointRootIndices.Contains(root.RootIndex))
                    {
                        treeAudits.Add(MakeMissingRequiredRootAudit(root.RootIndex, isPhysical));
                    }
                    else
                    {
                        // Valid optionally-empty root (e.g., clean-dismount Root #10 Container Index or empty Trash)
                        treeAudits.Add(new ReFsTreeAudit(
                            RootIndex: root.RootIndex,
                            TableIdLow: 0,
                            TableIdHigh: root.RootIndex == 10 ? ContainerIndexTableId : 0UL,
                            IsPhysicalAddressed: isPhysical,
                            RootLcn: 0,
                            TotalPagesVisited: 0,
                            InternalPages: 0,
                            LeafPages: 0,
                            LiveRows: 0,
                            DeletedRows: 0,
                            ChecksumPassed: 0,
                            ChecksumFailed: 0,
                            RootTableDescriptorBytes: [],
                            Errors: [],
                            Completeness: ReFsAuditCompleteness.ValidComplete));
                    }
                    continue;
                }

                List<ReFsBPlusPage>? retainedPages = collectPagesForRoots?.Contains(root.RootIndex) == true ? [] : null;
                List<ulong>? treePlcns = collectVisitedPhysicalLcnsForRoots?.Contains(root.RootIndex) == true ? [] : null;

                // Stream non-rebuilt trees with bounded DFS memory and O(1) cross-tree cluster collision audit (SR-04 & SR-06)!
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
                    sysBandSink,
                    nonRebuiltBandSink: isRebuilt ? nullBandSink : nonRebuiltBandSink,
                    visitedPhysicalLcns: treePlcns,
                    rebuiltPhysicalLcnCollector: isRebuilt ? rebuiltTreePhysicalLcnSet : null,
                    rebuiltBandFilterCollector: isRebuilt ? rebuiltTreeBandFilter : null,
                    rebuiltConflictLookup: isRebuilt ? null : rebuiltTreePhysicalLcnSet,
                    rebuiltBandFilterLookup: isRebuilt ? null : rebuiltTreeBandFilter,
                    crossOwnerConflicts: isRebuilt ? null : crossOwnerClusterConflicts,
                    crossBandSegmentedErrors: isRebuilt ? crossBandSegmentedErrors : null,
                    checkCrossBandSegmented: isRebuilt,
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

        if (crossOwnerClusterConflicts is { Count: > 0 })
        {
            diagnostics.Add($"Detected {crossOwnerClusterConflicts.Count} physical cluster(s) shared between rebuilt and non-rebuilt/fixed system owners (e.g. LCN 0x{crossOwnerClusterConflicts.First():X}).");
        }
        if (crossBandSegmentedErrors.Count > 0)
        {
            diagnostics.AddRange(crossBandSegmentedErrors.Take(4));
        }

        var completeness = ReFsAuditCompleteness.ValidComplete;
        if (failures.Count > 0
            || !tablesMatch
            || !allSupbsConsistent
            || !allCheckpointsStructurallyValid
            || (crossOwnerClusterConflicts is { Count: > 0 })
            || crossBandSegmentedErrors.Count > 0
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
            TreeVisitedPhysicalLcns = treeVisitedPhysicalLcns,
            AllCheckpointsStructurallyValid = allCheckpointsStructurallyValid,
            RebuiltToNonRebuiltClusterConflicts = crossOwnerClusterConflicts,
            CrossBandSegmentedPageErrors = crossBandSegmentedErrors.Count > 0 ? crossBandSegmentedErrors : null
        };
    }

    private static ReFsTreeAudit MakeMissingRequiredRootAudit(int rootIndex, bool isPhysicalAddressed) =>
        new(
            RootIndex: rootIndex,
            TableIdLow: 0,
            TableIdHigh: 0,
            IsPhysicalAddressed: isPhysicalAddressed,
            RootLcn: 0,
            TotalPagesVisited: 0,
            InternalPages: 0,
            LeafPages: 0,
            LiveRows: 0,
            DeletedRows: 0,
            ChecksumPassed: 0,
            ChecksumFailed: 0,
            RootTableDescriptorBytes: [],
            Errors: [$"Required Root #{rootIndex} PageReference is empty in active Checkpoint (SR-04)."],
            Completeness: ReFsAuditCompleteness.Invalid);

    private static void CheckFixedSystemClustersAgainstRebuilt(
        ulong totalClusters,
        ReFsSuperblock primarySupb,
        ReFsSuperblock backupSupb1,
        ReFsSuperblock backupSupb2,
        List<ReFsCheckpoint> checkpoints,
        HashSet<ulong> rebuiltLcns,
        HashSet<ulong> conflicts)
    {
        void CheckLcn(ulong lcn)
        {
            if (rebuiltLcns.Contains(lcn))
            {
                conflicts.Add(lcn);
            }
        }

        CheckLcn(0); // Primary VBR
        if (totalClusters > 0) CheckLcn(totalClusters - 1); // Backup VBR
        CheckLcn(primarySupb.PhysicalLcn);
        CheckLcn(backupSupb1.PhysicalLcn);
        CheckLcn(backupSupb2.PhysicalLcn);
        foreach (var chkp in checkpoints)
        {
            var end = Math.Min(totalClusters, chkp.PhysicalLcn + 4);
            for (var cl = chkp.PhysicalLcn; cl < end; cl++)
            {
                CheckLcn(cl);
            }
        }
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
            ResolveAndReadPageBytes(pageRef, isPhysicalAddressed, vbr, lookup, raw, resolvedPlcns, strictZeroComponentReject: strictChecksumMode);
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
        Span<ulong> resolvedPlcns,
        bool strictZeroComponentReject = false)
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
                // SR-06: In strict audit/write mode, NEVER guess missing zero-component LCNs from Lcn0!
                if (strictZeroComponentReject)
                {
                    throw new InvalidDataException(
                        $"Page reference 0x{pageRef.Lcn0:X} has zero component Lcn{i} on a {clustersPerPage}-cluster metadata page; refusing zero-component LCN inference (SR-06).");
                }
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

    /// <summary>
    /// SR-13: Validates NodeHeader half-open ranges [DataAreaStart..DataAreaEnd) and [RowOffsetsStart..RowOffsetsEnd),
    /// ensuring strict non-overlap with the 40-byte NodeHeader and page end.
    /// </summary>
    private static bool ValidateNodeHeaderBounds(
        int rootIndex,
        ulong pageLcn,
        uint nodeSpanLen,
        uint dataAreaStart,
        uint dataAreaEnd,
        uint rowOffsetsStart,
        uint rowCount,
        uint rowOffsetsEnd,
        ref List<string>? errors,
        out int safeRowCount)
    {
        var ok = true;
        if (dataAreaStart < 0x28 || dataAreaStart > dataAreaEnd || dataAreaEnd > nodeSpanLen)
        {
            (errors ??= []).Add($"Root #{rootIndex}: Invalid DataArea [0x{dataAreaStart:X}..0x{dataAreaEnd:X}) within node size 0x{nodeSpanLen:X} at LCN 0x{pageLcn:X}.");
            ok = false;
        }
        if (rowOffsetsStart < dataAreaEnd || rowOffsetsStart > rowOffsetsEnd || rowOffsetsEnd > nodeSpanLen)
        {
            (errors ??= []).Add($"Root #{rootIndex}: Invalid RowOffsets [0x{rowOffsetsStart:X}..0x{rowOffsetsEnd:X}) vs DataAreaEnd=0x{dataAreaEnd:X} / nodeSpan=0x{nodeSpanLen:X} at LCN 0x{pageLcn:X}.");
            ok = false;
        }

        var offsetTableBytes = rowOffsetsEnd >= rowOffsetsStart && rowOffsetsEnd <= nodeSpanLen
            ? rowOffsetsEnd - rowOffsetsStart
            : (rowOffsetsStart <= nodeSpanLen ? nodeSpanLen - rowOffsetsStart : 0u);
        var maxRowCount = offsetTableBytes / 4;
        if (rowCount > maxRowCount)
        {
            (errors ??= []).Add($"Root #{rootIndex}: RowCount={rowCount} exceeds RowOffsets table capacity ({maxRowCount}, [0x{rowOffsetsStart:X}..0x{rowOffsetsEnd:X})) at LCN 0x{pageLcn:X}.");
            ok = false;
        }

        safeRowCount = (int)Math.Min(rowCount, maxRowCount);
        return ok;
    }

    /// <summary>
    /// SR-13: Verifies that all indexed row cells [start, end) inside the page are pairwise disjoint.
    /// Uses stackalloc for typical pages (&lt;= 256 rows) to avoid heap allocations.
    /// </summary>
    private static void ValidateRowCellsDisjoint(
        Span<uint> packedRanges,
        int count,
        int rootIndex,
        ulong pageLcn,
        ref List<string>? errors)
    {
        if (count <= 1)
        {
            return;
        }

        // Fast O(R) check: 99%+ of ReFS B+ pages lay out row cells monotonically ascending -> zero sort needed!
        var slice = packedRanges.Slice(0, count);
        var prevEnd = (slice[0] >> 16) + (slice[0] & 0xFFFFu);
        var alreadySortedDisjoint = true;
        for (var i = 1; i < count; i++)
        {
            var curStart = slice[i] >> 16;
            if (curStart < prevEnd)
            {
                alreadySortedDisjoint = false;
                break;
            }
            prevEnd = curStart + (slice[i] & 0xFFFFu);
        }
        if (alreadySortedDisjoint)
        {
            return;
        }

        slice.Sort();
        var prevStart = slice[0] >> 16;
        prevEnd = prevStart + (slice[0] & 0xFFFFu);
        for (var i = 1; i < count; i++)
        {
            var curStart = slice[i] >> 16;
            var curEnd = curStart + (slice[i] & 0xFFFFu);
            if (curStart < prevEnd)
            {
                (errors ??= []).Add($"Root #{rootIndex}: Overlapping row cells [0x{prevStart:X}..0x{prevEnd:X}) and [0x{curStart:X}..0x{curEnd:X}) at LCN 0x{pageLcn:X}.");
                return;
            }
            if (curEnd > prevEnd)
            {
                prevEnd = curEnd;
            }
            prevStart = curStart;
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
        List<string>? structuralErrors = null;

        // Table Descriptor Header starts at 0x50
        var headerDataOffset = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(0x50, 4));
        var nodeBaseLong = 0x50L + headerDataOffset;
        if (nodeBaseLong < 0x50 || nodeBaseLong + 0x28 > raw.Length)
        {
            var errMsg = $"Invalid B+ page nodeBase=0x{nodeBaseLong:X} (headerDataOffset=0x{headerDataOffset:X}, pageSize={raw.Length}).";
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
                ChecksumNote: ckNote ?? errMsg,
                Rows: [],
                ResolvedPhysicalLcns: resolvedPlcns,
                StructuralErrors: [errMsg]);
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
        // SR-13: ReFS 3.14 NodeHeader stores RowOffsetsEnd at nodeBase + 0x20 (bytes +0x18..+0x1F are reserved u64).
        var rowOffsetsEnd = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x20, 4));

        var nodeSpanLen = (uint)(raw.Length - nodeBase);
        ValidateNodeHeaderBounds(
            rootIndex: -1,
            pageRef.Lcn0,
            nodeSpanLen,
            dataAreaStart,
            dataAreaEnd,
            rowOffsetsStart,
            rowCount,
            rowOffsetsEnd,
            ref structuralErrors,
            out var safeRowCount);

        var rows = new List<ReFsBPlusRow>(safeRowCount);
        uint[]? rentedRanges = safeRowCount > 256 ? ArrayPool<uint>.Shared.Rent(safeRowCount) : null;
        Span<uint> cellRanges = rentedRanges is not null ? rentedRanges.AsSpan(0, safeRowCount) : stackalloc uint[256];
        var validCellCount = 0;

        try
        {
            var effectiveDataEnd = Math.Min(dataAreaEnd, nodeSpanLen);
            var effectiveRowOffsetsEnd = Math.Min(rowOffsetsEnd, nodeSpanLen);

            for (var i = 0; i < safeRowCount; i++)
            {
                var entryRel = rowOffsetsStart + (uint)(i * 4);
                if (entryRel + 4 > effectiveRowOffsetsEnd)
                {
                    (structuralErrors ??= []).Add($"RowOffset entry {i} exceeds RowOffsetsEnd=0x{rowOffsetsEnd:X} at LCN 0x{pageRef.Lcn0:X}.");
                    break;
                }
                var rawEntry = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + (int)entryRel, 4));
                var rowRelOffset = (int)(rawEntry & 0xFFFFu);
                var rowAbs = nodeBase + rowRelOffset;
                if (rowRelOffset < (int)dataAreaStart || rowRelOffset + 0x10 > (int)effectiveDataEnd || rowAbs + 0x10 > raw.Length)
                {
                    (structuralErrors ??= []).Add($"Row {i} offset 0x{rowRelOffset:X} lies outside DataArea [0x{dataAreaStart:X}..0x{dataAreaEnd:X}) at LCN 0x{pageRef.Lcn0:X}.");
                    continue;
                }

                var rowLen = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(rowAbs + 0x00, 4));
                var keyOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x04, 2));
                var keyLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x06, 2));
                var rowFlags = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x08, 2));
                var valOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x0A, 2));
                var valLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x0C, 2));

                var isDeleted = (rowFlags & 0x0004u) != 0;

                if (rowLen < 0x10 || (uint)rowRelOffset + rowLen > effectiveDataEnd || (uint)rowAbs + rowLen > (uint)raw.Length)
                {
                    (structuralErrors ??= []).Add($"Row {i} cell [0x{rowRelOffset:X}+0x{rowLen:X}] exceeds DataAreaEnd=0x{dataAreaEnd:X} at LCN 0x{pageRef.Lcn0:X}.");
                    continue;
                }

                cellRanges[validCellCount++] = ((uint)rowRelOffset << 16) | (rowLen & 0xFFFFu);

                byte[] keyBytes = [];
                if (keyLen > 0)
                {
                    if (keyOff < 0x0E || (uint)keyOff + keyLen > rowLen || rowAbs + keyOff + keyLen > raw.Length)
                    {
                        (structuralErrors ??= []).Add($"Row {i} key [0x{keyOff:X}+0x{keyLen:X}] exceeds RowLength=0x{rowLen:X} at LCN 0x{pageRef.Lcn0:X}.");
                        continue;
                    }
                    keyBytes = raw.Slice(rowAbs + keyOff, keyLen).ToArray();
                }

                byte[] valBytes = [];
                if (valLen > 0)
                {
                    if (valOff < 0x0E || (uint)valOff + valLen > rowLen || rowAbs + valOff + valLen > raw.Length)
                    {
                        (structuralErrors ??= []).Add($"Row {i} value [0x{valOff:X}+0x{valLen:X}] exceeds RowLength=0x{rowLen:X} at LCN 0x{pageRef.Lcn0:X}.");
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

            ValidateRowCellsDisjoint(cellRanges, validCellCount, rootIndex: -1, pageRef.Lcn0, ref structuralErrors);
        }
        finally
        {
            if (rentedRanges is not null)
            {
                ArrayPool<uint>.Shared.Return(rentedRanges);
            }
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
            StructuralErrors: structuralErrors ?? []);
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
            new BandSink(visitedSystemTreeBands),
            new BandSink(visitedNonRebuiltBands),
            visitedPhysicalLcns: null,
            rebuiltPhysicalLcnCollector: null,
            rebuiltBandFilterCollector: null,
            rebuiltConflictLookup: null,
            rebuiltBandFilterLookup: null,
            crossOwnerConflicts: null,
            crossBandSegmentedErrors: null,
            checkCrossBandSegmented: false,
            ref verifiedCount,
            globalFailures,
            maxPages,
            strictChecksumMode);
    }

    /// <summary>
    /// Bounded-memory streaming DFS B+ tree auditor (SR-04) with a bounded host-offset-sorted leaf batch
    /// window (LeafBatchWindowCapacity = 16,384) and parallel CRC-64 chunk verification:
    /// - Explicit DFS stack holds only O(height * fanout) references (~50 KiB) instead of O(N) BFS queues;
    /// - Active DFS path set guarantees O(height) cycle detection;
    /// - Capped cross-branch alias set (MaxExactAliasTrackingPages = 65,536) bounds memory strictly to O(1);
    /// - Rejects 0-live-child internal pages (TreeLevel &gt; 0) as Invalid;
    /// - Performs O(1) per-cluster cross-tree ownership collision checks and cross-band segmented page checks (SR-06).
    /// </summary>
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
        BandSink visitedSystemTreeBands,
        BandSink nonRebuiltBandSink,
        List<ulong>? visitedPhysicalLcns,
        HashSet<ulong>? rebuiltPhysicalLcnCollector,
        BandBitSet? rebuiltBandFilterCollector,
        HashSet<ulong>? rebuiltConflictLookup,
        BandBitSet? rebuiltBandFilterLookup,
        HashSet<ulong>? crossOwnerConflicts,
        List<string>? crossBandSegmentedErrors,
        bool checkCrossBandSegmented,
        ref int verifiedCount,
        List<ReFsChecksumFailure> globalFailures,
        int maxPages,
        bool strictChecksumMode)
    {
        var errors = new List<string>();
        var activePathLcns = new HashSet<ulong>();
        var boundedSeenLcns = new HashSet<ulong>();
        var dfsStack = new Stack<DfsFrame>();
        var leafBatch = new List<LevelWorkItem>(Math.Min(LeafBatchWindowCapacity, 256));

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

        var slab = ArrayPool<byte>.Shared.Rent(pageSize * BatchChunkPages);
        var chunkPlcns = new ulong[BatchChunkPages * clustersPerPage];
        var chunkReadErrors = new Exception?[BatchChunkPages];
        var chunkVerifyResults = new ChecksumVerifyOutcome[BatchChunkPages];
        var localVerifiedCount = verifiedCount;

        int CountPendingInStack()
        {
            var rem = leafBatch.Count;
            foreach (var f in dfsStack)
            {
                rem += f.Children.Count - f.NextChildIndex;
            }
            return rem;
        }

        void RecordResolvedClusters(ulong pageLcn, ReadOnlySpan<ulong> plcnsSpan, ref List<string>? pageErrors)
        {
            var firstBand = cpc > 0 ? plcnsSpan[0] / cpc : 0UL;
            for (var c = 0; c < clustersPerPage; c++)
            {
                var plcn = plcnsSpan[c];
                if (cpc > 0)
                {
                    var band = plcn / cpc;
                    visitedSystemTreeBands.Add(band);
                    nonRebuiltBandSink.Add(band);
                    rebuiltBandFilterCollector?.Add(band);
                    if (checkCrossBandSegmented && band != firstBand)
                    {
                        var msg = $"Root #{rootIndex}: rebuilt page 0x{pageLcn:X} spans multiple physical bands ({firstBand} vs {band}); cross-band segmented pages are unsupported (SR-06).";
                        (pageErrors ??= []).Add(msg);
                        crossBandSegmentedErrors?.Add(msg);
                    }
                    if (rebuiltConflictLookup is not null
                        && (rebuiltBandFilterLookup is null || rebuiltBandFilterLookup.Contains(band))
                        && rebuiltConflictLookup.Contains(plcn))
                    {
                        crossOwnerConflicts?.Add(plcn);
                    }
                }
                else if (rebuiltConflictLookup is not null && rebuiltConflictLookup.Contains(plcn))
                {
                    crossOwnerConflicts?.Add(plcn);
                }
                visitedPhysicalLcns?.Add(plcn);
                rebuiltPhysicalLcnCollector?.Add(plcn);
            }
        }

        bool TryTrackPageVisit(ulong lcn, ulong? parentLcn)
        {
            if (activePathLcns.Contains(lcn))
            {
                errors.Add(parentLcn.HasValue
                    ? $"Root #{rootIndex}: cycle detected from parent 0x{parentLcn.Value:X} back to ancestor LCN 0x{lcn:X}."
                    : $"Root #{rootIndex}: cycle detected at LCN 0x{lcn:X}.");
                return false;
            }
            if (boundedSeenLcns.Count < MaxExactAliasTrackingPages)
            {
                if (!boundedSeenLcns.Add(lcn))
                {
                    errors.Add(parentLcn.HasValue
                        ? $"Root #{rootIndex}: duplicate/aliased child reference to LCN 0x{lcn:X} from parent 0x{parentLcn.Value:X}."
                        : $"Root #{rootIndex}: duplicate/aliased page reference to LCN 0x{lcn:X}.");
                    return false;
                }
            }
            else if (boundedSeenLcns.Contains(lcn))
            {
                errors.Add(parentLcn.HasValue
                    ? $"Root #{rootIndex}: duplicate/aliased child reference to LCN 0x{lcn:X} from parent 0x{parentLcn.Value:X}."
                    : $"Root #{rootIndex}: duplicate/aliased page reference to LCN 0x{lcn:X}.");
                return false;
            }
            return true;
        }

        void FlushLeafBatch()
        {
            if (leafBatch.Count == 0)
            {
                return;
            }

            var processCount = leafBatch.Count;
            if (maxPages > 0 && totalPages + processCount > maxPages)
            {
                processCount = Math.Max(0, maxPages - totalPages);
                hitCap = true;
                remainingPendingAfterCap += leafBatch.Count - processCount;
            }

            if (processCount == 0)
            {
                leafBatch.Clear();
                return;
            }

            // Trim batch if capped before sorting so we process exact logical prefix
            if (processCount < leafBatch.Count)
            {
                leafBatch.RemoveRange(processCount, leafBatch.Count - processCount);
            }

            if (leafBatch.Count > 1)
            {
                leafBatch.Sort((a, b) =>
                {
                    var cmp = a.SortKey.CompareTo(b.SortKey);
                    return cmp != 0 ? cmp : a.OriginalIndex.CompareTo(b.OriginalIndex);
                });
            }

            var batchCollectedPages = collectPages && collectedPages is not null ? new ReFsBPlusPage?[processCount] : null;
            var batchFullContainers = containerMode == ContainerExtractionMode.FullMappings ? new List<ReFsContainerMapping>?[processCount] : null;
            var useFlatCompactScratch = containerMode == ContainerExtractionMode.CompactEntries;
            var batchCompactScratch = useFlatCompactScratch ? (sharedCompactScratch ?? new List<ReFsCompactContainerEntry>()) : null;
            batchCompactScratch?.Clear();
            var batchCompactRanges = useFlatCompactScratch ? new (int Start, int Count)[processCount] : null;
            var batchErrors = new List<string>?[processCount];
            var batchFailures = new ReFsChecksumFailure?[processCount];
            List<(ReFsPageReference Ref, byte ParentLevel)>? unexpectedChildSlot = null;

            for (var chunkStart = 0; chunkStart < leafBatch.Count; chunkStart += BatchChunkPages)
            {
                var chunkLen = Math.Min(BatchChunkPages, leafBatch.Count - chunkStart);

                // Phase 1: Sequential I/O in ascending host-file / PLCN order into pooled 1 MiB slab
                for (var k = 0; k < chunkLen; k++)
                {
                    var item = leafBatch[chunkStart + k];
                    chunkReadErrors[k] = null;
                    try
                    {
                        ResolveAndReadPageBytes(
                            item.Ref,
                            isPhysicalAddressed,
                            vbr,
                            containerLookup,
                            slab.AsSpan(k * pageSize, pageSize),
                            chunkPlcns.AsSpan(k * clustersPerPage, clustersPerPage),
                            strictZeroComponentReject: strictChecksumMode);
                    }
                    catch (Exception ex)
                    {
                        chunkReadErrors[k] = ex;
                    }
                }

                // Phase 2: Parallel CPU CRC-64 verification
                var allowProbe = !strictChecksumMode;
                if (chunkLen >= ParallelChecksumMinBatch)
                {
                    Parallel.For(0, chunkLen, k =>
                    {
                        if (chunkReadErrors[k] is not null) return;
                        var item = leafBatch[chunkStart + k];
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
                        if (chunkReadErrors[k] is not null) continue;
                        var item = leafBatch[chunkStart + k];
                        chunkVerifyResults[k] = VerifyExternalChecksum(
                            $"MSB+@{item.Ref.Lcn0:X}",
                            item.Ref.Lcn0,
                            slab.AsSpan(k * pageSize, pageSize),
                            item.Ref,
                            allowDiagnosticProbeFallback: allowProbe);
                    }
                }

                // Phase 3: Parse & validate pages on calling thread
                for (var k = 0; k < chunkLen; k++)
                {
                    var item = leafBatch[chunkStart + k];
                    var origIdx = item.OriginalIndex;

                    if (chunkReadErrors[k] is { } readEx)
                    {
                        (batchErrors[origIdx] ??= []).Add($"Root #{rootIndex}: failed reading LCN 0x{item.Ref.Lcn0:X}: {readEx.Message}");
                        continue;
                    }

                    var plcnsSpan = chunkPlcns.AsSpan(k * clustersPerPage, clustersPerPage);
                    RecordResolvedClusters(item.Ref.Lcn0, plcnsSpan, ref batchErrors[origIdx]);

                    var verify = chunkVerifyResults[k];
                    if (verify.Failure is not null)
                    {
                        ckFailed++;
                        batchFailures[origIdx] = verify.Failure;
                    }
                    else
                    {
                        ckPassed++;
                        localVerifiedCount++;
                    }

                    var raw = slab.AsSpan(k * pageSize, pageSize);
                    totalPages++;

                    if (batchCollectedPages is not null)
                    {
                        var page = ParseFullBPlusPage(item.Ref, isPhysicalAddressed, raw, plcnsSpan.ToArray(), verify.IsValid, verify.Note);
                        if (page.StructuralErrors is { Count: > 0 })
                        {
                            var errList = batchErrors[origIdx] ??= [];
                            foreach (var se in page.StructuralErrors) errList.Add($"Root #{rootIndex}: {se}");
                        }
                        if (item.ParentLevel.HasValue && page.TreeLevel >= item.ParentLevel.Value)
                        {
                            (batchErrors[origIdx] ??= []).Add($"Root #{rootIndex}: child LCN 0x{item.Ref.Lcn0:X} TreeLevel ({page.TreeLevel}) >= parent TreeLevel ({item.ParentLevel.Value}).");
                        }
                        batchCollectedPages[origIdx] = page;
                        if (page.TreeLevel == 0)
                        {
                            leafPages++;
                            foreach (var row in page.Rows)
                            {
                                if (row.IsDeleted) deletedRows++;
                                else liveRows++;
                            }
                            if (batchFullContainers is not null)
                            {
                                var list = new List<ReFsContainerMapping>(page.Rows.Count);
                                ExtractFullContainerRowsFromSpan(raw, item.Ref.Lcn0, list);
                                batchFullContainers[origIdx] = list;
                            }
                            else if (batchCompactScratch is not null && batchCompactRanges is not null)
                            {
                                var start = batchCompactScratch.Count;
                                ExtractCompactContainerRowsFromSpan(raw, cpc, batchCompactScratch, retainRawRowFilter, retainedRawRows);
                                batchCompactRanges[origIdx] = (start, batchCompactScratch.Count - start);
                            }
                        }
                        else
                        {
                            internalPages++;
                            (batchErrors[origIdx] ??= []).Add($"Root #{rootIndex}: expected leaf page under Level-1 parent, found TreeLevel={page.TreeLevel} at LCN 0x{item.Ref.Lcn0:X}.");
                        }
                    }
                    else
                    {
                        List<ReFsContainerMapping>? dummyFull = null;
                        ref var fullSlotRef = ref (batchFullContainers is not null ? ref batchFullContainers[origIdx] : ref dummyFull);
                        var compactStart = batchCompactScratch?.Count ?? 0;
                        unexpectedChildSlot = null;
                        ParseStreamingPage(
                            rootIndex,
                            item.Ref,
                            item.ParentLevel,
                            isRootSlot: false,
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
                            ref batchErrors[origIdx],
                            ref unexpectedChildSlot,
                            ref fullSlotRef,
                            batchCompactScratch);
                        if (batchCompactScratch is not null && batchCompactRanges is not null)
                        {
                            var added = batchCompactScratch.Count - compactStart;
                            if (added > 0) batchCompactRanges[origIdx] = (compactStart, added);
                        }
                    }
                }
            }

            // Commit batch outputs in exact logical OriginalIndex order!
            if (batchCompactScratch is not null && batchCompactRanges is not null && batchCompactScratch.Count > 0 && compactContainerOutput is not null)
            {
                var totalBatchCompact = 0;
                for (var idx = 0; idx < processCount; idx++) totalBatchCompact += batchCompactRanges[idx].Count;
                if (totalBatchCompact > 0)
                {
                    var dstBase = compactContainerOutput.Count;
                    CollectionsMarshal.SetCount(compactContainerOutput, dstBase + totalBatchCompact);
                    var dstSpan = CollectionsMarshal.AsSpan(compactContainerOutput);
                    var srcSpan = CollectionsMarshal.AsSpan(batchCompactScratch);
                    var writePos = dstBase;
                    for (var idx = 0; idx < processCount; idx++)
                    {
                        var (start, count) = batchCompactRanges[idx];
                        if (count > 0)
                        {
                            srcSpan.Slice(start, count).CopyTo(dstSpan.Slice(writePos, count));
                            writePos += count;
                        }
                    }
                }
            }

            for (var idx = 0; idx < processCount; idx++)
            {
                if (batchFailures[idx] is { } f) globalFailures.Add(f);
                if (batchErrors[idx] is { } errs) errors.AddRange(errs);
                if (batchCollectedPages is not null && batchCollectedPages[idx] is { } cp) collectedPages!.Add(cp);
                if (batchFullContainers is not null && batchFullContainers[idx] is { } fc) fullContainerOutput!.AddRange(fc);
            }

            leafBatch.Clear();
        }

        // Helper to read & process a single root or internal node on the DFS spine (height <= ~4!)
        List<ReFsPageReference>? ReadSingleSpinePage(ReFsPageReference pageRef, int? parentLevel, bool isRootSlot, out byte resolvedTreeLevel)
        {
            resolvedTreeLevel = 0;
            var rawSpan = slab.AsSpan(0, pageSize);
            var plcnSpan = chunkPlcns.AsSpan(0, clustersPerPage);

            try
            {
                ResolveAndReadPageBytes(
                    pageRef,
                    isPhysicalAddressed,
                    vbr,
                    containerLookup,
                    rawSpan,
                    plcnSpan,
                    strictZeroComponentReject: strictChecksumMode);
            }
            catch (Exception ex)
            {
                errors.Add($"Root #{rootIndex}: failed reading LCN 0x{pageRef.Lcn0:X}: {ex.Message}");
                return null;
            }

            List<string>? pageErrors = null;
            RecordResolvedClusters(pageRef.Lcn0, plcnSpan, ref pageErrors);

            var verify = VerifyExternalChecksum(
                $"MSB+@{pageRef.Lcn0:X}",
                pageRef.Lcn0,
                rawSpan,
                pageRef,
                allowDiagnosticProbeFallback: !strictChecksumMode);
            if (verify.Failure is not null)
            {
                ckFailed++;
                globalFailures.Add(verify.Failure);
            }
            else
            {
                ckPassed++;
                localVerifiedCount++;
            }

            totalPages++;

            List<ReFsPageReference>? childRefs = null;
            if (collectPages && collectedPages is not null)
            {
                var page = ParseFullBPlusPage(pageRef, isPhysicalAddressed, rawSpan, plcnSpan.ToArray(), verify.IsValid, verify.Note);
                if (page.StructuralErrors is { Count: > 0 })
                {
                    foreach (var se in page.StructuralErrors) (pageErrors ??= []).Add($"Root #{rootIndex}: {se}");
                }
                if (parentLevel.HasValue && page.TreeLevel >= parentLevel.Value)
                {
                    (pageErrors ??= []).Add($"Root #{rootIndex}: child LCN 0x{pageRef.Lcn0:X} TreeLevel ({page.TreeLevel}) >= parent TreeLevel ({parentLevel.Value}).");
                }
                if (isRootSlot)
                {
                    tableIdLow = page.Header.TableIdLow;
                    tableIdHigh = page.Header.TableIdHigh;
                    rootDesc = page.TableDescriptorBytes;
                }

                collectedPages.Add(page);
                resolvedTreeLevel = page.TreeLevel;

                if (page.TreeLevel == 0)
                {
                    leafPages++;
                    foreach (var row in page.Rows)
                    {
                        if (row.IsDeleted) deletedRows++;
                        else liveRows++;
                    }
                    if (containerMode == ContainerExtractionMode.FullMappings && fullContainerOutput is not null)
                    {
                        ExtractFullContainerRowsFromSpan(rawSpan, pageRef.Lcn0, fullContainerOutput);
                    }
                    else if (containerMode == ContainerExtractionMode.CompactEntries && compactContainerOutput is not null)
                    {
                        ExtractCompactContainerRowsFromSpan(rawSpan, cpc, compactContainerOutput, retainRawRowFilter, retainedRawRows);
                    }
                }
                else
                {
                    internalPages++;
                    childRefs = new List<ReFsPageReference>(page.Rows.Count);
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
                            (pageErrors ??= []).Add($"Root #{rootIndex}: internal page LCN 0x{pageRef.Lcn0:X} row {row.RowIndex} has short child value length ({row.Value.Length} < 40).");
                            continue;
                        }
                        var childRef = ParsePageReference(row.Value, 0, row.Value.Length);
                        if (childRef.IsEmpty)
                        {
                            (pageErrors ??= []).Add($"Root #{rootIndex}: internal page LCN 0x{pageRef.Lcn0:X} row {row.RowIndex} has empty child page reference.");
                            continue;
                        }
                        childRefs.Add(childRef);
                    }
                    // SR-04: Internal page (TreeLevel > 0) with 0 live child references MUST be marked Invalid!
                    if (childRefs.Count == 0)
                    {
                        (pageErrors ??= []).Add($"Root #{rootIndex}: internal page LCN 0x{pageRef.Lcn0:X} (TreeLevel={page.TreeLevel}) contains zero live child references.");
                    }
                }
            }
            else
            {
                List<(ReFsPageReference Ref, byte ParentLevel)>? streamChildren = null;
                List<ReFsContainerMapping>? fullSlot = null;
                ParseStreamingPage(
                    rootIndex,
                    pageRef,
                    parentLevel,
                    isRootSlot,
                    rawSpan,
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
                    ref pageErrors,
                    ref streamChildren,
                    ref fullSlot,
                    compactContainerOutput);

                if (fullSlot is not null && fullContainerOutput is not null)
                {
                    fullContainerOutput.AddRange(fullSlot);
                }

                if (streamChildren is not null)
                {
                    resolvedTreeLevel = streamChildren.Count > 0 ? streamChildren[0].ParentLevel : (byte)1;
                    childRefs = new List<ReFsPageReference>(streamChildren.Count);
                    foreach (var sc in streamChildren) childRefs.Add(sc.Ref);
                }
            }

            if (pageErrors is not null)
            {
                errors.AddRange(pageErrors);
            }

            return childRefs;
        }

        try
        {
            if (!rootRef.IsEmpty)
            {
                if (maxPages > 0 && totalPages >= maxPages)
                {
                    hitCap = true;
                    remainingPendingAfterCap = 1;
                }
                else if (TryTrackPageVisit(rootRef.Lcn0, parentLcn: null))
                {
                    activePathLcns.Add(rootRef.Lcn0);
                    var rootChildren = ReadSingleSpinePage(rootRef, parentLevel: null, isRootSlot: true, out var rootLevel);
                    if (rootChildren is { Count: > 0 } && rootLevel > 0)
                    {
                        dfsStack.Push(new DfsFrame(rootRef.Lcn0, rootLevel, rootChildren));
                    }
                    else
                    {
                        activePathLcns.Remove(rootRef.Lcn0);
                    }
                }
            }

            while (dfsStack.Count > 0 && !hitCap)
            {
                var frame = dfsStack.Peek();
                if (frame.NextChildIndex >= frame.Children.Count)
                {
                    dfsStack.Pop();
                    activePathLcns.Remove(frame.ParentLcn);
                    continue;
                }

                // Fast bounded-memory leaf batcher for Level-1 frames whose children are all leaves!
                if (frame.ParentLevel == 1)
                {
                    var siblingSeen = new HashSet<ulong>(frame.Children.Count);
                    while (frame.NextChildIndex < frame.Children.Count)
                    {
                        var childRef = frame.Children[frame.NextChildIndex++];
                        if (childRef.IsEmpty)
                        {
                            errors.Add($"Root #{rootIndex}: encountered empty child page reference under parent 0x{frame.ParentLcn:X}.");
                            continue;
                        }
                        if (!siblingSeen.Add(childRef.Lcn0))
                        {
                            errors.Add($"Root #{rootIndex}: duplicate child reference to LCN 0x{childRef.Lcn0:X} within parent 0x{frame.ParentLcn:X}.");
                            continue;
                        }
                        if (!TryTrackPageVisit(childRef.Lcn0, frame.ParentLcn))
                        {
                            continue;
                        }

                        var sortKey = ResolvePageSortKey(childRef.Lcn0, isPhysicalAddressed, vbr, containerLookup);
                        leafBatch.Add(new LevelWorkItem
                        {
                            Ref = childRef,
                            ParentLevel = frame.ParentLevel,
                            OriginalIndex = leafBatch.Count,
                            SortKey = sortKey
                        });

                        if (leafBatch.Count >= LeafBatchWindowCapacity)
                        {
                            FlushLeafBatch();
                            if (hitCap) break;
                        }
                    }

                    if (!hitCap)
                    {
                        dfsStack.Pop();
                        activePathLcns.Remove(frame.ParentLcn);
                    }
                    continue;
                }

                // Internal spine child (ParentLevel >= 2): keep accumulating leaves up to LeafBatchWindowCapacity
                // so multi-subtree leaves (e.g., MedAlloc/ContAlloc/Object) sort together in one forward disk sweep!
                if (maxPages > 0 && totalPages + leafBatch.Count >= maxPages)
                {
                    FlushLeafBatch();
                    hitCap = true;
                    break;
                }

                var nextChild = frame.Children[frame.NextChildIndex++];
                if (nextChild.IsEmpty)
                {
                    errors.Add($"Root #{rootIndex}: encountered empty child page reference under parent 0x{frame.ParentLcn:X}.");
                    continue;
                }
                if (!TryTrackPageVisit(nextChild.Lcn0, frame.ParentLcn))
                {
                    continue;
                }

                activePathLcns.Add(nextChild.Lcn0);
                var grandChildren = ReadSingleSpinePage(nextChild, parentLevel: frame.ParentLevel, isRootSlot: false, out var childLevel);
                if (grandChildren is { Count: > 0 } && childLevel > 0 && childLevel < frame.ParentLevel)
                {
                    dfsStack.Push(new DfsFrame(nextChild.Lcn0, childLevel, grandChildren));
                }
                else
                {
                    activePathLcns.Remove(nextChild.Lcn0);
                }
            }

            if (!hitCap && leafBatch.Count > 0)
            {
                FlushLeafBatch();
            }

            if (hitCap)
            {
                remainingPendingAfterCap += CountPendingInStack();
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(slab);
        }

        verifiedCount = localVerifiedCount;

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

        var dataAreaStart = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x00, 4));
        var dataAreaEnd = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x04, 4));
        var treeLevel = raw[nodeBase + 0x0C];
        var rowOffsetsStart = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x10, 4));
        var rowCount = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x14, 4));
        var rowOffsetsEnd = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x20, 4));

        var nodeSpanLen = (uint)(raw.Length - nodeBase);
        ValidateNodeHeaderBounds(
            rootIndex,
            pageRef.Lcn0,
            nodeSpanLen,
            dataAreaStart,
            dataAreaEnd,
            rowOffsetsStart,
            rowCount,
            rowOffsetsEnd,
            ref pageErrors,
            out var safeRowCount);

        if (parentLevel.HasValue && treeLevel >= parentLevel.Value)
        {
            (pageErrors ??= []).Add($"Root #{rootIndex}: child LCN 0x{pageRef.Lcn0:X} TreeLevel ({treeLevel}) >= parent TreeLevel ({parentLevel.Value}).");
        }

        var effectiveDataEnd = Math.Min(dataAreaEnd, nodeSpanLen);
        var effectiveRowOffsetsEnd = Math.Min(rowOffsetsEnd, nodeSpanLen);
        uint[]? rentedRanges = safeRowCount > 256 ? ArrayPool<uint>.Shared.Rent(safeRowCount) : null;
        Span<uint> cellRanges = rentedRanges is not null ? rentedRanges.AsSpan(0, safeRowCount) : stackalloc uint[256];
        var validCellCount = 0;

        try
        {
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
                    var entryRel = rowOffsetsStart + (uint)(i * 4);
                    if (entryRel + 4 > effectiveRowOffsetsEnd)
                    {
                        (pageErrors ??= []).Add($"Root #{rootIndex}: RowOffset entry {i} exceeds RowOffsetsEnd=0x{rowOffsetsEnd:X} at LCN 0x{pageRef.Lcn0:X}.");
                        break;
                    }
                    var rawEntry = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + (int)entryRel, 4));
                    var rowRelOffset = (int)(rawEntry & 0xFFFFu);
                    var rowAbs = nodeBase + rowRelOffset;
                    if (rowRelOffset < (int)dataAreaStart || rowRelOffset + 0x10 > (int)effectiveDataEnd || rowAbs + 0x10 > raw.Length)
                    {
                        (pageErrors ??= []).Add($"Root #{rootIndex}: Row {i} offset 0x{rowRelOffset:X} lies outside DataArea [0x{dataAreaStart:X}..0x{dataAreaEnd:X}) at LCN 0x{pageRef.Lcn0:X}.");
                        continue;
                    }

                    var rowLen = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(rowAbs + 0x00, 4));
                    var keyOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x04, 2));
                    var keyLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x06, 2));
                    var rowFlags = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x08, 2));
                    var valOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x0A, 2));
                    var valLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x0C, 2));

                    if (rowLen < 0x10 || (uint)rowRelOffset + rowLen > effectiveDataEnd || (uint)rowAbs + rowLen > (uint)raw.Length)
                    {
                        (pageErrors ??= []).Add($"Root #{rootIndex}: Row {i} cell [0x{rowRelOffset:X}+0x{rowLen:X}] exceeds DataAreaEnd=0x{dataAreaEnd:X} at LCN 0x{pageRef.Lcn0:X}.");
                        continue;
                    }
                    if (keyLen > 0 && (keyOff < 0x0E || (uint)keyOff + keyLen > rowLen || rowAbs + keyOff + keyLen > raw.Length))
                    {
                        (pageErrors ??= []).Add($"Root #{rootIndex}: Row {i} key [0x{keyOff:X}+0x{keyLen:X}] exceeds RowLength=0x{rowLen:X} at LCN 0x{pageRef.Lcn0:X}.");
                        continue;
                    }
                    if (valLen > 0 && (valOff < 0x0E || (uint)valOff + valLen > rowLen || rowAbs + valOff + valLen > raw.Length))
                    {
                        (pageErrors ??= []).Add($"Root #{rootIndex}: Row {i} value [0x{valOff:X}+0x{valLen:X}] exceeds RowLength=0x{rowLen:X} at LCN 0x{pageRef.Lcn0:X}.");
                        continue;
                    }

                    cellRanges[validCellCount++] = ((uint)rowRelOffset << 16) | (rowLen & 0xFFFFu);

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
                    var entryRel = rowOffsetsStart + (uint)(i * 4);
                    if (entryRel + 4 > effectiveRowOffsetsEnd)
                    {
                        (pageErrors ??= []).Add($"Root #{rootIndex}: RowOffset entry {i} exceeds RowOffsetsEnd=0x{rowOffsetsEnd:X} at LCN 0x{pageRef.Lcn0:X}.");
                        break;
                    }
                    var rawEntry = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + (int)entryRel, 4));
                    var rowRelOffset = (int)(rawEntry & 0xFFFFu);
                    var rowAbs = nodeBase + rowRelOffset;
                    if (rowRelOffset < (int)dataAreaStart || rowRelOffset + 0x10 > (int)effectiveDataEnd || rowAbs + 0x10 > raw.Length)
                    {
                        (pageErrors ??= []).Add($"Root #{rootIndex}: Row {i} offset 0x{rowRelOffset:X} lies outside DataArea [0x{dataAreaStart:X}..0x{dataAreaEnd:X}) at LCN 0x{pageRef.Lcn0:X}.");
                        continue;
                    }

                    var rowLen = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(rowAbs + 0x00, 4));
                    var keyOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x04, 2));
                    var keyLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x06, 2));
                    var rowFlags = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x08, 2));
                    var valOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x0A, 2));
                    var valLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x0C, 2));

                    if (rowLen < 0x10 || (uint)rowRelOffset + rowLen > effectiveDataEnd || (uint)rowAbs + rowLen > (uint)raw.Length)
                    {
                        (pageErrors ??= []).Add($"Root #{rootIndex}: Row {i} cell [0x{rowRelOffset:X}+0x{rowLen:X}] exceeds DataAreaEnd=0x{dataAreaEnd:X} at LCN 0x{pageRef.Lcn0:X}.");
                        continue;
                    }
                    if (keyLen > 0 && (keyOff < 0x0E || (uint)keyOff + keyLen > rowLen || rowAbs + keyOff + keyLen > raw.Length))
                    {
                        (pageErrors ??= []).Add($"Root #{rootIndex}: Row {i} key [0x{keyOff:X}+0x{keyLen:X}] exceeds RowLength=0x{rowLen:X} at LCN 0x{pageRef.Lcn0:X}.");
                        continue;
                    }
                    if (valLen > 0 && (valOff < 0x0E || (uint)valOff + valLen > rowLen || rowAbs + valOff + valLen > raw.Length))
                    {
                        (pageErrors ??= []).Add($"Root #{rootIndex}: Row {i} value [0x{valOff:X}+0x{valLen:X}] exceeds RowLength=0x{rowLen:X} at LCN 0x{pageRef.Lcn0:X}.");
                        continue;
                    }

                    cellRanges[validCellCount++] = ((uint)rowRelOffset << 16) | (rowLen & 0xFFFFu);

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

                // SR-04: Internal page (TreeLevel > 0) with 0 live child references MUST be marked Invalid!
                if (children.Count == 0)
                {
                    (pageErrors ??= []).Add($"Root #{rootIndex}: internal page LCN 0x{pageRef.Lcn0:X} (TreeLevel={treeLevel}) contains zero live child references.");
                }

                childSlot = children;
            }

            ValidateRowCellsDisjoint(cellRanges, validCellCount, rootIndex, pageRef.Lcn0, ref pageErrors);
        }
        finally
        {
            if (rentedRanges is not null)
            {
                ArrayPool<uint>.Shared.Return(rentedRanges);
            }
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
