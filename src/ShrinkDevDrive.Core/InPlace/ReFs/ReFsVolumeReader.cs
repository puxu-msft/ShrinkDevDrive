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

    internal int MaxAliasTrackingBandsForTest { get; set; } = SparsePhysicalClusterBitset.DefaultMaxAllocatedBands;
    internal long MaxAliasTrackingEntriesForTest { get; set; } = long.MaxValue;
    internal int MaxOwnerMapTrackedBandsForTest { get; set; } = ReFsPhysicalClusterOwnerMap.DefaultMaxTrackedMetadataBands;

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

    private readonly record struct VerifiedLeafKey(
        ulong Lcn0,
        ulong Lcn1,
        ulong Lcn2,
        ulong Lcn3,
        byte ChecksumType,
        ulong ChecksumValue);

    private readonly record struct VerifiedLeafInfo(
        ulong Plcn0,
        ulong Plcn1,
        ulong Plcn2,
        ulong Plcn3,
        int LiveRows,
        int DeletedRows,
        int CompactRowStart,
        int CompactRowCount,
        IReadOnlyList<ReFsPageReference>? ObjectSubtreeRefs = null,
        IReadOnlyList<(ulong PlcnStart, ulong ClusterLength)>? DecodedExtents = null);

    private readonly record struct VerifiedObjectSubtreePageInfo(
        ulong[] Plcns,
        byte TreeLevel,
        List<ReFsPageReference>? Children,
        List<(ulong PlcnStart, ulong ClusterLength)>? Extents);

    private static VerifiedLeafKey MakeVerifiedLeafKey(ReFsPageReference pr)
    {
        ulong ckVal = 0;
        if (pr.StoredChecksum.Length >= 8)
        {
            ckVal = BinaryPrimitives.ReadUInt64LittleEndian(pr.StoredChecksum.AsSpan(0, 8));
        }
        else if (pr.StoredChecksum.Length >= 4)
        {
            ckVal = BinaryPrimitives.ReadUInt32LittleEndian(pr.StoredChecksum.AsSpan(0, 4));
        }
        return new VerifiedLeafKey(pr.Lcn0, pr.Lcn1, pr.Lcn2, pr.Lcn3, pr.ChecksumType, ckVal);
    }

    private static bool AreContainerMappingsIdentical(
        ReadOnlySpan<ReFsCompactContainerEntry> a,
        ReadOnlySpan<ReFsCompactContainerEntry> b)
    {
        if (a.Length != b.Length)
        {
            return false;
        }
        for (var i = 0; i < a.Length; i++)
        {
            if (a[i].ContainerId != b[i].ContainerId
                || a[i].PhysicalStartCluster != b[i].PhysicalStartCluster
                || a[i].PhysicalLengthClusters != b[i].PhysicalLengthClusters)
            {
                return false;
            }
        }
        return true;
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

        // Verify distinct non-zero CHKP#0 and CHKP#1 LCNs with full 4-cluster reservation bounds and NO band crossing (SR-05)
        var cpc = primaryVbr.ClustersPerContainer;
        if (primarySupb.CheckpointLcns.Count >= 2)
        {
            var c0 = primarySupb.CheckpointLcns[0];
            var c1 = primarySupb.CheckpointLcns[1];
            var c0CrossesBand = cpc > 0 && (c0 % cpc) + 4 > cpc;
            var c1CrossesBand = cpc > 0 && (c1 % cpc) + 4 > cpc;
            if (c0 == 0 || c1 == 0
                || c0 + 4 > totalClusters || c1 + 4 > totalClusters
                || c0CrossesBand || c1CrossesBand
                || Math.Abs((long)c0 - (long)c1) < 4)
            {
                allSupbsConsistent = false;
                diagnostics.Add($"Invalid, cross-band, out-of-bounds, or overlapping 4-cluster Checkpoint LCNs in SUPB: CHKP#0=0x{c0:X}, CHKP#1=0x{c1:X} (TotalClusters=0x{totalClusters:X}, cpc={cpc}).");
            }
        }

        // SR-04: Compact fixed-memory BandBitSet (128 KiB for 64 TiB = 1M bands) replaces unbounded HashSet<ulong>
        var visitedSystemTreeBands = new BandBitSet(primaryVbr.TotalContainers);
        var visitedNonRebuiltBands = new BandBitSet(primaryVbr.TotalContainers);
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
        var chkpSpanOutOfBounds = false;
        foreach (var lcn in allSupbChkpRefs)
        {
            if (lcn == 0 || lcn >= totalClusters || !seenChkpLcns.Add(lcn))
            {
                continue;
            }
            var chkp = ReadCheckpoint(slotCounter++, lcn, primaryVbr, strictChecksumMode);
            TrackCheckpointChecksum(chkp, ref verifiedCount, failures);
            checkpoints.Add(chkp);

            // SR-05: Strict 4-cluster CHKP reservation span bounds & single-band verification (NEVER silently clamp!)
            if (chkp.PhysicalLcn > totalClusters || totalClusters - chkp.PhysicalLcn < 4)
            {
                chkpSpanOutOfBounds = true;
                diagnostics.Add($"CHKP#{chkp.SlotIndex}@0x{chkp.PhysicalLcn:X} 4-cluster reservation span exceeds volume TotalClusters 0x{totalClusters:X} (SR-05).");
            }
            else if (cpc > 0 && (chkp.PhysicalLcn % cpc) + 4 > cpc)
            {
                chkpSpanOutOfBounds = true;
                diagnostics.Add($"CHKP#{chkp.SlotIndex}@0x{chkp.PhysicalLcn:X} 4-cluster reservation span crosses container band boundary (cpc={cpc}, SR-05).");
            }
            else if (cpc > 0)
            {
                for (ulong k = 0; k < 4; k++)
                {
                    var cl = chkp.PhysicalLcn + k;
                    visitedSystemTreeBands.Add(cl / cpc);
                    visitedNonRebuiltBands.Add(cl / cpc);
                }
            }
        }

        if (checkpoints.Count == 0)
        {
            throw new InvalidDataException("Primary SUPB does not reference any valid Checkpoint LCNs.");
        }

        // SR-04 & SR-05: Validate BOTH Active CHKP and Standby CHKP have exact 13-slot structure, valid 4-cluster span, and all required non-empty roots!
        var allCheckpointsStructurallyValid = !chkpSpanOutOfBounds;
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

        // Track global single-source physical cluster ownership across BOTH Active and Standby Checkpoints (SR-04, SR-05, SR-06, SR-07)
        var trackFullOwnership = traverseAllTrees && onlyRootIndices is null;
        var ownerMap = trackFullOwnership
            ? new ReFsPhysicalClusterOwnerMap(primaryVbr.TotalContainers, cpc, totalClusters, MaxOwnerMapTrackedBandsForTest)
            : null;
        if (ownerMap is not null)
        {
            ownerMap.ClaimFixedSystemCluster(0, ReFsClusterOwnerKind.FixedVbrSupb); // Primary VBR
            if (totalClusters > 0) ownerMap.ClaimFixedSystemCluster(totalClusters - 1, ReFsClusterOwnerKind.FixedVbrSupb); // Backup VBR
            ownerMap.ClaimFixedSystemCluster(primarySupb.PhysicalLcn, ReFsClusterOwnerKind.FixedVbrSupb);
            ownerMap.ClaimFixedSystemCluster(backupSupb1.PhysicalLcn, ReFsClusterOwnerKind.FixedVbrSupb);
            ownerMap.ClaimFixedSystemCluster(backupSupb2.PhysicalLcn, ReFsClusterOwnerKind.FixedVbrSupb);
            foreach (var chkp in checkpoints)
            {
                if (chkp.PhysicalLcn > totalClusters || totalClusters - chkp.PhysicalLcn < 4 || (cpc > 0 && (chkp.PhysicalLcn % cpc) + 4 > cpc))
                {
                    continue; // Already recorded as !allCheckpointsStructurallyValid (SR-05); never silently clamp
                }
                var role = ReferenceEquals(chkp, activeChkp) ? ReFsClusterOwnerKind.ActiveChkp : ReFsClusterOwnerKind.StandbyChkp;
                for (ulong k = 0; k < 4; k++)
                {
                    ownerMap.ClaimFixedSystemCluster(chkp.PhysicalLcn + k, role);
                }
            }
        }

        // Track rebuilt-tree cluster set during full 13-tree audit for O(1) cross-tree ownership collision detection (SR-06 & SR-07)
        var trackCrossTreeConflicts = trackFullOwnership;
        HashSet<ulong>? rebuiltTreePhysicalLcnSet = trackCrossTreeConflicts ? new HashSet<ulong>(131_072) : null;
        BandBitSet? rebuiltTreeBandFilter = trackCrossTreeConflicts ? new BandBitSet(primaryVbr.TotalContainers) : null;
        HashSet<ulong>? crossOwnerClusterConflicts = trackCrossTreeConflicts ? new HashSet<ulong>() : null;
        var crossBandSegmentedErrors = new List<string>();
        var nonTreeExtentAuditErrors = new List<string>();
        var objectSubtreeRoots = trackFullOwnership && strictChecksumMode ? new List<ReFsPageReference>() : null;
        var activeVerifiedLeavesByRoot = trackFullOwnership
            ? new Dictionary<int, Dictionary<VerifiedLeafKey, VerifiedLeafInfo>>()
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

            var activeLeavesForRoot = activeVerifiedLeavesByRoot is not null
                ? (activeVerifiedLeavesByRoot[rootIdx] = new Dictionary<VerifiedLeafKey, VerifiedLeafInfo>())
                : null;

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
                    ownerMap: ownerMap,
                    isStandbyCheckpoint: false,
                    objectTableLeafCollector: null,
                    recordVerifiedLeaves: activeLeavesForRoot,
                    reuseVerifiedLeaves: null,
                    reuseCompactSource: null,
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
                    ownerMap: ownerMap,
                    isStandbyCheckpoint: false,
                    objectTableLeafCollector: null,
                    recordVerifiedLeaves: activeLeavesForRoot,
                    reuseVerifiedLeaves: null,
                    reuseCompactSource: null,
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
        List<ReFsCompactContainerEntry>? retainedCompactCt8ForStandby = null;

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
            // Keep compactCt8 briefly ONLY if Standby CHKP needs leaf-level COW Merkle reuse, then release immediately after Standby audit!
            retainedCompactCt8ForStandby = trackFullOwnership ? compactCt8 : null;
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

                // Stream non-rebuilt trees with exact sparse-bitset alias tracking and global cluster ownership audit (SR-04, SR-06, SR-07)!
                var activeLeavesForRoot = activeVerifiedLeavesByRoot is not null
                    ? (activeVerifiedLeavesByRoot[root.RootIndex] = new Dictionary<VerifiedLeafKey, VerifiedLeafInfo>())
                    : null;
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
                    ownerMap: ownerMap,
                    isStandbyCheckpoint: false,
                    objectTableLeafCollector: root.RootIndex == 0 ? objectSubtreeRoots : null,
                    recordVerifiedLeaves: activeLeavesForRoot,
                    reuseVerifiedLeaves: null,
                    reuseCompactSource: null,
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
        var activeAuditByRoot = treeAudits.ToDictionary(t => t.RootIndex);

        // SR-07: Audit Active CHKP's decoded Object Table (Root #0) sub-trees & per-cluster file extents FIRST
        // so verified Active sub-tree pages are populated into ownerMap and available as read-only CRC-64 cache
        // when Standby CHKP independently audits its own Root #0 sub-trees!
        Dictionary<VerifiedLeafKey, VerifiedObjectSubtreePageInfo>? activeVerifiedSubtreePages = null;
        if (trackFullOwnership && strictChecksumMode && ownerMap is not null && objectSubtreeRoots is { Count: > 0 })
        {
            activeVerifiedSubtreePages = new Dictionary<VerifiedLeafKey, VerifiedObjectSubtreePageInfo>();
            AuditObjectTableSubtreesAndExtents(
                objectSubtreeRoots,
                primaryVbr,
                containerLookup,
                ownerMap,
                sysBandSink,
                nonRebuiltBandSink,
                nonTreeExtentAuditErrors,
                ref verifiedCount,
                failures,
                isStandby: false,
                recordVerifiedSubtrees: activeVerifiedSubtreePages,
                reuseVerifiedSubtrees: null);
        }

        // SR-04 & SR-07: Independently audit EVERY Standby Checkpoint's full root set AND its OWN Root #0 Object Table
        // sub-trees/extents using Standby's own Container Table lookup (never skip Standby Root #0 or reuse Active's
        // sub-tree list blindly!).
        List<ReFsTreeAudit>? standbyTreeAudits = null;
        if (trackFullOwnership)
        {
            standbyTreeAudits = new List<ReFsTreeAudit>();
            foreach (var standbyChkp in checkpoints)
            {
                if (ReferenceEquals(standbyChkp, activeChkp))
                {
                    continue;
                }
                if (standbyChkp.Roots.Count != ExpectedCheckpointRootCount)
                {
                    continue; // Already marked !allCheckpointsStructurallyValid above
                }

                var sbRoot7 = standbyChkp.Roots[7];
                var sbRoot8 = standbyChkp.Roots[8];
                var sbCt7SameAsActive = !sbRoot7.PageRef.IsEmpty
                    && sbRoot7.PageRef.RawBytes.SequenceEqual(activeChkp.Roots[7].PageRef.RawBytes);
                var sbCt8SameAsActive = !sbRoot8.PageRef.IsEmpty
                    && sbRoot8.PageRef.RawBytes.SequenceEqual(activeChkp.Roots[8].PageRef.RawBytes);

                ContainerAddressLookup standbyLookup = containerLookup;
                var standbyCtMappingsMatchActive = sbCt7SameAsActive && sbCt8SameAsActive;

                if (sbCt7SameAsActive && sbCt8SameAsActive)
                {
                    if (activeAuditByRoot.TryGetValue(7, out var a7)) standbyTreeAudits.Add(a7);
                    if (activeAuditByRoot.TryGetValue(8, out var a8)) standbyTreeAudits.Add(a8);
                }
                else
                {
                    // Standby CT #7 or #8 differs from Active -> walk BOTH internal spines in full, verify EVERY
                    // Standby-unique page from disk, reuse ONLY exact CRC-64-matching verified Active leaves in memory,
                    // and compare all 100% of Standby CT #7 vs Standby CT #8 rows!
                    List<ReFsCompactContainerEntry>? sbCt7List = null;
                    List<ReFsCompactContainerEntry>? sbCt8List = null;
                    foreach (var ctRootIdx in new[] { 7, 8 })
                    {
                        var sbRoot = standbyChkp.Roots[ctRootIdx];
                        if (sbRoot.PageRef.IsEmpty)
                        {
                            standbyTreeAudits.Add(MakeMissingRequiredRootAudit(ctRootIdx, isPhysicalAddressed: true));
                            continue;
                        }
                        var sbCompact = new List<ReFsCompactContainerEntry>(expectedContainerCapacity);
                        var canReuseLeaves = activeAuditByRoot.TryGetValue(ctRootIdx, out var actCtAudit)
                            && actCtAudit.Completeness == ReFsAuditCompleteness.ValidComplete
                            && activeVerifiedLeavesByRoot is not null
                            && activeVerifiedLeavesByRoot.TryGetValue(ctRootIdx, out var actCtLeaves)
                            && (ctRootIdx == 7 ? compactCt7 : retainedCompactCt8ForStandby) is not null;
                        var reuseLeafMap = canReuseLeaves ? activeVerifiedLeavesByRoot![ctRootIdx] : null;
                        var reuseCompactSrc = canReuseLeaves ? (ctRootIdx == 7 ? compactCt7 : retainedCompactCt8ForStandby) : null;

                        var sbAudit = TraverseTreeCore(
                            ctRootIdx,
                            sbRoot.PageRef,
                            isPhysicalAddressed: true,
                            primaryVbr,
                            emptyLookup,
                            collectedPages: null,
                            collectPages: false,
                            containerMode: ContainerExtractionMode.CompactEntries,
                            fullContainerOutput: null,
                            compactContainerOutput: sbCompact,
                            sharedCompactScratch: null,
                            retainRawRowFilter: null,
                            retainedRawRows: null,
                            sysBandSink,
                            nonRebuiltBandSink: nonRebuiltBandSink,
                            visitedPhysicalLcns: null,
                            rebuiltPhysicalLcnCollector: null,
                            rebuiltBandFilterCollector: null,
                            rebuiltConflictLookup: null,
                            rebuiltBandFilterLookup: null,
                            crossOwnerConflicts: null,
                            crossBandSegmentedErrors: null,
                            checkCrossBandSegmented: false,
                            ownerMap: ownerMap,
                            isStandbyCheckpoint: true,
                            objectTableLeafCollector: null,
                            recordVerifiedLeaves: null,
                            reuseVerifiedLeaves: reuseLeafMap,
                            reuseCompactSource: reuseCompactSrc,
                            ref verifiedCount,
                            failures,
                            maxPagesPerTree,
                            strictChecksumMode);
                        standbyTreeAudits.Add(sbAudit);
                        if (ctRootIdx == 7) sbCt7List = sbCompact;
                        else sbCt8List = sbCompact;
                    }

                    sbCt7List ??= [];
                    sbCt8List ??= [];
                    var sbTablesMatch = CompareCompactContainerTables(
                        CollectionsMarshal.AsSpan(sbCt7List),
                        CollectionsMarshal.AsSpan(sbCt8List),
                        primaryVbr.TotalContainers,
                        cpc,
                        out var sbSorted);
                    if (!sbTablesMatch)
                    {
                        diagnostics.Add($"Standby CHKP#{standbyChkp.SlotIndex}@0x{standbyChkp.PhysicalLcn:X} Container Table #7 ({sbCt7List.Count} rows) and #8 ({sbCt8List.Count} rows) differ (SR-04).");
                        standbyTreeAudits.Add(new ReFsTreeAudit(
                            RootIndex: 7,
                            TableIdLow: 0,
                            TableIdHigh: ContainerTablePrimaryId,
                            IsPhysicalAddressed: true,
                            RootLcn: sbRoot7.PageRef.Lcn0,
                            TotalPagesVisited: 0,
                            InternalPages: 0,
                            LeafPages: 0,
                            LiveRows: 0,
                            DeletedRows: 0,
                            ChecksumPassed: 0,
                            ChecksumFailed: 0,
                            RootTableDescriptorBytes: [],
                            Errors: [$"Standby CHKP#{standbyChkp.SlotIndex} Container Table #7 and #8 mismatch (SR-04)."],
                            Completeness: ReFsAuditCompleteness.Invalid));
                    }
                    var primarySbCt = sbCt7List.Count > 0 ? sbCt7List : sbCt8List;
                    var primarySbSorted = sbCt7List.Count > 0 ? sbSorted : IsMonotonicAscendingCid(CollectionsMarshal.AsSpan(sbCt8List));
                    standbyLookup = new ContainerAddressLookup(primarySbCt, primarySbSorted);

                    if (compactCt7 is not null && primarySbCt.Count == compactCt7.Count)
                    {
                        standbyCtMappingsMatchActive = AreContainerMappingsIdentical(
                            CollectionsMarshal.AsSpan(compactCt7),
                            CollectionsMarshal.AsSpan(primarySbCt));
                    }
                }

                var standbyObjectSubtreeRoots = strictChecksumMode ? new List<ReFsPageReference>() : null;

                // Traverse every remaining Standby root (0..12 except 7, 8)
                for (var rIdx = 0; rIdx < standbyChkp.Roots.Count; rIdx++)
                {
                    if (rIdx is 7 or 8) continue;
                    var sbRoot = standbyChkp.Roots[rIdx];
                    var isPhysical = rIdx == 12;

                    if (sbRoot.PageRef.IsEmpty)
                    {
                        if (RequiredCheckpointRootIndices.Contains(rIdx))
                        {
                            standbyTreeAudits.Add(MakeMissingRequiredRootAudit(rIdx, isPhysical));
                        }
                        else
                        {
                            standbyTreeAudits.Add(new ReFsTreeAudit(
                                RootIndex: rIdx,
                                TableIdLow: 0,
                                TableIdHigh: rIdx == 10 ? ContainerIndexTableId : 0UL,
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

                    // SR-04/SR-07: NEVER bypass Standby Root #0 in strictChecksumMode — always traverse Standby's own
                    // Root #0 to claim Standby tree ownership and collect Standby's own Object sub-trees & file extents!
                    var canReuseActiveRoot = !(rIdx == 0 && strictChecksumMode)
                        && (isPhysical || standbyCtMappingsMatchActive)
                        && sbRoot.PageRef.RawBytes.SequenceEqual(activeChkp.Roots[rIdx].PageRef.RawBytes)
                        && activeAuditByRoot.TryGetValue(rIdx, out _);
                    if (canReuseActiveRoot)
                    {
                        standbyTreeAudits.Add(activeAuditByRoot[rIdx]);
                        continue;
                    }

                    var canReuseSubLeaves = (isPhysical || standbyCtMappingsMatchActive)
                        && activeAuditByRoot.TryGetValue(rIdx, out var actAudit)
                        && actAudit.Completeness == ReFsAuditCompleteness.ValidComplete
                        && activeVerifiedLeavesByRoot is not null
                        && activeVerifiedLeavesByRoot.TryGetValue(rIdx, out var actSubLeaves)
                        && actSubLeaves.Count > 0;

                    var sbAudit = TraverseTreeCore(
                        rIdx,
                        sbRoot.PageRef,
                        isPhysical,
                        primaryVbr,
                        standbyLookup,
                        collectedPages: null,
                        collectPages: false,
                        containerMode: ContainerExtractionMode.None,
                        fullContainerOutput: null,
                        compactContainerOutput: null,
                        sharedCompactScratch: null,
                        retainRawRowFilter: null,
                        retainedRawRows: null,
                        sysBandSink,
                        nonRebuiltBandSink: nonRebuiltBandSink,
                        visitedPhysicalLcns: null,
                        rebuiltPhysicalLcnCollector: null,
                        rebuiltBandFilterCollector: null,
                        rebuiltConflictLookup: null,
                        rebuiltBandFilterLookup: null,
                        crossOwnerConflicts: null,
                        crossBandSegmentedErrors: null,
                        checkCrossBandSegmented: false,
                        ownerMap: ownerMap,
                        isStandbyCheckpoint: true,
                        objectTableLeafCollector: rIdx == 0 ? standbyObjectSubtreeRoots : null,
                        recordVerifiedLeaves: null,
                        reuseVerifiedLeaves: canReuseSubLeaves ? activeVerifiedLeavesByRoot![rIdx] : null,
                        reuseCompactSource: null,
                        ref verifiedCount,
                        failures,
                        maxPagesPerTree,
                        strictChecksumMode);
                    standbyTreeAudits.Add(sbAudit);
                }

                // SR-04 & SR-07: Independently walk Standby CHKP's own Object Table sub-trees & extents using Standby's lookup!
                if (strictChecksumMode && ownerMap is not null && standbyObjectSubtreeRoots is { Count: > 0 })
                {
                    AuditObjectTableSubtreesAndExtents(
                        standbyObjectSubtreeRoots,
                        primaryVbr,
                        standbyLookup,
                        ownerMap,
                        sysBandSink,
                        nonRebuiltBandSink,
                        nonTreeExtentAuditErrors,
                        ref verifiedCount,
                        failures,
                        isStandby: true,
                        recordVerifiedSubtrees: null,
                        reuseVerifiedSubtrees: standbyCtMappingsMatchActive ? activeVerifiedSubtreePages : null);
                }
            }
            retainedCompactCt8ForStandby = null;
        }

        if (ownerMap is not null && ownerMap.ConflictingLcns.Count > 0 && crossOwnerClusterConflicts is not null)
        {
            foreach (var lcn in ownerMap.ConflictingLcns)
            {
                crossOwnerClusterConflicts.Add(lcn);
            }
        }

        if (ownerMap is not null && ownerMap.OwnershipConflicts.Count > 0)
        {
            diagnostics.AddRange(ownerMap.OwnershipConflicts.Take(8));
        }
        else if (crossOwnerClusterConflicts is { Count: > 0 })
        {
            diagnostics.Add($"Detected {crossOwnerClusterConflicts.Count} physical cluster(s) shared between system owners (e.g. LCN 0x{crossOwnerClusterConflicts.First():X}).");
        }
        if (ownerMap is not null && ownerMap.BudgetExceeded)
        {
            diagnostics.Add("Global physical cluster ownership map exceeded memory tracking budget; audit marked Incomplete (SR-04/SR-07).");
        }
        if (crossBandSegmentedErrors.Count > 0)
        {
            diagnostics.AddRange(crossBandSegmentedErrors.Take(4));
        }
        if (nonTreeExtentAuditErrors.Count > 0)
        {
            diagnostics.AddRange(nonTreeExtentAuditErrors.Take(8));
        }

        var standbyHasInvalid = standbyTreeAudits is not null && standbyTreeAudits.Any(t => t.Completeness == ReFsAuditCompleteness.Invalid);
        var standbyHasIncomplete = standbyTreeAudits is not null && standbyTreeAudits.Any(t => t.Completeness == ReFsAuditCompleteness.Incomplete);

        var completeness = ReFsAuditCompleteness.ValidComplete;
        if (failures.Count > 0
            || !tablesMatch
            || !allSupbsConsistent
            || !allCheckpointsStructurallyValid
            || (crossOwnerClusterConflicts is { Count: > 0 })
            || (ownerMap is not null && ownerMap.OwnershipConflicts.Count > 0)
            || crossBandSegmentedErrors.Count > 0
            || nonTreeExtentAuditErrors.Count > 0
            || standbyHasInvalid
            || treeAudits.Any(t => t.Completeness == ReFsAuditCompleteness.Invalid))
        {
            completeness = ReFsAuditCompleteness.Invalid;
        }
        else if (!traverseAllTrees
            || onlyRootIndices is not null
            || (ownerMap is not null && ownerMap.BudgetExceeded)
            || standbyHasIncomplete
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
            StandbyTrees = standbyTreeAudits,
            ClusterOwnerMap = ownerMap,
            NonTreeExtentAuditErrors = nonTreeExtentAuditErrors.Count > 0 ? nonTreeExtentAuditErrors : null,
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
            if (chkp.PhysicalLcn > totalClusters || totalClusters - chkp.PhysicalLcn < 4)
            {
                continue;
            }
            for (ulong k = 0; k < 4; k++)
            {
                CheckLcn(chkp.PhysicalLcn + k);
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
    /// Uses 64-bit packed ranges ((ulong)start &lt;&lt; 32 | length) with overflow-safe arithmetic and
    /// stackalloc for typical pages (&lt;= 256 rows).
    /// </summary>
    private static void ValidateRowCellsDisjoint(
        Span<ulong> packedRanges,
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
        var prevEnd = (slice[0] >> 32) + (slice[0] & 0xFFFF_FFFFUL);
        var alreadySortedDisjoint = true;
        for (var i = 1; i < count; i++)
        {
            var curStart = slice[i] >> 32;
            if (curStart < prevEnd)
            {
                alreadySortedDisjoint = false;
                break;
            }
            prevEnd = curStart + (slice[i] & 0xFFFF_FFFFUL);
        }
        if (alreadySortedDisjoint)
        {
            return;
        }

        slice.Sort();
        var prevStart = slice[0] >> 32;
        prevEnd = prevStart + (slice[0] & 0xFFFF_FFFFUL);
        for (var i = 1; i < count; i++)
        {
            var curStart = slice[i] >> 32;
            var curEnd = curStart + (slice[i] & 0xFFFF_FFFFUL);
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

    /// <summary>
    /// SR-13: Overflow-safe validation of a single B+ row cell and its inner [keyOff..keyOff+keyLen)
    /// and [valOff..valOff+valLen) half-open intervals, strictly rejecting wraparound and key/value overlap.
    /// </summary>
    private static bool ValidateRowCellAndKeyValueBounds(
        int rootIndex,
        ulong pageLcn,
        int rowIndex,
        int rowRelOffset,
        int rowAbs,
        uint dataAreaStart,
        uint effectiveDataEnd,
        int rawLength,
        uint rowLen,
        ushort keyOff,
        ushort keyLen,
        ushort valOff,
        ushort valLen,
        ref List<string>? errors)
    {
        var prefix = rootIndex >= 0 ? $"Root #{rootIndex}: " : string.Empty;
        if (rowRelOffset < 0
            || (uint)rowRelOffset < dataAreaStart
            || (uint)rowRelOffset > effectiveDataEnd
            || rowAbs < 0
            || rowAbs > rawLength)
        {
            (errors ??= []).Add($"{prefix}Row {rowIndex} offset 0x{rowRelOffset:X} lies outside DataArea [0x{dataAreaStart:X}..0x{effectiveDataEnd:X}) at LCN 0x{pageLcn:X}.");
            return false;
        }

        var maxLenInDataArea = effectiveDataEnd - (uint)rowRelOffset;
        var maxLenInPage = (uint)(rawLength - rowAbs);
        if (rowLen < 0x10u || rowLen > maxLenInDataArea || rowLen > maxLenInPage)
        {
            (errors ??= []).Add($"{prefix}Row {rowIndex} cell [0x{rowRelOffset:X}+0x{rowLen:X}] exceeds DataAreaEnd=0x{effectiveDataEnd:X} or page bounds at LCN 0x{pageLcn:X}.");
            return false;
        }

        if (keyLen > 0)
        {
            if (keyOff < 0x0Eu || (uint)keyOff > rowLen || (uint)keyLen > rowLen - (uint)keyOff)
            {
                (errors ??= []).Add($"{prefix}Row {rowIndex} key [0x{keyOff:X}+0x{keyLen:X}] exceeds RowLength=0x{rowLen:X} at LCN 0x{pageLcn:X}.");
                return false;
            }
        }

        if (valLen > 0)
        {
            if (valOff < 0x0Eu || (uint)valOff > rowLen || (uint)valLen > rowLen - (uint)valOff)
            {
                (errors ??= []).Add($"{prefix}Row {rowIndex} value [0x{valOff:X}+0x{valLen:X}] exceeds RowLength=0x{rowLen:X} at LCN 0x{pageLcn:X}.");
                return false;
            }
        }

        // SR-13: Strictly reject overlapping key and value ranges within the same row cell,
        // permitting ONLY the canonical ReFS 3.14 embedded-key-prefix layout (keyOff == valOff && keyLen <= valLen)
        // used natively by Container Table, Allocator, and IntegrityState leaf rows!
        if (keyLen > 0 && valLen > 0)
        {
            var keyStart = (uint)keyOff;
            var keyEnd = keyStart + keyLen;
            var valStart = (uint)valOff;
            var valEnd = valStart + valLen;
            var isCanonicalEmbeddedKeyPrefix = keyStart == valStart && keyLen <= valLen;
            if (!isCanonicalEmbeddedKeyPrefix && keyStart < valEnd && valStart < keyEnd)
            {
                (errors ??= []).Add(
                    $"{prefix}Row {rowIndex} key [0x{keyStart:X}..0x{keyEnd:X}) overlaps value [0x{valStart:X}..0x{valEnd:X}) inside cell at LCN 0x{pageLcn:X} (SR-13).");
                return false;
            }
        }

        return true;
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
        ulong[]? rentedRanges = safeRowCount > 256 ? ArrayPool<ulong>.Shared.Rent(safeRowCount) : null;
        Span<ulong> cellRanges = rentedRanges is not null ? rentedRanges.AsSpan(0, safeRowCount) : stackalloc ulong[256];
        var validCellCount = 0;

        try
        {
            var effectiveDataEnd = Math.Min(dataAreaEnd, nodeSpanLen);
            var effectiveRowOffsetsEnd = Math.Min(rowOffsetsEnd, nodeSpanLen);

            for (var i = 0; i < safeRowCount; i++)
            {
                var entryDelta = (uint)i * 4u;
                if (rowOffsetsStart > effectiveRowOffsetsEnd || entryDelta > effectiveRowOffsetsEnd - rowOffsetsStart || 4u > effectiveRowOffsetsEnd - rowOffsetsStart - entryDelta)
                {
                    (structuralErrors ??= []).Add($"RowOffset entry {i} exceeds RowOffsetsEnd=0x{rowOffsetsEnd:X} at LCN 0x{pageRef.Lcn0:X}.");
                    break;
                }
                var entryRel = rowOffsetsStart + entryDelta;
                var rawEntry = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + (int)entryRel, 4));
                var rowRelOffset = (int)(rawEntry & 0xFFFFu);
                var rowAbs = nodeBase + rowRelOffset;
                if (rowRelOffset < (int)dataAreaStart
                    || (uint)rowRelOffset > effectiveDataEnd
                    || 0x10u > effectiveDataEnd - (uint)rowRelOffset
                    || rowAbs < nodeBase
                    || rowAbs > raw.Length
                    || 0x10 > raw.Length - rowAbs)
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

                if (!ValidateRowCellAndKeyValueBounds(
                        rootIndex: -1,
                        pageRef.Lcn0,
                        i,
                        rowRelOffset,
                        rowAbs,
                        dataAreaStart,
                        effectiveDataEnd,
                        raw.Length,
                        rowLen,
                        keyOff,
                        keyLen,
                        valOff,
                        valLen,
                        ref structuralErrors))
                {
                    continue;
                }

                cellRanges[validCellCount++] = ((ulong)(uint)rowRelOffset << 32) | rowLen;

                var keyBytes = keyLen > 0 ? raw.Slice(rowAbs + keyOff, keyLen).ToArray() : [];
                var valBytes = valLen > 0 ? raw.Slice(rowAbs + valOff, valLen).ToArray() : [];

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
                ArrayPool<ulong>.Shared.Return(rentedRanges);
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
            ownerMap: null,
            isStandbyCheckpoint: false,
            objectTableLeafCollector: null,
            recordVerifiedLeaves: null,
            reuseVerifiedLeaves: null,
            reuseCompactSource: null,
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
    /// - Band-granular <see cref="SparsePhysicalClusterBitset"/> provides 100% exact page &amp; physical-cluster
    ///   alias deduplication across the entire tree (NEVER silently drops tracking past 65,536 pages; returns
    ///   <see cref="ReFsAuditCompleteness.Incomplete"/> if the hard memory budget is exceeded);
    /// - Rejects 0-live-child internal pages (TreeLevel &gt; 0) as Invalid;
    /// - Feeds every resolved physical cluster into the global <see cref="ReFsPhysicalClusterOwnerMap"/> (SR-06 &amp; SR-07).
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
        ReFsPhysicalClusterOwnerMap? ownerMap,
        bool isStandbyCheckpoint,
        List<ReFsPageReference>? objectTableLeafCollector,
        Dictionary<VerifiedLeafKey, VerifiedLeafInfo>? recordVerifiedLeaves,
        Dictionary<VerifiedLeafKey, VerifiedLeafInfo>? reuseVerifiedLeaves,
        List<ReFsCompactContainerEntry>? reuseCompactSource,
        ref int verifiedCount,
        List<ReFsChecksumFailure> globalFailures,
        int maxPages,
        bool strictChecksumMode)
    {
        var errors = new List<string>();
        var activePathLcns = new HashSet<ulong>();
        var seenPageKeys = new SparsePhysicalClusterBitset(MaxAliasTrackingBandsForTest, MaxAliasTrackingEntriesForTest);
        var seenPhysicalClusters = new SparsePhysicalClusterBitset(MaxAliasTrackingBandsForTest, MaxAliasTrackingEntriesForTest);
        var aliasTrackingBudgetExceeded = false;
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
            var firstPlcn = plcnsSpan[0];
            var isContiguous4 = clustersPerPage == 4
                && plcnsSpan[1] == firstPlcn + 1
                && plcnsSpan[2] == firstPlcn + 2
                && plcnsSpan[3] == firstPlcn + 3;

            if (isContiguous4 && cpc > 0 && (firstPlcn % cpc) + 4 <= cpc)
            {
                var physAdd = seenPhysicalClusters.TryAddContiguous4(firstPlcn);
                if (physAdd == SparseBitsetAddResult.AlreadyPresent)
                {
                    (pageErrors ??= []).Add($"Root #{rootIndex}: physical cluster alias detected at PLCN 0x{firstPlcn:X} (page LCN 0x{pageLcn:X}, SR-04).");
                }
                else if (physAdd == SparseBitsetAddResult.BudgetExceeded)
                {
                    aliasTrackingBudgetExceeded = true;
                }

                if (ownerMap is not null)
                {
                    if (isStandbyCheckpoint)
                    {
                        ownerMap.ClaimStandbyTreeContiguous4(firstPlcn, rootIndex);
                    }
                    else
                    {
                        ownerMap.ClaimActiveTreeContiguous4(firstPlcn, rootIndex);
                    }
                }

                var band = firstPlcn / cpc;
                visitedSystemTreeBands.Add(band);
                nonRebuiltBandSink.Add(band);
                rebuiltBandFilterCollector?.Add(band);

                if (rebuiltConflictLookup is not null
                    && (rebuiltBandFilterLookup is null || rebuiltBandFilterLookup.Contains(band)))
                {
                    for (var c = 0; c < 4; c++)
                    {
                        if (rebuiltConflictLookup.Contains(firstPlcn + (ulong)c))
                        {
                            crossOwnerConflicts?.Add(firstPlcn + (ulong)c);
                        }
                    }
                }

                if (visitedPhysicalLcns is not null)
                {
                    for (var c = 0; c < 4; c++) visitedPhysicalLcns.Add(firstPlcn + (ulong)c);
                }
                if (rebuiltPhysicalLcnCollector is not null)
                {
                    for (var c = 0; c < 4; c++) rebuiltPhysicalLcnCollector.Add(firstPlcn + (ulong)c);
                }
                return;
            }

            var firstBand = cpc > 0 ? firstPlcn / cpc : 0UL;
            for (var c = 0; c < clustersPerPage; c++)
            {
                var plcn = plcnsSpan[c];

                // SR-04: 100% exact physical-cluster deduplication inside this tree (catches virtual->physical aliasing!)
                var physAdd = seenPhysicalClusters.TryAdd(plcn);
                if (physAdd == SparseBitsetAddResult.AlreadyPresent)
                {
                    (pageErrors ??= []).Add($"Root #{rootIndex}: physical cluster alias detected at PLCN 0x{plcn:X} (page LCN 0x{pageLcn:X}, SR-04).");
                }
                else if (physAdd == SparseBitsetAddResult.BudgetExceeded)
                {
                    aliasTrackingBudgetExceeded = true;
                }

                // SR-07: Claim cluster in global single-source physical ownership map across both Checkpoints!
                if (ownerMap is not null)
                {
                    if (isStandbyCheckpoint)
                    {
                        ownerMap.ClaimStandbyTreeCluster(plcn, rootIndex);
                    }
                    else
                    {
                        ownerMap.ClaimActiveTreeCluster(plcn, rootIndex);
                    }
                }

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

            // SR-04: 100% exact sparse-bitset alias tracking (never silently drop tracking past 65,536 pages!)
            var addRes = seenPageKeys.TryAdd(lcn);
            if (addRes == SparseBitsetAddResult.AlreadyPresent)
            {
                errors.Add(parentLcn.HasValue
                    ? $"Root #{rootIndex}: duplicate/aliased child reference to LCN 0x{lcn:X} from parent 0x{parentLcn.Value:X}."
                    : $"Root #{rootIndex}: duplicate/aliased page reference to LCN 0x{lcn:X}.");
                return false;
            }
            if (addRes == SparseBitsetAddResult.BudgetExceeded)
            {
                aliasTrackingBudgetExceeded = true;
                hitCap = true;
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
            var batchLeafMeta = recordVerifiedLeaves is not null
                ? new (VerifiedLeafKey Key, ulong P0, ulong P1, ulong P2, ulong P3, int Live, int Del, bool Valid, List<ReFsPageReference>? SubRefs, List<(ulong PlcnStart, ulong Len)>? Extents)?[processCount]
                : null;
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
                    var liveBefore = liveRows;
                    var delBefore = deletedRows;
                    var isValidLeaf = false;
                    List<ReFsPageReference>? leafSubRefs = null;
                    List<(ulong PlcnStart, ulong Len)>? leafExtents = null;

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
                            isValidLeaf = verify.Failure is null && (batchErrors[origIdx] is null || batchErrors[origIdx]!.Count == 0);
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
                        var leavesBefore = leafPages;
                        unexpectedChildSlot = null;
                        var captureLeafHints = rootIndex == 0 && batchLeafMeta is not null;
                        if (captureLeafHints)
                        {
                            leafSubRefs = new List<ReFsPageReference>();
                            leafExtents = new List<(ulong PlcnStart, ulong Len)>();
                        }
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
                            batchCompactScratch,
                            objectTableLeafCollector,
                            ownerMap,
                            vbr,
                            containerLookup,
                            isStandbyCheckpoint,
                            strictChecksumMode,
                            leafSubRefs,
                            leafExtents);
                        isValidLeaf = leafPages > leavesBefore
                            && verify.Failure is null
                            && (batchErrors[origIdx] is null || batchErrors[origIdx]!.Count == 0);
                        if (batchCompactScratch is not null && batchCompactRanges is not null)
                        {
                            var added = batchCompactScratch.Count - compactStart;
                            if (added > 0) batchCompactRanges[origIdx] = (compactStart, added);
                        }
                    }

                    if (batchLeafMeta is not null && isValidLeaf)
                    {
                        var p0 = plcnsSpan[0];
                        var p1 = clustersPerPage > 1 ? plcnsSpan[1] : p0;
                        var p2 = clustersPerPage > 2 ? plcnsSpan[2] : p0;
                        var p3 = clustersPerPage > 3 ? plcnsSpan[3] : p0;
                        batchLeafMeta[origIdx] = (
                            MakeVerifiedLeafKey(item.Ref),
                            p0,
                            p1,
                            p2,
                            p3,
                            liveRows - liveBefore,
                            deletedRows - delBefore,
                            true,
                            leafSubRefs is { Count: > 0 } ? leafSubRefs : null,
                            leafExtents is { Count: > 0 } ? leafExtents : null);
                    }
                }
            }

            // Commit batch outputs in exact logical OriginalIndex order!
            var committedCompactStarts = batchLeafMeta is not null && batchCompactRanges is not null
                ? new int[processCount]
                : null;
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
                        if (committedCompactStarts is not null) committedCompactStarts[idx] = writePos;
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
                if (batchLeafMeta is not null && batchLeafMeta[idx] is { Valid: true } meta)
                {
                    var cStart = committedCompactStarts is not null ? committedCompactStarts[idx] : 0;
                    var cCount = batchCompactRanges is not null ? batchCompactRanges[idx].Count : 0;
                    recordVerifiedLeaves![meta.Key] = new VerifiedLeafInfo(
                        meta.P0, meta.P1, meta.P2, meta.P3,
                        meta.Live, meta.Del, cStart, cCount,
                        meta.SubRefs, meta.Extents);
                }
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
                    compactContainerOutput,
                    objectTableLeafCollector,
                    ownerMap,
                    vbr,
                    containerLookup,
                    isStandbyCheckpoint,
                    strictChecksumMode,
                    leafSubtreeCapture: null,
                    leafExtentCapture: null);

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

                        // SR-04 COW Merkle Leaf Reuse (Standby only): if this exact 48-byte PageReference (LCN0..3 + CRC-64)
                        // was ALREADY read, CRC-64 verified, and structurally validated as a valid leaf in Active Root #rootIndex,
                        // enforce Standby physical-cluster alias + ownership checks in O(1) without redundant disk re-reads!
                        if (reuseVerifiedLeaves is not null
                            && reuseVerifiedLeaves.TryGetValue(MakeVerifiedLeafKey(childRef), out var reusedLeaf))
                        {
                            if (leafBatch.Count > 0)
                            {
                                FlushLeafBatch();
                                if (hitCap) break;
                            }
                            if (maxPages > 0 && totalPages >= maxPages)
                            {
                                hitCap = true;
                                remainingPendingAfterCap++;
                                break;
                            }

                            chunkPlcns[0] = reusedLeaf.Plcn0;
                            if (clustersPerPage > 1) chunkPlcns[1] = reusedLeaf.Plcn1;
                            if (clustersPerPage > 2) chunkPlcns[2] = reusedLeaf.Plcn2;
                            if (clustersPerPage > 3) chunkPlcns[3] = reusedLeaf.Plcn3;
                            List<string>? reuseErrs = null;
                            RecordResolvedClusters(childRef.Lcn0, chunkPlcns.AsSpan(0, clustersPerPage), ref reuseErrs);
                            if (reuseErrs is not null) errors.AddRange(reuseErrs);

                            totalPages++;
                            leafPages++;
                            liveRows += reusedLeaf.LiveRows;
                            deletedRows += reusedLeaf.DeletedRows;
                            ckPassed++;
                            localVerifiedCount++;

                            if (compactContainerOutput is not null
                                && reuseCompactSource is not null
                                && reusedLeaf.CompactRowCount > 0)
                            {
                                var dstBase = compactContainerOutput.Count;
                                CollectionsMarshal.SetCount(compactContainerOutput, dstBase + reusedLeaf.CompactRowCount);
                                CollectionsMarshal.AsSpan(reuseCompactSource)
                                    .Slice(reusedLeaf.CompactRowStart, reusedLeaf.CompactRowCount)
                                    .CopyTo(CollectionsMarshal.AsSpan(compactContainerOutput).Slice(dstBase, reusedLeaf.CompactRowCount));
                            }
                            if (objectTableLeafCollector is not null && reusedLeaf.ObjectSubtreeRefs is { Count: > 0 })
                            {
                                objectTableLeafCollector.AddRange(reusedLeaf.ObjectSubtreeRefs);
                            }
                            if (ownerMap is not null && reusedLeaf.DecodedExtents is { Count: > 0 })
                            {
                                foreach (var (plcnStart, lenCl) in reusedLeaf.DecodedExtents)
                                {
                                    ownerMap.RecordNonTreeExtentRange(plcnStart, lenCl, isStandbyCheckpoint);
                                }
                            }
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
        else if (aliasTrackingBudgetExceeded)
        {
            errors.Add($"Root #{rootIndex}: exact sparse-bitset alias tracking exceeded hard memory/entry budget; cannot certify ValidComplete (SR-04).");
            treeCompleteness = ReFsAuditCompleteness.Incomplete;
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
        List<ReFsCompactContainerEntry>? compactScratchOutput,
        List<ReFsPageReference>? objectTableLeafCollector,
        ReFsPhysicalClusterOwnerMap? ownerMap,
        ReFsVbr vbr,
        in ContainerAddressLookup containerLookup,
        bool isStandbyCheckpoint,
        bool strictChecksumMode,
        List<ReFsPageReference>? leafSubtreeCapture,
        List<(ulong PlcnStart, ulong Len)>? leafExtentCapture)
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
        ulong[]? rentedRanges = safeRowCount > 256 ? ArrayPool<ulong>.Shared.Rent(safeRowCount) : null;
        Span<ulong> cellRanges = rentedRanges is not null ? rentedRanges.AsSpan(0, safeRowCount) : stackalloc ulong[256];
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
                    var entryDelta = (uint)i * 4u;
                    if (rowOffsetsStart > effectiveRowOffsetsEnd || entryDelta > effectiveRowOffsetsEnd - rowOffsetsStart || 4u > effectiveRowOffsetsEnd - rowOffsetsStart - entryDelta)
                    {
                        (pageErrors ??= []).Add($"Root #{rootIndex}: RowOffset entry {i} exceeds RowOffsetsEnd=0x{rowOffsetsEnd:X} at LCN 0x{pageRef.Lcn0:X}.");
                        break;
                    }
                    var entryRel = rowOffsetsStart + entryDelta;
                    var rawEntry = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + (int)entryRel, 4));
                    var rowRelOffset = (int)(rawEntry & 0xFFFFu);
                    var rowAbs = nodeBase + rowRelOffset;
                    if (rowRelOffset < (int)dataAreaStart
                        || (uint)rowRelOffset > effectiveDataEnd
                        || 0x10u > effectiveDataEnd - (uint)rowRelOffset
                        || rowAbs < nodeBase
                        || rowAbs > raw.Length
                        || 0x10 > raw.Length - rowAbs)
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

                    if (!ValidateRowCellAndKeyValueBounds(
                            rootIndex,
                            pageRef.Lcn0,
                            i,
                            rowRelOffset,
                            rowAbs,
                            dataAreaStart,
                            effectiveDataEnd,
                            raw.Length,
                            rowLen,
                            keyOff,
                            keyLen,
                            valOff,
                            valLen,
                            ref pageErrors))
                    {
                        continue;
                    }

                    cellRanges[validCellCount++] = ((ulong)(uint)rowRelOffset << 32) | rowLen;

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
                    else if (rootIndex == 0 && (objectTableLeafCollector is not null || ownerMap is not null) && valLen >= 24)
                    {
                        var keySpan = keyLen > 0 ? raw.Slice(rowAbs + keyOff, keyLen) : ReadOnlySpan<byte>.Empty;
                        var valSpan = raw.Slice(rowAbs + valOff, valLen);
                        CollectObjectTableRowHints(
                            keySpan,
                            valSpan,
                            vbr,
                            in containerLookup,
                            objectTableLeafCollector,
                            ownerMap,
                            strictChecksumMode ? (pageErrors ??= []) : null,
                            isStandbyCheckpoint,
                            leafSubtreeCapture,
                            leafExtentCapture);
                    }
                }
            }
            else
            {
                internalPages++;
                var children = new List<(ReFsPageReference Ref, byte ParentLevel)>(safeRowCount);
                for (var i = 0; i < safeRowCount; i++)
                {
                    var entryDelta = (uint)i * 4u;
                    if (rowOffsetsStart > effectiveRowOffsetsEnd || entryDelta > effectiveRowOffsetsEnd - rowOffsetsStart || 4u > effectiveRowOffsetsEnd - rowOffsetsStart - entryDelta)
                    {
                        (pageErrors ??= []).Add($"Root #{rootIndex}: RowOffset entry {i} exceeds RowOffsetsEnd=0x{rowOffsetsEnd:X} at LCN 0x{pageRef.Lcn0:X}.");
                        break;
                    }
                    var entryRel = rowOffsetsStart + entryDelta;
                    var rawEntry = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + (int)entryRel, 4));
                    var rowRelOffset = (int)(rawEntry & 0xFFFFu);
                    var rowAbs = nodeBase + rowRelOffset;
                    if (rowRelOffset < (int)dataAreaStart
                        || (uint)rowRelOffset > effectiveDataEnd
                        || 0x10u > effectiveDataEnd - (uint)rowRelOffset
                        || rowAbs < nodeBase
                        || rowAbs > raw.Length
                        || 0x10 > raw.Length - rowAbs)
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

                    if (!ValidateRowCellAndKeyValueBounds(
                            rootIndex,
                            pageRef.Lcn0,
                            i,
                            rowRelOffset,
                            rowAbs,
                            dataAreaStart,
                            effectiveDataEnd,
                            raw.Length,
                            rowLen,
                            keyOff,
                            keyLen,
                            valOff,
                            valLen,
                            ref pageErrors))
                    {
                        continue;
                    }

                    cellRanges[validCellCount++] = ((ulong)(uint)rowRelOffset << 32) | rowLen;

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
                ArrayPool<ulong>.Shared.Return(rentedRanges);
            }
        }
    }

    private static void CollectObjectTableRowHints(
        ReadOnlySpan<byte> keySpan,
        ReadOnlySpan<byte> valSpan,
        ReFsVbr vbr,
        in ContainerAddressLookup containerLookup,
        List<ReFsPageReference>? objectSubtreeCollector,
        ReFsPhysicalClusterOwnerMap? ownerMap,
        List<string>? strictErrors,
        bool isStandby,
        List<ReFsPageReference>? leafSubtreeCapture,
        List<(ulong PlcnStart, ulong Len)>? leafExtentCapture)
    {
        // SR-07: Recognize explicit 24-byte ReFS extent descriptor rows (attribute tag 0x40 in key/header)
        // mapping (Vcn, Lcn, ClusterCount) so non-tree file extents are recorded cluster-by-cluster in the global owner map!
        if (ownerMap is not null && keySpan.Length >= 4 && keySpan[0] == 0x40 && valSpan.Length >= 24)
        {
            TryRecordDecodedExtent24(
                valSpan.Slice(0, 24),
                vbr,
                in containerLookup,
                ownerMap,
                strictErrors,
                isStandby,
                leafExtentCapture);
        }

        // Recognize embedded 48-byte CRC-64 ReFS 3.14 child object-table PageReference at offset 0x00 or 0x10
        if (objectSubtreeCollector is not null && valSpan.Length >= 0x30)
        {
            if (TryExtractStrictChildPageRef(valSpan, 0x00, vbr, in containerLookup, out var pr0))
            {
                objectSubtreeCollector.Add(pr0);
                leafSubtreeCapture?.Add(pr0);
            }
            else if (valSpan.Length >= 0x40 && TryExtractStrictChildPageRef(valSpan, 0x10, vbr, in containerLookup, out var pr10))
            {
                objectSubtreeCollector.Add(pr10);
                leafSubtreeCapture?.Add(pr10);
            }
        }
    }

    private static bool TryExtractStrictChildPageRef(
        ReadOnlySpan<byte> valSpan,
        int offset,
        ReFsVbr vbr,
        in ContainerAddressLookup containerLookup,
        out ReFsPageReference pageRef)
    {
        pageRef = null!;
        if (offset < 0 || valSpan.Length - offset < 0x30)
        {
            return false;
        }
        var slice = valSpan.Slice(offset, 0x30);
        var lcn0 = BinaryPrimitives.ReadUInt64LittleEndian(slice.Slice(0x00, 8));
        var ckType = slice[0x22];
        var ckOff = slice[0x23];
        var ckLen = BinaryPrimitives.ReadUInt16LittleEndian(slice.Slice(0x24, 2));
        var ckAlloc = BinaryPrimitives.ReadUInt16LittleEndian(slice.Slice(0x26, 2));
        if (lcn0 == 0 || ckType != 2 || ckOff != 8 || ckLen != 8 || (ckAlloc != 0 && ckAlloc != 8))
        {
            return false;
        }
        var cid = lcn0 >> vbr.ContainerShift;
        if (cid == 0 || !containerLookup.TryGetPhysicalStartCluster(cid, out var physStart))
        {
            return false;
        }
        var plcn0 = physStart + (lcn0 & vbr.ContainerClusterMask);
        if (plcn0 >= vbr.TotalClusters)
        {
            return false;
        }
        pageRef = ParsePageReference(valSpan, offset, 0x30);
        return !pageRef.IsEmpty;
    }

    private static void TryRecordDecodedExtent24(
        ReadOnlySpan<byte> extent24,
        ReFsVbr vbr,
        in ContainerAddressLookup containerLookup,
        ReFsPhysicalClusterOwnerMap ownerMap,
        List<string>? strictErrors,
        bool isStandby,
        List<(ulong PlcnStart, ulong Len)>? decodedCapture = null)
    {
        var chkpLabel = isStandby ? "Standby" : "Active";
        if (extent24.Length < 24 || vbr.ClustersPerContainer == 0)
        {
            strictErrors?.Add($"{chkpLabel} decoded 24-byte extent descriptor is truncated (len={extent24.Length}) or volume cpc=0 (SR-07).");
            return;
        }

        // Standard 24-byte extent tuple: [0..7]=Vcn/ClusterCount, [8..15]=Vlcn, [16..23]=ClusterLength
        var vlcn = BinaryPrimitives.ReadUInt64LittleEndian(extent24.Slice(8, 8));
        var lenClusters = BinaryPrimitives.ReadUInt64LittleEndian(extent24.Slice(16, 8));
        if (vlcn == 0 || lenClusters == 0)
        {
            strictErrors?.Add($"{chkpLabel} decoded 24-byte extent has zero VLCN (0x{vlcn:X}) or zero length ({lenClusters}) (SR-07).");
            return;
        }
        if (lenClusters > vbr.ClustersPerContainer)
        {
            strictErrors?.Add($"{chkpLabel} decoded 24-byte extent at VLCN 0x{vlcn:X} has length {lenClusters} exceeding ClustersPerContainer ({vbr.ClustersPerContainer}); cross-container extents are rejected in strict audit (SR-07).");
            return;
        }

        var cid = vlcn >> vbr.ContainerShift;
        var inContainerOff = vlcn & vbr.ContainerClusterMask;
        if (cid == 0)
        {
            strictErrors?.Add($"{chkpLabel} decoded 24-byte extent at VLCN 0x{vlcn:X} references invalid ContainerId 0 (SR-07).");
            return;
        }
        if (inContainerOff > vbr.ClustersPerContainer - lenClusters)
        {
            strictErrors?.Add($"{chkpLabel} decoded 24-byte extent at VLCN 0x{vlcn:X} (CID 0x{cid:X}, off={inContainerOff}, len={lenClusters}) crosses container boundary (cpc={vbr.ClustersPerContainer}) (SR-07).");
            return;
        }
        if (!containerLookup.TryGetPhysicalStartCluster(cid, out var physStart))
        {
            strictErrors?.Add($"{chkpLabel} decoded 24-byte extent at VLCN 0x{vlcn:X} references unknown ContainerId 0x{cid:X} not present in Container Table (SR-07).");
            return;
        }
        if (physStart > vbr.TotalClusters || inContainerOff > vbr.TotalClusters - physStart || lenClusters > vbr.TotalClusters - physStart - inContainerOff)
        {
            strictErrors?.Add($"{chkpLabel} decoded 24-byte extent at VLCN 0x{vlcn:X} (PLCN 0x{physStart + inContainerOff:X}, len={lenClusters}) exceeds volume TotalClusters 0x{vbr.TotalClusters:X} (SR-07).");
            return;
        }

        var plcnStart = physStart + inContainerOff;
        ownerMap.RecordNonTreeExtentRange(plcnStart, lenClusters, isStandby);
        decodedCapture?.Add((plcnStart, lenClusters));
    }

    /// <summary>
    /// SR-04 &amp; SR-07: Independently walks verified Object Table (Root #0) sub-trees (directories / file tables)
    /// for EITHER Active or Standby CHKP during strict offline pre-write audit, claiming every sub-tree page's
    /// physical clusters into <paramref name="ownerMap"/> (separately per CHKP) and recording all decoded 24-byte
    /// file data extents cluster-by-cluster without silent skips!
    /// </summary>
    private void AuditObjectTableSubtreesAndExtents(
        List<ReFsPageReference> candidateRoots,
        ReFsVbr vbr,
        in ContainerAddressLookup containerLookup,
        ReFsPhysicalClusterOwnerMap ownerMap,
        BandSink visitedSystemTreeBands,
        BandSink nonRebuiltBandSink,
        List<string> auditErrors,
        ref int verifiedCount,
        List<ReFsChecksumFailure> globalFailures,
        bool isStandby,
        Dictionary<VerifiedLeafKey, VerifiedObjectSubtreePageInfo>? recordVerifiedSubtrees,
        Dictionary<VerifiedLeafKey, VerifiedObjectSubtreePageInfo>? reuseVerifiedSubtrees)
    {
        var chkpLabel = isStandby ? "Standby" : "Active";
        var pageSize = (int)vbr.MetadataPageSizeBytes;
        var clustersPerPage = (int)vbr.ClustersPerMetadataPage;
        var cpc = vbr.ClustersPerContainer;
        var seenSubPages = new SparsePhysicalClusterBitset(MaxAliasTrackingBandsForTest, MaxAliasTrackingEntriesForTest);
        var queue = new Queue<(ReFsPageReference Ref, byte? ParentLevel)>();
        var rawBuf = new byte[pageSize];
        var plcns = new ulong[clustersPerPage];
        var inlineCellRanges = new ulong[256];

        foreach (var r in candidateRoots)
        {
            if (!r.IsEmpty)
            {
                queue.Enqueue((r, null));
            }
        }

        while (queue.Count > 0)
        {
            var (pr, parentLevel) = queue.Dequeue();
            var addRes = seenSubPages.TryAdd(pr.Lcn0);
            if (addRes == SparseBitsetAddResult.AlreadyPresent)
            {
                auditErrors.Add($"{chkpLabel} Object Table sub-tree duplicate/aliased page reference to LCN 0x{pr.Lcn0:X} within the same Checkpoint (SR-04/SR-07).");
                continue;
            }
            if (addRes == SparseBitsetAddResult.BudgetExceeded)
            {
                auditErrors.Add($"{chkpLabel} Object Table sub-tree audit exceeded exact sparse tracking budget (SR-07).");
                return;
            }

            // Standby COW cache hit (ONLY when Standby CT mappings are bit-identical to Active):
            // avoids redundant 16 KiB disk re-read & CRC-64 recomputation while STILL independently enforcing
            // Standby duplicate detection, Standby cluster ownership claims, per-cluster extent recording, and child traversal!
            var leafKey = MakeVerifiedLeafKey(pr);
            if (reuseVerifiedSubtrees is not null && reuseVerifiedSubtrees.TryGetValue(leafKey, out var cached))
            {
                if (parentLevel.HasValue && cached.TreeLevel >= parentLevel.Value)
                {
                    auditErrors.Add($"{chkpLabel} Object Table sub-tree page 0x{pr.Lcn0:X} TreeLevel ({cached.TreeLevel}) >= parent TreeLevel ({parentLevel.Value}) (SR-04/SR-07).");
                    continue;
                }
                verifiedCount++;
                for (var c = 0; c < cached.Plcns.Length; c++)
                {
                    var plcn = cached.Plcns[c];
                    ownerMap.ClaimObjectSubtreeCluster(plcn, isStandby);
                    if (cpc > 0)
                    {
                        var band = plcn / cpc;
                        visitedSystemTreeBands.Add(band);
                        nonRebuiltBandSink.Add(band);
                    }
                }
                if (cached.Extents is { Count: > 0 })
                {
                    foreach (var (plcnStart, lenCl) in cached.Extents)
                    {
                        ownerMap.RecordNonTreeExtentRange(plcnStart, lenCl, isStandby);
                    }
                }
                if (cached.Children is { Count: > 0 })
                {
                    foreach (var child in cached.Children)
                    {
                        queue.Enqueue((child, cached.TreeLevel));
                    }
                }
                continue;
            }

            try
            {
                ResolveAndReadPageBytes(pr, isPhysicalAddressed: false, vbr, containerLookup, rawBuf, plcns, strictZeroComponentReject: true);
            }
            catch (Exception ex)
            {
                auditErrors.Add($"{chkpLabel} Object Table sub-tree page 0x{pr.Lcn0:X} failed to resolve/read: {ex.Message} (SR-07).");
                continue;
            }

            // Verify MSB+ signature and external CRC-64 checksum without silent skips!
            var isMsbPlus = rawBuf.AsSpan(0, 4).SequenceEqual("MSB+"u8);
            if (!isMsbPlus)
            {
                auditErrors.Add($"{chkpLabel} Object Table sub-tree page 0x{pr.Lcn0:X} is missing MSB+ signature (got 0x{BinaryPrimitives.ReadUInt32LittleEndian(rawBuf.AsSpan(0, 4)):X8}) (SR-04/SR-07).");
                continue;
            }
            var verify = VerifyExternalChecksum($"ObjSub@{pr.Lcn0:X}", pr.Lcn0, rawBuf, pr, allowDiagnosticProbeFallback: false);
            if (verify.Failure is not null)
            {
                globalFailures.Add(verify.Failure);
                auditErrors.Add($"{chkpLabel} Object Table sub-tree MSB+ page 0x{pr.Lcn0:X} failed CRC-64 checksum verification (SR-07).");
                continue;
            }

            verifiedCount++;
            for (var c = 0; c < clustersPerPage; c++)
            {
                var plcn = plcns[c];
                ownerMap.ClaimObjectSubtreeCluster(plcn, isStandby);
                if (cpc > 0)
                {
                    var band = plcn / cpc;
                    visitedSystemTreeBands.Add(band);
                    nonRebuiltBandSink.Add(band);
                }
            }

            // Parse rows inside this verified MSB+ object/directory sub-tree page with zero silent skips
            var headerDataOffset = BinaryPrimitives.ReadUInt32LittleEndian(rawBuf.AsSpan(0x50, 4));
            var nodeBaseLong = 0x50L + headerDataOffset;
            if (nodeBaseLong < 0x50 || nodeBaseLong + 0x28 > rawBuf.Length)
            {
                auditErrors.Add($"{chkpLabel} Object Table sub-tree page 0x{pr.Lcn0:X} has invalid B+ nodeBase=0x{nodeBaseLong:X} (SR-04/SR-07).");
                continue;
            }
            var nodeBase = (int)nodeBaseLong;
            var dataAreaStart = BinaryPrimitives.ReadUInt32LittleEndian(rawBuf.AsSpan(nodeBase + 0x00, 4));
            var dataAreaEnd = BinaryPrimitives.ReadUInt32LittleEndian(rawBuf.AsSpan(nodeBase + 0x04, 4));
            var treeLevel = rawBuf[nodeBase + 0x0C];
            var rowOffsetsStart = BinaryPrimitives.ReadUInt32LittleEndian(rawBuf.AsSpan(nodeBase + 0x10, 4));
            var rowCount = BinaryPrimitives.ReadUInt32LittleEndian(rawBuf.AsSpan(nodeBase + 0x14, 4));
            var rowOffsetsEnd = BinaryPrimitives.ReadUInt32LittleEndian(rawBuf.AsSpan(nodeBase + 0x20, 4));
            var nodeSpanLen = (uint)(rawBuf.Length - nodeBase);

            if (parentLevel.HasValue && treeLevel >= parentLevel.Value)
            {
                auditErrors.Add($"{chkpLabel} Object Table sub-tree page 0x{pr.Lcn0:X} TreeLevel ({treeLevel}) >= parent TreeLevel ({parentLevel.Value}) (SR-04/SR-07).");
                continue;
            }

            List<string>? subErrs = null;
            ValidateNodeHeaderBounds(-1, pr.Lcn0, nodeSpanLen, dataAreaStart, dataAreaEnd, rowOffsetsStart, rowCount, rowOffsetsEnd, ref subErrs, out var safeRowCount);
            if (subErrs is { Count: > 0 })
            {
                auditErrors.AddRange(subErrs);
                continue;
            }

            var effectiveDataEnd = Math.Min(dataAreaEnd, nodeSpanLen);
            var effectiveRowOffsetsEnd = Math.Min(rowOffsetsEnd, nodeSpanLen);
            var pageErrorsBefore = auditErrors.Count;
            var pageChildren = treeLevel > 0 ? new List<ReFsPageReference>() : null;
            var pageExtents = treeLevel == 0 && recordVerifiedSubtrees is not null ? new List<(ulong PlcnStart, ulong Len)>() : null;
            ulong[]? rentedRanges = safeRowCount > inlineCellRanges.Length ? ArrayPool<ulong>.Shared.Rent(safeRowCount) : null;
            Span<ulong> cellRanges = rentedRanges is not null ? rentedRanges.AsSpan(0, safeRowCount) : inlineCellRanges.AsSpan(0, safeRowCount);
            var validCellCount = 0;

            try
            {
                for (var i = 0; i < safeRowCount; i++)
                {
                    var entryDelta = (uint)i * 4u;
                    if (rowOffsetsStart > effectiveRowOffsetsEnd || entryDelta > effectiveRowOffsetsEnd - rowOffsetsStart || 4u > effectiveRowOffsetsEnd - rowOffsetsStart - entryDelta)
                    {
                        auditErrors.Add($"{chkpLabel} Object Table sub-tree page 0x{pr.Lcn0:X}: RowOffset entry {i} exceeds RowOffsetsEnd=0x{rowOffsetsEnd:X} (SR-04/SR-07).");
                        break;
                    }
                    var rawEntry = BinaryPrimitives.ReadUInt32LittleEndian(rawBuf.AsSpan(nodeBase + (int)(rowOffsetsStart + entryDelta), 4));
                    var rowRelOffset = (int)(rawEntry & 0xFFFFu);
                    var rowAbs = nodeBase + rowRelOffset;
                    if (rowRelOffset < (int)dataAreaStart || (uint)rowRelOffset > effectiveDataEnd || 0x10u > effectiveDataEnd - (uint)rowRelOffset || rowAbs > rawBuf.Length - 0x10)
                    {
                        auditErrors.Add($"{chkpLabel} Object Table sub-tree page 0x{pr.Lcn0:X}: Row {i} offset 0x{rowRelOffset:X} lies outside DataArea [0x{dataAreaStart:X}..0x{dataAreaEnd:X}) (SR-04/SR-07).");
                        continue;
                    }
                    var rowLen = BinaryPrimitives.ReadUInt32LittleEndian(rawBuf.AsSpan(rowAbs, 4));
                    var keyOff = BinaryPrimitives.ReadUInt16LittleEndian(rawBuf.AsSpan(rowAbs + 4, 2));
                    var keyLen = BinaryPrimitives.ReadUInt16LittleEndian(rawBuf.AsSpan(rowAbs + 6, 2));
                    var rowFlags = BinaryPrimitives.ReadUInt16LittleEndian(rawBuf.AsSpan(rowAbs + 8, 2));
                    var valOff = BinaryPrimitives.ReadUInt16LittleEndian(rawBuf.AsSpan(rowAbs + 10, 2));
                    var valLen = BinaryPrimitives.ReadUInt16LittleEndian(rawBuf.AsSpan(rowAbs + 12, 2));

                    List<string>? rowErrs = null;
                    if (!ValidateRowCellAndKeyValueBounds(-1, pr.Lcn0, i, rowRelOffset, rowAbs, dataAreaStart, effectiveDataEnd, rawBuf.Length, rowLen, keyOff, keyLen, valOff, valLen, ref rowErrs))
                    {
                        if (rowErrs is not null) auditErrors.AddRange(rowErrs);
                        continue;
                    }
                    cellRanges[validCellCount++] = ((ulong)(uint)rowRelOffset << 32) | rowLen;

                    if ((rowFlags & 0x0004u) != 0) continue;

                    if (treeLevel > 0)
                    {
                        if (valLen < 0x28)
                        {
                            auditErrors.Add($"{chkpLabel} Object Table sub-tree internal page 0x{pr.Lcn0:X} row {i} has short child value length ({valLen} < 40) (SR-04/SR-07).");
                            continue;
                        }
                        var childRef = ParsePageReference(rawBuf, rowAbs + valOff, valLen);
                        if (childRef.IsEmpty)
                        {
                            auditErrors.Add($"{chkpLabel} Object Table sub-tree internal page 0x{pr.Lcn0:X} row {i} has empty child page reference (SR-04/SR-07).");
                            continue;
                        }
                        pageChildren!.Add(childRef);
                        queue.Enqueue((childRef, treeLevel));
                    }
                    else if (keyLen >= 1 && rawBuf[rowAbs + keyOff] == 0x40)
                    {
                        if (valLen < 24)
                        {
                            auditErrors.Add($"{chkpLabel} Object Table sub-tree leaf page 0x{pr.Lcn0:X} row {i} has truncated 0x40 extent value length ({valLen} < 24) (SR-07).");
                            continue;
                        }
                        TryRecordDecodedExtent24(
                            rawBuf.AsSpan(rowAbs + valOff, 24),
                            vbr,
                            in containerLookup,
                            ownerMap,
                            auditErrors,
                            isStandby,
                            pageExtents);
                    }
                }

                if (treeLevel > 0 && pageChildren!.Count == 0)
                {
                    auditErrors.Add($"{chkpLabel} Object Table sub-tree internal page 0x{pr.Lcn0:X} (TreeLevel={treeLevel}) contains zero live child references (SR-04/SR-07).");
                }

                List<string>? disjointErrs = null;
                ValidateRowCellsDisjoint(cellRanges, validCellCount, -1, pr.Lcn0, ref disjointErrs);
                if (disjointErrs is { Count: > 0 })
                {
                    auditErrors.AddRange(disjointErrs);
                }
            }
            finally
            {
                if (rentedRanges is not null)
                {
                    ArrayPool<ulong>.Shared.Return(rentedRanges);
                }
            }

            if (recordVerifiedSubtrees is not null && auditErrors.Count == pageErrorsBefore)
            {
                recordVerifiedSubtrees[leafKey] = new VerifiedObjectSubtreePageInfo(
                    plcns.ToArray(),
                    treeLevel,
                    pageChildren is { Count: > 0 } ? pageChildren : null,
                    pageExtents is { Count: > 0 } ? pageExtents : null);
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
            if (entryPos < nodeBase || raw.Length - entryPos < 4) break;
            var rowRel = (int)(BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(entryPos, 4)) & 0xFFFFu);
            var rowAbs = nodeBase + rowRel;
            if (rowRel < 0x20 || rowAbs > raw.Length || raw.Length - rowAbs < 0x10) continue;
            var rowLen = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(rowAbs + 0x00, 4));
            var keyOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x04, 2));
            var keyLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x06, 2));
            var rowFlags = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x08, 2));
            var valOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x0A, 2));
            var valLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x0C, 2));
            if ((rowFlags & 0x0004u) != 0 || rowLen < 0x10u || rowLen > (uint)(raw.Length - rowAbs)) continue;
            if (keyLen < 8 || valLen < 16 || keyOff < 0x0E || valOff < 0x0E
                || (uint)keyOff > rowLen || (uint)keyLen > rowLen - (uint)keyOff
                || (uint)valOff > rowLen || (uint)valLen > rowLen - (uint)valOff) continue;
            if (!(keyOff == valOff && keyLen <= valLen)
                && (uint)keyOff < (uint)valOff + valLen && (uint)valOff < (uint)keyOff + keyLen) continue;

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
            if (entryPos < nodeBase || raw.Length - entryPos < 4) break;
            var rowRel = (int)(BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(entryPos, 4)) & 0xFFFFu);
            var rowAbs = nodeBase + rowRel;
            if (rowRel < 0x20 || rowAbs > raw.Length || raw.Length - rowAbs < 0x10) continue;
            var rowLen = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(rowAbs + 0x00, 4));
            var keyOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x04, 2));
            var keyLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x06, 2));
            var rowFlags = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x08, 2));
            var valOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x0A, 2));
            var valLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x0C, 2));
            if ((rowFlags & 0x0004u) != 0 || rowLen < 0x10u || rowLen > (uint)(raw.Length - rowAbs)) continue;
            if (keyLen < 8 || valLen < 16 || keyOff < 0x0E || valOff < 0x0E
                || (uint)keyOff > rowLen || (uint)keyLen > rowLen - (uint)keyOff
                || (uint)valOff > rowLen || (uint)valLen > rowLen - (uint)valOff) continue;
            if (!(keyOff == valOff && keyLen <= valLen)
                && (uint)keyOff < (uint)valOff + valLen && (uint)valOff < (uint)keyOff + keyLen) continue;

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
