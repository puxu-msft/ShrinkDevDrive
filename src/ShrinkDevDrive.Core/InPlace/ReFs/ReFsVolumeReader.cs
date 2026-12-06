using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text;

namespace ShrinkDevDrive.Core.InPlace.ReFs;

/// <summary>
/// Read-only ReFS 3.14 on-disk metadata parser and full Merkle checksum verifier.
/// </summary>
public sealed partial class ReFsVolumeReader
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
