using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.InteropServices;
using ShrinkDevDrive.Core.InPlace.Gpt;
using ShrinkDevDrive.Core.InPlace.Vhdx;
using ShrinkDevDrive.Core.Ipc;
using ShrinkDevDrive.Core.Native;

namespace ShrinkDevDrive.Core.InPlace.ReFs;

public sealed partial class ReFsInPlaceShrinker
{
    /// <summary>
    /// Strictly read-only, non-elevated probe of a VHDX file (whether detached or mounted) to detect
    /// ReFS 3.14 geometry, in-place shrink eligibility, active data containers, and reclaimable empty metadata pools.
    /// Returns null if the file is not a valid [MS-VHDX] file or cannot be opened as GPT.
    /// </summary>
    public ReFsOfflineProbeSummary? TryProbeReadOnly(string vhdxPath)
    {
        var (probe, _) = TryProbeAndPlanReadOnly(
            vhdxPath,
            targetVirtualDiskSizeBytes: null,
            reclaimExcessMetadataPools: true,
            allowLiveMountedSampling: true,
            reclaimFreeLowRegionVhdxBlocks: true);
        return probe;
    }

    /// <summary>
    /// Opens a VHDX strictly read-only ONCE, scans the required ReFS B+ trees ONCE, and produces both
    /// the ReFS offline probe summary and (when <paramref name="targetVirtualDiskSizeBytes"/> is specified)
    /// the complete in-place shrink plan from that single snapshot.
    /// </summary>
    public (ReFsOfflineProbeSummary? Probe, ReFsInPlaceShrinkPlan? Plan) TryProbeAndPlanReadOnly(
        string vhdxPath,
        ulong? targetVirtualDiskSizeBytes,
        bool reclaimExcessMetadataPools = true,
        bool allowLiveMountedSampling = false,
        bool reclaimFreeLowRegionVhdxBlocks = true)
    {
        var (probe, plan) = TryProbeAndPlanReadOnlyInternal(
            vhdxPath,
            targetVirtualDiskSizeBytes,
            reclaimExcessMetadataPools,
            allowLiveMountedSampling,
            reclaimFreeLowRegionVhdxBlocks,
            prepareOfflineWriteAudit: false,
            out _,
            out _,
            out var planEx);
        if (planEx is not null)
        {
            throw planEx;
        }
        return (probe, plan);
    }

    internal (ReFsOfflineProbeSummary? Probe, ReFsInPlaceShrinkPlan? Plan) TryProbeAndPlanReadOnlyInternal(
        string vhdxPath,
        ulong? targetVirtualDiskSizeBytes,
        bool reclaimExcessMetadataPools,
        bool allowLiveMountedSampling,
        bool reclaimFreeLowRegionVhdxBlocks,
        bool prepareOfflineWriteAudit,
        out GptDiskLayout? parsedGpt,
        out PreparedOfflineShrinkAudit? preparedAudit,
        out Exception? planException)
    {
        parsedGpt = null;
        preparedAudit = null;
        planException = null;

        if (string.IsNullOrWhiteSpace(vhdxPath) || !File.Exists(vhdxPath))
        {
            return (null, null);
        }

        try
        {
            using var vhdx = VhdxRawDisk.OpenReadOnly(vhdxPath);
            Interlocked.Increment(ref _vhdxOpenCount);
            if (vhdx.HasParent)
            {
                return (new ReFsOfflineProbeSummary(
                    IsReFs: false,
                    Version: null,
                    ClusterSizeBytes: 0,
                    TotalContainers: 0,
                    TotalClusters: 0,
                    PartitionOffsetBytes: 0,
                    PartitionLengthBytes: 0,
                    SupportsInPlaceShrink: false,
                    UnsupportedReason: "Differencing VHDX (HasParent=true) is not supported for in-place shrink.",
                    IsCleanlyDismounted: false,
                    HasPendingVhdxLog: vhdx.HasPendingLog,
                    ChecksumsVerified: 0,
                    ChecksumsFailed: 0,
                    ActiveDataContainers: 0,
                    AllocatedDataBytes: 0,
                    EmptyContainerAllocPoolBands: 0,
                    EmptySmallAllocPoolBands: 0,
                    ReclaimableMetadataPoolBytes: 0,
                    RedoLogBands: 0), null);
            }

            var gpt = GptDiskParser.Parse(vhdx);
            parsedGpt = gpt;
            if (!gpt.PrimaryHeader.IsValid)
            {
                return (vhdx.HasPendingLog ? MakeLivePendingLogProbe() : null, null);
            }

            var dataParts = gpt.Partitions
                .Where(p => p.PartitionTypeGuid == GptDiskLayout.BasicDataPartitionTypeGuid)
                .ToList();
            if (dataParts.Count == 0)
            {
                return (vhdx.HasPendingLog ? MakeLivePendingLogProbe() : null, null);
            }

            var dataPart = dataParts[0];
            var sectorSize = gpt.LogicalSectorSizeBytes;
            var partOff = dataPart.StartingOffsetBytes(sectorSize);
            var partLen = dataPart.LengthBytes(sectorSize);
            var reader = new ReFsVolumeReader(vhdx, partOff, partLen);

            var vbr = reader.ReadPrimaryVbr();
            if (!vbr.IsValidSignature)
            {
                if (vhdx.HasPendingLog)
                {
                    return (MakeLivePendingLogProbe(), null);
                }
                return (new ReFsOfflineProbeSummary(
                    IsReFs: false,
                    Version: null,
                    ClusterSizeBytes: 0,
                    TotalContainers: 0,
                    TotalClusters: 0,
                    PartitionOffsetBytes: partOff,
                    PartitionLengthBytes: partLen,
                    SupportsInPlaceShrink: false,
                    UnsupportedReason: "Partition is not formatted with ReFS.",
                    IsCleanlyDismounted: !vhdx.HasPendingLog,
                    HasPendingVhdxLog: vhdx.HasPendingLog,
                    ChecksumsVerified: 0,
                    ChecksumsFailed: 0,
                    ActiveDataContainers: 0,
                    AllocatedDataBytes: 0,
                    EmptyContainerAllocPoolBands: 0,
                    EmptySmallAllocPoolBands: 0,
                    ReclaimableMetadataPoolBytes: 0,
                    RedoLogBands: 0), null);
            }

            var versionStr = $"{vbr.MajorVersion}.{vbr.MinorVersion}";
            if (dataParts.Count > 1)
            {
                return (MakeUnsupportedProbe(vbr, partOff, partLen, vhdx.HasPendingLog,
                    $"Multiple GPT Basic Data Partitions ({dataParts.Count}) found; in-place ReFS shrink supports single-volume VHDX layouts."), null);
            }
            if (vbr.MajorVersion != 3 || vbr.MinorVersion != 14)
            {
                return (MakeUnsupportedProbe(vbr, partOff, partLen, vhdx.HasPendingLog,
                    $"ReFS version {versionStr} is outside the verified ReFS 3.14 in-place shrink engine scope."), null);
            }
            if (vbr.BytesPerCluster != ClusterSize4K)
            {
                return (MakeUnsupportedProbe(vbr, partOff, partLen, vhdx.HasPendingLog,
                    $"ReFS cluster size {vbr.BytesPerCluster} B is unsupported by in-place shrink (currently verified for 4 KiB clusters only)."), null);
            }
            if (vbr.BytesPerContainer != 64UL * OneMiB)
            {
                return (MakeUnsupportedProbe(vbr, partOff, partLen, vhdx.HasPendingLog,
                    $"ReFS container size {vbr.BytesPerContainer:N0} B is unsupported (expected 64 MiB)."), null);
            }

            var shouldPlan = targetVirtualDiskSizeBytes.HasValue
                && targetVirtualDiskSizeBytes.Value < vhdx.VirtualDiskSizeBytes;
            var fullStrictAudit = shouldPlan && !allowLiveMountedSampling;

            ulong? retainRawTargetContainers = null;
            if (prepareOfflineWriteAudit && fullStrictAudit)
            {
                retainRawTargetContainers = ComputeTargetTotalContainersEstimate(gpt, dataPart, vbr, targetVirtualDiskSizeBytes!.Value);
            }

            ReFsVolumeSnapshot? snap = null;
            try
            {
                Interlocked.Increment(ref _readSnapshotInvocations);
                snap = reader.ReadSnapshotInternal(
                    traverseAllTrees: true,
                    onlyRootIndices: fullStrictAudit ? null : PlanningRootIndices,
                    strictChecksumMode: fullStrictAudit,
                    compactContainerTables: true,
                    retainRawForTargetContainers: retainRawTargetContainers,
                    collectPagesForRoots: shouldPlan ? PlanCollectedPageRoots : ProbeCollectedPageRoots,
                    collectVisitedPhysicalLcnsForRoots: shouldPlan ? RebuiltPhysicalLcnRoots : null,
                    preReadPrimaryVbr: vbr);
            }
            catch when (vhdx.HasPendingLog)
            {
                return (new ReFsOfflineProbeSummary(
                    IsReFs: true,
                    Version: versionStr,
                    ClusterSizeBytes: vbr.BytesPerCluster,
                    TotalContainers: vbr.TotalContainers,
                    TotalClusters: vbr.TotalClusters,
                    PartitionOffsetBytes: partOff,
                    PartitionLengthBytes: partLen,
                    SupportsInPlaceShrink: true,
                    UnsupportedReason: null,
                    IsCleanlyDismounted: false,
                    HasPendingVhdxLog: true,
                    ChecksumsVerified: 0,
                    ChecksumsFailed: 0,
                    ActiveDataContainers: 0,
                    AllocatedDataBytes: 0,
                    EmptyContainerAllocPoolBands: 0,
                    EmptySmallAllocPoolBands: 0,
                    ReclaimableMetadataPoolBytes: 0,
                    RedoLogBands: 0), null);
            }

            var probe = BuildProbeSummaryFromSnapshot(reader, vbr, partOff, partLen, vhdx.HasPendingLog, snap);
            if (!shouldPlan || !probe.SupportsInPlaceShrink)
            {
                return (probe, null);
            }

            try
            {
                var plan = PlanOnDeviceCore(
                    vhdx,
                    gpt,
                    reader,
                    snap,
                    targetVirtualDiskSizeBytes!.Value,
                    reclaimExcessMetadataPools,
                    allowLiveMountedSampling,
                    reclaimFreeLowRegionVhdxBlocks,
                    needRawContainerRows: retainRawTargetContainers.HasValue,
                    out var computed);

                if (retainRawTargetContainers.HasValue && plan.CanProceed && snap.IsValidAndComplete && computed is not null)
                {
                    preparedAudit = new PreparedOfflineShrinkAudit
                    {
                        Plan = plan,
                        Gpt = gpt,
                        Snapshot = snap,
                        Computed = computed,
                        TargetVirtualDiskSizeBytes = targetVirtualDiskSizeBytes.Value,
                        ReclaimExcessMetadataPools = reclaimExcessMetadataPools,
                        CapturedFileIdentity = vhdx.FileIdentity,
                        CapturedHeader = vhdx.ActiveHeader,
                        CapturedHostFileSizeBytes = vhdx.HostFileSizeBytes,
                        CapturedExclusiveDisk = null // R3-03: shared read-only handle MUST NOT bypass exclusive write re-audit
                    };
                }

                return (probe, plan);
            }
            catch (Exception ex)
            {
                planException = ex;
                return (probe, null);
            }
        }
        catch
        {
            return (null, null);
        }
    }

    private static ReFsOfflineProbeSummary BuildProbeSummaryFromSnapshot(
        ReFsVolumeReader reader,
        ReFsVbr vbr,
        ulong partOff,
        ulong partLen,
        bool hasPendingVhdxLog,
        ReFsVolumeSnapshot snap)
    {
        var versionStr = $"{vbr.MajorVersion}.{vbr.MinorVersion}";
        if (snap.TotalChecksumsFailed > 0 || !snap.ContainerTablesMatch)
        {
            if (hasPendingVhdxLog)
            {
                return new ReFsOfflineProbeSummary(
                    IsReFs: true,
                    Version: versionStr,
                    ClusterSizeBytes: vbr.BytesPerCluster,
                    TotalContainers: vbr.TotalContainers,
                    TotalClusters: vbr.TotalClusters,
                    PartitionOffsetBytes: partOff,
                    PartitionLengthBytes: partLen,
                    SupportsInPlaceShrink: true,
                    UnsupportedReason: null,
                    IsCleanlyDismounted: false,
                    HasPendingVhdxLog: true,
                    ChecksumsVerified: snap.TotalChecksumsVerified,
                    ChecksumsFailed: snap.TotalChecksumsFailed,
                    ActiveDataContainers: 0,
                    AllocatedDataBytes: 0,
                    EmptyContainerAllocPoolBands: 0,
                    EmptySmallAllocPoolBands: 0,
                    ReclaimableMetadataPoolBytes: 0,
                    RedoLogBands: 0);
            }

            return new ReFsOfflineProbeSummary(
                IsReFs: true,
                Version: versionStr,
                ClusterSizeBytes: vbr.BytesPerCluster,
                TotalContainers: vbr.TotalContainers,
                TotalClusters: vbr.TotalClusters,
                PartitionOffsetBytes: partOff,
                PartitionLengthBytes: partLen,
                SupportsInPlaceShrink: false,
                UnsupportedReason: snap.TotalChecksumsFailed > 0
                    ? $"ReFS metadata checksum audit failed ({snap.TotalChecksumsFailed} mismatch(es))."
                    : "Container Table #7 and #8 do not match.",
                IsCleanlyDismounted: false,
                HasPendingVhdxLog: hasPendingVhdxLog,
                ChecksumsVerified: snap.TotalChecksumsVerified,
                ChecksumsFailed: snap.TotalChecksumsFailed,
                ActiveDataContainers: 0,
                AllocatedDataBytes: 0,
                EmptyContainerAllocPoolBands: 0,
                EmptySmallAllocPoolBands: 0,
                ReclaimableMetadataPoolBytes: 0,
                RedoLogBands: 0);
        }

        var ciTree = snap.Trees.FirstOrDefault(t => t.RootIndex == 10);
        var isCleanDismount = !hasPendingVhdxLog && (ciTree is null || ciTree.LiveRows == 0);

        var cpc = vbr.ClustersPerContainer;
        var medPages = GetOrCollectTreePages(reader, snap, 1, isPhysical: false, vbr);
        var caPages = GetOrCollectTreePages(reader, snap, 2, isPhysical: false, vbr);
        var saPages = GetOrCollectTreePages(reader, snap, 12, isPhysical: true, vbr);

        var totalContainers = vbr.TotalContainers;
        var bandFlags = new uint[totalContainers];
        var bandPresent = new bool[totalContainers];
        var activeDataContainers = 0;

        if (snap.CompactContainerTable7 is { } compactCt7List)
        {
            var compactCt7 = CollectionsMarshal.AsSpan(compactCt7List);
            for (var i = 0; i < compactCt7.Length; i++)
            {
                ref readonly var c = ref compactCt7[i];
                var band = c.PhysicalStartCluster / cpc;
                if (band < totalContainers)
                {
                    bandFlags[band] = c.Flags14;
                    bandPresent[band] = true;
                }
                if (c.Flags14 is FlagPartialData or FlagFullData)
                {
                    activeDataContainers++;
                }
            }
        }
        else
        {
            foreach (var c in snap.ContainerTable7)
            {
                var band = c.PhysicalStartCluster / cpc;
                var f14 = BinaryPrimitives.ReadUInt32LittleEndian(c.RawValue.AsSpan(0x14, 4));
                if (band < totalContainers)
                {
                    bandFlags[band] = f14;
                    bandPresent[band] = true;
                }
                if (f14 is FlagPartialData or FlagFullData)
                {
                    activeDataContainers++;
                }
            }
        }

        ulong allocatedDataClusters = 0;
        foreach (var page in medPages)
        {
            if (page.TreeLevel != 0) continue;
            foreach (var row in page.Rows)
            {
                if (row.IsDeleted || row.Key.Length < 16 || row.Value.Length < 24) continue;
                var startCl = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(0, 8));
                var lenCl = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(8, 8));
                if (row.Value.Length >= 24 + 2048 && lenCl == cpc)
                {
                    var band = startCl / cpc;
                    if (band < totalContainers && bandPresent[band] && bandFlags[band] == FlagPartialData)
                    {
                        allocatedDataClusters += CountSetBits(row.Value.AsSpan(24, 2048));
                    }
                }
                else
                {
                    var m10 = BinaryPrimitives.ReadUInt16LittleEndian(row.Value.AsSpan(0x10, 2));
                    var m12 = BinaryPrimitives.ReadUInt16LittleEndian(row.Value.AsSpan(0x12, 2));
                    var m14 = BinaryPrimitives.ReadUInt16LittleEndian(row.Value.AsSpan(0x14, 2));
                    var m16 = BinaryPrimitives.ReadUInt16LittleEndian(row.Value.AsSpan(0x16, 2));
                    var shortKind = ClassifyMediumShortRun(m10, m12, m14, m16, lenCl / cpc);
                    if (shortKind == MediumShortRunKind.FullData || (shortKind == MediumShortRunKind.FlaggedFull && m16 == 0))
                    {
                        allocatedDataClusters += lenCl;
                    }
                }
            }
        }

        var emptyCa = 0;
        foreach (var page in caPages)
        {
            if (page.TreeLevel != 0) continue;
            foreach (var row in page.Rows)
            {
                if (!row.IsDeleted && row.Value.Length >= 24 + 2048 && CountSetBits(row.Value.AsSpan(24, 2048)) == 0)
                {
                    emptyCa++;
                }
            }
        }

        var saTrackedBands = new HashSet<ulong>();
        var emptySa = 0;
        foreach (var page in saPages)
        {
            if (page.TreeLevel != 0) continue;
            foreach (var row in page.Rows)
            {
                if (!row.IsDeleted && row.Key.Length == 16 && row.Value.Length >= 24 + 2048)
                {
                    var st = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(0, 8));
                    saTrackedBands.Add(st / cpc);
                    if (CountSetBits(row.Value.AsSpan(24, 2048)) == 0)
                    {
                        emptySa++;
                    }
                }
            }
        }

        var redoLogBands = 0;
        for (ulong b = 0; b < totalContainers; b++)
        {
            if (bandPresent[b] && bandFlags[b] == FlagSmallAllocPool && !saTrackedBands.Contains(b))
            {
                redoLogBands++;
            }
        }
        var reclaimablePoolBytes = (ulong)(emptyCa + emptySa) * cpc * ClusterSize4K;

        return new ReFsOfflineProbeSummary(
            IsReFs: true,
            Version: versionStr,
            ClusterSizeBytes: vbr.BytesPerCluster,
            TotalContainers: vbr.TotalContainers,
            TotalClusters: vbr.TotalClusters,
            PartitionOffsetBytes: partOff,
            PartitionLengthBytes: partLen,
            SupportsInPlaceShrink: true,
            UnsupportedReason: null,
            IsCleanlyDismounted: isCleanDismount,
            HasPendingVhdxLog: hasPendingVhdxLog,
            ChecksumsVerified: snap.TotalChecksumsVerified,
            ChecksumsFailed: snap.TotalChecksumsFailed,
            ActiveDataContainers: activeDataContainers,
            AllocatedDataBytes: allocatedDataClusters * ClusterSize4K,
            EmptyContainerAllocPoolBands: emptyCa,
            EmptySmallAllocPoolBands: emptySa,
            ReclaimableMetadataPoolBytes: reclaimablePoolBytes,
            RedoLogBands: redoLogBands);
    }

    private static ulong ComputeTargetTotalContainersEstimate(
        GptDiskLayout gpt,
        GptPartitionEntry dataPart,
        ReFsVbr vbr,
        ulong targetVirtualDiskSizeBytes)
    {
        var sectorSize = gpt.LogicalSectorSizeBytes;
        var arrayBytes = checked((ulong)gpt.PrimaryHeader.NumberOfPartitionEntries * gpt.PrimaryHeader.SizeOfPartitionEntry);
        var arraySectors = checked((arrayBytes + sectorSize - 1) / sectorSize);
        var newTotalDiskSectors = targetVirtualDiskSizeBytes / sectorSize;
        var newLastUsableLba = newTotalDiskSectors > arraySectors + 2 ? newTotalDiskSectors - arraySectors - 2 : 0;
        var newPartSectors = newLastUsableLba >= dataPart.StartingLba ? newLastUsableLba - dataPart.StartingLba + 1 : 0;
        return vbr.SectorsPerCluster > 0 && vbr.ClustersPerContainer > 0
            ? (newPartSectors / vbr.SectorsPerCluster) / vbr.ClustersPerContainer
            : 0;
    }

    private static List<ReFsBPlusPage> GetOrCollectTreePages(
        ReFsVolumeReader reader,
        ReFsVolumeSnapshot snap,
        int rootIndex,
        bool isPhysical,
        ReFsVbr vbr,
        Dictionary<ulong, ReFsContainerMapping>? fallbackCtMap = null)
    {
        if (snap.CollectedTreePages is not null && snap.CollectedTreePages.TryGetValue(rootIndex, out var cached))
        {
            return cached;
        }
        var ctMap = fallbackCtMap ?? snap.ContainerTable7.ToDictionary(c => c.ContainerId);
        return CollectAllTreePages(reader, snap.ActiveCheckpoint.Roots[rootIndex].PageRef, isPhysical, vbr, ctMap);
    }

    private static ReFsOfflineProbeSummary MakeLivePendingLogProbe() =>
        new(
            IsReFs: false,
            Version: null,
            ClusterSizeBytes: 0,
            TotalContainers: 0,
            TotalClusters: 0,
            PartitionOffsetBytes: 0,
            PartitionLengthBytes: 0,
            SupportsInPlaceShrink: false,
            UnsupportedReason: "LIVE_VHDX_PENDING_LOG",
            IsCleanlyDismounted: false,
            HasPendingVhdxLog: true,
            ChecksumsVerified: 0,
            ChecksumsFailed: 0,
            ActiveDataContainers: 0,
            AllocatedDataBytes: 0,
            EmptyContainerAllocPoolBands: 0,
            EmptySmallAllocPoolBands: 0,
            ReclaimableMetadataPoolBytes: 0,
            RedoLogBands: 0);

    private static ReFsOfflineProbeSummary MakeUnsupportedProbe(
        ReFsVbr vbr,
        ulong partOff,
        ulong partLen,
        bool hasPendingLog,
        string reason) =>
        new(
            IsReFs: true,
            Version: $"{vbr.MajorVersion}.{vbr.MinorVersion}",
            ClusterSizeBytes: vbr.BytesPerCluster,
            TotalContainers: vbr.TotalContainers,
            TotalClusters: vbr.TotalClusters,
            PartitionOffsetBytes: partOff,
            PartitionLengthBytes: partLen,
            SupportsInPlaceShrink: false,
            UnsupportedReason: reason,
            IsCleanlyDismounted: !hasPendingLog,
            HasPendingVhdxLog: hasPendingLog,
            ChecksumsVerified: 0,
            ChecksumsFailed: 0,
            ActiveDataContainers: 0,
            AllocatedDataBytes: 0,
            EmptyContainerAllocPoolBands: 0,
            EmptySmallAllocPoolBands: 0,
            ReclaimableMetadataPoolBytes: 0,
            RedoLogBands: 0);

}
