using System.Buffers.Binary;
using System.Numerics;
using ShrinkDevDrive.Core.InPlace.Gpt;
using ShrinkDevDrive.Core.InPlace.Vhdx;

namespace ShrinkDevDrive.Core.InPlace.ReFs;

/// <summary>
/// Pure C# offline In-Place ReFS 3.14 + GPT + VHDX shrink engine.
/// Relocates high-band containers into low free physical slots via Container Table virtualization,
/// reclaims optional excess empty metadata pools, rebuilds affected B+ trees with full CRC-64/NVME
/// and CRC-32C checksums, rewrites tail Backup SUPB/VBR, shrinks GPT + Protective MBR, truncates
/// VHDX with host block compaction, and protects every write with a byte-exact Undo Journal.
/// </summary>
public sealed class ReFsInPlaceShrinker
{
    private const ulong OneMiB = 1024UL * 1024UL;
    private const ulong UndoJournalMetadataOverheadBytes = 512UL * OneMiB;
    private const int PageSize = 16384;
    private const int ClusterSize4K = 4096;

    // Roots required for strictly read-only planning & probing (skips large ObjectTable/ParentChild trees for speed)
    private static readonly IReadOnlySet<int> PlanningRootIndices = new HashSet<int> { 1, 2, 7, 8, 10, 11, 12 };

    // Container Table f14 flag classification (empirically verified on Windows 11 Build 26300 ReFS 3.14)
    private const uint FlagSystemFixed = 0x0001;
    private const uint FlagFreeContainer = 0x2000;
    private const uint FlagPartialData = 0x0000;
    private const uint FlagFullData = 0x4000;
    private const uint FlagSmallAllocPool = 0x4001;
    private const uint FlagContainerAllocPool = 0x4200;
    private const uint FlagMlogPrimary = 0x2040;
    private const uint FlagMlogSecondary = 0x2440;

    private sealed class JournaledVhdxDevice : IVirtualBlockDevice
    {
        private readonly VhdxRawDisk _vhdx;
        private readonly UndoJournal _journal;
        private readonly HashSet<ulong> _backedUpHostRegions = new();

        public JournaledVhdxDevice(VhdxRawDisk vhdx, UndoJournal journal)
        {
            _vhdx = vhdx;
            _journal = journal;
        }

        public ulong VirtualDiskSizeBytes => _vhdx.VirtualDiskSizeBytes;
        public uint LogicalSectorSizeBytes => _vhdx.LogicalSectorSizeBytes;
        public uint PhysicalSectorSizeBytes => _vhdx.PhysicalSectorSizeBytes;
        public bool IsReadOnly => _vhdx.IsReadOnly;

        public void Read(ulong virtualOffset, Span<byte> destination) => _vhdx.Read(virtualOffset, destination);

        public void Write(ulong virtualOffset, ReadOnlySpan<byte> source)
        {
            if (source.IsEmpty) return;

            // Log pre-images of any existing host blocks before mutating them so rollback is byte-identical.
            var remaining = source.Length;
            var pos = 0;
            var cur = virtualOffset;
            var blkSize = _vhdx.BlockSizeBytes;

            while (remaining > 0)
            {
                var blockIdx = cur / blkSize;
                var inBlk = (int)(cur % blkSize);
                var chunk = Math.Min(remaining, (int)blkSize - inBlk);
                var mapping = _vhdx.GetPayloadBlockMapping(blockIdx);

                if (mapping.State == VhdxBatPayloadState.FullyPresent)
                {
                    var hostOff = mapping.HostFileOffsetBytes + (ulong)inBlk;
                    // Record exact pre-image for this write slice (dedup whole-chunk only if identical start/len isn't needed;
                    // reverse replay handles overlapping writes cleanly!)
                    var pre = new byte[chunk];
                    _vhdx.ReadRawHostFile(hostOff, pre);
                    _journal.RecordPreImage(hostOff, pre);
                }

                cur += (ulong)chunk;
                pos += chunk;
                remaining -= chunk;
            }

            _vhdx.Write(virtualOffset, source);
        }

        public void Flush() => _vhdx.FlushWithJournal((off, pre) => _journal.RecordPreImage(off, pre));

        public void Dispose() { }
    }

    private sealed class MutableBandState
    {
        public ulong Band;
        public ulong ContainerId;
        public uint Flags14;
        public byte[] RawContainerKey = [];
        public byte[] RawContainerValue = [];

        // MediumAlloc state for this physical band
        public bool HasBitmap;
        public byte[]? BitmapBytes; // 2048 bytes when HasBitmap == true
        public ushort MedRowType12; // 1 = normal bitmap, 5/9 = MLog bitmap, 2 = short run
        public ushort MedField14;   // 0x0218 for bitmap, 0x0200 for short run
        public ushort MedPinned16;  // m16 (pinned clusters for bitmap, 0xFFFF for delegated short run, 0 for free/full data)
        public bool IsFullDataShortRun;
        public bool IsDelegatedShortRun;
        public bool IsAllFreeShortRun;

        public ulong AllocatedClusters => HasBitmap && BitmapBytes is not null
            ? CountSetBits(BitmapBytes)
            : (IsFullDataShortRun || IsDelegatedShortRun ? 16384UL : 0UL);
    }

    /// <summary>
    /// Strictly read-only, non-elevated probe of a VHDX file (whether detached or mounted) to detect
    /// ReFS 3.14 geometry, in-place shrink eligibility, active data containers, and reclaimable empty metadata pools.
    /// Returns null if the file is not a valid [MS-VHDX] file or cannot be opened as GPT.
    /// </summary>
    public ReFsOfflineProbeSummary? TryProbeReadOnly(string vhdxPath)
    {
        if (string.IsNullOrWhiteSpace(vhdxPath) || !File.Exists(vhdxPath))
        {
            return null;
        }

        try
        {
            using var vhdx = VhdxRawDisk.OpenReadOnly(vhdxPath);
            if (vhdx.HasParent)
            {
                return new ReFsOfflineProbeSummary(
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
                    RedoLogBands: 0);
            }

            var gpt = GptDiskParser.Parse(vhdx);
            if (!gpt.PrimaryHeader.IsValid)
            {
                if (vhdx.HasPendingLog)
                {
                    return MakeLivePendingLogProbe();
                }
                return null;
            }

            var dataParts = gpt.Partitions
                .Where(p => p.PartitionTypeGuid == GptDiskLayout.BasicDataPartitionTypeGuid)
                .ToList();
            if (dataParts.Count == 0)
            {
                if (vhdx.HasPendingLog)
                {
                    return MakeLivePendingLogProbe();
                }
                return null;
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
                    return MakeLivePendingLogProbe();
                }
                return new ReFsOfflineProbeSummary(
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
                    RedoLogBands: 0);
            }

            var versionStr = $"{vbr.MajorVersion}.{vbr.MinorVersion}";
            if (dataParts.Count > 1)
            {
                return MakeUnsupportedProbe(vbr, partOff, partLen, vhdx.HasPendingLog,
                    $"Multiple GPT Basic Data Partitions ({dataParts.Count}) found; in-place ReFS shrink supports single-volume VHDX layouts.");
            }
            if (vbr.MajorVersion != 3 || vbr.MinorVersion != 14)
            {
                return MakeUnsupportedProbe(vbr, partOff, partLen, vhdx.HasPendingLog,
                    $"ReFS version {versionStr} is outside the verified ReFS 3.14 in-place shrink engine scope.");
            }
            if (vbr.BytesPerCluster != ClusterSize4K)
            {
                return MakeUnsupportedProbe(vbr, partOff, partLen, vhdx.HasPendingLog,
                    $"ReFS cluster size {vbr.BytesPerCluster} B is unsupported by in-place shrink (currently verified for 4 KiB clusters only).");
            }
            if (vbr.BytesPerContainer != 64UL * OneMiB)
            {
                return MakeUnsupportedProbe(vbr, partOff, partLen, vhdx.HasPendingLog,
                    $"ReFS container size {vbr.BytesPerContainer:N0} B is unsupported (expected 64 MiB).");
            }

            ReFsVolumeSnapshot? snap = null;
            try
            {
                snap = reader.ReadSnapshot(traverseAllTrees: true, onlyRootIndices: PlanningRootIndices);
            }
            catch when (vhdx.HasPendingLog)
            {
                // Live mounted VHDX has unflushed writes in vhdmp.sys log; VBR/GPT already verified ReFS 3.14 + 4 KiB cluster.
                // Full strict 0-mismatch audit will execute immediately after clean FlushAndDismount + Detach.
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
                    ChecksumsVerified: 0,
                    ChecksumsFailed: 0,
                    ActiveDataContainers: 0,
                    AllocatedDataBytes: 0,
                    EmptyContainerAllocPoolBands: 0,
                    EmptySmallAllocPoolBands: 0,
                    ReclaimableMetadataPoolBytes: 0,
                    RedoLogBands: 0);
            }

            if (snap.TotalChecksumsFailed > 0 || !snap.ContainerTablesMatch)
            {
                if (vhdx.HasPendingLog)
                {
                    // Transient torn read from a live mounted VHDX with active vhdmp log; still eligible once dismounted.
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
                    HasPendingVhdxLog: vhdx.HasPendingLog,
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
            var isCleanDismount = !vhdx.HasPendingLog && (ciTree is null || ciTree.LiveRows == 0);

            // Gather lightweight active data & metadata pool stats
            var cpc = vbr.ClustersPerContainer;
            var ctMap = snap.ContainerTable7.ToDictionary(c => c.ContainerId);
            var medPages = CollectAllTreePages(reader, snap.ActiveCheckpoint.Roots[1].PageRef, false, vbr, ctMap);
            var caPages = CollectAllTreePages(reader, snap.ActiveCheckpoint.Roots[2].PageRef, false, vbr, ctMap);
            var saPages = CollectAllTreePages(reader, snap.ActiveCheckpoint.Roots[12].PageRef, true, vbr, ctMap);

            var activeDataContainers = 0;
            ulong allocatedDataClusters = 0;
            var bandFlags = new Dictionary<ulong, uint>(snap.ContainerTable7.Count);
            foreach (var c in snap.ContainerTable7)
            {
                var band = c.PhysicalStartCluster / cpc;
                var f14 = BinaryPrimitives.ReadUInt32LittleEndian(c.RawValue.AsSpan(0x14, 4));
                bandFlags[band] = f14;
                if (f14 is FlagPartialData or FlagFullData)
                {
                    activeDataContainers++;
                }
            }

            foreach (var row in medPages.Where(p => p.TreeLevel == 0).SelectMany(p => p.Rows).Where(r => !r.IsDeleted))
            {
                if (row.Key.Length < 16 || row.Value.Length < 24) continue;
                var startCl = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(0, 8));
                var lenCl = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(8, 8));
                if (row.Value.Length >= 24 + 2048 && lenCl == cpc)
                {
                    var band = startCl / cpc;
                    if (bandFlags.TryGetValue(band, out var f14) && f14 == FlagPartialData)
                    {
                        allocatedDataClusters += CountSetBits(row.Value.AsSpan(24, 2048));
                    }
                }
                else
                {
                    var m10 = BinaryPrimitives.ReadUInt16LittleEndian(row.Value.AsSpan(0x10, 2));
                    var m12 = BinaryPrimitives.ReadUInt16LittleEndian(row.Value.AsSpan(0x12, 2));
                    var m16 = BinaryPrimitives.ReadUInt16LittleEndian(row.Value.AsSpan(0x16, 2));
                    if (m12 == 2 && m16 == 0 && m10 == 0)
                    {
                        allocatedDataClusters += lenCl;
                    }
                }
            }

            var emptyCa = 0;
            foreach (var row in caPages.Where(p => p.TreeLevel == 0).SelectMany(p => p.Rows).Where(r => !r.IsDeleted))
            {
                if (row.Value.Length >= 24 + 2048 && CountSetBits(row.Value.AsSpan(24, 2048)) == 0)
                {
                    emptyCa++;
                }
            }

            var saTrackedBands = new HashSet<ulong>();
            var emptySa = 0;
            foreach (var row in saPages.Where(p => p.TreeLevel == 0).SelectMany(p => p.Rows).Where(r => !r.IsDeleted))
            {
                if (row.Key.Length == 16 && row.Value.Length >= 24 + 2048)
                {
                    var st = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(0, 8));
                    saTrackedBands.Add(st / cpc);
                    if (CountSetBits(row.Value.AsSpan(24, 2048)) == 0)
                    {
                        emptySa++;
                    }
                }
            }

            var redoLogBands = bandFlags.Count(kv => kv.Value == FlagSmallAllocPool && !saTrackedBands.Contains(kv.Key));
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
                HasPendingVhdxLog: vhdx.HasPendingLog,
                ChecksumsVerified: snap.TotalChecksumsVerified,
                ChecksumsFailed: snap.TotalChecksumsFailed,
                ActiveDataContainers: activeDataContainers,
                AllocatedDataBytes: allocatedDataClusters * ClusterSize4K,
                EmptyContainerAllocPoolBands: emptyCa,
                EmptySmallAllocPoolBands: emptySa,
                ReclaimableMetadataPoolBytes: reclaimablePoolBytes,
                RedoLogBands: redoLogBands);
        }
        catch
        {
            return null;
        }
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

    /// <summary>
    /// Plans an offline in-place ReFS 3.14 shrink on any IVirtualBlockDevice (VhdxRawDisk or MemoryBlockDevice).
    /// Set allowLiveMountedSampling=true for strictly read-only dry-run planning on a currently mounted VHDX.
    /// </summary>
    public ReFsInPlaceShrinkPlan PlanOnDevice(
        IVirtualBlockDevice device,
        ulong targetVirtualDiskSizeBytes,
        bool reclaimExcessMetadataPools = true,
        bool allowLiveMountedSampling = false)
    {
        ArgumentNullException.ThrowIfNull(device);
        var blockers = new List<string>();

        var gpt = GptDiskParser.Parse(device);
        if (!gpt.PrimaryHeader.IsValid)
        {
            blockers.Add("Primary GPT header or partition entry array CRC-32 is invalid.");
        }
        if (gpt.BackupHeader is null || !gpt.BackupHeader.IsValid)
        {
            blockers.Add("Backup GPT header or partition entry array CRC-32 is invalid.");
        }

        var dataPart = gpt.Partitions.FirstOrDefault(p => p.PartitionTypeGuid == GptDiskLayout.BasicDataPartitionTypeGuid);
        if (dataPart is null)
        {
            return EmptyBlockedPlan(device.VirtualDiskSizeBytes, targetVirtualDiskSizeBytes, ["No GPT Basic Data Partition found."]);
        }

        var sectorSize = gpt.LogicalSectorSizeBytes;
        if (targetVirtualDiskSizeBytes >= device.VirtualDiskSizeBytes)
        {
            blockers.Add($"Target virtual size ({targetVirtualDiskSizeBytes:N0}) must be smaller than current virtual size ({device.VirtualDiskSizeBytes:N0}).");
        }
        if (targetVirtualDiskSizeBytes % OneMiB != 0)
        {
            blockers.Add("Target virtual size must be 1 MiB aligned.");
        }

        var arrayBytes = (ulong)gpt.PrimaryHeader.NumberOfPartitionEntries * gpt.PrimaryHeader.SizeOfPartitionEntry;
        var arraySectors = (arrayBytes + sectorSize - 1) / sectorSize;
        var newTotalDiskSectors = targetVirtualDiskSizeBytes / sectorSize;
        var newLastUsableLba = newTotalDiskSectors > arraySectors + 2 ? newTotalDiskSectors - arraySectors - 2 : 0;

        if (newLastUsableLba <= dataPart.StartingLba + 16384)
        {
            blockers.Add("Target virtual disk size is too small to hold GPT and data partition.");
        }

        foreach (var other in gpt.Partitions)
        {
            if (other.UniquePartitionGuid != dataPart.UniquePartitionGuid && other.EndingLba > newLastUsableLba)
            {
                blockers.Add($"Other partition '{other.Name}' ends at LBA {other.EndingLba}, exceeding new LastUsableLba {newLastUsableLba}.");
            }
        }

        var partOffset = dataPart.StartingOffsetBytes(sectorSize);
        var partLen = dataPart.LengthBytes(sectorSize);
        var reader = new ReFsVolumeReader(device, partOffset, partLen);
        var snap = reader.ReadSnapshot(traverseAllTrees: true, onlyRootIndices: PlanningRootIndices);
        var vbr = snap.PrimaryVbr;

        if (vbr.MajorVersion != 3 || vbr.MinorVersion != 14)
        {
            blockers.Add($"Unsupported ReFS version {vbr.MajorVersion}.{vbr.MinorVersion}; this engine targets ReFS 3.14.");
        }
        if (vbr.BytesPerCluster != ClusterSize4K)
        {
            blockers.Add($"Unsupported ReFS cluster size {vbr.BytesPerCluster}; currently verified for 4 KiB clusters.");
        }
        if (snap.TotalChecksumsFailed > 0)
        {
            blockers.Add($"Baseline ReFS metadata checksum audit failed ({snap.TotalChecksumsFailed} mismatch(es)).");
        }
        if (!snap.ContainerTablesMatch)
        {
            blockers.Add("Container Table #7 and #8 do not match.");
        }

        var containerIndexTree = snap.Trees.FirstOrDefault(t => t.RootIndex == 10);
        var hasDirtyCi = containerIndexTree is not null && containerIndexTree.LiveRows > 0;
        var hasPendingVhdxLog = device is VhdxRawDisk rawVhdx && rawVhdx.HasPendingLog;
        var isLiveSample = allowLiveMountedSampling && (hasDirtyCi || hasPendingVhdxLog);

        if (!allowLiveMountedSampling && hasDirtyCi)
        {
            blockers.Add($"Container Index (Root #10) is non-empty ({containerIndexTree!.LiveRows} rows); volume was not cleanly dismounted.");
        }

        var newPartSectors = newLastUsableLba >= dataPart.StartingLba ? newLastUsableLba - dataPart.StartingLba + 1 : 0;
        var newPartBytes = newPartSectors * sectorSize;
        var targetTotalContainers = (newPartSectors / vbr.SectorsPerCluster) / vbr.ClustersPerContainer;
        var targetTotalClusters = targetTotalContainers * vbr.ClustersPerContainer;

        if (targetTotalContainers < 16)
        {
            blockers.Add($"Target volume would only have {targetTotalContainers} containers (< 16 minimum).");
        }
        if (targetTotalContainers >= vbr.TotalContainers)
        {
            blockers.Add($"Target container count ({targetTotalContainers}) is not smaller than current ({vbr.TotalContainers}).");
        }

        if (blockers.Count > 0)
        {
            return new ReFsInPlaceShrinkPlan(
                CanProceed: false,
                Blockers: blockers,
                OldVirtualDiskSizeBytes: device.VirtualDiskSizeBytes,
                TargetVirtualDiskSizeBytes: targetVirtualDiskSizeBytes,
                OldVolumeTotalContainers: vbr.TotalContainers,
                TargetVolumeTotalContainers: targetTotalContainers,
                OldVolumeTotalClusters: vbr.TotalClusters,
                TargetVolumeTotalClusters: targetTotalClusters,
                OldPartitionOffsetBytes: partOffset,
                OldPartitionLengthBytes: partLen,
                NewPartitionLengthBytes: newPartBytes,
                TargetPartitionGuid: dataPart.UniquePartitionGuid,
                ContainerRelocations: [],
                ReclaimedEmptyContainerAllocBands: 0,
                ReclaimedEmptySmallAllocBands: 0,
                Checkpoint0Relocated: false,
                Checkpoint1Relocated: false,
                TotalRelocationDataBytes: 0,
                IsLiveMountedSampling: isLiveSample);
        }

        var buildPlan = ComputeRelocationPlan(
            reader,
            snap,
            vbr,
            targetTotalContainers,
            reclaimExcessMetadataPools,
            out var planBlockers);

        if (planBlockers.Count > 0)
        {
            blockers.AddRange(planBlockers);
        }

        ulong totalAllocDataBytes = 0;
        foreach (var reloc in buildPlan.Relocations)
        {
            totalAllocDataBytes += reloc.AllocatedClusters * ClusterSize4K;
        }

        ulong highRegionVhdxHostBytes = 0;
        if (device is VhdxRawDisk vhdxDev)
        {
            var newPayloadBlocks = VhdxRawDisk.ComputePayloadBlockCount(targetVirtualDiskSizeBytes, vhdxDev.BlockSizeBytes);
            foreach (var blk in vhdxDev.EnumeratePresentBlocks())
            {
                if (blk.PayloadBlockIndex >= newPayloadBlocks)
                {
                    highRegionVhdxHostBytes += vhdxDev.BlockSizeBytes;
                }
            }
        }

        var reclaimedPoolBytes = (ulong)(buildPlan.ReclaimedContainerAllocBands.Count + buildPlan.ReclaimedSmallAllocBands.Count)
            * vbr.ClustersPerContainer * ClusterSize4K;
        var estimatedHostReclaim = highRegionVhdxHostBytes > buildPlan.TotalRelocationDataBytes
            ? highRegionVhdxHostBytes - buildPlan.TotalRelocationDataBytes
            : 0UL;
        var estimatedUndoBytes = buildPlan.TotalRelocationDataBytes + UndoJournalMetadataOverheadBytes;

        return new ReFsInPlaceShrinkPlan(
            CanProceed: blockers.Count == 0,
            Blockers: blockers,
            OldVirtualDiskSizeBytes: device.VirtualDiskSizeBytes,
            TargetVirtualDiskSizeBytes: targetVirtualDiskSizeBytes,
            OldVolumeTotalContainers: vbr.TotalContainers,
            TargetVolumeTotalContainers: targetTotalContainers,
            OldVolumeTotalClusters: vbr.TotalClusters,
            TargetVolumeTotalClusters: targetTotalClusters,
            OldPartitionOffsetBytes: partOffset,
            OldPartitionLengthBytes: partLen,
            NewPartitionLengthBytes: newPartBytes,
            TargetPartitionGuid: dataPart.UniquePartitionGuid,
            ContainerRelocations: buildPlan.Relocations,
            ReclaimedEmptyContainerAllocBands: buildPlan.ReclaimedContainerAllocBands.Count,
            ReclaimedEmptySmallAllocBands: buildPlan.ReclaimedSmallAllocBands.Count,
            Checkpoint0Relocated: buildPlan.Chkp0Relocated,
            Checkpoint1Relocated: buildPlan.Chkp1Relocated,
            TotalRelocationDataBytes: buildPlan.TotalRelocationDataBytes,
            TotalRelocationAllocatedDataBytes: totalAllocDataBytes,
            ReclaimedMetadataPoolBytes: reclaimedPoolBytes,
            HighRegionVhdxHostBytes: highRegionVhdxHostBytes,
            EstimatedHostBytesReclaimed: estimatedHostReclaim,
            EstimatedUndoJournalBytes: estimatedUndoBytes,
            IsLiveMountedSampling: isLiveSample);
    }

    /// <summary>
    /// Executes an offline in-place ReFS 3.14 + GPT + VHDX shrink on a detached .vhdx file,
    /// wrapped in a crash-safe Undo Journal (.shrink-undo) that automatically restores the exact original .vhdx
    /// (byte-for-byte identical SHA-256) if any error, cancellation, fault injection, or post-shrink mount validation failure occurs.
    /// </summary>
    public ReFsInPlaceShrinkResult ShrinkVhdx(ReFsInPlaceShrinkOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var fullVhdxPath = Path.GetFullPath(options.VhdxPath);
        if (!File.Exists(fullVhdxPath))
        {
            throw new FileNotFoundException($"VHDX not found: {fullVhdxPath}", fullVhdxPath);
        }

        var ct = options.CancellationToken;
        var progress = options.Progress;
        ct.ThrowIfCancellationRequested();

        var journalPath = string.IsNullOrWhiteSpace(options.UndoJournalPath)
            ? fullVhdxPath + UndoJournal.DefaultFileExtension
            : Path.GetFullPath(options.UndoJournalPath);

        var notes = new List<string>();
        var originalHostSize = (ulong)new FileInfo(fullVhdxPath).Length;
        var rollbackEntries = 0;

        progress?.Report(new ReFsInPlaceShrinkProgress(
            ReFsInPlaceShrinkPhase.PreCheck, 5, 0, 0, 0, 0, "Verifying VHDX, GPT, and ReFS 3.14 baseline checksums..."));

        UndoJournal? journal = null;
        try
        {
            progress?.Report(new ReFsInPlaceShrinkProgress(
                ReFsInPlaceShrinkPhase.CreatingUndoJournal, 10, 0, 0, 0, 0, $"Creating crash-safe Undo Journal '{Path.GetFileName(journalPath)}'..."));

            journal = UndoJournal.Create(journalPath, originalHostSize, targetVhdxPath: fullVhdxPath);
            ReFsInPlaceShrinkResult innerResult;

            using (var vhdx = VhdxRawDisk.OpenReadWrite(fullVhdxPath))
            {
                if (vhdx.HasPendingLog)
                {
                    throw new InvalidOperationException("VHDX has a pending internal log (LogGuid != 0); cleanly detach first.");
                }

                var journaled = new JournaledVhdxDevice(vhdx, journal);

                // 1. Shrink ReFS 3.14 volume metadata + relocate containers + self-audit 0-mismatch
                innerResult = ShrinkReFsAndGptOnDevice(
                    journaled,
                    options.TargetVirtualDiskSizeBytes,
                    options.ReclaimExcessMetadataPools,
                    options.FaultInjectionHook,
                    notes,
                    progress,
                    ct);

                ct.ThrowIfCancellationRequested();
                journaled.Flush();
                journal.Flush();

                options.FaultInjectionHook?.Invoke("BeforeVhdxTruncate");

                progress?.Report(new ReFsInPlaceShrinkProgress(
                    ReFsInPlaceShrinkPhase.ShrinkingGptAndVhdx,
                    85,
                    innerResult.ContainersRelocated,
                    innerResult.ContainersRelocated,
                    innerResult.DataBytesRelocated,
                    innerResult.DataBytesRelocated,
                    "Truncating VHDX virtual size, clearing high BAT entries, and compacting host blocks..."));

                // 2. Truncate VHDX virtual size, clear high BAT entries, and compact host file blocks
                var truncRes = vhdx.TruncateVirtualDisk(
                    options.TargetVirtualDiskSizeBytes,
                    compactHostFile: options.CompactHostVhdxFile,
                    onBeforeRawFileOverwrite: (off, pre) => journal.RecordPreImage(off, pre));

                journal.Flush();
                notes.Add(
                    $"VHDX truncated: virtual {truncRes.OldVirtualDiskSizeBytes:N0} -> {truncRes.NewVirtualDiskSizeBytes:N0}, " +
                    $"host {truncRes.OldHostFileSizeBytes:N0} -> {truncRes.NewHostFileSizeBytes:N0} " +
                    $"(freedHighBat={truncRes.FreedHighBatBlocks}, relocatedHostBlocks={truncRes.RelocatedHostBlocks}).");

                options.FaultInjectionHook?.Invoke("AfterVhdxTruncate");

                innerResult = innerResult with
                {
                    OldHostFileSizeBytes = originalHostSize,
                    NewHostFileSizeBytes = truncRes.NewHostFileSizeBytes,
                    Notes = notes
                };
            }

            ct.ThrowIfCancellationRequested();

            // 3. Final post-truncate read-only full 13-tree verification on reopened VHDX
            using (var verifyVhdx = VhdxRawDisk.OpenReadOnly(fullVhdxPath))
            {
                var verifyGpt = GptDiskParser.Parse(verifyVhdx);
                if (!verifyGpt.PrimaryHeader.IsValid || verifyGpt.BackupHeader is null || !verifyGpt.BackupHeader.IsValid || !verifyGpt.BackupPartitionArrayMatchesPrimary)
                {
                    throw new InvalidDataException("Post-truncate GPT verification failed.");
                }
                var verifyPart = verifyGpt.Partitions.First(p => p.PartitionTypeGuid == GptDiskLayout.BasicDataPartitionTypeGuid);
                var verifyReader = new ReFsVolumeReader(
                    verifyVhdx,
                    verifyPart.StartingOffsetBytes(verifyGpt.LogicalSectorSizeBytes),
                    verifyPart.LengthBytes(verifyGpt.LogicalSectorSizeBytes));
                var verifySnap = verifyReader.ReadSnapshot(traverseAllTrees: true);
                if (verifySnap.TotalChecksumsFailed != 0)
                {
                    throw new InvalidDataException($"Post-truncate ReFS verification found {verifySnap.TotalChecksumsFailed} checksum failure(s).");
                }
                innerResult = innerResult with
                {
                    PostShrinkChecksumsVerified = verifySnap.TotalChecksumsVerified,
                    PostShrinkChecksumsFailed = verifySnap.TotalChecksumsFailed
                };
            }

            // 4. Optional post-shrink real refs.sys mount verification gate BEFORE committing/deleting Undo Journal!
            //    If mount validation fails, PreRollbackCleanup detaches the VHDX and UndoJournal restores byte-identical original.
            var mountVerified = false;
            if (options.PostShrinkMountValidator is not null)
            {
                progress?.Report(new ReFsInPlaceShrinkProgress(
                    ReFsInPlaceShrinkPhase.VerifyingMount,
                    92,
                    innerResult.ContainersRelocated,
                    innerResult.ContainersRelocated,
                    innerResult.DataBytesRelocated,
                    innerResult.DataBytesRelocated,
                    "Verifying real Windows refs.sys mount and restoring mount points before committing..."));

                options.PostShrinkMountValidator(fullVhdxPath);
                mountVerified = true;
                notes.Add("Post-shrink refs.sys mount verification gate passed.");
            }

            innerResult = innerResult with { MountVerificationPassed = mountVerified };

            // 5. Commit: delete Undo Journal ONLY after offline checksum audit and mount validation succeed!
            journal.CommitAndDelete();
            journal = null;

            progress?.Report(new ReFsInPlaceShrinkProgress(
                ReFsInPlaceShrinkPhase.Completed,
                100,
                innerResult.ContainersRelocated,
                innerResult.ContainersRelocated,
                innerResult.DataBytesRelocated,
                innerResult.DataBytesRelocated,
                "In-place ReFS 3.14 shrink completed and verified."));

            return innerResult;
        }
        catch (Exception ex)
        {
            notes.Add($"Shrink aborted ({ex.GetType().Name}: {ex.Message}); executing automatic Undo Journal rollback.");
            if (journal is not null)
            {
                try { journal.Flush(); } catch { /* ignore */ }
                journal.Dispose();
                journal = null;
            }

            try
            {
                options.PreRollbackCleanup?.Invoke(fullVhdxPath);
            }
            catch
            {
                // Best effort detach before rollback
            }

            if (File.Exists(journalPath))
            {
                rollbackEntries = UndoJournal.Rollback(journalPath, fullVhdxPath);
                try { File.Delete(journalPath); } catch { /* best effort */ }
            }

            if (ex is OperationCanceledException oce)
            {
                throw new OperationCanceledException(
                    $"In-place ReFS shrink was cancelled and automatically rolled back ({rollbackEntries} journal entries replayed).",
                    oce,
                    ct);
            }

            throw new InvalidOperationException(
                $"In-place ReFS shrink failed and was automatically rolled back ({rollbackEntries} journal entries replayed): {ex.Message}",
                ex);
        }
    }

    /// <summary>
    /// Executes the full ReFS 3.14 + GPT in-place shrink directly on an IVirtualBlockDevice
    /// (used both by ShrinkVhdx and by offline MemoryBlockDevice dry-run verification against real snapshots).
    /// </summary>
    public ReFsInPlaceShrinkResult ShrinkReFsAndGptOnDevice(
        IVirtualBlockDevice device,
        ulong targetVirtualDiskSizeBytes,
        bool reclaimExcessMetadataPools = true,
        Action<string>? faultInjectionHook = null,
        List<string>? externalNotes = null,
        IProgress<ReFsInPlaceShrinkProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var notes = externalNotes ?? [];
        cancellationToken.ThrowIfCancellationRequested();

        var plan = PlanOnDevice(device, targetVirtualDiskSizeBytes, reclaimExcessMetadataPools, allowLiveMountedSampling: false);
        if (!plan.CanProceed)
        {
            throw new InvalidOperationException($"In-place shrink plan blocked: {string.Join(" | ", plan.Blockers)}");
        }

        var gpt = GptDiskParser.Parse(device);
        var sectorSize = gpt.LogicalSectorSizeBytes;
        var partOff = plan.OldPartitionOffsetBytes;
        var reader = new ReFsVolumeReader(device, partOff, plan.OldPartitionLengthBytes);
        var snap = reader.ReadSnapshot(traverseAllTrees: true);
        if (snap.TotalChecksumsFailed > 0)
        {
            throw new InvalidDataException($"Full 13-tree baseline checksum audit failed ({snap.TotalChecksumsFailed} mismatch(es)).");
        }
        var vbr = snap.PrimaryVbr;
        var cpc = vbr.ClustersPerContainer; // 16,384
        var targetContainers = plan.TargetVolumeTotalContainers;
        var targetClusters = plan.TargetVolumeTotalClusters;

        var computed = ComputeRelocationPlan(reader, snap, vbr, targetContainers, reclaimExcessMetadataPools, out var planErrors);
        if (planErrors.Count > 0)
        {
            throw new InvalidOperationException(string.Join(" | ", planErrors));
        }

        var ctMapBefore = snap.ContainerTable7.ToDictionary(c => c.ContainerId);
        var volumeSig = BinaryPrimitives.ReadUInt32LittleEndian(snap.PrimarySuperblock.RawBytes.AsSpan(0x0C, 4));
        var newVClock = snap.ActiveCheckpoint.VirtualClock + 2;
        var newAClock = snap.ActiveCheckpoint.AllocatorClock + 2;

        // ------------------------------------------------------------------
        // STEP 1: Copy physical container payloads for all relocated containers
        // ------------------------------------------------------------------
        var copyBuf = new byte[4 * 1024 * 1024]; // 4 MiB copy buffer
        ulong bytesCopied = 0;
        var totalRelocCount = computed.Relocations.Count;
        var totalExpectedBytes = computed.TotalRelocationDataBytes;
        var relocatedIdx = 0;

        progress?.Report(new ReFsInPlaceShrinkProgress(
            ReFsInPlaceShrinkPhase.RelocatingContainers,
            15,
            0,
            totalRelocCount,
            0,
            totalExpectedBytes,
            totalRelocCount > 0
                ? $"Relocating {totalRelocCount} high-band container(s) ({totalExpectedBytes / OneMiB:N0} MiB span)..."
                : "No high-band containers require physical relocation."));

        foreach (var reloc in computed.Relocations)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (reloc.AllocatedClusters > 0)
            {
                var srcVolOff = reloc.SourceBand * cpc * ClusterSize4K;
                var dstVolOff = reloc.DestinationBand * cpc * ClusterSize4K;
                var totalBandBytes = cpc * ClusterSize4K;

                for (ulong off = 0; off < totalBandBytes; off += (ulong)copyBuf.Length)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var len = (int)Math.Min((ulong)copyBuf.Length, totalBandBytes - off);
                    var slice = copyBuf.AsSpan(0, len);
                    device.Read(partOff + srcVolOff + off, slice);
                    device.Write(partOff + dstVolOff + off, slice);
                    bytesCopied += (ulong)len;
                }
            }
            relocatedIdx++;
            var pct = totalExpectedBytes > 0
                ? 15.0 + 55.0 * ((double)bytesCopied / totalExpectedBytes)
                : 15.0 + 55.0 * ((double)relocatedIdx / Math.Max(1, totalRelocCount));
            progress?.Report(new ReFsInPlaceShrinkProgress(
                ReFsInPlaceShrinkPhase.RelocatingContainers,
                Math.Min(70.0, pct),
                relocatedIdx,
                totalRelocCount,
                bytesCopied,
                totalExpectedBytes,
                $"Relocated container 0x{reloc.ContainerId:X} (Band {reloc.SourceBand} -> {reloc.DestinationBand}) [{relocatedIdx}/{totalRelocCount}]"));
        }
        notes.Add($"Relocated {computed.Relocations.Count} container(s) ({bytesCopied:N0} bytes copied).");
        faultInjectionHook?.Invoke("AfterContainerRelocation");

        cancellationToken.ThrowIfCancellationRequested();
        progress?.Report(new ReFsInPlaceShrinkProgress(
            ReFsInPlaceShrinkPhase.RebuildingMetadata,
            74,
            totalRelocCount,
            totalRelocCount,
            bytesCopied,
            totalExpectedBytes,
            "Rebuilding Container Table (#7/#8), Medium/Container/Small Allocators, Checkpoints, Superblocks, and VBR..."));

        // ------------------------------------------------------------------
        // STEP 2: Apply band state transitions in memory to produce final
        //         Container Table, MediumAlloc, ContainerAlloc, SmallAlloc, and IntegrityState
        // ------------------------------------------------------------------
        var finalBands = computed.FinalBandsByIndex; // length = targetContainers (0 .. targetContainers - 1)
        var finalCtMap = new Dictionary<ulong, ReFsContainerMapping>((int)targetContainers);
        var finalCtRows = new List<ReFsBuiltLeafRow>((int)targetContainers);

        ulong maxCid = 0;
        for (ulong b = 0; b < targetContainers; b++)
        {
            var st = finalBands[b];
            var valCopy = (byte[])st.RawContainerValue.Clone();
            // Update f14 flags and physical start cluster in Container Table row value
            BinaryPrimitives.WriteUInt32LittleEndian(valCopy.AsSpan(0x14, 4), st.Flags14);
            var physStart = b * cpc;
            BinaryPrimitives.WriteUInt64LittleEndian(valCopy.AsSpan(valCopy.Length - 16, 8), physStart);
            BinaryPrimitives.WriteUInt64LittleEndian(valCopy.AsSpan(valCopy.Length - 8, 8), cpc);

            st.RawContainerValue = valCopy;
            if (st.ContainerId > maxCid) maxCid = st.ContainerId;

            finalCtMap[st.ContainerId] = new ReFsContainerMapping(
                st.ContainerId, physStart, cpc, 0, (uint)valCopy.Length, st.RawContainerKey, valCopy);
            finalCtRows.Add(new ReFsBuiltLeafRow(st.RawContainerKey, valCopy));
        }

        // Sort Container Table leaf rows strictly by ContainerId ascending
        finalCtRows.Sort((a, b) =>
            BinaryPrimitives.ReadUInt64LittleEndian(a.Key.AsSpan(0, 8))
                .CompareTo(BinaryPrimitives.ReadUInt64LittleEndian(b.Key.AsSpan(0, 8))));

        // Validate 1-to-1 bijection
        if (finalCtRows.Count != (int)targetContainers)
        {
            throw new InvalidOperationException($"Internal invariant violation: CT row count {finalCtRows.Count} != targetContainers {targetContainers}.");
        }

        // ------------------------------------------------------------------
        // STEP 3: Update ContainerAlloc pool bitmaps (free old Root#1/#2/#11 pages,
        //         allocate fresh low-band pages for rebuilt Root#11, Root#1, Root#2)
        // ------------------------------------------------------------------
        var containerAllocBitmaps = computed.FinalContainerAllocBitmaps; // PLCN-start -> 2048B bitmap (already relocated & reclaimed)
        var containerAllocBandToCid = new Dictionary<ulong, ulong>();
        for (ulong b = 0; b < targetContainers; b++)
        {
            if (finalBands[b].Flags14 == FlagContainerAllocPool)
            {
                containerAllocBandToCid[b] = finalBands[b].ContainerId;
            }
        }

        // Free old pages of Root#1 (MedAlloc), Root#2 (ContainerAlloc), Root#11 (IntegrityState) from ContainerAlloc bitmaps
        var oldMedPages = CollectAllTreePages(reader, snap.ActiveCheckpoint.Roots[1].PageRef, false, vbr, ctMapBefore);
        var oldCaPages = CollectAllTreePages(reader, snap.ActiveCheckpoint.Roots[2].PageRef, false, vbr, ctMapBefore);
        var oldR11Pages = CollectAllTreePages(reader, snap.ActiveCheckpoint.Roots[11].PageRef, false, vbr, ctMapBefore);

        // Map old PLCNs through any ContainerAlloc band relocation before clearing their 4-cluster bits
        var caRelocOldBandToNewBand = computed.Relocations
            .Where(r => r.ContainerFlags == FlagContainerAllocPool)
            .ToDictionary(r => r.SourceBand, r => r.DestinationBand);

        foreach (var oldPage in oldMedPages.Concat(oldCaPages).Concat(oldR11Pages))
        {
            var oldBand = oldPage.ResolvedPhysicalLcn / cpc;
            var offsetInBand = (int)(oldPage.ResolvedPhysicalLcn % cpc);
            var mappedBand = caRelocOldBandToNewBand.TryGetValue(oldBand, out var nb) ? nb : oldBand;
            var bandStart = mappedBand * cpc;
            if (containerAllocBitmaps.TryGetValue(bandStart, out var bm))
            {
                ClearBits(bm, offsetInBand, 4);
            }
        }

        // Helper to allocate a 4-cluster aligned virtual page from the retained ContainerAlloc pool
        (ulong LogicalLcn, ulong PhysicalLcn) AllocateContainerAllocPage()
        {
            foreach (var kv in containerAllocBitmaps.OrderBy(x => x.Key))
            {
                var bandStart = kv.Key;
                var band = bandStart / cpc;
                var bm = kv.Value;
                var freeOffset = FindAlignedFreeRun(bm, runLen: 4, alignment: 4);
                if (freeOffset >= 0)
                {
                    SetBits(bm, freeOffset, 4);
                    var cid = containerAllocBandToCid[band];
                    var vlcn = (cid << vbr.ContainerShift) | (uint)freeOffset;
                    var plcn = bandStart + (uint)freeOffset;
                    return (vlcn, plcn);
                }
            }
            throw new InvalidOperationException("ContainerAlloc pool ran out of free 16 KiB metadata pages during shrink.");
        }

        // 3A. Rebuild Root #11 (TableId = 0x0F, Integrity State) clamped to [0, targetClusters)
        var r11RootOrig = oldR11Pages[0];
        var r11Rows = new List<ReFsBuiltLeafRow>();
        foreach (var oldRow in oldR11Pages.Where(p => p.TreeLevel == 0).SelectMany(p => p.Rows).Where(r => !r.IsDeleted))
        {
            if (oldRow.Key.Length == 16 && oldRow.Value.Length >= 24)
            {
                var st = BinaryPrimitives.ReadUInt64LittleEndian(oldRow.Key.AsSpan(0, 8));
                var ln = BinaryPrimitives.ReadUInt64LittleEndian(oldRow.Key.AsSpan(8, 8));
                if (st >= targetClusters) continue;
                var clampedLen = Math.Min(ln, targetClusters - st);
                var newKey = (byte[])oldRow.Key.Clone();
                var newVal = (byte[])oldRow.Value.Clone();
                BinaryPrimitives.WriteUInt64LittleEndian(newKey.AsSpan(8, 8), clampedLen);
                BinaryPrimitives.WriteUInt64LittleEndian(newVal.AsSpan(8, 8), clampedLen);
                r11Rows.Add(new ReFsBuiltLeafRow(newKey, newVal, oldRow.RowFlags));
            }
            else
            {
                r11Rows.Add(new ReFsBuiltLeafRow(oldRow.Key, oldRow.Value, oldRow.RowFlags));
            }
        }
        var builtR11 = ReFsBPlusTreeBuilder.Build(
            r11Rows,
            r11RootOrig.TableDescriptorBytes,
            ReFsTreeKind.Generic,
            volumeSig,
            newVClock,
            tableIdHigh: 0x0F,
            AllocateContainerAllocPage);
        WriteBuiltTree(device, partOff, builtR11);

        // 3B. Rebuild Root #1 (Medium Allocator, TableId = 0x21)
        var medLeafRows = BuildMediumAllocatorLeafRows(finalBands, targetContainers, cpc, out var medTotalFree, out var medSystemReserved);
        var medRootDesc = BuildMediumAllocatorRootDescriptor(
            oldMedPages[0].TableDescriptorBytes,
            targetClusters,
            medTotalFree,
            medSystemReserved);
        var builtMed = ReFsBPlusTreeBuilder.Build(
            medLeafRows,
            medRootDesc,
            ReFsTreeKind.Allocator,
            volumeSig,
            newVClock,
            tableIdHigh: ReFsVolumeReader.MediumAllocatorTableId,
            AllocateContainerAllocPage);
        WriteBuiltTree(device, partOff, builtMed);

        // 3C. Rebuild Root #2 (Container Allocator, TableId = 0x20) using exact page count pre-allocation
        var caDescTemplate = (byte[])oldCaPages[0].TableDescriptorBytes.Clone();
        // Estimate pages needed for ContainerAlloc itself (with sorted bitmap rows for every retained 0x4200 band)
        var caDraftRows = BuildAllocatorBitmapLeafRows(containerAllocBitmaps, cpc, rowField14: 0x0118, out _, out _);
        var caNeededPages = ReFsBPlusTreeBuilder.EstimateTotalPages(caDraftRows, caDescTemplate.Length);
        var caPreAllocatedPages = new Queue<(ulong Vlcn, ulong Plcn)>();
        for (var i = 0; i < caNeededPages; i++)
        {
            caPreAllocatedPages.Enqueue(AllocateContainerAllocPage());
        }
        // Now bitmaps include Root#2's own pages! Rebuild final leaf rows & summary counts.
        var caFinalRows = BuildAllocatorBitmapLeafRows(containerAllocBitmaps, cpc, rowField14: 0x0118, out var caTotalManaged, out var caTotalFree);
        // Verify page estimate didn't change (it cannot: each bitmap row is fixed 2072B regardless of bit values!)
        BinaryPrimitives.WriteUInt64LittleEndian(caDescTemplate.AsSpan(0x30, 8), caTotalManaged);
        BinaryPrimitives.WriteUInt64LittleEndian(caDescTemplate.AsSpan(0x38, 8), caTotalFree);
        var builtCa = ReFsBPlusTreeBuilder.Build(
            caFinalRows,
            caDescTemplate,
            ReFsTreeKind.Allocator,
            volumeSig,
            newVClock,
            tableIdHigh: ReFsVolumeReader.ContainerAllocatorTableId,
            () => caPreAllocatedPages.Dequeue());
        WriteBuiltTree(device, partOff, builtCa);

        // ------------------------------------------------------------------
        // STEP 4: Rebuild SmallAlloc pool + Container Table #7/#8 + SmallAlloc #12 (Physical-addressed)
        // ------------------------------------------------------------------
        var oldCt7Pages = CollectAllTreePages(reader, snap.ActiveCheckpoint.Roots[7].PageRef, true, vbr, ctMapBefore);
        var oldCt8Pages = CollectAllTreePages(reader, snap.ActiveCheckpoint.Roots[8].PageRef, true, vbr, ctMapBefore);
        var oldSaPages = CollectAllTreePages(reader, snap.ActiveCheckpoint.Roots[12].PageRef, true, vbr, ctMapBefore);

        var smallAllocBitmaps = computed.FinalSmallAllocBitmaps; // PLCN-start -> 2048B bitmap (only retained low 0x4001 bands)

        // Clear all old CT7 / CT8 / SmallAlloc page bits from SmallAlloc bitmaps
        foreach (var oldPage in oldCt7Pages.Concat(oldCt8Pages).Concat(oldSaPages))
        {
            var bandStart = (oldPage.ResolvedPhysicalLcn / cpc) * cpc;
            var offsetInBand = (int)(oldPage.ResolvedPhysicalLcn % cpc);
            if (smallAllocBitmaps.TryGetValue(bandStart, out var bm))
            {
                ClearBits(bm, offsetInBand, 4);
            }
        }

        (ulong LogicalLcn, ulong PhysicalLcn) AllocateSmallAllocPage()
        {
            foreach (var kv in smallAllocBitmaps.OrderBy(x => x.Key))
            {
                var freeOff = FindAlignedFreeRun(kv.Value, runLen: 4, alignment: 4);
                if (freeOff >= 0)
                {
                    SetBits(kv.Value, freeOff, 4);
                    var plcn = kv.Key + (ulong)freeOff;
                    return (plcn, plcn);
                }
            }
            throw new InvalidOperationException("SmallAlloc pool ran out of free physical 16 KiB pages during shrink.");
        }

        // 4A. Build Root #7 (CT1) and Root #8 (CT2)
        var ct7Desc = (byte[])oldCt7Pages[0].TableDescriptorBytes.Clone();
        BinaryPrimitives.WriteUInt64LittleEndian(ct7Desc.AsSpan(0x20, 8), targetContainers);
        BinaryPrimitives.WriteUInt64LittleEndian(ct7Desc.AsSpan(0x28, 8), maxCid);

        var ct8Desc = (byte[])oldCt8Pages[0].TableDescriptorBytes.Clone();
        BinaryPrimitives.WriteUInt64LittleEndian(ct8Desc.AsSpan(0x20, 8), targetContainers);
        BinaryPrimitives.WriteUInt64LittleEndian(ct8Desc.AsSpan(0x28, 8), maxCid);

        var builtCt7 = ReFsBPlusTreeBuilder.Build(
            finalCtRows,
            ct7Desc,
            ReFsTreeKind.ContainerTable,
            volumeSig,
            newVClock,
            tableIdHigh: ReFsVolumeReader.ContainerTablePrimaryId,
            AllocateSmallAllocPage);
        WriteBuiltTree(device, partOff, builtCt7);

        var builtCt8 = ReFsBPlusTreeBuilder.Build(
            finalCtRows,
            ct8Desc,
            ReFsTreeKind.ContainerTable,
            volumeSig,
            newVClock,
            tableIdHigh: ReFsVolumeReader.ContainerTableSecondaryId,
            AllocateSmallAllocPage);
        WriteBuiltTree(device, partOff, builtCt8);

        // 4B. Build Root #12 (Small Allocator, TableId = 0x22)
        var saDescTemplate = (byte[])oldSaPages[0].TableDescriptorBytes.Clone();
        var saDraftRows = BuildSmallAllocatorLeafRows(computed.SmallAllocBootShortRow, smallAllocBitmaps, cpc, out _, out _);
        var saNeededPages = ReFsBPlusTreeBuilder.EstimateTotalPages(saDraftRows, saDescTemplate.Length);
        var saPreAllocated = new Queue<(ulong Plcn1, ulong Plcn2)>();
        for (var i = 0; i < saNeededPages; i++)
        {
            saPreAllocated.Enqueue(AllocateSmallAllocPage());
        }
        var saFinalRows = BuildSmallAllocatorLeafRows(computed.SmallAllocBootShortRow, smallAllocBitmaps, cpc, out var saTotalManaged, out var saTotalFree);
        BinaryPrimitives.WriteUInt64LittleEndian(saDescTemplate.AsSpan(0x30, 8), saTotalManaged);
        BinaryPrimitives.WriteUInt64LittleEndian(saDescTemplate.AsSpan(0x38, 8), saTotalFree);
        var builtSa = ReFsBPlusTreeBuilder.Build(
            saFinalRows,
            saDescTemplate,
            ReFsTreeKind.Allocator,
            volumeSig,
            newVClock,
            tableIdHigh: ReFsVolumeReader.SmallAllocatorTableId,
            () => saPreAllocated.Dequeue());
        WriteBuiltTree(device, partOff, builtSa);

        notes.Add(
            $"Rebuilt B+ trees: CT7={builtCt7.AllPages.Count}p, CT8={builtCt8.AllPages.Count}p, " +
            $"MedAlloc={builtMed.AllPages.Count}p, ContAlloc={builtCa.AllPages.Count}p, SmallAlloc={builtSa.AllPages.Count}p, R11={builtR11.AllPages.Count}p.");

        // ------------------------------------------------------------------
        // STEP 5: Rewrite both Checkpoints (CHKP#0 & CHKP#1), Primary & Backup SUPBs, and Primary & Backup VBRs
        // ------------------------------------------------------------------
        var chkp0Lcn = computed.FinalChkp0Lcn;
        var chkp1Lcn = computed.FinalChkp1Lcn;

        var chkpTemplate = (byte[])snap.ActiveCheckpoint.RawBytes.Clone();
        // Update the 6 rebuilt Root PageReferences in the Checkpoint template
        PatchCheckpointRootRef(chkpTemplate, snap.ActiveCheckpoint.Roots[1], builtMed.RootPage.PageRef);
        PatchCheckpointRootRef(chkpTemplate, snap.ActiveCheckpoint.Roots[2], builtCa.RootPage.PageRef);
        PatchCheckpointRootRef(chkpTemplate, snap.ActiveCheckpoint.Roots[7], builtCt7.RootPage.PageRef);
        PatchCheckpointRootRef(chkpTemplate, snap.ActiveCheckpoint.Roots[8], builtCt8.RootPage.PageRef);
        PatchCheckpointRootRef(chkpTemplate, snap.ActiveCheckpoint.Roots[11], builtR11.RootPage.PageRef);
        PatchCheckpointRootRef(chkpTemplate, snap.ActiveCheckpoint.Roots[12], builtSa.RootPage.PageRef);

        // Write CHKP#0 (vClock) and CHKP#1 (vClock + 1) so both slots are valid & consistent
        var chkp0Page = FinalizeCheckpointPage(chkpTemplate, chkp0Lcn, newVClock, newAClock, snap.ActiveCheckpoint.SelfDescriptorOffset, snap.ActiveCheckpoint.SelfDescriptorLength);
        var chkp1Page = FinalizeCheckpointPage(chkpTemplate, chkp1Lcn, newVClock + 1, newAClock + 1, snap.ActiveCheckpoint.SelfDescriptorOffset, snap.ActiveCheckpoint.SelfDescriptorLength);
        device.Write(partOff + chkp0Lcn * ClusterSize4K, chkp0Page);
        device.Write(partOff + chkp1Lcn * ClusterSize4K, chkp1Page);

        // Update Primary SUPB (0x1E) and write new Backup SUPB1 (targetClusters - 2) and Backup SUPB2 (targetClusters - 3)
        var supbTemplate = (byte[])snap.PrimarySuperblock.RawBytes.Clone();
        var chkpListOff = (int)snap.PrimarySuperblock.CheckpointsOffset;
        BinaryPrimitives.WriteUInt64LittleEndian(supbTemplate.AsSpan(chkpListOff + 0, 8), chkp0Lcn);
        BinaryPrimitives.WriteUInt64LittleEndian(supbTemplate.AsSpan(chkpListOff + 8, 8), chkp1Lcn);

        var primarySupbBytes = FinalizeSuperblockPage(supbTemplate, ReFsVolumeReader.PrimarySuperblockLcn, snap.PrimarySuperblock.SelfDescriptorOffset, snap.PrimarySuperblock.SelfDescriptorLength);
        var backupSupb1Bytes = FinalizeSuperblockPage(supbTemplate, targetClusters - 2, snap.PrimarySuperblock.SelfDescriptorOffset, snap.PrimarySuperblock.SelfDescriptorLength);
        var backupSupb2Bytes = FinalizeSuperblockPage(supbTemplate, targetClusters - 3, snap.PrimarySuperblock.SelfDescriptorOffset, snap.PrimarySuperblock.SelfDescriptorLength);

        device.Write(partOff + ReFsVolumeReader.PrimarySuperblockLcn * ClusterSize4K, primarySupbBytes);
        device.Write(partOff + (targetClusters - 2) * ClusterSize4K, backupSupb1Bytes);
        device.Write(partOff + (targetClusters - 3) * ClusterSize4K, backupSupb2Bytes);

        // Update Primary VBR (sector 0) and write new Backup VBR (last sector of shrunk volume)
        var newTotalSectors = targetClusters * vbr.SectorsPerCluster;
        var vbrBytes = (byte[])vbr.RawBytes.Clone();
        BinaryPrimitives.WriteUInt64LittleEndian(vbrBytes.AsSpan(0x18, 8), newTotalSectors);
        var newVbrCk = ReFsChecksums.ComputeVbrChecksum(vbrBytes, vbr.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(vbrBytes.AsSpan(0x16, 2), newVbrCk);

        device.Write(partOff, vbrBytes);
        device.Write(partOff + (newTotalSectors - 1) * vbr.BytesPerSector, vbrBytes);

        faultInjectionHook?.Invoke("AfterReFsMetadataWrite");

        // ------------------------------------------------------------------
        // STEP 6: Full Read-Back Self-Verification BEFORE updating GPT!
        // ------------------------------------------------------------------
        var verifyReader = new ReFsVolumeReader(device, partOff, plan.NewPartitionLengthBytes);
        var postSnap = verifyReader.ReadSnapshot(traverseAllTrees: true);
        if (postSnap.TotalChecksumsFailed != 0)
        {
            var detail = string.Join("; ", postSnap.ChecksumFailures.Take(5).Select(f => $"{f.Context}@0x{f.Lcn:X}"));
            throw new InvalidDataException($"Post-shrink ReFS self-audit detected {postSnap.TotalChecksumsFailed} checksum mismatch(es): {detail}");
        }
        if (!postSnap.ContainerTablesMatch || (ulong)postSnap.ContainerTable7.Count != targetContainers)
        {
            throw new InvalidDataException(
                $"Post-shrink Container Table invariant failed: match={postSnap.ContainerTablesMatch}, count={postSnap.ContainerTable7.Count}, expected={targetContainers}.");
        }
        foreach (var c in postSnap.ContainerTable7)
        {
            if (c.PhysicalStartCluster + c.PhysicalLengthClusters > targetClusters)
            {
                throw new InvalidDataException($"Post-shrink container 0x{c.ContainerId:X} still maps beyond targetClusters (physStart=0x{c.PhysicalStartCluster:X}).");
            }
        }
        notes.Add($"Post-shrink ReFS self-audit passed: {postSnap.TotalChecksumsVerified:N0} checksums verified, 0 failed.");

        // ------------------------------------------------------------------
        // STEP 7: In-Place GPT + Protective MBR Update
        // ------------------------------------------------------------------
        var newTotalDiskSectors = targetVirtualDiskSizeBytes / sectorSize;
        var newPartSectors = plan.NewPartitionLengthBytes / sectorSize;
        var gptRes = GptDiskEditor.ShrinkPartitionAndPrepareDiskEnd(
            device,
            plan.TargetPartitionGuid,
            newPartSectors,
            newTotalDiskSectors);
        notes.Add($"GPT updated: partition EndingLba {gptRes.OldPartitionEndingLba} -> {gptRes.NewPartitionEndingLba}, BackupGPT at LBA {gptRes.NewBackupHeaderLba}.");

        faultInjectionHook?.Invoke("AfterGptUpdate");

        var reclaimedPoolBytes = (ulong)(computed.ReclaimedContainerAllocBands.Count + computed.ReclaimedSmallAllocBands.Count)
            * cpc * ClusterSize4K;

        return new ReFsInPlaceShrinkResult(
            Succeeded: true,
            OldVirtualDiskSizeBytes: plan.OldVirtualDiskSizeBytes,
            NewVirtualDiskSizeBytes: targetVirtualDiskSizeBytes,
            OldHostFileSizeBytes: 0,
            NewHostFileSizeBytes: 0,
            OldTotalContainers: vbr.TotalContainers,
            NewTotalContainers: targetContainers,
            ContainersRelocated: computed.Relocations.Count,
            DataBytesRelocated: bytesCopied,
            ReclaimedEmptyContainerAllocBands: computed.ReclaimedContainerAllocBands.Count,
            ReclaimedEmptySmallAllocBands: computed.ReclaimedSmallAllocBands.Count,
            PostShrinkChecksumsVerified: postSnap.TotalChecksumsVerified,
            PostShrinkChecksumsFailed: postSnap.TotalChecksumsFailed,
            RolledBack: false,
            RollbackEntriesReplayed: 0,
            Notes: notes,
            MountVerificationPassed: false,
            ReclaimedMetadataPoolBytes: reclaimedPoolBytes);
    }

    private sealed record ComputedRelocationModel(
        IReadOnlyList<ReFsContainerRelocationPlan> Relocations,
        IReadOnlyList<ulong> ReclaimedContainerAllocBands,
        IReadOnlyList<ulong> ReclaimedSmallAllocBands,
        bool Chkp0Relocated,
        bool Chkp1Relocated,
        ulong FinalChkp0Lcn,
        ulong FinalChkp1Lcn,
        ulong TotalRelocationDataBytes,
        MutableBandState[] FinalBandsByIndex,
        SortedDictionary<ulong, byte[]> FinalContainerAllocBitmaps,
        SortedDictionary<ulong, byte[]> FinalSmallAllocBitmaps,
        ReFsBuiltLeafRow? SmallAllocBootShortRow);

    private static ComputedRelocationModel ComputeRelocationPlan(
        ReFsVolumeReader reader,
        ReFsVolumeSnapshot snap,
        ReFsVbr vbr,
        ulong targetContainers,
        bool reclaimExcessMetadataPools,
        out List<string> blockers)
    {
        blockers = [];
        var cpc = vbr.ClustersPerContainer;
        var oldContainers = vbr.TotalContainers;
        var newLastBand = targetContainers - 1;
        var oldLastBand = oldContainers - 1;
        var ctMap = snap.ContainerTable7.ToDictionary(c => c.ContainerId);

        // 1. Load complete band map from Container Table #7 + Medium Allocator
        var oldBands = new MutableBandState[oldContainers];
        foreach (var c in snap.ContainerTable7)
        {
            var band = c.PhysicalStartCluster / cpc;
            if (band >= oldContainers)
            {
                blockers.Add($"Container 0x{c.ContainerId:X} points outside volume (band {band} >= {oldContainers}).");
                continue;
            }
            var f14 = BinaryPrimitives.ReadUInt32LittleEndian(c.RawValue.AsSpan(0x14, 4));
            oldBands[band] = new MutableBandState
            {
                Band = band,
                ContainerId = c.ContainerId,
                Flags14 = f14,
                RawContainerKey = (byte[])c.RawKey.Clone(),
                RawContainerValue = (byte[])c.RawValue.Clone()
            };
        }

        // Populate MediumAlloc per-band state
        var medPages = CollectAllTreePages(reader, snap.ActiveCheckpoint.Roots[1].PageRef, false, vbr, ctMap);
        foreach (var row in medPages.Where(p => p.TreeLevel == 0).SelectMany(p => p.Rows).Where(r => !r.IsDeleted))
        {
            if (row.Key.Length < 16 || row.Value.Length < 24) continue;
            var startCluster = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(0, 8));
            var lenClusters = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(8, 8));
            var m10 = BinaryPrimitives.ReadUInt16LittleEndian(row.Value.AsSpan(0x10, 2));
            var m12 = BinaryPrimitives.ReadUInt16LittleEndian(row.Value.AsSpan(0x12, 2));
            var m14 = BinaryPrimitives.ReadUInt16LittleEndian(row.Value.AsSpan(0x14, 2));
            var m16 = BinaryPrimitives.ReadUInt16LittleEndian(row.Value.AsSpan(0x16, 2));

            if (row.Value.Length >= 24 + 2048 && lenClusters == cpc)
            {
                var band = startCluster / cpc;
                if (band < oldContainers && oldBands[band] is not null)
                {
                    oldBands[band].HasBitmap = true;
                    oldBands[band].BitmapBytes = row.Value.AsSpan(24, 2048).ToArray();
                    oldBands[band].MedRowType12 = m12;
                    oldBands[band].MedField14 = m14;
                    oldBands[band].MedPinned16 = m16;
                }
            }
            else
            {
                var startBand = startCluster / cpc;
                var bandCount = lenClusters / cpc;
                var isDelegated = m12 == 2 && m16 == 0xFFFF;
                var isFullData = m12 == 2 && m16 == 0 && m10 == 0;
                var isAllFree = m12 == 2 && m16 == 0 && m10 > 0;
                for (ulong k = 0; k < bandCount; k++)
                {
                    var b = startBand + k;
                    if (b < oldContainers && oldBands[b] is not null)
                    {
                        oldBands[b].HasBitmap = false;
                        oldBands[b].MedRowType12 = m12;
                        oldBands[b].MedField14 = m14;
                        oldBands[b].MedPinned16 = m16;
                        oldBands[b].IsDelegatedShortRun = isDelegated;
                        oldBands[b].IsFullDataShortRun = isFullData;
                        oldBands[b].IsAllFreeShortRun = isAllFree;
                    }
                }
            }
        }

        // 2. Load ContainerAlloc (Root #2) & SmallAlloc (Root #12) bitmaps, and find which pool bands have LIVE non-rebuilt pages
        var caPages = CollectAllTreePages(reader, snap.ActiveCheckpoint.Roots[2].PageRef, false, vbr, ctMap);
        var caBitmaps = new SortedDictionary<ulong, byte[]>();
        foreach (var row in caPages.Where(p => p.TreeLevel == 0).SelectMany(p => p.Rows).Where(r => !r.IsDeleted))
        {
            if (row.Key.Length == 16 && row.Value.Length >= 24 + 2048)
            {
                var st = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(0, 8));
                caBitmaps[st] = row.Value.AsSpan(24, 2048).ToArray();
            }
        }

        // Compute effective live ContainerAlloc clusters per band (excluding old Root#1/#2/#11 which will be rebuilt)
        var oldR11Pages = CollectAllTreePages(reader, snap.ActiveCheckpoint.Roots[11].PageRef, false, vbr, ctMap);
        var rebuiltCaClusterSet = new HashSet<ulong>();
        foreach (var p in medPages.Concat(caPages).Concat(oldR11Pages))
        {
            for (ulong c = 0; c < 4; c++) rebuiltCaClusterSet.Add(p.ResolvedPhysicalLcn + c);
        }

        var caLiveNonRebuiltBands = new HashSet<ulong>();
        var caEmptyBands = new List<ulong>();
        foreach (var kv in caBitmaps)
        {
            var bandStart = kv.Key;
            var band = bandStart / cpc;
            var hasOtherLive = false;
            var bm = kv.Value;
            for (var bit = 0; bit < (int)cpc; bit++)
            {
                if ((bm[bit >> 3] & (1 << (bit & 7))) != 0)
                {
                    if (!rebuiltCaClusterSet.Contains(bandStart + (ulong)bit))
                    {
                        hasOtherLive = true;
                        break;
                    }
                }
            }
            if (hasOtherLive) caLiveNonRebuiltBands.Add(band);
            else caEmptyBands.Add(band);
        }

        // Load SmallAlloc (Root #12) bitmaps & boot short row [0x24..0x30)
        var saPages = CollectAllTreePages(reader, snap.ActiveCheckpoint.Roots[12].PageRef, true, vbr, ctMap);
        var ct7Pages = CollectAllTreePages(reader, snap.ActiveCheckpoint.Roots[7].PageRef, true, vbr, ctMap);
        var ct8Pages = CollectAllTreePages(reader, snap.ActiveCheckpoint.Roots[8].PageRef, true, vbr, ctMap);
        var rebuiltSaClusterSet = new HashSet<ulong>();
        foreach (var p in ct7Pages.Concat(ct8Pages).Concat(saPages))
        {
            for (ulong c = 0; c < 4; c++) rebuiltSaClusterSet.Add(p.ResolvedPhysicalLcn + c);
        }

        var saBitmaps = new SortedDictionary<ulong, byte[]>();
        ReFsBuiltLeafRow? saBootRow = null;
        foreach (var row in saPages.Where(p => p.TreeLevel == 0).SelectMany(p => p.Rows).Where(r => !r.IsDeleted))
        {
            if (row.Key.Length == 16 && row.Value.Length >= 24 + 2048)
            {
                var st = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(0, 8));
                saBitmaps[st] = row.Value.AsSpan(24, 2048).ToArray();
            }
            else if (row.Key.Length == 16 && BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(0, 8)) == 0x24)
            {
                // Preserve boot [0x24..0x30) 12-cluster entry, marking it clean/free since CT7/CT8/SmallAlloc will live in Band 1+
                var cleanVal = (byte[])row.Value.Clone();
                BinaryPrimitives.WriteUInt16LittleEndian(cleanVal.AsSpan(0x10, 2), 0x000C);
                BinaryPrimitives.WriteUInt16LittleEndian(cleanVal.AsSpan(0x12, 2), 0x0001);
                BinaryPrimitives.WriteUInt16LittleEndian(cleanVal.AsSpan(0x14, 2), 0x0118);
                BinaryPrimitives.WriteUInt16LittleEndian(cleanVal.AsSpan(0x16, 2), 0x0000);
                if (cleanVal.Length >= 26)
                {
                    cleanVal[24] = 0x00;
                    cleanVal[25] = 0xF0;
                }
                saBootRow = new ReFsBuiltLeafRow((byte[])row.Key.Clone(), cleanVal);
            }
        }

        var saPinnedNonRebuiltBands = new HashSet<ulong>();
        var saEmptyOrRebuiltOnlyBands = new List<ulong>();
        foreach (var kv in saBitmaps)
        {
            var bandStart = kv.Key;
            var band = bandStart / cpc;
            var hasOtherLive = false;
            var bm = kv.Value;
            for (var bit = 0; bit < (int)cpc; bit++)
            {
                if ((bm[bit >> 3] & (1 << (bit & 7))) != 0)
                {
                    if (!rebuiltSaClusterSet.Contains(bandStart + (ulong)bit))
                    {
                        hasOtherLive = true;
                        break;
                    }
                }
            }
            if (hasOtherLive) saPinnedNonRebuiltBands.Add(band);
            else saEmptyOrRebuiltOnlyBands.Add(band);
        }

        // 3. Determine which empty ContainerAlloc & SmallAlloc pool bands to KEEP vs RECLAIM
        // Always keep at least enough ContainerAlloc & SmallAlloc bands below newLastBand for rebuilt trees + future growth
        var minRetainCaBands = Math.Max(2, (int)Math.Min(16, Math.Max(2, targetContainers / 128)));
        var ctPagesEst = (int)((targetContainers + 80) / 80) + 10; // ~85 rows per leaf
        var minRetainSaBands = Math.Max(2, ((ctPagesEst * 2 + 64) / 3000) + 2);
        minRetainSaBands = (int)Math.Min((ulong)minRetainSaBands, Math.Max(1, targetContainers / 8));

        var retainedCaBands = new HashSet<ulong>(caLiveNonRebuiltBands);
        var reclaimedCaBands = new List<ulong>();
        foreach (var b in caEmptyBands.OrderBy(x => x))
        {
            if (b >= newLastBand)
            {
                reclaimedCaBands.Add(b);
            }
            else if (retainedCaBands.Count < minRetainCaBands || !reclaimExcessMetadataPools)
            {
                retainedCaBands.Add(b);
            }
            else
            {
                reclaimedCaBands.Add(b);
            }
        }

        var retainedSaBands = new HashSet<ulong>(saPinnedNonRebuiltBands);
        var reclaimedSaBands = new List<ulong>();
        foreach (var b in saEmptyOrRebuiltOnlyBands.OrderBy(x => x))
        {
            if (b >= newLastBand)
            {
                reclaimedSaBands.Add(b);
            }
            else if (retainedSaBands.Count < minRetainSaBands || !reclaimExcessMetadataPools)
            {
                retainedSaBands.Add(b);
            }
            else
            {
                reclaimedSaBands.Add(b);
            }
        }

        // IMPORTANT INVARIANT (empirically verified on Windows 11 Build 26300 ReFS 3.14):
        // f14=0x4001 bands that are NOT tracked in SmallAlloc (e.g., Bands 4..7 on 2G/4G, Bands 2..33 on 64T)
        // belong to the ReFS Redo Log (MLog stream) and MUST NEVER be reclaimed or dropped!
        // Only empty bands explicitly tracked in ContainerAlloc (Root #2) or SmallAlloc (Root #12) may be reclaimed.

        var reclaimedSet = new HashSet<ulong>(reclaimedCaBands.Concat(reclaimedSaBands));

        // 4. Identify CHKP#0 and CHKP#1 bands
        var origChkp0Lcn = snap.PrimarySuperblock.CheckpointLcns[0];
        var origChkp1Lcn = snap.PrimarySuperblock.CheckpointLcns[1];
        var origChkp0Band = origChkp0Lcn / cpc;
        var origChkp1Band = origChkp1Lcn / cpc;
        var chkp0NeedsReloc = origChkp0Band >= newLastBand;
        var chkp1NeedsReloc = origChkp1Band >= newLastBand;

        // A FlagPartialData (0x0000) container whose MediumAlloc bitmap has 0 allocated clusters is a
        // recently emptied data container awaiting refs.sys background scrubbing; when cleanly dismounted
        // offline it holds zero live data and can safely be reclaimed as a free slot or trimmed at the tail.
        static bool IsEmptyDataContainer(MutableBandState st) =>
            st.Flags14 == FlagFreeContainer
            || (st.Flags14 == FlagPartialData && st.HasBitmap && st.AllocatedClusters == 0);

        // 5. Build list of all low free destination bands in [1 .. newLastBand - 1]
        var freeLowBands = new Queue<ulong>();
        for (ulong b = 1; b < newLastBand; b++)
        {
            var st = oldBands[b];
            if (st is null) continue;
            if (IsEmptyDataContainer(st) || reclaimedSet.Contains(b))
            {
                freeLowBands.Enqueue(b);
            }
        }

        // 6. Initialize finalBands[0 .. targetContainers - 1] starting with low bands that stay in place
        var finalBands = new MutableBandState[targetContainers];
        finalBands[0] = CloneBandState(oldBands[0]); // Band 0 fixed

        for (ulong b = 1; b < newLastBand; b++)
        {
            var st = oldBands[b];
            if (reclaimedSet.Contains(b) || (st.Flags14 == FlagPartialData && st.HasBitmap && st.AllocatedClusters == 0))
            {
                // Convert reclaimed low pool band or zero-allocated emptied data band into a clean free data container
                finalBands[b] = MakeFreeBandState(b, st.ContainerId, st.RawContainerKey, st.RawContainerValue);
            }
            else
            {
                finalBands[b] = CloneBandState(st);
            }
        }

        // Reserve newLastBand for the tail Backup SUPB/VBR container (reusing oldLastBand's CID!)
        var oldLastState = oldBands[oldLastBand];
        finalBands[newLastBand] = MakeTailSystemBandState(newLastBand, oldLastState.ContainerId, oldLastState.RawContainerKey, oldLastState.RawContainerValue, cpc);

        // 7. Collect every band at >= newLastBand that MUST be relocated into freeLowBands
        //    (excluding oldLastBand which already moved to newLastBand, free/emptied data containers, and reclaimed empty pool bands)
        var relocations = new List<ReFsContainerRelocationPlan>();
        var finalCaBitmaps = new SortedDictionary<ulong, byte[]>();
        foreach (var b in retainedCaBands)
        {
            if (b < newLastBand && caBitmaps.TryGetValue(b * cpc, out var bm))
            {
                finalCaBitmaps[b * cpc] = (byte[])bm.Clone();
            }
        }
        var finalSaBitmaps = new SortedDictionary<ulong, byte[]>();
        foreach (var b in retainedSaBands)
        {
            if (b < newLastBand && saBitmaps.TryGetValue(b * cpc, out var bm))
            {
                finalSaBitmaps[b * cpc] = (byte[])bm.Clone();
            }
        }

        ulong finalChkp0Lcn = origChkp0Lcn;
        ulong finalChkp1Lcn = origChkp1Lcn;
        ulong totalRelocBytes = 0;

        for (ulong b = newLastBand; b < oldContainers; b++)
        {
            if (b == oldLastBand) continue; // Handled as newLastBand
            var src = oldBands[b];
            if (src is null) continue;
            if (IsEmptyDataContainer(src) || reclaimedSet.Contains(b)) continue;

            // Handle high CHKP#0 / CHKP#1 container specially (only needs 4 clusters for the CHKP page)
            if (b == origChkp0Band || b == origChkp1Band)
            {
                if (freeLowBands.Count == 0)
                {
                    blockers.Add($"Insufficient low free bands below {newLastBand} to relocate Checkpoint band {b}.");
                    break;
                }
                var dstBand = freeLowBands.Dequeue();
                var newChkpLcn = dstBand * cpc + 0x20;
                if (b == origChkp0Band) finalChkp0Lcn = newChkpLcn;
                if (b == origChkp1Band) finalChkp1Lcn = newChkpLcn;

                finalBands[dstBand] = MakeCheckpointBandState(dstBand, src.ContainerId, src.RawContainerKey, src.RawContainerValue, 0x20);
                relocations.Add(new ReFsContainerRelocationPlan(src.ContainerId, src.Flags14, b, dstBand, 4));
                continue;
            }

            if (saPinnedNonRebuiltBands.Contains(b))
            {
                blockers.Add($"Physical SmallAlloc band {b} contains non-rebuilt pinned physical pages above target boundary {newLastBand}.");
                continue;
            }

            // Relocate high data container, MLog container, live ContainerAlloc container, or other system container
            if (freeLowBands.Count == 0)
            {
                blockers.Add($"Insufficient free containers below target boundary (band < {newLastBand}) to relocate container 0x{src.ContainerId:X} from band {b}.");
                break;
            }

            var dst = freeLowBands.Dequeue();
            var moved = CloneBandState(src);
            moved.Band = dst;
            finalBands[dst] = moved;

            if (src.Flags14 == FlagContainerAllocPool && caBitmaps.TryGetValue(b * cpc, out var caBm))
            {
                finalCaBitmaps[dst * cpc] = (byte[])caBm.Clone();
            }

            var allocCl = src.AllocatedClusters;
            if (allocCl > 0)
            {
                totalRelocBytes += cpc * ClusterSize4K;
            }
            relocations.Add(new ReFsContainerRelocationPlan(src.ContainerId, src.Flags14, b, dst, allocCl));
        }

        // Ensure we have at least 1 ContainerAlloc band and 1 SmallAlloc band in finalBands (< newLastBand)
        // (For extreme shrinks like 64T -> 2G where original Band 234 was above Band 30, live ContainerAlloc band 234 was relocated above!)
        if (finalCaBitmaps.Count == 0 && blockers.Count == 0)
        {
            if (freeLowBands.Count == 0)
            {
                blockers.Add("No free low band available to host ContainerAlloc pool.");
            }
            else
            {
                var dst = freeLowBands.Dequeue();
                var prev = finalBands[dst];
                finalBands[dst] = MakeDelegatedPoolBandState(dst, prev.ContainerId, FlagContainerAllocPool, prev.RawContainerKey, prev.RawContainerValue);
                finalCaBitmaps[dst * cpc] = new byte[2048];
            }
        }
        if (finalSaBitmaps.Count == 0 && blockers.Count == 0)
        {
            if (freeLowBands.Count == 0)
            {
                blockers.Add("No free low band available to host SmallAlloc pool.");
            }
            else
            {
                var dst = freeLowBands.Dequeue();
                var prev = finalBands[dst];
                finalBands[dst] = MakeDelegatedPoolBandState(dst, prev.ContainerId, FlagSmallAllocPool, prev.RawContainerKey, prev.RawContainerValue);
                finalSaBitmaps[dst * cpc] = new byte[2048];
            }
        }

        return new ComputedRelocationModel(
            Relocations: relocations,
            ReclaimedContainerAllocBands: reclaimedCaBands,
            ReclaimedSmallAllocBands: reclaimedSaBands,
            Chkp0Relocated: chkp0NeedsReloc,
            Chkp1Relocated: chkp1NeedsReloc,
            FinalChkp0Lcn: finalChkp0Lcn,
            FinalChkp1Lcn: finalChkp1Lcn,
            TotalRelocationDataBytes: totalRelocBytes,
            FinalBandsByIndex: finalBands,
            FinalContainerAllocBitmaps: finalCaBitmaps,
            FinalSmallAllocBitmaps: finalSaBitmaps,
            SmallAllocBootShortRow: saBootRow);
    }

    private static List<ReFsBuiltLeafRow> BuildMediumAllocatorLeafRows(
        MutableBandState[] bands,
        ulong targetContainers,
        uint cpc,
        out ulong totalFreeClusters,
        out ulong totalSystemReservedClusters)
    {
        var rows = new List<ReFsBuiltLeafRow>();
        totalFreeClusters = 0;
        totalSystemReservedClusters = 0;

        ulong i = 0;
        while (i < targetContainers)
        {
            var b = bands[i];
            if (b.HasBitmap && b.BitmapBytes is not null)
            {
                var startCluster = i * cpc;
                var ones = CountSetBits(b.BitmapBytes);
                var zeros = cpc - ones;
                totalFreeClusters += zeros;
                if (b.Flags14 == FlagSystemFixed)
                {
                    totalSystemReservedClusters += b.MedPinned16;
                }

                var key = MakeRangeKey(startCluster, cpc);
                var val = new byte[24 + 2048];
                key.CopyTo(val, 0);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x10, 2), (ushort)zeros);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x12, 2), b.MedRowType12);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x14, 2), b.MedField14 != 0 ? b.MedField14 : (ushort)0x0218);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x16, 2), b.MedPinned16);
                b.BitmapBytes.CopyTo(val, 24);
                rows.Add(new ReFsBuiltLeafRow(key, val));
                i++;
            }
            else if (b.IsAllFreeShortRun)
            {
                // Coalesce contiguous all-free bands into a single run row
                var runStart = i;
                while (i < targetContainers && !bands[i].HasBitmap && bands[i].IsAllFreeShortRun) i++;
                var runLen = (i - runStart) * cpc;
                totalFreeClusters += runLen;

                var key = MakeRangeKey(runStart * cpc, runLen);
                var val = new byte[24];
                key.CopyTo(val, 0);
                var satFree = (ushort)Math.Min(0xFFFFUL, runLen);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x10, 2), satFree);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x12, 2), 0x0002);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x14, 2), 0x0200);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x16, 2), 0x0000);
                rows.Add(new ReFsBuiltLeafRow(key, val));
            }
            else if (b.IsDelegatedShortRun)
            {
                // Coalesce contiguous delegated sub-allocator bands (SmallAlloc / ContainerAlloc)
                var runStart = i;
                while (i < targetContainers && !bands[i].HasBitmap && bands[i].IsDelegatedShortRun) i++;
                var runLen = (i - runStart) * cpc;
                totalSystemReservedClusters += runLen;

                var key = MakeRangeKey(runStart * cpc, runLen);
                var val = new byte[24];
                key.CopyTo(val, 0);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x10, 2), 0x0000);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x12, 2), 0x0002);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x14, 2), 0x0200);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x16, 2), 0xFFFF);
                rows.Add(new ReFsBuiltLeafRow(key, val));
            }
            else
            {
                // All-full user data short run (f14=0x4000)
                var runStart = i;
                while (i < targetContainers && !bands[i].HasBitmap && bands[i].IsFullDataShortRun) i++;
                var runLen = (i - runStart) * cpc;

                var key = MakeRangeKey(runStart * cpc, runLen);
                var val = new byte[24];
                key.CopyTo(val, 0);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x10, 2), 0x0000);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x12, 2), 0x0002);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x14, 2), 0x0200);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x16, 2), 0x0000);
                rows.Add(new ReFsBuiltLeafRow(key, val));
            }
        }

        return rows;
    }

    private static byte[] BuildMediumAllocatorRootDescriptor(
        byte[] origTemplate,
        ulong newTotalClusters,
        ulong newTotalFreeClusters,
        ulong newSystemReservedClusters)
    {
        var desc = (byte[])origTemplate.Clone();
        BinaryPrimitives.WriteUInt64LittleEndian(desc.AsSpan(0x30, 8), newTotalClusters);
        BinaryPrimitives.WriteUInt64LittleEndian(desc.AsSpan(0x38, 8), newTotalFreeClusters);
        BinaryPrimitives.WriteUInt64LittleEndian(desc.AsSpan(0x48, 8), newSystemReservedClusters);

        var old50 = BinaryPrimitives.ReadUInt64LittleEndian(desc.AsSpan(0x50, 8));
        if (old50 > newTotalClusters / 16)
        {
            var scaled = Math.Max(0x10000UL, (newTotalClusters / 250) & ~3UL);
            if (scaled > newTotalClusters / 8) scaled = newTotalClusters / 8;
            BinaryPrimitives.WriteUInt64LittleEndian(desc.AsSpan(0x50, 8), scaled);
        }

        // Write clean 2-entry Allocation Region Table matching native Windows 11 Build 26300 format:
        // Entry 0 (0x60..0x71): [0, 0x8000, 0x0029]
        // Entry 1 (0x72..0x83): [0x8000, newTotalClusters - 0x8000, 0x0129]
        if (desc.Length >= 0x84)
        {
            desc.AsSpan(0x60).Clear();
            var region0Len = Math.Min(0x8000UL, newTotalClusters);
            BinaryPrimitives.WriteUInt64LittleEndian(desc.AsSpan(0x60, 8), 0UL);
            BinaryPrimitives.WriteUInt64LittleEndian(desc.AsSpan(0x68, 8), region0Len);
            BinaryPrimitives.WriteUInt16LittleEndian(desc.AsSpan(0x70, 2), 0x0029);

            if (newTotalClusters > region0Len)
            {
                BinaryPrimitives.WriteUInt64LittleEndian(desc.AsSpan(0x72, 8), region0Len);
                BinaryPrimitives.WriteUInt64LittleEndian(desc.AsSpan(0x7A, 8), newTotalClusters - region0Len);
                BinaryPrimitives.WriteUInt16LittleEndian(desc.AsSpan(0x82, 2), 0x0129);
            }
        }

        return desc;
    }

    private static List<ReFsBuiltLeafRow> BuildAllocatorBitmapLeafRows(
        SortedDictionary<ulong, byte[]> bitmaps,
        uint cpc,
        ushort rowField14,
        out ulong totalManagedClusters,
        out ulong totalFreeClusters)
    {
        var rows = new List<ReFsBuiltLeafRow>(bitmaps.Count);
        totalManagedClusters = 0;
        totalFreeClusters = 0;

        foreach (var kv in bitmaps)
        {
            var startCluster = kv.Key;
            var bm = kv.Value;
            var ones = CountSetBits(bm);
            var zeros = cpc - ones;
            totalManagedClusters += cpc;
            totalFreeClusters += zeros;

            var key = MakeRangeKey(startCluster, cpc);
            var val = new byte[24 + 2048];
            key.CopyTo(val, 0);
            BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x10, 2), (ushort)zeros);
            BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x12, 2), 0x0001);
            BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x14, 2), rowField14);
            BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x16, 2), 0x0000);
            bm.CopyTo(val, 24);
            rows.Add(new ReFsBuiltLeafRow(key, val));
        }

        return rows;
    }

    private static List<ReFsBuiltLeafRow> BuildSmallAllocatorLeafRows(
        ReFsBuiltLeafRow? bootRow,
        SortedDictionary<ulong, byte[]> bitmaps,
        uint cpc,
        out ulong totalManagedClusters,
        out ulong totalFreeClusters)
    {
        var rows = new List<ReFsBuiltLeafRow>(bitmaps.Count + 1);
        totalManagedClusters = 0;
        totalFreeClusters = 0;

        if (bootRow is not null)
        {
            rows.Add(bootRow);
            var bootLen = BinaryPrimitives.ReadUInt64LittleEndian(bootRow.Key.AsSpan(8, 8));
            var bootFree = BinaryPrimitives.ReadUInt16LittleEndian(bootRow.Value.AsSpan(0x10, 2));
            totalManagedClusters += bootLen;
            totalFreeClusters += bootFree;
        }

        var bmRows = BuildAllocatorBitmapLeafRows(bitmaps, cpc, rowField14: 0x0118, out var bmManaged, out var bmFree);
        rows.AddRange(bmRows);
        totalManagedClusters += bmManaged;
        totalFreeClusters += bmFree;

        return rows;
    }

    private static void WriteBuiltTree(IVirtualBlockDevice device, ulong partOff, ReFsBuiltTree tree)
    {
        foreach (var p in tree.AllPages)
        {
            device.Write(partOff + p.PhysicalLcn * ClusterSize4K, p.RawPage);
        }
    }

    private static void PatchCheckpointRootRef(byte[] chkpBuf, ReFsCheckpointRootEntry entry, ReFsPageReference newRef)
    {
        newRef.RawBytes.AsSpan(0, 0x30).CopyTo(chkpBuf.AsSpan((int)entry.EntryOffsetInChkp, 0x30));
    }

    private static byte[] FinalizeCheckpointPage(
        byte[] template,
        ulong physicalLcn,
        ulong virtualClock,
        ulong allocClock,
        uint selfOff,
        uint selfLen)
    {
        var page = (byte[])template.Clone();

        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x10, 8), virtualClock);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x20, 8), physicalLcn);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x28, 8), 0UL);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x30, 8), 0UL);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x38, 8), 0UL);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x60, 8), virtualClock);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x68, 8), allocClock);

        // Zero entire SelfDescriptor before computing standard CRC-32C over full 4 KiB page
        page.AsSpan((int)selfOff, (int)selfLen).Clear();
        var crc32c = ReFsChecksums.ComputeCrc32C(page, zeroInit: false);

        // Populate SelfDescriptor
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan((int)selfOff + 0x00, 8), physicalLcn);
        page[(int)selfOff + 0x22] = 1; // ChecksumType = 1 (CRC-32C)
        page[(int)selfOff + 0x23] = 8; // ChecksumOffset from +0x20
        BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan((int)selfOff + 0x24, 2), 4);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan((int)selfOff + 0x28, 4), crc32c);
        return page;
    }

    private static byte[] FinalizeSuperblockPage(byte[] template, ulong physicalLcn, uint selfOff, uint selfLen)
    {
        var page = (byte[])template.Clone();
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x20, 8), physicalLcn);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x28, 8), 0UL);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x30, 8), 0UL);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x38, 8), 0UL);

        page.AsSpan((int)selfOff, (int)selfLen).Clear();
        var crc32c = ReFsChecksums.ComputeCrc32C(page, zeroInit: false);

        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan((int)selfOff + 0x00, 8), physicalLcn);
        page[(int)selfOff + 0x22] = 1;
        page[(int)selfOff + 0x23] = 8;
        BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan((int)selfOff + 0x24, 2), 4);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan((int)selfOff + 0x28, 4), crc32c);
        return page;
    }

    private static MutableBandState CloneBandState(MutableBandState src) => new()
    {
        Band = src.Band,
        ContainerId = src.ContainerId,
        Flags14 = src.Flags14,
        RawContainerKey = (byte[])src.RawContainerKey.Clone(),
        RawContainerValue = (byte[])src.RawContainerValue.Clone(),
        HasBitmap = src.HasBitmap,
        BitmapBytes = src.BitmapBytes is not null ? (byte[])src.BitmapBytes.Clone() : null,
        MedRowType12 = src.MedRowType12,
        MedField14 = src.MedField14,
        MedPinned16 = src.MedPinned16,
        IsFullDataShortRun = src.IsFullDataShortRun,
        IsDelegatedShortRun = src.IsDelegatedShortRun,
        IsAllFreeShortRun = src.IsAllFreeShortRun
    };

    private static MutableBandState MakeFreeBandState(ulong band, ulong cid, byte[] rawKey, byte[] rawVal) => new()
    {
        Band = band,
        ContainerId = cid,
        Flags14 = FlagFreeContainer,
        RawContainerKey = (byte[])rawKey.Clone(),
        RawContainerValue = (byte[])rawVal.Clone(),
        HasBitmap = false,
        IsAllFreeShortRun = true,
        MedRowType12 = 2,
        MedField14 = 0x0200,
        MedPinned16 = 0
    };

    private static MutableBandState MakeDelegatedPoolBandState(ulong band, ulong cid, uint f14, byte[] rawKey, byte[] rawVal) => new()
    {
        Band = band,
        ContainerId = cid,
        Flags14 = f14,
        RawContainerKey = (byte[])rawKey.Clone(),
        RawContainerValue = (byte[])rawVal.Clone(),
        HasBitmap = false,
        IsDelegatedShortRun = true,
        MedRowType12 = 2,
        MedField14 = 0x0200,
        MedPinned16 = 0xFFFF
    };

    private static MutableBandState MakeTailSystemBandState(ulong band, ulong cid, byte[] rawKey, byte[] rawVal, uint cpc)
    {
        var bm = new byte[2048];
        // Last 4 clusters of the band [cpc - 4 .. cpc - 1] hold Backup SUPB2, Backup SUPB1, Backup VBR (+1 reserved)
        SetBits(bm, (int)cpc - 4, 4);
        return new MutableBandState
        {
            Band = band,
            ContainerId = cid,
            Flags14 = FlagSystemFixed,
            RawContainerKey = (byte[])rawKey.Clone(),
            RawContainerValue = (byte[])rawVal.Clone(),
            HasBitmap = true,
            BitmapBytes = bm,
            MedRowType12 = 1,
            MedField14 = 0x0218,
            MedPinned16 = 4
        };
    }

    private static MutableBandState MakeCheckpointBandState(ulong band, ulong cid, byte[] rawKey, byte[] rawVal, int chkpOffsetInBand)
    {
        var bm = new byte[2048];
        SetBits(bm, chkpOffsetInBand, 4);
        return new MutableBandState
        {
            Band = band,
            ContainerId = cid,
            Flags14 = FlagSystemFixed,
            RawContainerKey = (byte[])rawKey.Clone(),
            RawContainerValue = (byte[])rawVal.Clone(),
            HasBitmap = true,
            BitmapBytes = bm,
            MedRowType12 = 1,
            MedField14 = 0x0218,
            MedPinned16 = 4
        };
    }

    private static List<ReFsBPlusPage> CollectAllTreePages(
        ReFsVolumeReader reader,
        ReFsPageReference rootRef,
        bool isPhysical,
        ReFsVbr vbr,
        Dictionary<ulong, ReFsContainerMapping> ctMap)
    {
        var list = new List<ReFsBPlusPage>();
        var queue = new Queue<ReFsPageReference>();
        var seen = new HashSet<ulong>();
        queue.Enqueue(rootRef);
        while (queue.Count > 0)
        {
            var pr = queue.Dequeue();
            if (pr.IsEmpty || !seen.Add(pr.Lcn0)) continue;
            var page = reader.ReadBPlusPage(pr, isPhysical, vbr, ctMap, out _);
            list.Add(page);
            if (page.TreeLevel > 0)
            {
                foreach (var row in page.Rows)
                {
                    if (!row.IsDeleted && row.Value.Length >= 0x28)
                    {
                        var child = ReFsVolumeReader.ParsePageReference(row.Value, 0, row.Value.Length);
                        if (!child.IsEmpty) queue.Enqueue(child);
                    }
                }
            }
        }
        return list;
    }

    private static byte[] MakeRangeKey(ulong startCluster, ulong lengthClusters)
    {
        var key = new byte[16];
        BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(0, 8), startCluster);
        BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(8, 8), lengthClusters);
        return key;
    }

    private static int FindAlignedFreeRun(ReadOnlySpan<byte> bitmap, int runLen, int alignment)
    {
        var totalBits = bitmap.Length * 8;
        for (var pos = 0; pos + runLen <= totalBits; pos += alignment)
        {
            var allFree = true;
            for (var k = 0; k < runLen; k++)
            {
                var bitIdx = pos + k;
                if ((bitmap[bitIdx >> 3] & (1 << (bitIdx & 7))) != 0)
                {
                    allFree = false;
                    break;
                }
            }
            if (allFree) return pos;
        }
        return -1;
    }

    private static void SetBits(Span<byte> bitmap, int startBit, int count)
    {
        for (var i = 0; i < count; i++)
        {
            var b = startBit + i;
            bitmap[b >> 3] |= (byte)(1 << (b & 7));
        }
    }

    private static void ClearBits(Span<byte> bitmap, int startBit, int count)
    {
        for (var i = 0; i < count; i++)
        {
            var b = startBit + i;
            bitmap[b >> 3] &= (byte)~(1 << (b & 7));
        }
    }

    private static ulong CountSetBits(ReadOnlySpan<byte> bytes)
    {
        ulong total = 0;
        var i = 0;
        while (i + 8 <= bytes.Length)
        {
            total += (ulong)BitOperations.PopCount(BinaryPrimitives.ReadUInt64LittleEndian(bytes.Slice(i, 8)));
            i += 8;
        }
        while (i < bytes.Length)
        {
            total += (ulong)BitOperations.PopCount(bytes[i++]);
        }
        return total;
    }

    private static ReFsInPlaceShrinkPlan EmptyBlockedPlan(ulong oldSize, ulong targetSize, IReadOnlyList<string> blockers) =>
        new(false, blockers, oldSize, targetSize, 0, 0, 0, 0, 0, 0, 0, Guid.Empty, [], 0, 0, false, false, 0);
}
