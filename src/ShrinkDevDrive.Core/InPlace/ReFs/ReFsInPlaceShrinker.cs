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
    private const ulong UndoJournalSafetyHeadroomBytes = 32UL * OneMiB;
    private const int ContainerCopyBufferBytes = 16 * 1024 * 1024; // 16 MiB sequential NVMe copy buffer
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
        private readonly ulong _originalHostFileLength;
        private readonly byte[] _preImageBuf;

        public JournaledVhdxDevice(VhdxRawDisk vhdx, UndoJournal journal)
        {
            _vhdx = vhdx;
            _journal = journal;
            _originalHostFileLength = journal.OriginalFileLength;
            _preImageBuf = new byte[Math.Min((int)vhdx.BlockSizeBytes, ContainerCopyBufferBytes)];
        }

        public ulong VirtualDiskSizeBytes => _vhdx.VirtualDiskSizeBytes;
        public uint LogicalSectorSizeBytes => _vhdx.LogicalSectorSizeBytes;
        public uint PhysicalSectorSizeBytes => _vhdx.PhysicalSectorSizeBytes;
        public bool IsReadOnly => _vhdx.IsReadOnly;

        public void Read(ulong virtualOffset, Span<byte> destination) => _vhdx.Read(virtualOffset, destination);

        public void RecordRawPreImageIfWithinOriginal(ulong hostOffset, byte[] originalBytes)
        {
            if (originalBytes.Length == 0 || hostOffset >= _originalHostFileLength)
            {
                return;
            }
            var len = (int)Math.Min((ulong)originalBytes.Length, _originalHostFileLength - hostOffset);
            _journal.RecordPreImage(hostOffset, originalBytes.AsSpan(0, len));
        }

        /// <summary>
        /// WAL batch barrier: logs pre-images for an entire virtual range (e.g. a 64 MiB container destination band)
        /// and flushes the UndoJournal once to disk before the caller overwrites the target sectors.
        /// </summary>
        public void PreJournalVirtualRangeAndFlush(ulong virtualOffset, ulong length)
        {
            if (length == 0) return;
            RecordVirtualRangePreImages(virtualOffset, length);
            _journal.Flush();
        }

        /// <summary>
        /// WAL batch barrier: logs pre-images for a collection of virtual ranges (e.g. a rebuilt B+ tree or
        /// Checkpoints/Superblocks/VBRs) and flushes the UndoJournal once to disk before mutating any sector.
        /// </summary>
        public void PreJournalVirtualRangesAndFlush(IEnumerable<(ulong VirtualOffset, int Length)> ranges)
        {
            var recordedAny = false;
            foreach (var (vOff, len) in ranges)
            {
                if (len <= 0) continue;
                if (RecordVirtualRangePreImages(vOff, (ulong)len))
                {
                    recordedAny = true;
                }
            }
            if (recordedAny)
            {
                _journal.Flush();
            }
        }

        public void WritePreJournaled(ulong virtualOffset, ReadOnlySpan<byte> source)
        {
            if (source.IsEmpty) return;
            _vhdx.Write(virtualOffset, source);
        }

        public void Write(ulong virtualOffset, ReadOnlySpan<byte> source)
        {
            if (source.IsEmpty) return;

            // Strict WAL invariant for non-batched writes (e.g., GPT/PMBR updates):
            // log pre-image and flush UndoJournal to disk BEFORE mutating target sectors.
            if (RecordVirtualRangePreImages(virtualOffset, (ulong)source.Length))
            {
                _journal.Flush();
            }

            _vhdx.Write(virtualOffset, source);
        }

        public void Flush() => _vhdx.FlushWithJournal(
            onBeforeRawFileOverwrite: RecordRawPreImageIfWithinOriginal,
            onWalBarrier: () => _journal.Flush());

        private bool RecordVirtualRangePreImages(ulong virtualOffset, ulong length)
        {
            var remaining = length;
            var cur = virtualOffset;
            var blkSize = (ulong)_vhdx.BlockSizeBytes;
            var recordedAny = false;

            while (remaining > 0)
            {
                var blockIdx = cur / blkSize;
                var inBlk = cur % blkSize;
                var chunk = Math.Min(remaining, blkSize - inBlk);
                var mapping = _vhdx.GetPayloadBlockMapping(blockIdx);

                if (mapping.State == VhdxBatPayloadState.FullyPresent)
                {
                    var hostOff = mapping.HostFileOffsetBytes + inBlk;
                    if (hostOff < _originalHostFileLength)
                    {
                        var clampedChunk = Math.Min(chunk, _originalHostFileLength - hostOff);
                        ulong subOff = 0;
                        while (subOff < clampedChunk)
                        {
                            var sliceLen = (int)Math.Min((ulong)_preImageBuf.Length, clampedChunk - subOff);
                            var slice = _preImageBuf.AsSpan(0, sliceLen);
                            _vhdx.ReadRawHostFile(hostOff + subOff, slice);
                            _journal.RecordPreImage(hostOff + subOff, slice);
                            recordedAny = true;
                            subOff += (ulong)sliceLen;
                        }
                    }
                }

                cur += chunk;
                remaining -= chunk;
            }

            return recordedAny;
        }

        public void Dispose() { }
    }

    internal enum MediumShortRunKind
    {
        None = 0,
        AllFree = 1,
        Delegated = 2,
        FullData = 3,
        FullPinned = 4,
        FlaggedFree = 5,
        FlaggedFull = 6,
        Unknown = 7
    }

    internal sealed class MutableBandState
    {
        public ulong Band;
        public ulong ContainerId;
        public uint Flags14;
        public byte[] RawContainerKey = [];
        public byte[] RawContainerValue = [];

        // MediumAlloc state for this physical band
        public bool HasBitmap;
        public byte[]? BitmapBytes; // 2048 bytes when HasBitmap == true
        public ushort MedRowType12; // 1 = normal bitmap, 5/9 = MLog bitmap, 2 = short run, 6/10 = flagged short run
        public ushort MedField14;   // 0x0218 for bitmap, 0x0200 for short run
        public ushort MedPinned16;  // m16 (pinned clusters for bitmap/FullPinned, 0xFFFF for delegated short run, 0 for free/full data)
        public MediumShortRunKind ShortRunKind;

        public bool IsFullDataShortRun => ShortRunKind == MediumShortRunKind.FullData;
        public bool IsDelegatedShortRun => ShortRunKind == MediumShortRunKind.Delegated;
        public bool IsAllFreeShortRun => ShortRunKind == MediumShortRunKind.AllFree;

        public ulong AllocatedClusters => HasBitmap && BitmapBytes is not null
            ? CountSetBits(BitmapBytes)
            : ShortRunKind switch
            {
                MediumShortRunKind.AllFree or MediumShortRunKind.FlaggedFree => 0UL,
                MediumShortRunKind.Delegated
                    or MediumShortRunKind.FullData
                    or MediumShortRunKind.FullPinned
                    or MediumShortRunKind.FlaggedFull => 16384UL,
                _ => 16384UL // Conservative default: never treat an unclassified band as empty/reclaimable.
            };
    }

    /// <summary>
    /// Classifies a 24-byte (non-bitmap) ReFS 3.14 MediumAlloc short-run leaf row.
    /// Empirically verified against Windows 11 Build 26300 ReFS 3.14:
    /// - m12 == 0x0002, m10 == 0, m16 == 0xFFFF -> Delegated sub-allocator band(s) (sysReserved += bandCount * cpc)
    /// - m12 == 0x0002, m10 &gt; 0, m16 == 0      -> AllFree band(s) (totalFree += bandCount * cpc)
    /// - m12 == 0x0002, m10 == 0, m16 == 0      -> FullData band(s) (f14=0x4000)
    /// - (m12 &amp; 0x0002) != 0, m10 == 0, 0 &lt; m16 &lt; 0xFFFF, bandCount == 1
    ///                                          -> FullPinned single band (e.g. f14=0x4001 with m16=0x0074; sysReserved += m16)
    /// - m12 != 0x0002 &amp;&amp; (m12 &amp; 0x0002) != 0 (e.g. m12=0x0006/0x000A)
    ///                                          -> FlaggedFree (m10 &gt; 0, m16 == 0) or FlaggedFull (m10 == 0, m16 in {0, 0xFFFF})
    /// Any other encoding returns Unknown so pre-check blocks safely and BuildMediumAllocatorLeafRows fails loudly.
    /// </summary>
    internal static MediumShortRunKind ClassifyMediumShortRun(
        ushort m10,
        ushort m12,
        ushort m14,
        ushort m16,
        ulong bandCount)
    {
        _ = m14;
        if (bandCount == 0 || (m12 & 0x0002) == 0)
        {
            return MediumShortRunKind.Unknown;
        }

        if (m12 == 0x0002)
        {
            if (m16 == 0xFFFF && m10 == 0) return MediumShortRunKind.Delegated;
            if (m16 == 0 && m10 > 0) return MediumShortRunKind.AllFree;
            if (m16 == 0 && m10 == 0) return MediumShortRunKind.FullData;
            if (m16 > 0 && m16 < 0xFFFF && m10 == 0 && bandCount == 1) return MediumShortRunKind.FullPinned;
            return MediumShortRunKind.Unknown;
        }

        // Flagged short-run variants (e.g. m12 == 0x0006 or 0x000A, analogous to bitmap m12 == 5/9).
        if (m16 == 0 && m10 > 0) return MediumShortRunKind.FlaggedFree;
        if ((m16 == 0 || m16 == 0xFFFF) && m10 == 0) return MediumShortRunKind.FlaggedFull;
        if (m16 > 0 && m16 < 0xFFFF && m10 == 0 && bandCount == 1) return MediumShortRunKind.FullPinned;
        return MediumShortRunKind.Unknown;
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
                    var m14 = BinaryPrimitives.ReadUInt16LittleEndian(row.Value.AsSpan(0x14, 2));
                    var m16 = BinaryPrimitives.ReadUInt16LittleEndian(row.Value.AsSpan(0x16, 2));
                    var shortKind = ClassifyMediumShortRun(m10, m12, m14, m16, lenCl / cpc);
                    if (shortKind == MediumShortRunKind.FullData || (shortKind == MediumShortRunKind.FlaggedFull && m16 == 0))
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
        bool allowLiveMountedSampling = false,
        bool reclaimFreeLowRegionVhdxBlocks = true)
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

        var cpc = vbr.ClustersPerContainer;
        var bandBytes = vbr.BytesPerContainer;
        var reclaimedPoolBytes = (ulong)(buildPlan.ReclaimedContainerAllocBands.Count + buildPlan.ReclaimedSmallAllocBands.Count)
            * bandBytes;

        ulong highRegionVhdxHostBytes = 0;
        ulong unmappedLowRegionVhdxBlocks = 0;
        ulong estimatedLowRegionHostBytesReclaimed = 0;
        ulong estimatedHighRegionHostBytesReclaimed = 0;
        ulong estimatedHostReclaim = 0;
        ulong estimatedStage2HostBlocksToMove = 0;
        ulong estimatedStage2HostMoveBytes = 0;
        ulong estimatedUndoBytes;

        if (device is VhdxRawDisk vhdxDev)
        {
            var blockSize = (ulong)vhdxDev.BlockSizeBytes;
            var newPayloadBlocks = VhdxRawDisk.ComputePayloadBlockCount(targetVirtualDiskSizeBytes, vhdxDev.BlockSizeBytes);

            var lowPresentBlocks = new List<(ulong PayloadIdx, int BatIdx, ulong HostOffset)>();
            foreach (var blk in vhdxDev.EnumeratePresentBlocks())
            {
                if (blk.PayloadBlockIndex >= newPayloadBlocks)
                {
                    highRegionVhdxHostBytes += blockSize;
                }
                else
                {
                    lowPresentBlocks.Add((blk.PayloadBlockIndex, blk.BatEntryIndex, blk.HostFileOffsetBytes));
                }
            }

            // Compute exact Stage 1 relocation destination pre-image bytes (only FullyPresent slices)
            // and exact newly allocated low-region VHDX blocks (NotPresent destination/tail/GPT blocks).
            ulong relocPreImageBytes = 0;
            var newlyAllocatedLowBlocks = new HashSet<ulong>();
            foreach (var reloc in buildPlan.Relocations)
            {
                if (reloc.AllocatedClusters == 0) continue;
                var vStart = partOffset + reloc.DestinationBand * bandBytes;
                var vEnd = vStart + bandBytes;
                var cur = vStart;
                while (cur < vEnd)
                {
                    var blkIdx = cur / blockSize;
                    var inBlk = cur % blockSize;
                    var chunk = Math.Min(vEnd - cur, blockSize - inBlk);
                    if (blkIdx < newPayloadBlocks)
                    {
                        var mapping = vhdxDev.GetPayloadBlockMapping(blkIdx);
                        if (mapping.State == VhdxBatPayloadState.FullyPresent)
                        {
                            relocPreImageBytes += chunk;
                        }
                        else
                        {
                            newlyAllocatedLowBlocks.Add(blkIdx);
                        }
                    }
                    cur += chunk;
                }
            }

            // Tail Backup SUPB/VBR & Backup GPT writes at the new disk end may allocate up to 1-2 new blocks if currently NotPresent
            var newTailStart = partOffset + (targetTotalContainers - 1) * bandBytes + (cpc - 4) * ClusterSize4K;
            var newTailBlk = newTailStart / blockSize;
            if (newTailBlk < newPayloadBlocks && vhdxDev.GetPayloadBlockMapping(newTailBlk).State != VhdxBatPayloadState.FullyPresent)
            {
                newlyAllocatedLowBlocks.Add(newTailBlk);
            }
            if (newPayloadBlocks > 0)
            {
                var backupGptBlk = newPayloadBlocks - 1;
                if (vhdxDev.GetPayloadBlockMapping(backupGptBlk).State != VhdxBatPayloadState.FullyPresent)
                {
                    newlyAllocatedLowBlocks.Add(backupGptBlk);
                }
            }

            // Compute provably-free low bands and low-region unmappable VHDX blocks
            HashSet<ulong> lowBlocksToUnmapSet = [];
            if (reclaimFreeLowRegionVhdxBlocks && !vhdxDev.LeaveBlocksAllocated && blockers.Count == 0)
            {
                var finalCaBands = buildPlan.FinalContainerAllocBitmaps.Keys.Select(k => k / cpc).ToHashSet();
                var finalSaBands = buildPlan.FinalSmallAllocBitmaps.Keys.Select(k => k / cpc).ToHashSet();
                var provablyFreeBands = ComputeProvablyFreeLowBands(
                    buildPlan.FinalBandsByIndex,
                    targetTotalContainers,
                    buildPlan.Relocations,
                    buildPlan.FinalChkp0Lcn / cpc,
                    buildPlan.FinalChkp1Lcn / cpc,
                    finalCaBands,
                    finalSaBands,
                    visitedSystemTreeBands: null);

                var unmappableLowBlocks = FindUnmappableLowRegionVhdxBlocks(
                    partOffset,
                    targetTotalContainers,
                    bandBytes,
                    vhdxDev.BlockSizeBytes,
                    targetVirtualDiskSizeBytes,
                    provablyFreeBands,
                    blk => vhdxDev.GetPayloadBlockMapping(blk).State);

                unmappedLowRegionVhdxBlocks = (ulong)unmappableLowBlocks.Count;
                estimatedLowRegionHostBytesReclaimed = unmappedLowRegionVhdxBlocks * blockSize;
                lowBlocksToUnmapSet = unmappableLowBlocks.ToHashSet();
            }

            var newRelocHostBytesAllocated = (ulong)newlyAllocatedLowBlocks.Count * blockSize;
            if (!vhdxDev.LeaveBlocksAllocated)
            {
                if (highRegionVhdxHostBytes >= newRelocHostBytesAllocated)
                {
                    estimatedHighRegionHostBytesReclaimed = highRegionVhdxHostBytes - newRelocHostBytesAllocated;
                    estimatedHostReclaim = estimatedHighRegionHostBytesReclaimed + estimatedLowRegionHostBytesReclaimed;
                }
                else
                {
                    var deficit = newRelocHostBytesAllocated - highRegionVhdxHostBytes;
                    estimatedHighRegionHostBytesReclaimed = 0;
                    estimatedHostReclaim = estimatedLowRegionHostBytesReclaimed > deficit
                        ? estimatedLowRegionHostBytesReclaimed - deficit
                        : 0UL;
                }

                // Exact Stage 2 host compaction simulation on the projected post-Stage-1 BAT
                var simulatedRetained = new List<(ulong PayloadIdx, int BatIdx, ulong HostOffset)>(lowPresentBlocks.Count + newlyAllocatedLowBlocks.Count);
                foreach (var item in lowPresentBlocks)
                {
                    if (!lowBlocksToUnmapSet.Contains(item.PayloadIdx))
                    {
                        simulatedRetained.Add(item);
                    }
                }

                var simNextHostOff = ((vhdxDev.HostFileSizeBytes + OneMiB - 1) / OneMiB) * OneMiB;
                foreach (var newBlk in newlyAllocatedLowBlocks.OrderBy(x => x))
                {
                    simulatedRetained.Add((newBlk, vhdxDev.PayloadBlockToBatIndex(newBlk), simNextHostOff));
                    simNextHostOff += blockSize;
                }

                var simStage1HostLen = newlyAllocatedLowBlocks.Count > 0 ? simNextHostOff : vhdxDev.HostFileSizeBytes;
                try
                {
                    var stage2Sim = VhdxRawDisk.ComputeHostCompactionPlan(
                        vhdxDev.ReservedSystemRegions,
                        simStage1HostLen,
                        vhdxDev.BlockSizeBytes,
                        simulatedRetained);
                    estimatedStage2HostBlocksToMove = (ulong)stage2Sim.Moves.Count;
                    estimatedStage2HostMoveBytes = stage2Sim.TotalBytesToMove;
                }
                catch
                {
                    // On a live mounted VHDX with transient pending BAT updates, skip compaction simulation gracefully.
                }
            }

            var ctPagesEst = ((targetTotalContainers + 79) / 80 + 8) * 2;
            var metadataEstBytes = (ctPagesEst + 256) * (ulong)PageSize;
            var batAndHeaderBytes = (ulong)vhdxDev.BatRegionLength + 64UL * 1024;
            estimatedUndoBytes = relocPreImageBytes + metadataEstBytes + batAndHeaderBytes + UndoJournalSafetyHeadroomBytes;
        }
        else
        {
            var ctPagesEst = ((targetTotalContainers + 79) / 80 + 8) * 2;
            var metadataEstBytes = (ctPagesEst + 256) * (ulong)PageSize;
            estimatedUndoBytes = buildPlan.TotalRelocationDataBytes + metadataEstBytes + UndoJournalSafetyHeadroomBytes;
        }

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
            IsLiveMountedSampling: isLiveSample,
            UnmappedLowRegionVhdxBlocks: unmappedLowRegionVhdxBlocks,
            EstimatedLowRegionHostBytesReclaimed: estimatedLowRegionHostBytesReclaimed,
            EstimatedHighRegionHostBytesReclaimed: estimatedHighRegionHostBytesReclaimed,
            EstimatedStage2HostBlocksToMove: estimatedStage2HostBlocksToMove,
            EstimatedStage2HostMoveBytes: estimatedStage2HostMoveBytes);
    }

    /// <summary>
    /// Executes an offline two-stage in-place ReFS 3.14 + GPT + VHDX shrink on a detached .vhdx file
    /// with full Stage 1A + Stage 2 checkpointed resumability:
    /// Stage 1 (UndoJournal-protected): periodic/pause-checkpointed container relocation, metadata pool reclamation,
    /// Stage 1B atomic 13-tree/GPT/VHDX logical shrink commit, full 13-tree Merkle audit, and optional real refs.sys mount validation.
    /// Stage 2 (after Stage 1 commits &amp; deletes UndoJournal): batched crash-safe host block compaction with
    /// tiny per-batch BAT+Header mini-journal (.shrink-compact-undo), durable checkpoint updates, and safe host tail truncation.
    /// </summary>
    public ReFsInPlaceShrinkResult ShrinkVhdx(ReFsInPlaceShrinkOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var fullVhdxPath = Path.GetFullPath(options.VhdxPath);
        if (!File.Exists(fullVhdxPath))
        {
            throw new FileNotFoundException($"VHDX not found: {fullVhdxPath}", fullVhdxPath);
        }

        var journalPath = string.IsNullOrWhiteSpace(options.UndoJournalPath)
            ? fullVhdxPath + UndoJournal.DefaultFileExtension
            : Path.GetFullPath(options.UndoJournalPath);
        var checkpointPath = ResolveCheckpointPath(fullVhdxPath, journalPath, options.CheckpointPath);

        return ExecuteShrinkOrResumeCore(
            fullVhdxPath: fullVhdxPath,
            targetVirtualDiskSizeBytes: options.TargetVirtualDiskSizeBytes,
            reclaimExcessMetadataPools: options.ReclaimExcessMetadataPools,
            reclaimFreeLowRegionVhdxBlocks: options.ReclaimFreeLowRegionVhdxBlocks,
            compactHostVhdxFile: options.CompactHostVhdxFile,
            journalPath: journalPath,
            checkpointPath: checkpointPath,
            mountMetadata: options.MountMetadata ?? new ShrinkResumeMountMetadata(),
            resumeCheckpoint: null,
            faultInjectionHook: options.FaultInjectionHook,
            postShrinkMountValidator: options.PostShrinkMountValidator,
            preRollbackCleanup: options.PreRollbackCleanup,
            preStage2Detach: options.PreStage2Detach,
            progress: options.Progress,
            cancellationToken: options.CancellationToken,
            pauseToken: options.PauseToken,
            preserveCheckpointOnCancel: options.PreserveCheckpointOnCancel,
            stage1CheckpointIntervalContainers: options.Stage1CheckpointIntervalContainers,
            stage2CompactionBatchSizeBlocks: options.Stage2CompactionBatchSizeBlocks);
    }

    /// <summary>
    /// Resumes an interrupted or paused offline ReFS 3.14 in-place shrink from a verified .shrink-resume.json checkpoint.
    /// Strictly validates the VHDX header fingerprint (SequenceNumber, FileWriteGuid, DataWriteGuid, HostFileLength)
    /// before mutating any byte, refuses half-written Stage 1B metadata commits (requiring UndoJournal rollback),
    /// seamlessly continues Stage 1A via UndoJournal.OpenForAppend skipping already-relocated containers,
    /// or resumes Stage 2 batched host compaction from remaining high-offset blocks.
    /// </summary>
    public ReFsInPlaceShrinkResult ResumeVhdx(ReFsInPlaceResumeOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var fullCheckpointPath = Path.GetFullPath(options.CheckpointPath);
        var cp = ShrinkResumeCheckpoint.Load(fullCheckpointPath);
        var fullVhdxPath = Path.GetFullPath(cp.VhdxPath);

        if (!File.Exists(fullVhdxPath))
        {
            throw new FileNotFoundException($"Target VHDX referenced by checkpoint not found: '{fullVhdxPath}'.", fullVhdxPath);
        }

        if (cp.Phase == ShrinkResumePhase.Stage1CommittingMetadata)
        {
            throw new ResumeRequiresRollbackException(
                fullCheckpointPath,
                cp.UndoJournalPath,
                $"[{ResumeRequiresRollbackException.DefaultErrorCode}] Checkpoint '{fullCheckpointPath}' was interrupted during the Stage 1B atomic metadata commit window. " +
                "Direct resume is forbidden to prevent metadata inconsistency; roll back via the Undo Journal (.shrink-undo) to restore the byte-identical original VHDX.");
        }

        var journalPath = !string.IsNullOrWhiteSpace(cp.UndoJournalPath)
            ? Path.GetFullPath(cp.UndoJournalPath)
            : fullVhdxPath + UndoJournal.DefaultFileExtension;

        var mountMetadata = new ShrinkResumeMountMetadata(
            WasAlreadyAttached: cp.WasAlreadyAttached,
            OriginalMountPaths: cp.OriginalMountPaths,
            WasAutoAttach: cp.WasAutoAttach,
            WasTrustedDevDrive: cp.WasTrustedDevDrive,
            IsDevDrive: cp.IsDevDrive,
            RestoreDriveLetter: cp.RestoreDriveLetter);

        return ExecuteShrinkOrResumeCore(
            fullVhdxPath: fullVhdxPath,
            targetVirtualDiskSizeBytes: cp.TargetVirtualDiskSizeBytes,
            reclaimExcessMetadataPools: cp.ReclaimExcessMetadataPools,
            reclaimFreeLowRegionVhdxBlocks: cp.ReclaimFreeLowRegionVhdxBlocks,
            compactHostVhdxFile: cp.CompactHostVhdxFile,
            journalPath: journalPath,
            checkpointPath: fullCheckpointPath,
            mountMetadata: mountMetadata,
            resumeCheckpoint: cp,
            faultInjectionHook: options.FaultInjectionHook,
            postShrinkMountValidator: options.PostShrinkMountValidator,
            preRollbackCleanup: options.PreRollbackCleanup,
            preStage2Detach: options.PreStage2Detach,
            progress: options.Progress,
            cancellationToken: options.CancellationToken,
            pauseToken: options.PauseToken,
            preserveCheckpointOnCancel: options.PreserveCheckpointOnCancel,
            stage1CheckpointIntervalContainers: options.Stage1CheckpointIntervalContainers,
            stage2CompactionBatchSizeBlocks: options.Stage2CompactionBatchSizeBlocks);
    }

    private ReFsInPlaceShrinkResult ExecuteShrinkOrResumeCore(
        string fullVhdxPath,
        ulong targetVirtualDiskSizeBytes,
        bool reclaimExcessMetadataPools,
        bool reclaimFreeLowRegionVhdxBlocks,
        bool compactHostVhdxFile,
        string journalPath,
        string checkpointPath,
        ShrinkResumeMountMetadata mountMetadata,
        ShrinkResumeCheckpoint? resumeCheckpoint,
        Action<string>? faultInjectionHook,
        Action<string>? postShrinkMountValidator,
        Action<string>? preRollbackCleanup,
        Action<string>? preStage2Detach,
        IProgress<ReFsInPlaceShrinkProgress>? progress,
        CancellationToken cancellationToken,
        CancellationToken pauseToken,
        bool preserveCheckpointOnCancel,
        int stage1CheckpointIntervalContainers,
        int stage2CompactionBatchSizeBlocks)
    {
        var ct = cancellationToken;
        if (!preserveCheckpointOnCancel)
        {
            ct.ThrowIfCancellationRequested();
        }

        var isResume = resumeCheckpoint is not null;
        var notes = new List<string>();
        var createdUtc = resumeCheckpoint?.CreatedUtc ?? DateTimeOffset.UtcNow;
        var originalHostSize = resumeCheckpoint?.OriginalHostFileSizeBytes ?? (ulong)new FileInfo(fullVhdxPath).Length;
        var rollbackEntries = 0;

        ShrinkResumeCheckpoint? activeCheckpoint = resumeCheckpoint;
        ReFsInPlaceShrinkResult stage1Result;
        ulong stage1JournalPeakBytes = resumeCheckpoint?.Stage1UndoJournalPeakBytes ?? 0;
        ulong unmappedLowBatBlocks = resumeCheckpoint?.UnmappedLowRegionVhdxBlocks ?? 0;
        ulong lowRegionHostBytesReclaimed = resumeCheckpoint?.LowRegionHostBytesReclaimed ?? 0;
        var skippedAlreadyRelocatedContainers = 0;
        ulong stage2PriorCompletedBlocks = 0;
        ulong? stage2OverallTotalBlocks = null;

        if (resumeCheckpoint is { Phase: ShrinkResumePhase.Stage2CompactingHost })
        {
            // Self-heal any interrupted mini BAT journal (.shrink-compact-undo) BEFORE validating fingerprint!
            var miniUndoPath = GetCompactUndoPath(fullVhdxPath, checkpointPath);
            if (File.Exists(miniUndoPath))
            {
                var miniInfo = UndoJournal.Inspect(miniUndoPath);
                if (miniInfo.IsHeaderValid && miniInfo.ValidEntryCount > 0)
                {
                    var recovered = UndoJournal.Rollback(miniUndoPath, fullVhdxPath);
                    notes.Add($"Recovered interrupted Stage 2 mini BAT journal '{Path.GetFileName(miniUndoPath)}' ({recovered} frame(s) replayed).");
                }
                try { File.Delete(miniUndoPath); } catch { /* best effort */ }
            }

            // Strictly validate VHDX fingerprint before resuming Stage 2
            using (var checkVhdx = VhdxRawDisk.OpenReadOnly(fullVhdxPath))
            {
                resumeCheckpoint.ValidateFingerprintOrThrow(checkpointPath, checkVhdx);
            }

            stage2PriorCompletedBlocks = resumeCheckpoint.Stage2CompletedBlocksMoved;
            stage2OverallTotalBlocks = resumeCheckpoint.Stage2TotalBlocksToMove;
            notes.Add(
                $"Resuming Stage 2 host compaction from checkpoint '{Path.GetFileName(checkpointPath)}' " +
                $"({stage2PriorCompletedBlocks:N0}/{stage2OverallTotalBlocks:N0} host block(s) already committed).");

            stage1Result = new ReFsInPlaceShrinkResult(
                Succeeded: true,
                OldVirtualDiskSizeBytes: resumeCheckpoint.OriginalVirtualDiskSizeBytes,
                NewVirtualDiskSizeBytes: resumeCheckpoint.TargetVirtualDiskSizeBytes,
                OldHostFileSizeBytes: originalHostSize,
                NewHostFileSizeBytes: resumeCheckpoint.ExpectedHostFileLength,
                OldTotalContainers: resumeCheckpoint.OldTotalContainers,
                NewTotalContainers: resumeCheckpoint.NewTotalContainers,
                ContainersRelocated: resumeCheckpoint.CompletedContainerCount,
                DataBytesRelocated: resumeCheckpoint.DataBytesRelocated,
                ReclaimedEmptyContainerAllocBands: resumeCheckpoint.ReclaimedEmptyContainerAllocBands,
                ReclaimedEmptySmallAllocBands: resumeCheckpoint.ReclaimedEmptySmallAllocBands,
                PostShrinkChecksumsVerified: resumeCheckpoint.PostShrinkChecksumsVerified,
                PostShrinkChecksumsFailed: 0,
                RolledBack: false,
                RollbackEntriesReplayed: 0,
                Notes: notes,
                MountVerificationPassed: resumeCheckpoint.MountVerificationPassed,
                ReclaimedMetadataPoolBytes: resumeCheckpoint.ReclaimedMetadataPoolBytes,
                UnmappedLowRegionVhdxBlocks: unmappedLowBatBlocks,
                LowRegionHostBytesReclaimed: lowRegionHostBytesReclaimed,
                Stage1UndoJournalPeakBytes: stage1JournalPeakBytes,
                ResumedFromCheckpoint: true,
                SkippedAlreadyRelocatedContainers: resumeCheckpoint.CompletedContainerCount,
                Stage2ResumedFromCompletedBlocks: stage2PriorCompletedBlocks);
        }
        else
        {
            // =========================================================================
            // STAGE 1: UndoJournal-protected logical shrink + refs.sys mount validation
            //          (NO host block compaction, NO SetLength tail truncation!)
            // =========================================================================
            progress?.Report(new ReFsInPlaceShrinkProgress(
                ReFsInPlaceShrinkPhase.PreCheck, 3, 0, 0, 0, 0,
                isResume
                    ? "Stage 1 (Resume): Validating VHDX header fingerprint, Undo Journal CRC, and ReFS 3.14 baseline..."
                    : "Stage 1: Verifying VHDX, GPT, and ReFS 3.14 baseline checksums..."));

            UndoJournal? journal = null;
            try
            {
                if (resumeCheckpoint is not null)
                {
                    // Validate fingerprint strictly BEFORE opening journal or mutating anything
                    using (var roCheck = VhdxRawDisk.OpenReadOnly(fullVhdxPath))
                    {
                        resumeCheckpoint.ValidateFingerprintOrThrow(checkpointPath, roCheck);
                    }

                    progress?.Report(new ReFsInPlaceShrinkProgress(
                        ReFsInPlaceShrinkPhase.CreatingUndoJournal, 6,
                        resumeCheckpoint.CompletedContainerCount,
                        resumeCheckpoint.RelocationPlan.Count, 0, 0,
                        $"Stage 1 (Resume): Verifying and reopening Undo Journal '{Path.GetFileName(journalPath)}' for append..."));

                    journal = UndoJournal.OpenForAppend(
                        journalPath,
                        fullVhdxPath,
                        expectedValidLength: resumeCheckpoint.UndoJournalValidLengthBytes);

                    if (journal.TruncatedIncompleteTailOnOpen)
                    {
                        notes.Add($"Truncated incomplete trailing frame from Undo Journal '{Path.GetFileName(journalPath)}' at valid length {journal.CurrentValidLengthBytes:N0} B.");
                    }

                    originalHostSize = journal.OriginalFileLength;
                    skippedAlreadyRelocatedContainers = resumeCheckpoint.CompletedContainerCount;
                    notes.Add(
                        $"Resumed Stage 1 from checkpoint '{Path.GetFileName(checkpointPath)}': " +
                        $"skipping {skippedAlreadyRelocatedContainers}/{resumeCheckpoint.RelocationPlan.Count} already-relocated container(s), " +
                        $"appending to Undo Journal ({journal.EntryCount} existing frame(s), {journal.CurrentValidLengthBytes:N0} B).");
                }
                else
                {
                    progress?.Report(new ReFsInPlaceShrinkProgress(
                        ReFsInPlaceShrinkPhase.CreatingUndoJournal, 6, 0, 0, 0, 0,
                        $"Stage 1: Creating WAL-protected Undo Journal '{Path.GetFileName(journalPath)}'..."));

                    journal = UndoJournal.Create(journalPath, originalHostSize, targetVhdxPath: fullVhdxPath);
                }

                using (var vhdx = VhdxRawDisk.OpenReadWrite(fullVhdxPath))
                {
                    if (vhdx.HasPendingLog)
                    {
                        throw new InvalidOperationException("VHDX has a pending internal log (LogGuid != 0); cleanly detach first.");
                    }

                    if (resumeCheckpoint is not null)
                    {
                        // Double-check fingerprint under exclusive FileShare.None lock to eliminate TOCTOU races
                        resumeCheckpoint.ValidateFingerprintOrThrow(checkpointPath, vhdx);
                    }

                    var journaled = new JournaledVhdxDevice(vhdx, journal);
                    var stage1Coordinator = new Stage1CheckpointCoordinator(
                        checkpointPath: checkpointPath,
                        vhdx: vhdx,
                        journaled: journaled,
                        journal: journal,
                        targetVirtualDiskSizeBytes: targetVirtualDiskSizeBytes,
                        reclaimExcessMetadataPools: reclaimExcessMetadataPools,
                        reclaimFreeLowRegionVhdxBlocks: reclaimFreeLowRegionVhdxBlocks,
                        compactHostVhdxFile: compactHostVhdxFile,
                        mountMetadata: mountMetadata,
                        originalVirtualDiskSizeBytes: resumeCheckpoint?.OriginalVirtualDiskSizeBytes ?? vhdx.VirtualDiskSizeBytes,
                        originalHostFileSizeBytes: originalHostSize,
                        createdUtc: createdUtc,
                        resumeCheckpoint: resumeCheckpoint,
                        checkpointIntervalOverride: stage1CheckpointIntervalContainers,
                        pauseToken: pauseToken,
                        cancellationToken: ct,
                        preserveCheckpointOnCancel: preserveCheckpointOnCancel);

                    // 1. Shrink ReFS 3.14 volume metadata + checkpointed container relocation + self-audit 0-mismatch + GPT shrink
                    var (innerResult, provablyFreeBands, partOff, bytesPerContainer) = ShrinkReFsAndGptOnDeviceInternal(
                        journaled,
                        targetVirtualDiskSizeBytes,
                        reclaimExcessMetadataPools,
                        faultInjectionHook,
                        notes,
                        progress,
                        progressScaleMaxForReloc: compactHostVhdxFile ? 52.0 : 70.0,
                        ct,
                        stage1Coordinator);

                    activeCheckpoint = stage1Coordinator.CurrentCheckpoint;

                    if (!preserveCheckpointOnCancel)
                    {
                        ct.ThrowIfCancellationRequested();
                    }

                    // 2. Identify provably-free low-region VHDX payload blocks (< newPayloadBlocks) safe to unmap in BAT
                    List<ulong>? lowBlocksToUnmap = null;
                    if (reclaimFreeLowRegionVhdxBlocks && !vhdx.LeaveBlocksAllocated && provablyFreeBands.Count > 0)
                    {
                        lowBlocksToUnmap = FindUnmappableLowRegionVhdxBlocks(
                            partOff,
                            innerResult.NewTotalContainers,
                            bytesPerContainer,
                            vhdx.BlockSizeBytes,
                            targetVirtualDiskSizeBytes,
                            provablyFreeBands,
                            blk => vhdx.GetPayloadBlockMapping(blk).State);
                    }

                    faultInjectionHook?.Invoke("BeforeVhdxTruncate");

                    progress?.Report(new ReFsInPlaceShrinkProgress(
                        ReFsInPlaceShrinkPhase.ShrinkingGptAndVhdx,
                        compactHostVhdxFile ? 64 : 85,
                        innerResult.ContainersRelocated,
                        innerResult.ContainersRelocated,
                        innerResult.DataBytesRelocated,
                        innerResult.DataBytesRelocated,
                        lowBlocksToUnmap is { Count: > 0 }
                            ? $"Stage 1: Updating VHDX VirtualDiskSize, clearing high BAT, and unmapping {lowBlocksToUnmap.Count:N0} free low-region VHDX block(s)..."
                            : "Stage 1: Updating VHDX VirtualDiskSize and clearing high BAT entries (host compaction deferred to Stage 2)..."));

                    // 3. Stage 1 VHDX logical shrink ONLY (VirtualDiskSize + high BAT clear + provably-free low BAT unmap)
                    //    NO host block compaction and NO SetLength tail truncation -> UndoJournal stays small (~relocation + metadata)!
                    var logicalRes = vhdx.CommitLogicalShrinkWithoutCompaction(
                        targetVirtualDiskSizeBytes,
                        lowBlocksToUnmap,
                        onBeforeRawFileOverwrite: journaled.RecordRawPreImageIfWithinOriginal,
                        onWalBarrier: () => journal.Flush());

                    unmappedLowBatBlocks = logicalRes.UnmappedLowBatBlocks;
                    lowRegionHostBytesReclaimed = unmappedLowBatBlocks * vhdx.BlockSizeBytes;
                    stage1JournalPeakBytes = journal.CurrentJournalSizeBytes;

                    notes.Add(
                        $"Stage 1 logical VHDX shrink committed: virtual {logicalRes.OldVirtualDiskSizeBytes:N0} -> {logicalRes.NewVirtualDiskSizeBytes:N0}, " +
                        $"freedHighBat={logicalRes.FreedHighBatBlocks:N0}, unmappedLowBat={logicalRes.UnmappedLowBatBlocks:N0} " +
                        $"({lowRegionHostBytesReclaimed:N0} B), Stage1UndoJournalPeak={stage1JournalPeakBytes:N0} B.");

                    faultInjectionHook?.Invoke("AfterVhdxTruncate");

                    stage1Result = innerResult with
                    {
                        OldHostFileSizeBytes = originalHostSize,
                        NewHostFileSizeBytes = logicalRes.HostFileSizeBytes,
                        UnmappedLowRegionVhdxBlocks = unmappedLowBatBlocks,
                        LowRegionHostBytesReclaimed = lowRegionHostBytesReclaimed,
                        Stage1UndoJournalPeakBytes = stage1JournalPeakBytes,
                        ResumedFromCheckpoint = isResume,
                        SkippedAlreadyRelocatedContainers = skippedAlreadyRelocatedContainers,
                        Notes = notes
                    };
                }

                if (!preserveCheckpointOnCancel)
                {
                    ct.ThrowIfCancellationRequested();
                }

                // 4. Stage 1 full 13-tree reopened read-only Merkle verification (verifies GPT + ReFS AFTER low-region BAT unmap!)
                using (var verifyVhdx = VhdxRawDisk.OpenReadOnly(fullVhdxPath))
                {
                    var verifyGpt = GptDiskParser.Parse(verifyVhdx);
                    if (!verifyGpt.PrimaryHeader.IsValid || verifyGpt.BackupHeader is null || !verifyGpt.BackupHeader.IsValid || !verifyGpt.BackupPartitionArrayMatchesPrimary)
                    {
                        throw new InvalidDataException("Stage 1 post-shrink GPT verification failed.");
                    }
                    var verifyPart = verifyGpt.Partitions.First(p => p.PartitionTypeGuid == GptDiskLayout.BasicDataPartitionTypeGuid);
                    var verifyReader = new ReFsVolumeReader(
                        verifyVhdx,
                        verifyPart.StartingOffsetBytes(verifyGpt.LogicalSectorSizeBytes),
                        verifyPart.LengthBytes(verifyGpt.LogicalSectorSizeBytes));
                    var verifySnap = verifyReader.ReadSnapshot(traverseAllTrees: true);
                    if (verifySnap.TotalChecksumsFailed != 0)
                    {
                        throw new InvalidDataException($"Stage 1 post-shrink ReFS verification found {verifySnap.TotalChecksumsFailed} checksum failure(s).");
                    }
                    stage1Result = stage1Result with
                    {
                        PostShrinkChecksumsVerified = verifySnap.TotalChecksumsVerified,
                        PostShrinkChecksumsFailed = verifySnap.TotalChecksumsFailed
                    };
                }

                // 5. Optional Stage 1 real Windows refs.sys mount verification gate BEFORE committing/deleting Stage 1 Undo Journal!
                var mountVerified = false;
                if (postShrinkMountValidator is not null)
                {
                    progress?.Report(new ReFsInPlaceShrinkProgress(
                        ReFsInPlaceShrinkPhase.VerifyingMount,
                        compactHostVhdxFile ? 72 : 92,
                        stage1Result.ContainersRelocated,
                        stage1Result.ContainersRelocated,
                        stage1Result.DataBytesRelocated,
                        stage1Result.DataBytesRelocated,
                        "Stage 1: Verifying real Windows refs.sys mount before committing Undo Journal..."));

                    postShrinkMountValidator(fullVhdxPath);
                    mountVerified = true;
                    notes.Add("Stage 1 refs.sys mount verification gate passed.");
                }

                stage1Result = stage1Result with { MountVerificationPassed = mountVerified };

                // 6. Commit Stage 1: delete Stage 1 Undo Journal ONLY after full 13-tree Merkle audit & mount verification pass!
                journal.CommitAndDelete();
                journal = null;

                // Ensure VHDX is cleanly detached before capturing Stage 2 checkpoint fingerprint
                if (compactHostVhdxFile)
                {
                    preStage2Detach?.Invoke(fullVhdxPath);
                    using var roAfterStage1 = VhdxRawDisk.OpenReadOnly(fullVhdxPath);
                    var compPlanPreview = roAfterStage1.PlanHostCompaction();
                    stage2OverallTotalBlocks = (ulong)compPlanPreview.Moves.Count;

                    activeCheckpoint = BuildStage2Checkpoint(
                        existing: activeCheckpoint,
                        fullVhdxPath: fullVhdxPath,
                        targetVirtualDiskSizeBytes: targetVirtualDiskSizeBytes,
                        reclaimExcessMetadataPools: reclaimExcessMetadataPools,
                        reclaimFreeLowRegionVhdxBlocks: reclaimFreeLowRegionVhdxBlocks,
                        compactHostVhdxFile: compactHostVhdxFile,
                        mountMetadata: mountMetadata,
                        createdUtc: createdUtc,
                        vhdx: roAfterStage1,
                        stage1Result: stage1Result,
                        stage2TotalBlocks: stage2OverallTotalBlocks.Value,
                        stage2CompletedBlocks: 0);

                    ShrinkResumeCheckpoint.SaveAtomic(checkpointPath, activeCheckpoint);
                }
                else
                {
                    ShrinkResumeCheckpoint.TryDelete(checkpointPath);
                }
            }
            catch (ResumeFingerprintMismatchException)
            {
                // Fingerprint mismatch occurred before mutating any byte: NEVER auto-rollback or delete checkpoint/undo journal!
                if (journal is not null)
                {
                    journal.Dispose();
                    journal = null;
                }
                throw;
            }
            catch (ResumeRequiresRollbackException)
            {
                // Stage 1B commit window requires explicit rollback; preserve checkpoint & undo journal as-is!
                if (journal is not null)
                {
                    journal.Dispose();
                    journal = null;
                }
                throw;
            }
            catch (ShrinkPausedException)
            {
                // Graceful pause: checkpoint & undo journal are ALREADY flushed and consistent on disk — preserve both!
                if (journal is not null)
                {
                    try { journal.Flush(); } catch { /* ignore */ }
                    journal.Dispose();
                    journal = null;
                }
                throw;
            }
            catch (SimulatedProcessCrashException)
            {
                // Fault-injection simulation of abrupt process termination: close streams WITHOUT rolling back or deleting checkpoint/journal!
                if (journal is not null)
                {
                    try { journal.Flush(); } catch { /* ignore */ }
                    journal.Dispose();
                    journal = null;
                }
                throw;
            }
            catch (Exception ex)
            {
                notes.Add($"Stage 1 shrink aborted ({ex.GetType().Name}: {ex.Message}); executing automatic Undo Journal rollback.");
                if (journal is not null)
                {
                    try { journal.Flush(); } catch { /* ignore */ }
                    journal.Dispose();
                    journal = null;
                }

                try
                {
                    preRollbackCleanup?.Invoke(fullVhdxPath);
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

                ShrinkResumeCheckpoint.TryDelete(checkpointPath);

                if (ex is OperationCanceledException oce)
                {
                    throw new OperationCanceledException(
                        $"In-place ReFS shrink was cancelled during Stage 1 and automatically rolled back ({rollbackEntries} journal entries replayed).",
                        oce,
                        ct);
                }

                throw new InvalidOperationException(
                    $"In-place ReFS shrink failed during Stage 1 and was automatically rolled back ({rollbackEntries} journal entries replayed): {ex.Message}",
                    ex);
            }
        }

        // =========================================================================
        // STAGE 2: Batched crash-safe host block compaction & tail truncation
        //          (Naturally idempotent resumability; per-batch atomic BAT commit!)
        // =========================================================================
        ulong stage2BlocksMoved = 0;
        ulong stage2BytesMoved = 0;
        var stage2Cancelled = false;

        if (compactHostVhdxFile)
        {
            preStage2Detach?.Invoke(fullVhdxPath);

            var pauseRequestedBeforeStage2 = pauseToken.IsCancellationRequested
                || (ct.IsCancellationRequested && preserveCheckpointOnCancel);

            if (pauseRequestedBeforeStage2 && activeCheckpoint is not null)
            {
                throw new ShrinkPausedException(
                    checkpointPath,
                    activeCheckpoint,
                    $"In-place ReFS shrink paused at Stage 2 entry ({activeCheckpoint.Stage2CompletedBlocksMoved:N0}/{activeCheckpoint.Stage2TotalBlocksToMove:N0} host blocks committed). Checkpoint saved to '{checkpointPath}'.",
                    pauseToken.IsCancellationRequested ? pauseToken : ct);
            }

            if (ct.IsCancellationRequested)
            {
                stage2Cancelled = true;
                ShrinkResumeCheckpoint.TryDelete(checkpointPath);
                notes.Add("Stage 2 host compaction cancelled before start; Stage 1 shrunk VHDX remains 100% valid.");
            }
            else
            {
                var miniBatJournalPath = GetCompactUndoPath(fullVhdxPath, checkpointPath);
                var effectiveBatchSize = stage2CompactionBatchSizeBlocks > 0 ? stage2CompactionBatchSizeBlocks : 32;
                VhdxHostCompactionResult compRes;

                using (var stage2Vhdx = VhdxRawDisk.OpenReadWrite(fullVhdxPath))
                {
                    if (resumeCheckpoint is { Phase: ShrinkResumePhase.Stage2CompactingHost })
                    {
                        // Re-verify fingerprint under exclusive FileShare.None lock
                        resumeCheckpoint.ValidateFingerprintOrThrow(checkpointPath, stage2Vhdx);
                    }

                    var initialPlan = stage2Vhdx.PlanHostCompaction();
                    var totalBlocksPlanned = stage2OverallTotalBlocks.HasValue
                        ? Math.Max(stage2OverallTotalBlocks.Value, stage2PriorCompletedBlocks + (ulong)initialPlan.Moves.Count)
                        : stage2PriorCompletedBlocks + (ulong)initialPlan.Moves.Count;
                    var totalBytesPlanned = totalBlocksPlanned * stage2Vhdx.BlockSizeBytes;

                    progress?.Report(new ReFsInPlaceShrinkProgress(
                        ReFsInPlaceShrinkPhase.CompactingHostVhdx,
                        75,
                        stage1Result.ContainersRelocated,
                        stage1Result.ContainersRelocated,
                        stage2PriorCompletedBlocks * stage2Vhdx.BlockSizeBytes,
                        totalBytesPlanned,
                        initialPlan.Moves.Count > 0
                            ? $"Stage 2: Compacting {initialPlan.Moves.Count:N0} remaining host block(s) ({initialPlan.TotalBytesToMove / OneMiB:N0} MiB) in atomic batches of {effectiveBatchSize}..."
                            : "Stage 2: Trimming unreferenced host file tail...",
                        HostBlocksMoved: stage2PriorCompletedBlocks,
                        TotalHostBlocksToMove: totalBlocksPlanned));

                    compRes = stage2Vhdx.CompactHostFileCrashSafe(
                        miniBatJournalPath: miniBatJournalPath,
                        batchSizeBlocks: effectiveBatchSize,
                        priorCompletedBlocks: stage2PriorCompletedBlocks,
                        overallTotalBlocks: totalBlocksPlanned,
                        onBlockMovedProgress: (doneBlks, totalBlks, doneBytes, totalBytes) =>
                        {
                            var pct = totalBlks > 0
                                ? 75.0 + 19.0 * ((double)doneBlks / totalBlks)
                                : 94.0;
                            progress?.Report(new ReFsInPlaceShrinkProgress(
                                ReFsInPlaceShrinkPhase.CompactingHostVhdx,
                                Math.Min(94.0, pct),
                                stage1Result.ContainersRelocated,
                                stage1Result.ContainersRelocated,
                                doneBytes,
                                totalBytes,
                                $"Stage 2: Compacted host block {doneBlks:N0}/{totalBlks:N0} ({doneBytes / OneMiB:N0}/{totalBytes / OneMiB:N0} MiB)",
                                HostBlocksMoved: doneBlks,
                                TotalHostBlocksToMove: totalBlks));
                        },
                        onBatchCommitted: batch =>
                        {
                            activeCheckpoint = BuildStage2Checkpoint(
                                existing: activeCheckpoint,
                                fullVhdxPath: fullVhdxPath,
                                targetVirtualDiskSizeBytes: targetVirtualDiskSizeBytes,
                                reclaimExcessMetadataPools: reclaimExcessMetadataPools,
                                reclaimFreeLowRegionVhdxBlocks: reclaimFreeLowRegionVhdxBlocks,
                                compactHostVhdxFile: compactHostVhdxFile,
                                mountMetadata: mountMetadata,
                                createdUtc: createdUtc,
                                vhdx: stage2Vhdx,
                                stage1Result: stage1Result,
                                stage2TotalBlocks: batch.TotalBlocksToMove,
                                stage2CompletedBlocks: batch.CumulativeBlocksMoved);

                            ShrinkResumeCheckpoint.SaveAtomic(checkpointPath, activeCheckpoint);
                        },
                        faultInjectionHook: faultInjectionHook,
                        cancellationToken: ct,
                        pauseToken: pauseToken);
                }

                stage2BlocksMoved = compRes.TotalBlocksMovedThisRun;
                stage2BytesMoved = compRes.TotalBytesMovedThisRun;

                if (compRes.PausedOrCancelled)
                {
                    var isGracefulPause = pauseToken.IsCancellationRequested
                        || (ct.IsCancellationRequested && preserveCheckpointOnCancel);

                    if (isGracefulPause && activeCheckpoint is not null)
                    {
                        throw new ShrinkPausedException(
                            checkpointPath,
                            activeCheckpoint,
                            $"In-place ReFS shrink paused during Stage 2 after committing {compRes.CumulativeBlocksMoved:N0}/{compRes.TotalPlannedBlocks:N0} host block(s). " +
                            $"VHDX is 100% consistent and resumable via checkpoint '{checkpointPath}'.",
                            pauseToken.IsCancellationRequested ? pauseToken : ct);
                    }

                    stage2Cancelled = true;
                    ShrinkResumeCheckpoint.TryDelete(checkpointPath);
                    notes.Add(
                        $"Stage 2 host compaction cancelled after {compRes.BatchesCommitted} committed batch(es) ({compRes.CumulativeBlocksMoved:N0}/{compRes.TotalPlannedBlocks:N0} block(s)); VHDX remains 100% valid.");
                }
                else
                {
                    notes.Add(
                        $"Stage 2 batched host compaction completed in {compRes.BatchesCommitted} batch(es): host {originalHostSize:N0} -> {compRes.HostFileSizeAfterBytes:N0} B " +
                        $"(movedThisRun={stage2BlocksMoved:N0} block(s) / {stage2BytesMoved:N0} B, cumulative={compRes.CumulativeBlocksMoved:N0} block(s)).");
                }
            }

            // Lightweight Stage 2 offline verification on reopened VHDX (verifies GPT + VBR + SUPB + CHKP + CT7/8 + allocators)
            using (var postStage2Vhdx = VhdxRawDisk.OpenReadOnly(fullVhdxPath))
            {
                var verifyGpt = GptDiskParser.Parse(postStage2Vhdx);
                if (!verifyGpt.PrimaryHeader.IsValid || verifyGpt.BackupHeader is null || !verifyGpt.BackupHeader.IsValid || !verifyGpt.BackupPartitionArrayMatchesPrimary)
                {
                    throw new InvalidDataException("Post-Stage-2 GPT verification failed.");
                }
                var verifyPart = verifyGpt.Partitions.First(p => p.PartitionTypeGuid == GptDiskLayout.BasicDataPartitionTypeGuid);
                var verifyReader = new ReFsVolumeReader(
                    postStage2Vhdx,
                    verifyPart.StartingOffsetBytes(verifyGpt.LogicalSectorSizeBytes),
                    verifyPart.LengthBytes(verifyGpt.LogicalSectorSizeBytes));
                var verifySnap = verifyReader.ReadSnapshot(traverseAllTrees: true, onlyRootIndices: PlanningRootIndices);
                if (verifySnap.TotalChecksumsFailed != 0 || !verifySnap.ContainerTablesMatch)
                {
                    throw new InvalidDataException(
                        $"Post-Stage-2 ReFS lightweight verification failed (checksumFailures={verifySnap.TotalChecksumsFailed}, ctMatch={verifySnap.ContainerTablesMatch}).");
                }
            }

            // Stage 2 finished cleanly -> remove checkpoint file
            if (!stage2Cancelled)
            {
                ShrinkResumeCheckpoint.TryDelete(checkpointPath);
            }
        }

        var finalHostSize = (ulong)new FileInfo(fullVhdxPath).Length;
        var finalResult = stage1Result with
        {
            OldHostFileSizeBytes = originalHostSize,
            NewHostFileSizeBytes = finalHostSize,
            UnmappedLowRegionVhdxBlocks = unmappedLowBatBlocks,
            LowRegionHostBytesReclaimed = lowRegionHostBytesReclaimed,
            Stage2HostBlocksMoved = stage2BlocksMoved,
            Stage2HostBytesMoved = stage2BytesMoved,
            Stage1UndoJournalPeakBytes = stage1JournalPeakBytes,
            Stage2CompactionCancelled = stage2Cancelled,
            ResumedFromCheckpoint = isResume,
            SkippedAlreadyRelocatedContainers = skippedAlreadyRelocatedContainers,
            Stage2ResumedFromCompletedBlocks = stage2PriorCompletedBlocks,
            Notes = notes
        };

        progress?.Report(new ReFsInPlaceShrinkProgress(
            ReFsInPlaceShrinkPhase.Completed,
            100,
            finalResult.ContainersRelocated,
            finalResult.ContainersRelocated,
            stage2BytesMoved > 0 ? stage2BytesMoved : finalResult.DataBytesRelocated,
            stage2BytesMoved > 0 ? stage2BytesMoved : finalResult.DataBytesRelocated,
            stage2Cancelled
                ? "In-place ReFS 3.14 Stage 1 completed (Stage 2 compaction cancelled safely; VHDX is valid)."
                : isResume
                    ? "Resumed in-place ReFS 3.14 shrink and batched host compaction completed and verified."
                    : "In-place ReFS 3.14 shrink and crash-safe host compaction completed and verified.",
            HostBlocksMoved: stage2PriorCompletedBlocks + stage2BlocksMoved,
            TotalHostBlocksToMove: stage2PriorCompletedBlocks + stage2BlocksMoved));

        return finalResult;
    }

    private static string ResolveCheckpointPath(string fullVhdxPath, string fullJournalPath, string? explicitCheckpointPath)
    {
        if (!string.IsNullOrWhiteSpace(explicitCheckpointPath))
        {
            return Path.GetFullPath(explicitCheckpointPath);
        }

        var journalDir = Path.GetDirectoryName(fullJournalPath);
        return ShrinkResumeCheckpoint.GetDefaultPath(fullVhdxPath, journalDir);
    }

    private static string GetCompactUndoPath(string fullVhdxPath, string fullCheckpointPath)
    {
        var cpDir = Path.GetDirectoryName(fullCheckpointPath);
        if (!string.IsNullOrEmpty(cpDir))
        {
            return Path.Combine(cpDir, Path.GetFileName(fullVhdxPath) + UndoJournal.CompactUndoExtension);
        }
        return fullVhdxPath + UndoJournal.CompactUndoExtension;
    }

    private static ShrinkResumeCheckpoint BuildStage2Checkpoint(
        ShrinkResumeCheckpoint? existing,
        string fullVhdxPath,
        ulong targetVirtualDiskSizeBytes,
        bool reclaimExcessMetadataPools,
        bool reclaimFreeLowRegionVhdxBlocks,
        bool compactHostVhdxFile,
        ShrinkResumeMountMetadata mountMetadata,
        DateTimeOffset createdUtc,
        VhdxRawDisk vhdx,
        ReFsInPlaceShrinkResult stage1Result,
        ulong stage2TotalBlocks,
        ulong stage2CompletedBlocks)
    {
        var h = vhdx.ActiveHeader;
        return new ShrinkResumeCheckpoint(
            Version: ShrinkResumeCheckpoint.CurrentVersion,
            VhdxPath: fullVhdxPath,
            TargetVirtualDiskSizeBytes: targetVirtualDiskSizeBytes,
            ReclaimExcessMetadataPools: reclaimExcessMetadataPools,
            ReclaimFreeLowRegionVhdxBlocks: reclaimFreeLowRegionVhdxBlocks,
            CompactHostVhdxFile: compactHostVhdxFile,
            UndoJournalPath: string.Empty,
            UndoJournalValidLengthBytes: 0,
            Phase: ShrinkResumePhase.Stage2CompactingHost,
            ExpectedSequenceNumber: h.SequenceNumber,
            ExpectedFileWriteGuid: h.FileWriteGuid,
            ExpectedDataWriteGuid: h.DataWriteGuid,
            ExpectedHostFileLength: vhdx.HostFileSizeBytes,
            RelocationPlan: existing?.RelocationPlan ?? Array.Empty<ReFsContainerRelocationPlan>(),
            CompletedContainerCount: stage1Result.ContainersRelocated,
            Stage2TotalBlocksToMove: stage2TotalBlocks,
            Stage2CompletedBlocksMoved: stage2CompletedBlocks,
            WasAlreadyAttached: mountMetadata.WasAlreadyAttached,
            OriginalMountPaths: mountMetadata.OriginalMountPathsOrEmpty.ToList(),
            WasAutoAttach: mountMetadata.WasAutoAttach,
            WasTrustedDevDrive: mountMetadata.WasTrustedDevDrive,
            OriginalVirtualDiskSizeBytes: existing?.OriginalVirtualDiskSizeBytes ?? stage1Result.OldVirtualDiskSizeBytes,
            OriginalHostFileSizeBytes: existing?.OriginalHostFileSizeBytes ?? stage1Result.OldHostFileSizeBytes,
            CreatedUtc: createdUtc,
            UpdatedUtc: DateTimeOffset.UtcNow,
            IsDevDrive: mountMetadata.IsDevDrive,
            RestoreDriveLetter: mountMetadata.RestoreDriveLetter,
            OldTotalContainers: stage1Result.OldTotalContainers,
            NewTotalContainers: stage1Result.NewTotalContainers,
            DataBytesRelocated: stage1Result.DataBytesRelocated,
            ReclaimedEmptyContainerAllocBands: stage1Result.ReclaimedEmptyContainerAllocBands,
            ReclaimedEmptySmallAllocBands: stage1Result.ReclaimedEmptySmallAllocBands,
            ReclaimedMetadataPoolBytes: stage1Result.ReclaimedMetadataPoolBytes,
            UnmappedLowRegionVhdxBlocks: stage1Result.UnmappedLowRegionVhdxBlocks,
            LowRegionHostBytesReclaimed: stage1Result.LowRegionHostBytesReclaimed,
            Stage1UndoJournalPeakBytes: stage1Result.Stage1UndoJournalPeakBytes,
            PostShrinkChecksumsVerified: stage1Result.PostShrinkChecksumsVerified,
            MountVerificationPassed: stage1Result.MountVerificationPassed);
    }

    private sealed class Stage1CheckpointCoordinator
    {
        private readonly string _checkpointPath;
        private readonly VhdxRawDisk _vhdx;
        private readonly JournaledVhdxDevice _journaled;
        private readonly UndoJournal _journal;
        private readonly ulong _targetVirtualDiskSizeBytes;
        private readonly bool _reclaimExcessMetadataPools;
        private readonly bool _reclaimFreeLowRegionVhdxBlocks;
        private readonly bool _compactHostVhdxFile;
        private readonly ShrinkResumeMountMetadata _mountMetadata;
        private readonly ulong _originalVirtualDiskSizeBytes;
        private readonly ulong _originalHostFileSizeBytes;
        private readonly DateTimeOffset _createdUtc;
        private readonly ShrinkResumeCheckpoint? _resumeCheckpoint;
        private readonly int _checkpointIntervalOverride;
        private readonly CancellationToken _pauseToken;
        private readonly CancellationToken _cancellationToken;
        private readonly bool _preserveCheckpointOnCancel;

        private IReadOnlyList<ReFsContainerRelocationPlan> _relocationPlan = Array.Empty<ReFsContainerRelocationPlan>();
        private int _checkpointInterval = 1;
        private int _lastPersistedCompletedContainers = -1;

        public ShrinkResumeCheckpoint? CurrentCheckpoint { get; private set; }
        public int InitialCompletedContainers => _resumeCheckpoint?.CompletedContainerCount ?? 0;
        public bool IsPauseRequested =>
            _pauseToken.IsCancellationRequested || (_cancellationToken.IsCancellationRequested && _preserveCheckpointOnCancel);

        public Stage1CheckpointCoordinator(
            string checkpointPath,
            VhdxRawDisk vhdx,
            JournaledVhdxDevice journaled,
            UndoJournal journal,
            ulong targetVirtualDiskSizeBytes,
            bool reclaimExcessMetadataPools,
            bool reclaimFreeLowRegionVhdxBlocks,
            bool compactHostVhdxFile,
            ShrinkResumeMountMetadata mountMetadata,
            ulong originalVirtualDiskSizeBytes,
            ulong originalHostFileSizeBytes,
            DateTimeOffset createdUtc,
            ShrinkResumeCheckpoint? resumeCheckpoint,
            int checkpointIntervalOverride,
            CancellationToken pauseToken,
            CancellationToken cancellationToken,
            bool preserveCheckpointOnCancel)
        {
            _checkpointPath = checkpointPath;
            _vhdx = vhdx;
            _journaled = journaled;
            _journal = journal;
            _targetVirtualDiskSizeBytes = targetVirtualDiskSizeBytes;
            _reclaimExcessMetadataPools = reclaimExcessMetadataPools;
            _reclaimFreeLowRegionVhdxBlocks = reclaimFreeLowRegionVhdxBlocks;
            _compactHostVhdxFile = compactHostVhdxFile;
            _mountMetadata = mountMetadata;
            _originalVirtualDiskSizeBytes = originalVirtualDiskSizeBytes;
            _originalHostFileSizeBytes = originalHostFileSizeBytes;
            _createdUtc = createdUtc;
            _resumeCheckpoint = resumeCheckpoint;
            _checkpointIntervalOverride = checkpointIntervalOverride;
            _pauseToken = pauseToken;
            _cancellationToken = cancellationToken;
            _preserveCheckpointOnCancel = preserveCheckpointOnCancel;
            CurrentCheckpoint = resumeCheckpoint;
        }

        public void InitializeOrValidatePlan(IReadOnlyList<ReFsContainerRelocationPlan> computedRelocations)
        {
            _relocationPlan = computedRelocations;
            _checkpointInterval = _checkpointIntervalOverride > 0
                ? _checkpointIntervalOverride
                : (computedRelocations.Count < 32 ? 1 : 4);

            if (_resumeCheckpoint is not null)
            {
                if (_resumeCheckpoint.CompletedContainerCount < 0
                    || _resumeCheckpoint.CompletedContainerCount > computedRelocations.Count)
                {
                    throw new InvalidDataException(
                        $"Checkpoint CompletedContainerCount ({_resumeCheckpoint.CompletedContainerCount}) is out of range for computed relocation plan ({computedRelocations.Count}).");
                }

                if (_resumeCheckpoint.RelocationPlan.Count != computedRelocations.Count)
                {
                    throw new InvalidDataException(
                        $"Checkpoint RelocationPlan length ({_resumeCheckpoint.RelocationPlan.Count}) does not match current VHDX relocation plan ({computedRelocations.Count}).");
                }

                for (var i = 0; i < computedRelocations.Count; i++)
                {
                    if (_resumeCheckpoint.RelocationPlan[i] != computedRelocations[i])
                    {
                        throw new InvalidDataException(
                            $"Checkpoint RelocationPlan entry [{i}] ({_resumeCheckpoint.RelocationPlan[i]}) diverges from computed plan ({computedRelocations[i]}).");
                    }
                }

                _lastPersistedCompletedContainers = _resumeCheckpoint.CompletedContainerCount;
                return;
            }

            // Persist initial checkpoint (CompletedContainerCount = 0) before relocating container #0
            _journal.Flush();
            PersistCheckpoint(ShrinkResumePhase.Stage1RelocatingContainers, completedCount: 0, flushVhdx: false);
        }

        public void CheckPauseOrCancelBeforeContainer(int completedCount)
        {
            if (IsPauseRequested)
            {
                PersistCheckpoint(ShrinkResumePhase.Stage1RelocatingContainers, completedCount, flushVhdx: completedCount != _lastPersistedCompletedContainers);
                ThrowPaused(completedCount);
            }
            _cancellationToken.ThrowIfCancellationRequested();
        }

        public void CheckPauseOrCancelDuringContainer(int completedCount)
        {
            if (IsPauseRequested)
            {
                // Flush the partially written destination bytes and latest header fingerprint while keeping completedCount unchanged,
                // so the next resume verifies the fingerprint and cleanly re-copies this container from its untouched source band.
                PersistCheckpoint(ShrinkResumePhase.Stage1RelocatingContainers, completedCount, flushVhdx: true);
                ThrowPaused(completedCount);
            }
            _cancellationToken.ThrowIfCancellationRequested();
        }

        public void OnContainerCompleted(int completedCount, Action<string>? faultInjectionHook)
        {
            var isBoundary = completedCount % _checkpointInterval == 0 || completedCount == _relocationPlan.Count;
            var pausing = IsPauseRequested;

            if (isBoundary || pausing)
            {
                PersistCheckpoint(ShrinkResumePhase.Stage1RelocatingContainers, completedCount, flushVhdx: true);
                faultInjectionHook?.Invoke($"AfterContainerCheckpoint:{completedCount}");
                faultInjectionHook?.Invoke("AfterContainerCheckpoint");
            }

            if (pausing)
            {
                ThrowPaused(completedCount);
            }

            _cancellationToken.ThrowIfCancellationRequested();
        }

        public void TransitionToStage1CommittingMetadata(int completedCount, Action<string>? faultInjectionHook)
        {
            var needsFlush = completedCount != _lastPersistedCompletedContainers;
            PersistCheckpoint(ShrinkResumePhase.Stage1CommittingMetadata, completedCount, flushVhdx: needsFlush);
            faultInjectionHook?.Invoke("EnteredStage1CommittingMetadata");
        }

        private void PersistCheckpoint(ShrinkResumePhase phase, int completedCount, bool flushVhdx)
        {
            _journal.Flush();
            if (flushVhdx)
            {
                _journaled.Flush();
            }

            var h = _vhdx.ActiveHeader;
            var cp = new ShrinkResumeCheckpoint(
                Version: ShrinkResumeCheckpoint.CurrentVersion,
                VhdxPath: _vhdx.FilePath,
                TargetVirtualDiskSizeBytes: _targetVirtualDiskSizeBytes,
                ReclaimExcessMetadataPools: _reclaimExcessMetadataPools,
                ReclaimFreeLowRegionVhdxBlocks: _reclaimFreeLowRegionVhdxBlocks,
                CompactHostVhdxFile: _compactHostVhdxFile,
                UndoJournalPath: _journal.JournalPath,
                UndoJournalValidLengthBytes: _journal.CurrentValidLengthBytes,
                Phase: phase,
                ExpectedSequenceNumber: h.SequenceNumber,
                ExpectedFileWriteGuid: h.FileWriteGuid,
                ExpectedDataWriteGuid: h.DataWriteGuid,
                ExpectedHostFileLength: _vhdx.HostFileSizeBytes,
                RelocationPlan: _relocationPlan,
                CompletedContainerCount: completedCount,
                Stage2TotalBlocksToMove: 0,
                Stage2CompletedBlocksMoved: 0,
                WasAlreadyAttached: _mountMetadata.WasAlreadyAttached,
                OriginalMountPaths: _mountMetadata.OriginalMountPathsOrEmpty.ToList(),
                WasAutoAttach: _mountMetadata.WasAutoAttach,
                WasTrustedDevDrive: _mountMetadata.WasTrustedDevDrive,
                OriginalVirtualDiskSizeBytes: _originalVirtualDiskSizeBytes,
                OriginalHostFileSizeBytes: _originalHostFileSizeBytes,
                CreatedUtc: _createdUtc,
                UpdatedUtc: DateTimeOffset.UtcNow,
                IsDevDrive: _mountMetadata.IsDevDrive,
                RestoreDriveLetter: _mountMetadata.RestoreDriveLetter);

            ShrinkResumeCheckpoint.SaveAtomic(_checkpointPath, cp);
            CurrentCheckpoint = cp;
            _lastPersistedCompletedContainers = completedCount;
        }

        private void ThrowPaused(int completedCount)
        {
            var cp = CurrentCheckpoint ?? throw new InvalidOperationException("Checkpoint not initialized.");
            var token = _pauseToken.IsCancellationRequested ? _pauseToken : _cancellationToken;
            throw new ShrinkPausedException(
                _checkpointPath,
                cp,
                $"In-place ReFS shrink paused during Stage 1 container relocation ({completedCount}/{_relocationPlan.Count} container(s) saved). Resume from checkpoint '{_checkpointPath}'.",
                token);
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
        => ShrinkReFsAndGptOnDeviceInternal(
            device,
            targetVirtualDiskSizeBytes,
            reclaimExcessMetadataPools,
            faultInjectionHook,
            externalNotes,
            progress,
            progressScaleMaxForReloc: 70.0,
            cancellationToken).Result;

    private (ReFsInPlaceShrinkResult Result, HashSet<ulong> ProvablyFreeBands, ulong PartitionOffsetBytes, ulong BytesPerContainer) ShrinkReFsAndGptOnDeviceInternal(
        IVirtualBlockDevice device,
        ulong targetVirtualDiskSizeBytes,
        bool reclaimExcessMetadataPools,
        Action<string>? faultInjectionHook,
        List<string>? externalNotes,
        IProgress<ReFsInPlaceShrinkProgress>? progress,
        double progressScaleMaxForReloc,
        CancellationToken cancellationToken,
        Stage1CheckpointCoordinator? checkpointCoordinator = null)
    {
        var notes = externalNotes ?? [];
        if (checkpointCoordinator is null)
        {
            cancellationToken.ThrowIfCancellationRequested();
        }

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

        checkpointCoordinator?.InitializeOrValidatePlan(computed.Relocations);

        var ctMapBefore = snap.ContainerTable7.ToDictionary(c => c.ContainerId);
        var volumeSig = BinaryPrimitives.ReadUInt32LittleEndian(snap.PrimarySuperblock.RawBytes.AsSpan(0x0C, 4));
        var newVClock = snap.ActiveCheckpoint.VirtualClock + 2;
        var newAClock = snap.ActiveCheckpoint.AllocatorClock + 2;
        var journaledDevice = device as JournaledVhdxDevice;

        // ------------------------------------------------------------------
        // STEP 1: Copy physical container payloads for all relocated containers
        //         using 16 MiB sequential buffer + 1 WAL barrier per 64 MiB container
        //         with periodic checkpointing and seamless resume skip
        // ------------------------------------------------------------------
        var copyBuf = new byte[ContainerCopyBufferBytes]; // 16 MiB sequential copy buffer
        var totalRelocCount = computed.Relocations.Count;
        var totalExpectedBytes = computed.TotalRelocationDataBytes;
        var startContainerIndex = checkpointCoordinator?.InitialCompletedContainers ?? 0;
        var bandBytesConst = cpc * ClusterSize4K;

        ulong bytesCopied = 0;
        for (var preIdx = 0; preIdx < startContainerIndex && preIdx < totalRelocCount; preIdx++)
        {
            if (computed.Relocations[preIdx].AllocatedClusters > 0)
            {
                bytesCopied += bandBytesConst;
            }
        }

        var relocatedIdx = startContainerIndex;
        var relocStartPct = progressScaleMaxForReloc < 60.0 ? 8.0 : 15.0;
        var relocSpanPct = progressScaleMaxForReloc - relocStartPct;
        var initialPct = totalExpectedBytes > 0
            ? relocStartPct + relocSpanPct * ((double)bytesCopied / totalExpectedBytes)
            : relocStartPct + relocSpanPct * ((double)relocatedIdx / Math.Max(1, totalRelocCount));

        progress?.Report(new ReFsInPlaceShrinkProgress(
            ReFsInPlaceShrinkPhase.RelocatingContainers,
            Math.Min(progressScaleMaxForReloc, initialPct),
            relocatedIdx,
            totalRelocCount,
            bytesCopied,
            totalExpectedBytes,
            totalRelocCount > 0
                ? startContainerIndex > 0
                    ? $"Stage 1 (Resume): Skipping {startContainerIndex}/{totalRelocCount} already-relocated container(s), resuming remaining {totalRelocCount - startContainerIndex}..."
                    : $"Stage 1: Relocating {totalRelocCount} high-band container(s) ({totalExpectedBytes / OneMiB:N0} MiB span)..."
                : "Stage 1: No high-band containers require physical relocation."));

        for (var i = startContainerIndex; i < totalRelocCount; i++)
        {
            if (checkpointCoordinator is not null)
            {
                checkpointCoordinator.CheckPauseOrCancelBeforeContainer(relocatedIdx);
            }
            else
            {
                cancellationToken.ThrowIfCancellationRequested();
            }

            var reloc = computed.Relocations[i];
            if (reloc.AllocatedClusters > 0)
            {
                var srcVolOff = reloc.SourceBand * cpc * ClusterSize4K;
                var dstVolOff = reloc.DestinationBand * cpc * ClusterSize4K;
                var totalBandBytes = cpc * ClusterSize4K;

                // WAL barrier: pre-journal entire 64 MiB destination band and flush UndoJournal ONCE before mutating target sectors!
                journaledDevice?.PreJournalVirtualRangeAndFlush(partOff + dstVolOff, totalBandBytes);

                for (ulong off = 0; off < totalBandBytes; off += (ulong)copyBuf.Length)
                {
                    if (checkpointCoordinator is not null)
                    {
                        checkpointCoordinator.CheckPauseOrCancelDuringContainer(relocatedIdx);
                    }
                    else
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                    }

                    var len = (int)Math.Min((ulong)copyBuf.Length, totalBandBytes - off);
                    var slice = copyBuf.AsSpan(0, len);
                    device.Read(partOff + srcVolOff + off, slice);
                    if (journaledDevice is not null)
                    {
                        journaledDevice.WritePreJournaled(partOff + dstVolOff + off, slice);
                    }
                    else
                    {
                        device.Write(partOff + dstVolOff + off, slice);
                    }
                    bytesCopied += (ulong)len;
                }
            }
            relocatedIdx++;
            var pct = totalExpectedBytes > 0
                ? relocStartPct + relocSpanPct * ((double)bytesCopied / totalExpectedBytes)
                : relocStartPct + relocSpanPct * ((double)relocatedIdx / Math.Max(1, totalRelocCount));
            progress?.Report(new ReFsInPlaceShrinkProgress(
                ReFsInPlaceShrinkPhase.RelocatingContainers,
                Math.Min(progressScaleMaxForReloc, pct),
                relocatedIdx,
                totalRelocCount,
                bytesCopied,
                totalExpectedBytes,
                $"Stage 1: Relocated container 0x{reloc.ContainerId:X} (Band {reloc.SourceBand} -> {reloc.DestinationBand}) [{relocatedIdx}/{totalRelocCount}]"));

            checkpointCoordinator?.OnContainerCompleted(relocatedIdx, faultInjectionHook);
        }

        notes.Add(startContainerIndex > 0
            ? $"Relocated remaining {totalRelocCount - startContainerIndex} container(s) (skipped {startContainerIndex} already completed; total {bytesCopied:N0} bytes)."
            : $"Relocated {computed.Relocations.Count} container(s) ({bytesCopied:N0} bytes copied).");
        faultInjectionHook?.Invoke("AfterContainerRelocation");

        // Enter Stage 1B atomic metadata commit barrier: refuse half-written resume past this point (must rollback via UndoJournal)
        if (checkpointCoordinator is not null)
        {
            checkpointCoordinator.TransitionToStage1CommittingMetadata(relocatedIdx, faultInjectionHook);
        }
        else
        {
            cancellationToken.ThrowIfCancellationRequested();
        }

        progress?.Report(new ReFsInPlaceShrinkProgress(
            ReFsInPlaceShrinkPhase.RebuildingMetadata,
            progressScaleMaxForReloc < 60.0 ? 56.0 : 74.0,
            totalRelocCount,
            totalRelocCount,
            bytesCopied,
            totalExpectedBytes,
            "Stage 1: Rebuilding Container Table (#7/#8), Medium/Container/Small Allocators, Checkpoints, Superblocks, and VBR..."));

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

        // Write CHKP#0 (vClock) and CHKP#1 (vClock + 1), Primary & Backup SUPBs, and Primary & Backup VBRs
        // under ONE WAL batch barrier so all 7 structures are pre-journaled and flushed before mutation.
        var chkp0Page = FinalizeCheckpointPage(chkpTemplate, chkp0Lcn, newVClock, newAClock, snap.ActiveCheckpoint.SelfDescriptorOffset, snap.ActiveCheckpoint.SelfDescriptorLength);
        var chkp1Page = FinalizeCheckpointPage(chkpTemplate, chkp1Lcn, newVClock + 1, newAClock + 1, snap.ActiveCheckpoint.SelfDescriptorOffset, snap.ActiveCheckpoint.SelfDescriptorLength);

        // Update Primary SUPB (0x1E) and write new Backup SUPB1 (targetClusters - 2) and Backup SUPB2 (targetClusters - 3)
        var supbTemplate = (byte[])snap.PrimarySuperblock.RawBytes.Clone();
        var chkpListOff = (int)snap.PrimarySuperblock.CheckpointsOffset;
        BinaryPrimitives.WriteUInt64LittleEndian(supbTemplate.AsSpan(chkpListOff + 0, 8), chkp0Lcn);
        BinaryPrimitives.WriteUInt64LittleEndian(supbTemplate.AsSpan(chkpListOff + 8, 8), chkp1Lcn);

        var primarySupbBytes = FinalizeSuperblockPage(supbTemplate, ReFsVolumeReader.PrimarySuperblockLcn, snap.PrimarySuperblock.SelfDescriptorOffset, snap.PrimarySuperblock.SelfDescriptorLength);
        var backupSupb1Bytes = FinalizeSuperblockPage(supbTemplate, targetClusters - 2, snap.PrimarySuperblock.SelfDescriptorOffset, snap.PrimarySuperblock.SelfDescriptorLength);
        var backupSupb2Bytes = FinalizeSuperblockPage(supbTemplate, targetClusters - 3, snap.PrimarySuperblock.SelfDescriptorOffset, snap.PrimarySuperblock.SelfDescriptorLength);

        // Update Primary VBR (sector 0) and write new Backup VBR (last sector of shrunk volume)
        var newTotalSectors = targetClusters * vbr.SectorsPerCluster;
        var vbrBytes = (byte[])vbr.RawBytes.Clone();
        BinaryPrimitives.WriteUInt64LittleEndian(vbrBytes.AsSpan(0x18, 8), newTotalSectors);
        var newVbrCk = ReFsChecksums.ComputeVbrChecksum(vbrBytes, vbr.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(vbrBytes.AsSpan(0x16, 2), newVbrCk);

        var coreWrites = new (ulong VirtualOffset, byte[] Data)[]
        {
            (partOff + chkp0Lcn * ClusterSize4K, chkp0Page),
            (partOff + chkp1Lcn * ClusterSize4K, chkp1Page),
            (partOff + ReFsVolumeReader.PrimarySuperblockLcn * ClusterSize4K, primarySupbBytes),
            (partOff + (targetClusters - 2) * ClusterSize4K, backupSupb1Bytes),
            (partOff + (targetClusters - 3) * ClusterSize4K, backupSupb2Bytes),
            (partOff, vbrBytes),
            (partOff + (newTotalSectors - 1) * vbr.BytesPerSector, vbrBytes)
        };

        if (journaledDevice is not null)
        {
            journaledDevice.PreJournalVirtualRangesAndFlush(coreWrites.Select(w => (w.VirtualOffset, w.Data.Length)));
            foreach (var (vOff, data) in coreWrites)
            {
                journaledDevice.WritePreJournaled(vOff, data);
            }
        }
        else
        {
            foreach (var (vOff, data) in coreWrites)
            {
                device.Write(vOff, data);
            }
        }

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

        var finalCaBands = containerAllocBitmaps.Keys.Select(k => k / cpc).ToHashSet();
        var finalSaBands = smallAllocBitmaps.Keys.Select(k => k / cpc).ToHashSet();
        var provablyFreeBands = ComputeProvablyFreeLowBands(
            finalBands,
            targetContainers,
            computed.Relocations,
            chkp0Lcn / cpc,
            chkp1Lcn / cpc,
            finalCaBands,
            finalSaBands,
            postSnap.VisitedSystemTreeBands);

        var result = new ReFsInPlaceShrinkResult(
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

        return (result, provablyFreeBands, partOff, vbr.BytesPerContainer);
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
                    oldBands[band].ShortRunKind = MediumShortRunKind.None;
                }
            }
            else
            {
                var startBand = startCluster / cpc;
                var bandCount = lenClusters / cpc;
                var shortKind = ClassifyMediumShortRun(m10, m12, m14, m16, bandCount);
                for (ulong k = 0; k < bandCount; k++)
                {
                    var b = startBand + k;
                    if (b < oldContainers && oldBands[b] is not null)
                    {
                        oldBands[b].HasBitmap = false;
                        oldBands[b].MedRowType12 = m12;
                        oldBands[b].MedField14 = m14;
                        oldBands[b].MedPinned16 = m16;
                        oldBands[b].ShortRunKind = shortKind;
                    }
                }
            }
        }

        // Reject any missing or unrecognized MediumAlloc band state before planning or mutating metadata.
        for (ulong b = 0; b < oldContainers; b++)
        {
            var st = oldBands[b];
            if (st is null) continue;
            if (!st.HasBitmap && (st.ShortRunKind == MediumShortRunKind.Unknown || st.ShortRunKind == MediumShortRunKind.None))
            {
                blockers.Add(
                    $"Unsupported or unclassified MediumAlloc row at band {b} (ShortRunKind={st.ShortRunKind}, m12=0x{st.MedRowType12:X4}, m14=0x{st.MedField14:X4}, m16=0x{st.MedPinned16:X4}, f14=0x{st.Flags14:X4}).");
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

        // 5. Build compactly-ordered low free destination bands in [1 .. newLastBand - 1]
        //    Consumes short free runs first and packs any partial remainder contiguously at the front
        //    of the earliest remaining free run to maximize contiguous free bands (and 32 MiB boundary BAT unmaps).
        var rawFreeLowBands = new List<ulong>();
        for (ulong b = 1; b < newLastBand; b++)
        {
            var st = oldBands[b];
            if (st is null) continue;
            if (IsEmptyDataContainer(st) || reclaimedSet.Contains(b))
            {
                rawFreeLowBands.Add(b);
            }
        }

        var neededRelocSlots = 0;
        var hasLowCaPool = retainedCaBands.Any(b => b < newLastBand);
        var hasLowSaPool = retainedSaBands.Any(b => b < newLastBand);
        var willRelocateHighCaPool = false;
        for (ulong b = newLastBand; b < oldContainers; b++)
        {
            if (b == oldLastBand) continue;
            var src = oldBands[b];
            if (src is null) continue;
            if (IsEmptyDataContainer(src) || reclaimedSet.Contains(b)) continue;
            if (b != origChkp0Band && b != origChkp1Band && saPinnedNonRebuiltBands.Contains(b)) continue;
            neededRelocSlots++;
            if (src.Flags14 == FlagContainerAllocPool)
            {
                willRelocateHighCaPool = true;
            }
        }
        if (!hasLowCaPool && !willRelocateHighCaPool) neededRelocSlots++;
        if (!hasLowSaPool) neededRelocSlots++;

        var freeLowBands = new Queue<ulong>(SelectCompactLowDestinationBands(rawFreeLowBands, neededRelocSlots));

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

    internal static List<ReFsBuiltLeafRow> BuildMediumAllocatorLeafRows(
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
            var iterStart = i;
            var b = bands[i] ?? throw new InvalidDataException($"Missing MediumAlloc band state at band {i}.");

            if (b.HasBitmap)
            {
                if (b.BitmapBytes is null || b.BitmapBytes.Length != 2048)
                {
                    throw new InvalidDataException($"Invalid MediumAlloc bitmap length ({b.BitmapBytes?.Length ?? 0}) at band {i}.");
                }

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
            else if (b.ShortRunKind == MediumShortRunKind.AllFree)
            {
                // Coalesce contiguous all-free bands into a single run row
                var runStart = i;
                while (i < targetContainers && bands[i] is { HasBitmap: false, ShortRunKind: MediumShortRunKind.AllFree }) i++;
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
            else if (b.ShortRunKind == MediumShortRunKind.Delegated)
            {
                // Coalesce contiguous delegated sub-allocator bands (SmallAlloc / ContainerAlloc / Redo Log)
                var runStart = i;
                while (i < targetContainers && bands[i] is { HasBitmap: false, ShortRunKind: MediumShortRunKind.Delegated }) i++;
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
            else if (b.ShortRunKind == MediumShortRunKind.FullData)
            {
                // All-full user data short run (f14=0x4000)
                var runStart = i;
                while (i < targetContainers && bands[i] is { HasBitmap: false, ShortRunKind: MediumShortRunKind.FullData }) i++;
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
            else if (b.ShortRunKind == MediumShortRunKind.FullPinned)
            {
                // Single-band short run with explicit non-zero pinned/system-reserved count (0 < m16 < 0xFFFF),
                // e.g. ReFS 3.14 Band 6 (f14=0x4001, m12=0x0002, m14=0x0200, m16=0x0074). Preserve verbatim!
                totalSystemReservedClusters += b.MedPinned16;

                var key = MakeRangeKey(i * cpc, cpc);
                var val = new byte[24];
                key.CopyTo(val, 0);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x10, 2), 0x0000);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x12, 2), b.MedRowType12 != 0 ? b.MedRowType12 : (ushort)0x0002);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x14, 2), b.MedField14 != 0 ? b.MedField14 : (ushort)0x0200);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x16, 2), b.MedPinned16);
                rows.Add(new ReFsBuiltLeafRow(key, val));
                i++;
            }
            else if (b.ShortRunKind == MediumShortRunKind.FlaggedFree)
            {
                // Flagged all-free short run (e.g. m12 == 0x0006): coalesce only bands with identical (m12, m14)
                var runStart = i;
                var rowType12 = b.MedRowType12;
                var field14 = b.MedField14 != 0 ? b.MedField14 : (ushort)0x0200;
                while (i < targetContainers
                    && bands[i] is { HasBitmap: false, ShortRunKind: MediumShortRunKind.FlaggedFree } cur
                    && cur.MedRowType12 == rowType12
                    && (cur.MedField14 != 0 ? cur.MedField14 : (ushort)0x0200) == field14)
                {
                    i++;
                }
                var runLen = (i - runStart) * cpc;
                totalFreeClusters += runLen;

                var key = MakeRangeKey(runStart * cpc, runLen);
                var val = new byte[24];
                key.CopyTo(val, 0);
                var satFree = (ushort)Math.Min(0xFFFFUL, runLen);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x10, 2), satFree);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x12, 2), rowType12);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x14, 2), field14);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x16, 2), 0x0000);
                rows.Add(new ReFsBuiltLeafRow(key, val));
            }
            else if (b.ShortRunKind == MediumShortRunKind.FlaggedFull)
            {
                // Flagged full/delegated short run (e.g. m12 == 0x0006 with m16 in {0, 0xFFFF})
                var runStart = i;
                var rowType12 = b.MedRowType12;
                var field14 = b.MedField14 != 0 ? b.MedField14 : (ushort)0x0200;
                var pinned16 = b.MedPinned16;
                while (i < targetContainers
                    && bands[i] is { HasBitmap: false, ShortRunKind: MediumShortRunKind.FlaggedFull } cur
                    && cur.MedRowType12 == rowType12
                    && (cur.MedField14 != 0 ? cur.MedField14 : (ushort)0x0200) == field14
                    && cur.MedPinned16 == pinned16)
                {
                    i++;
                }
                var runLen = (i - runStart) * cpc;
                if (pinned16 == 0xFFFF)
                {
                    totalSystemReservedClusters += runLen;
                }

                var key = MakeRangeKey(runStart * cpc, runLen);
                var val = new byte[24];
                key.CopyTo(val, 0);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x10, 2), 0x0000);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x12, 2), rowType12);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x14, 2), field14);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x16, 2), pinned16);
                rows.Add(new ReFsBuiltLeafRow(key, val));
            }
            else
            {
                throw new InvalidDataException(
                    $"Unclassified or unsupported MediumAlloc short-run band state at band {i} (HasBitmap={b.HasBitmap}, ShortRunKind={b.ShortRunKind}, m12=0x{b.MedRowType12:X4}, m14=0x{b.MedField14:X4}, m16=0x{b.MedPinned16:X4}, f14=0x{b.Flags14:X4}).");
            }

            if (i <= iterStart)
            {
                throw new InvalidDataException(
                    $"Internal invariant violation in BuildMediumAllocatorLeafRows: cursor failed to advance at band {iterStart} (ShortRunKind={b.ShortRunKind}).");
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
        if (device is JournaledVhdxDevice jdev)
        {
            jdev.PreJournalVirtualRangesAndFlush(tree.AllPages.Select(p => (partOff + p.PhysicalLcn * ClusterSize4K, p.RawPage.Length)));
            foreach (var p in tree.AllPages)
            {
                jdev.WritePreJournaled(partOff + p.PhysicalLcn * ClusterSize4K, p.RawPage);
            }
            return;
        }

        foreach (var p in tree.AllPages)
        {
            device.Write(partOff + p.PhysicalLcn * ClusterSize4K, p.RawPage);
        }
    }

    /// <summary>
    /// Orders low free destination bands to maximize contiguous surviving free runs (and thus maximize
    /// 32 MiB boundary VHDX BAT block unmaps under 16 MiB GPT partition offset):
    /// 1) Completely fills maximal short free runs (Length &lt;= remaining, shortest first, tie-broken by lowest Start)
    ///    so isolated holes are eliminated without fragmenting large free runs;
    /// 2) Packs any remaining needed slots contiguously from the front of the earliest remaining free run,
    ///    keeping large contiguous free stretches unbroken.
    /// </summary>
    internal static List<ulong> SelectCompactLowDestinationBands(IReadOnlyList<ulong> sortedFreeLowBands, int neededCount)
    {
        if (sortedFreeLowBands.Count == 0 || neededCount <= 0)
        {
            return sortedFreeLowBands.ToList();
        }

        var runs = new List<(ulong Start, ulong Length)>();
        var runStart = sortedFreeLowBands[0];
        ulong runLen = 1;
        for (var i = 1; i < sortedFreeLowBands.Count; i++)
        {
            if (sortedFreeLowBands[i] == runStart + runLen)
            {
                runLen++;
            }
            else
            {
                runs.Add((runStart, runLen));
                runStart = sortedFreeLowBands[i];
                runLen = 1;
            }
        }
        runs.Add((runStart, runLen));

        var result = new List<ulong>(sortedFreeLowBands.Count);
        var consumed = new ulong[runs.Count];
        var remaining = (ulong)neededCount;

        // Step A: Consume entire short runs (Length <= remaining) ordered by (Length asc, Start asc)
        var shortCandidates = Enumerable.Range(0, runs.Count)
            .OrderBy(i => runs[i].Length)
            .ThenBy(i => runs[i].Start)
            .ToList();

        foreach (var idx in shortCandidates)
        {
            if (remaining == 0) break;
            if (runs[idx].Length <= remaining)
            {
                for (ulong k = 0; k < runs[idx].Length; k++)
                {
                    result.Add(runs[idx].Start + k);
                }
                consumed[idx] = runs[idx].Length;
                remaining -= runs[idx].Length;
            }
        }

        // Step B: Pack remaining needed slots contiguously at the front of the earliest remaining free run(s)
        for (var i = 0; i < runs.Count && remaining > 0; i++)
        {
            var avail = runs[i].Length - consumed[i];
            if (avail == 0) continue;
            var take = Math.Min(remaining, avail);
            var startOff = runs[i].Start + consumed[i];
            for (ulong k = 0; k < take; k++)
            {
                result.Add(startOff + k);
            }
            consumed[i] += take;
            remaining -= take;
        }

        // Step C: Append any unused trailing bands in ascending order as fallback reserve
        for (var i = 0; i < runs.Count; i++)
        {
            for (ulong k = consumed[i]; k < runs[i].Length; k++)
            {
                result.Add(runs[i].Start + k);
            }
        }

        return result;
    }

    private static HashSet<ulong> ComputeProvablyFreeLowBands(
        MutableBandState[] finalBands,
        ulong targetContainers,
        IReadOnlyList<ReFsContainerRelocationPlan> relocations,
        ulong finalChkp0Band,
        ulong finalChkp1Band,
        IReadOnlySet<ulong> finalContainerAllocBands,
        IReadOnlySet<ulong> finalSmallAllocBands,
        IReadOnlySet<ulong>? visitedSystemTreeBands)
    {
        var relocDestBands = new HashSet<ulong>(relocations.Count);
        foreach (var r in relocations)
        {
            relocDestBands.Add(r.DestinationBand);
        }

        var provablyFree = new HashSet<ulong>();
        // Strictly exclude Band 0 (VBR/SUPB/boot) and targetContainers - 1 (Backup SUPB/VBR tail band)
        for (ulong b = 1; b + 1 < targetContainers; b++)
        {
            var st = finalBands[b];
            if (st is null) continue;
            if (st.Flags14 != FlagFreeContainer) continue;
            if (st.AllocatedClusters != 0 || st.HasBitmap || !st.IsAllFreeShortRun) continue;
            if (relocDestBands.Contains(b)) continue;
            if (b == finalChkp0Band || b == finalChkp1Band) continue;
            if (finalContainerAllocBands.Contains(b) || finalSmallAllocBands.Contains(b)) continue;
            if (visitedSystemTreeBands is not null && visitedSystemTreeBands.Contains(b)) continue;

            provablyFree.Add(b);
        }

        return provablyFree;
    }

    /// <summary>
    /// Geometry-exact low-region VHDX BAT unmap filter (zero hardcoded alignment or block size assumptions).
    /// A FullyPresent VHDX payload block [blockStart, blockEnd) below newPayloadBlocks is eligible for BAT unmap
    /// IF AND ONLY IF it lies completely inside [partitionOffsetBytes, partitionOffsetBytes + targetTotalContainers * bytesPerContainer]
    /// and EVERY ReFS band intersecting [blockStart, blockEnd) belongs to provablyFreeBands (excluding Band 0 and tail band).
    /// </summary>
    internal static List<ulong> FindUnmappableLowRegionVhdxBlocks(
        ulong partitionOffsetBytes,
        ulong targetTotalContainers,
        ulong bytesPerContainer,
        uint vhdxBlockSizeBytes,
        ulong targetVirtualDiskSizeBytes,
        IReadOnlySet<ulong> provablyFreeBands,
        Func<ulong, VhdxBatPayloadState> getBlockState)
    {
        var result = new List<ulong>();
        if (bytesPerContainer == 0 || vhdxBlockSizeBytes == 0 || targetTotalContainers <= 2 || provablyFreeBands.Count == 0)
        {
            return result;
        }

        var blockSize = (ulong)vhdxBlockSizeBytes;
        var newPayloadBlocks = VhdxRawDisk.ComputePayloadBlockCount(targetVirtualDiskSizeBytes, vhdxBlockSizeBytes);
        var volumeEnd = partitionOffsetBytes + targetTotalContainers * bytesPerContainer;

        for (ulong blk = 0; blk < newPayloadBlocks; blk++)
        {
            if (getBlockState(blk) != VhdxBatPayloadState.FullyPresent)
            {
                continue;
            }

            var blockStart = blk * blockSize;
            var blockEnd = blockStart + blockSize;
            if (blockStart < partitionOffsetBytes || blockEnd > volumeEnd)
            {
                continue;
            }

            var firstBand = (blockStart - partitionOffsetBytes) / bytesPerContainer;
            var lastBand = (blockEnd - 1 - partitionOffsetBytes) / bytesPerContainer;

            var allBandsProvablyFree = true;
            for (var band = firstBand; band <= lastBand; band++)
            {
                if (band == 0 || band + 1 >= targetTotalContainers || !provablyFreeBands.Contains(band))
                {
                    allBandsProvablyFree = false;
                    break;
                }
            }

            if (allBandsProvablyFree)
            {
                result.Add(blk);
            }
        }

        return result;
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
        ShortRunKind = src.ShortRunKind
    };

    private static MutableBandState MakeFreeBandState(ulong band, ulong cid, byte[] rawKey, byte[] rawVal) => new()
    {
        Band = band,
        ContainerId = cid,
        Flags14 = FlagFreeContainer,
        RawContainerKey = (byte[])rawKey.Clone(),
        RawContainerValue = (byte[])rawVal.Clone(),
        HasBitmap = false,
        ShortRunKind = MediumShortRunKind.AllFree,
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
        ShortRunKind = MediumShortRunKind.Delegated,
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
