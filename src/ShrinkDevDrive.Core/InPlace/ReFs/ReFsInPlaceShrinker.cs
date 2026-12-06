using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.InteropServices;
using ShrinkDevDrive.Core.InPlace.Gpt;
using ShrinkDevDrive.Core.InPlace.Vhdx;
using ShrinkDevDrive.Core.Ipc;
using ShrinkDevDrive.Core.Native;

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

    private long _readSnapshotInvocations;
    private long _vhdxOpenCount;
    private long _preWriteAuditReuseCount;

    internal long ReadSnapshotInvocations => Volatile.Read(ref _readSnapshotInvocations);
    internal long VhdxOpenCount => Volatile.Read(ref _vhdxOpenCount);
    internal long PreWriteAuditReuseCount => Volatile.Read(ref _preWriteAuditReuseCount);

    // Roots required for strictly read-only planning & probing (skips large ObjectTable/ParentChild trees for speed)
    private static readonly IReadOnlySet<int> PlanningRootIndices = new HashSet<int> { 1, 2, 7, 8, 10, 11, 12 };
    private static readonly IReadOnlySet<int> ProbeCollectedPageRoots = new HashSet<int> { 1, 2, 12 };
    private static readonly IReadOnlySet<int> PlanCollectedPageRoots = new HashSet<int> { 1, 2, 11, 12 };
    private static readonly IReadOnlySet<int> RebuiltPhysicalLcnRoots = new HashSet<int> { 1, 2, 7, 8, 11, 12 };

    // Container Table f14 flag classification (empirically verified on Windows 11 Build 26300 ReFS 3.14)
    private const uint FlagSystemFixed = 0x0001;
    private const uint FlagFreeContainer = 0x2000;
    private const uint FlagPartialData = 0x0000;
    private const uint FlagFullData = 0x4000;
    private const uint FlagSmallAllocPool = 0x4001;
    private const uint FlagContainerAllocPool = 0x4200;
    private const uint FlagMlogPrimary = 0x2040;
    private const uint FlagMlogSecondary = 0x2440;

    /// <summary>
    /// Strict 13-tree offline pre-write audit and plan.
    /// R3-03: Execution may reuse a PreparedOfflineShrinkAudit ONLY when it was captured on the EXACT SAME
    /// continuously-held exclusive (FileShare.None, writable) VhdxRawDisk handle. Audits captured on a shared
    /// read-only handle (CapturedExclusiveDisk == null) are NEVER reused to skip exclusive content re-audit.
    /// </summary>
    internal sealed class PreparedOfflineShrinkAudit
    {
        public required ReFsInPlaceShrinkPlan Plan { get; init; }
        public required GptDiskLayout Gpt { get; init; }
        public required ReFsVolumeSnapshot Snapshot { get; init; }
        public required ComputedRelocationModel? Computed { get; init; }
        public required ulong TargetVirtualDiskSizeBytes { get; init; }
        public required bool ReclaimExcessMetadataPools { get; init; }
        public required FileIdentityInfo CapturedFileIdentity { get; init; }
        public required VhdxHeaderInfo CapturedHeader { get; init; }
        public required ulong CapturedHostFileSizeBytes { get; init; }
        internal VhdxRawDisk? CapturedExclusiveDisk { get; init; }

        public bool MatchesExclusiveHandle(
            VhdxRawDisk vhdx,
            ulong targetVirtualDiskSizeBytes,
            bool reclaimExcessMetadataPools)
        {
            // R3-03: NEVER trust a cross-handle snapshot captured on a shared read-only handle!
            // FileId + Header + Length do NOT guarantee payload immutability against a concurrent shared writer.
            return CapturedExclusiveDisk is not null
                && ReferenceEquals(CapturedExclusiveDisk, vhdx)
                && !vhdx.IsReadOnly
                && Snapshot.IsValidAndComplete
                && Plan.CanProceed
                && Computed is not null
                && TargetVirtualDiskSizeBytes == targetVirtualDiskSizeBytes
                && ReclaimExcessMetadataPools == reclaimExcessMetadataPools
                && CapturedFileIdentity.IsValid
                && vhdx.FileIdentity.IsValid
                && CapturedFileIdentity.Matches(vhdx.FileIdentity)
                && CapturedHostFileSizeBytes == vhdx.HostFileSizeBytes
                && CapturedHeader == vhdx.ActiveHeader
                && !vhdx.HasPendingLog;
        }
    }

    private sealed class JournaledVhdxDevice : IVirtualBlockDevice, IHostOffsetResolvableDevice
    {
        private readonly VhdxRawDisk _vhdx;
        private readonly UndoJournal _journal;
        private readonly ulong _originalHostFileLength;
        private readonly byte[] _preImageBuf;
        private readonly Guid _allowedTxFileWriteGuid;
        private readonly Guid _allowedTxDataWriteGuid;
        private readonly Guid _transactionId;
        private readonly Action<long>? _onWalWatermarkPersist;

        public JournaledVhdxDevice(
            VhdxRawDisk vhdx,
            UndoJournal journal,
            Guid allowedTxFileWriteGuid = default,
            Guid allowedTxDataWriteGuid = default,
            Guid transactionId = default,
            Action<long>? onWalWatermarkPersist = null)
        {
            _vhdx = vhdx;
            _journal = journal;
            _originalHostFileLength = journal.OriginalFileLength;
            _preImageBuf = new byte[Math.Min((int)vhdx.BlockSizeBytes, ContainerCopyBufferBytes)];
            _allowedTxFileWriteGuid = allowedTxFileWriteGuid;
            _allowedTxDataWriteGuid = allowedTxDataWriteGuid;
            _transactionId = transactionId != Guid.Empty ? transactionId : journal.TransactionId;
            _onWalWatermarkPersist = onWalWatermarkPersist;
        }

        public VhdxRawDisk UnderlyingVhdx => _vhdx;
        public UndoJournal Journal => _journal;
        public ulong VirtualDiskSizeBytes => _vhdx.VirtualDiskSizeBytes;
        public uint LogicalSectorSizeBytes => _vhdx.LogicalSectorSizeBytes;
        public uint PhysicalSectorSizeBytes => _vhdx.PhysicalSectorSizeBytes;
        public bool IsReadOnly => _vhdx.IsReadOnly;

        bool IHostOffsetResolvableDevice.TryGetHostFileOffset(ulong virtualOffset, out ulong hostFileOffset)
            => _vhdx.TryGetHostFileOffset(virtualOffset, out hostFileOffset);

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

        public void FlushJournalAndPersistWatermark()
        {
            _journal.Flush();
            _onWalWatermarkPersist?.Invoke(_journal.CurrentValidLengthBytes);
        }

        public Guid DeriveStage1LogGuid(ulong preHeaderSequenceNumber) =>
            _transactionId != Guid.Empty
                ? UndoJournal.DeriveTransactionLogGuid(_transactionId, preHeaderSequenceNumber)
                : Guid.NewGuid();

        private void EnsureStage1PreWriteBarrier()
        {
            _vhdx.EnsurePreWriteGuidBarrier(
                dataContentChanging: true,
                onBeforeRawFileOverwrite: RecordRawPreImageIfWithinOriginal,
                onWalBarrier: FlushJournalAndPersistWatermark,
                explicitFileWriteGuid: _allowedTxFileWriteGuid != Guid.Empty ? _allowedTxFileWriteGuid : null,
                explicitDataWriteGuid: _allowedTxDataWriteGuid != Guid.Empty ? _allowedTxDataWriteGuid : null);
        }

        /// <summary>
        /// WAL batch barrier: logs pre-images for an entire virtual range (e.g. a 64 MiB container destination band),
        /// flushes the UndoJournal, and persists the required WAL byte watermark BEFORE mutating any target sector (SR-22).
        /// </summary>
        public void PreJournalVirtualRangeAndFlush(ulong virtualOffset, ulong length)
        {
            if (length == 0) return;
            EnsureStage1PreWriteBarrier();
            RecordVirtualRangePreImages(virtualOffset, length);
            FlushJournalAndPersistWatermark();
        }

        /// <summary>
        /// WAL batch barrier: logs pre-images for a collection of virtual ranges (e.g. a rebuilt B+ tree or
        /// Checkpoints/Superblocks/VBRs), flushes the UndoJournal, and persists the required WAL byte watermark BEFORE mutating any sector (SR-22).
        /// </summary>
        public void PreJournalVirtualRangesAndFlush(IEnumerable<(ulong VirtualOffset, int Length)> ranges)
        {
            EnsureStage1PreWriteBarrier();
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
                FlushJournalAndPersistWatermark();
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

            EnsureStage1PreWriteBarrier();

            // Strict WAL invariant for non-batched writes (e.g., GPT/PMBR updates):
            // log pre-image, flush UndoJournal, and persist required WAL watermark BEFORE mutating target sectors (SR-22).
            if (RecordVirtualRangePreImages(virtualOffset, (ulong)source.Length))
            {
                FlushJournalAndPersistWatermark();
            }

            _vhdx.Write(virtualOffset, source);
        }

        public void Flush() => _vhdx.FlushWithJournal(
            onBeforeRawFileOverwrite: RecordRawPreImageIfWithinOriginal,
            onWalBarrier: FlushJournalAndPersistWatermark,
            explicitFileWriteGuid: _allowedTxFileWriteGuid != Guid.Empty ? _allowedTxFileWriteGuid : null,
            explicitDataWriteGuid: _allowedTxDataWriteGuid != Guid.Empty ? _allowedTxDataWriteGuid : null,
            logGuidProvider: _transactionId != Guid.Empty ? DeriveStage1LogGuid : null);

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
        // SR-12: Strictly enforce verified ReFS 3.14 short-run field invariants (m14 == 0x0200 and
        // m12 in verified set {0x0002, 0x0006, 0x000A}); reject any unknown shape as Unknown.
        if (bandCount == 0 || m14 != 0x0200)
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

        if (m12 is 0x0006 or 0x000A)
        {
            if (m16 == 0 && m10 > 0) return MediumShortRunKind.FlaggedFree;
            if ((m16 == 0 || m16 == 0xFFFF) && m10 == 0) return MediumShortRunKind.FlaggedFull;
            if (m16 > 0 && m16 < 0xFFFF && m10 == 0 && bandCount == 1) return MediumShortRunKind.FullPinned;
            return MediumShortRunKind.Unknown;
        }

        return MediumShortRunKind.Unknown;
    }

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
        var gpt = GptDiskParser.Parse(device);
        var dataPart = gpt.Partitions.FirstOrDefault(p => p.PartitionTypeGuid == GptDiskLayout.BasicDataPartitionTypeGuid);
        if (dataPart is null)
        {
            var earlyBlockers = new List<string>(GptDiskParser.ValidateForWrite(gpt));
            if (device is VhdxRawDisk rawVhdx && !allowLiveMountedSampling)
            {
                earlyBlockers.AddRange(rawVhdx.ValidateGeometryForWrite());
            }
            return EmptyBlockedPlan(device.VirtualDiskSizeBytes, targetVirtualDiskSizeBytes, earlyBlockers.Count > 0 ? earlyBlockers : ["No GPT Basic Data Partition found."]);
        }

        var sectorSize = gpt.LogicalSectorSizeBytes;
        var partOffset = dataPart.StartingOffsetBytes(sectorSize);
        var partLen = dataPart.LengthBytes(sectorSize);
        var reader = new ReFsVolumeReader(device, partOffset, partLen);
        // SR-04, SR-07, SR-12: Offline planning traverses ALL 13 trees with strict canonical checksum verification!
        Interlocked.Increment(ref _readSnapshotInvocations);
        var snap = reader.ReadSnapshotInternal(
            traverseAllTrees: true,
            onlyRootIndices: allowLiveMountedSampling ? PlanningRootIndices : null,
            strictChecksumMode: !allowLiveMountedSampling,
            compactContainerTables: true,
            collectPagesForRoots: PlanCollectedPageRoots,
            collectVisitedPhysicalLcnsForRoots: RebuiltPhysicalLcnRoots);

        return PlanOnDeviceCore(
            device,
            gpt,
            reader,
            snap,
            targetVirtualDiskSizeBytes,
            reclaimExcessMetadataPools,
            allowLiveMountedSampling,
            reclaimFreeLowRegionVhdxBlocks,
            needRawContainerRows: false,
            out _);
    }

    internal PreparedOfflineShrinkAudit PrepareOfflineShrinkAudit(
        VhdxRawDisk vhdx,
        ulong targetVirtualDiskSizeBytes,
        bool reclaimExcessMetadataPools,
        bool reclaimFreeLowRegionVhdxBlocks)
    {
        ArgumentNullException.ThrowIfNull(vhdx);
        var gpt = GptDiskParser.Parse(vhdx);
        var dataPart = gpt.Partitions.FirstOrDefault(p => p.PartitionTypeGuid == GptDiskLayout.BasicDataPartitionTypeGuid);
        if (dataPart is null)
        {
            var earlyBlockers = new List<string>(GptDiskParser.ValidateForWrite(gpt));
            earlyBlockers.AddRange(vhdx.ValidateGeometryForWrite());
            var blocked = EmptyBlockedPlan(vhdx.VirtualDiskSizeBytes, targetVirtualDiskSizeBytes, earlyBlockers.Count > 0 ? earlyBlockers : ["No GPT Basic Data Partition found."]);
            throw new InvalidOperationException($"ReFS in-place shrink pre-check blocked: {string.Join(" | ", blocked.Blockers)}");
        }

        var sectorSize = gpt.LogicalSectorSizeBytes;
        var partOffset = dataPart.StartingOffsetBytes(sectorSize);
        var partLen = dataPart.LengthBytes(sectorSize);
        var reader = new ReFsVolumeReader(vhdx, partOffset, partLen);
        var vbr = reader.ReadPrimaryVbr();
        var estTargetContainers = ComputeTargetTotalContainersEstimate(gpt, dataPart, vbr, targetVirtualDiskSizeBytes);

        Interlocked.Increment(ref _readSnapshotInvocations);
        var snap = reader.ReadSnapshotInternal(
            traverseAllTrees: true,
            onlyRootIndices: null,
            strictChecksumMode: true,
            compactContainerTables: true,
            retainRawForTargetContainers: estTargetContainers,
            collectPagesForRoots: PlanCollectedPageRoots,
            collectVisitedPhysicalLcnsForRoots: RebuiltPhysicalLcnRoots,
            preReadPrimaryVbr: vbr);

        var plan = PlanOnDeviceCore(
            vhdx,
            gpt,
            reader,
            snap,
            targetVirtualDiskSizeBytes,
            reclaimExcessMetadataPools,
            allowLiveMountedSampling: false,
            reclaimFreeLowRegionVhdxBlocks,
            needRawContainerRows: true,
            out var computed);

        return new PreparedOfflineShrinkAudit
        {
            Plan = plan,
            Gpt = gpt,
            Snapshot = snap,
            Computed = computed,
            TargetVirtualDiskSizeBytes = targetVirtualDiskSizeBytes,
            ReclaimExcessMetadataPools = reclaimExcessMetadataPools,
            CapturedFileIdentity = vhdx.FileIdentity,
            CapturedHeader = vhdx.ActiveHeader,
            CapturedHostFileSizeBytes = vhdx.HostFileSizeBytes,
            // R3-03: Only a continuously held exclusive writable handle may bind to CapturedExclusiveDisk.
            CapturedExclusiveDisk = vhdx.IsReadOnly ? null : vhdx
        };
    }

    private ReFsInPlaceShrinkPlan PlanOnDeviceCore(
        IVirtualBlockDevice device,
        GptDiskLayout gpt,
        ReFsVolumeReader reader,
        ReFsVolumeSnapshot snap,
        ulong targetVirtualDiskSizeBytes,
        bool reclaimExcessMetadataPools,
        bool allowLiveMountedSampling,
        bool reclaimFreeLowRegionVhdxBlocks,
        bool needRawContainerRows,
        out ComputedRelocationModel? computedModel)
    {
        computedModel = null;
        var blockers = new List<string>();

        var gptErrors = GptDiskParser.ValidateForWrite(gpt);
        if (gptErrors.Count > 0)
        {
            blockers.AddRange(gptErrors);
        }

        var rawVhdxUnderlying = device as VhdxRawDisk ?? (device as JournaledVhdxDevice)?.UnderlyingVhdx;
        if (rawVhdxUnderlying is not null && !allowLiveMountedSampling)
        {
            var vhdxGeoErrors = rawVhdxUnderlying.ValidateGeometryForWrite();
            if (vhdxGeoErrors.Count > 0)
            {
                blockers.AddRange(vhdxGeoErrors);
            }
        }

        var dataPart = gpt.Partitions.FirstOrDefault(p => p.PartitionTypeGuid == GptDiskLayout.BasicDataPartitionTypeGuid);
        if (dataPart is null)
        {
            return EmptyBlockedPlan(device.VirtualDiskSizeBytes, targetVirtualDiskSizeBytes, blockers.Count > 0 ? blockers : ["No GPT Basic Data Partition found."]);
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

        var arrayBytes = checked((ulong)gpt.PrimaryHeader.NumberOfPartitionEntries * gpt.PrimaryHeader.SizeOfPartitionEntry);
        var arraySectors = checked((arrayBytes + sectorSize - 1) / sectorSize);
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
        var vbr = snap.PrimaryVbr;

        if (vbr.MajorVersion != 3 || vbr.MinorVersion != 14)
        {
            blockers.Add($"Unsupported ReFS version {vbr.MajorVersion}.{vbr.MinorVersion}; this engine targets ReFS 3.14.");
        }
        if (vbr.BytesPerCluster != ClusterSize4K)
        {
            blockers.Add($"Unsupported ReFS cluster size {vbr.BytesPerCluster}; currently verified for 4 KiB clusters.");
        }
        if (vbr.BytesPerContainer != 64UL * 1024 * 1024)
        {
            blockers.Add($"Unsupported ReFS container size {vbr.BytesPerContainer:N0} B (expected 64 MiB).");
        }
        if (snap.TotalChecksumsFailed > 0)
        {
            blockers.Add($"Baseline ReFS metadata checksum audit failed ({snap.TotalChecksumsFailed} mismatch(es)).");
        }
        if (!snap.ContainerTablesMatch)
        {
            blockers.Add("Container Table #7 and #8 do not match.");
        }
        if (!allowLiveMountedSampling)
        {
            if (!snap.AllSuperblocksConsistent)
            {
                blockers.Add("Primary/Backup Superblocks are inconsistent or have invalid/aliased Checkpoint pointers.");
            }
            if (!snap.AllCheckpointsStructurallyValid)
            {
                var chkpDiag = string.Join("; ", snap.DiagnosticNotes.Where(n => n.Contains("CHKP", StringComparison.OrdinalIgnoreCase) || n.Contains("Checkpoint", StringComparison.OrdinalIgnoreCase)).Take(4));
                blockers.Add($"Active/Standby Checkpoint 13-root structural validation failed: {chkpDiag}");
            }
            if (snap.RebuiltToNonRebuiltClusterConflicts is { Count: > 0 })
            {
                blockers.Add($"Detected {snap.RebuiltToNonRebuiltClusterConflicts.Count} physical cluster ownership conflict(s) across system owners (e.g. LCN 0x{snap.RebuiltToNonRebuiltClusterConflicts.First():X}).");
            }
            if (snap.ClusterOwnerMap is { } preOwnerMap)
            {
                if (preOwnerMap.BudgetExceeded)
                {
                    blockers.Add("Global physical cluster ownership map exceeded tracking budget; audit is Incomplete (SR-04/SR-07).");
                }
                if (preOwnerMap.OwnershipConflicts.Count > 0)
                {
                    blockers.AddRange(preOwnerMap.OwnershipConflicts.Take(4));
                }
            }
            if (snap.StandbyTrees is { Count: > 0 })
            {
                var badStandby = snap.StandbyTrees.Where(t => t.Completeness != ReFsAuditCompleteness.ValidComplete).ToList();
                if (badStandby.Count > 0)
                {
                    var sbSummary = string.Join("; ", badStandby.SelectMany(t => t.Errors).Take(4));
                    blockers.Add($"Standby Checkpoint tree audit failed ({badStandby.Count} invalid/incomplete tree(s)): {sbSummary} (SR-04).");
                }
            }
            if (snap.NonTreeExtentAuditErrors is { Count: > 0 })
            {
                blockers.AddRange(snap.NonTreeExtentAuditErrors.Take(4));
            }
            if (snap.CrossBandSegmentedPageErrors is { Count: > 0 })
            {
                blockers.Add(snap.CrossBandSegmentedPageErrors[0]);
            }
            if (snap.Completeness != ReFsAuditCompleteness.ValidComplete)
            {
                var treeErrSummary = string.Join("; ", snap.Trees.SelectMany(t => t.Errors).Take(5));
                blockers.Add($"Baseline ReFS 13-tree Merkle audit is {snap.Completeness}: {treeErrSummary}");
            }
        }

        var containerIndexTree = snap.Trees.FirstOrDefault(t => t.RootIndex == 10);
        var hasDirtyCi = containerIndexTree is not null && containerIndexTree.LiveRows > 0;
        var hasPendingVhdxLog = rawVhdxUnderlying is not null && rawVhdxUnderlying.HasPendingLog;
        var isLiveSample = allowLiveMountedSampling && (hasDirtyCi || hasPendingVhdxLog);

        if (!allowLiveMountedSampling)
        {
            // SR-04: Root #10 (Container Index) MUST NEVER be skipped in strict offline audit!
            if (containerIndexTree is null)
            {
                blockers.Add("Container Index (Root #10) was not audited in strict offline mode.");
            }
            else if (containerIndexTree.Completeness != ReFsAuditCompleteness.ValidComplete)
            {
                blockers.Add($"Container Index (Root #10) audit failed ({containerIndexTree.Completeness}): {string.Join("; ", containerIndexTree.Errors.Take(3))}");
            }
            else if (hasDirtyCi)
            {
                blockers.Add($"Container Index (Root #10) is non-empty ({containerIndexTree.LiveRows} rows); volume was not cleanly dismounted.");
            }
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

        var buildPlan = ComputeRelocationPlanCore(
            reader,
            snap,
            vbr,
            targetTotalContainers,
            reclaimExcessMetadataPools,
            needRawContainerRows,
            out var planBlockers);
        computedModel = buildPlan;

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
        ulong estimatedRequiredTargetHostBytes = 0;
        ulong estimatedUndoBytes;

        if (rawVhdxUnderlying is { } vhdxDev)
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

            // Compute provably-free low bands and low-region unmappable VHDX blocks (using complete 13-tree visited set!)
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
                    visitedSystemTreeBands: snap.VisitedNonRebuiltSystemBands);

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
            estimatedRequiredTargetHostBytes = newRelocHostBytesAllocated;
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
                catch (Exception ex)
                {
                    // SR-10: Never swallow VHDX layout intersection errors during offline planning!
                    if (!allowLiveMountedSampling)
                    {
                        blockers.Add($"VHDX host compaction geometry audit failed: {ex.Message}");
                    }
                }
            }

            // SR-11: Exact worst-case Stage 1 WAL budget accounting for:
            //   1) relocation destination pre-image bytes + 16 B frame headers;
            //   2) rebuilt metadata pages (CT7, CT8, MedAlloc, ContAlloc, SmallAlloc, R11, 7 core pages, GPT/PMBR);
            //   3) EXACT high-region BAT 4 KiB sectors cleared to zero + low-region newly-allocated & unmapped BAT sectors;
            //   4) per-checkpoint header + dirty BAT sector + [MS-VHDX] Redo Log pre-images across Stage 1A checkpoints;
            //   5) multi-transaction [MS-VHDX] Redo Log pre-images for Stage 1B CommitLogicalShrinkWithoutCompaction.
            var ctPagesEst = ((targetTotalContainers + 79) / 80 + 8) * 2;
            var metadataEstBytes = (ctPagesEst + 256) * (ulong)PageSize + 64UL * 1024; // includes 7 core pages + GPT/PMBR
            var highDirtyBatSectors = (ulong)vhdxDev.CountNonZeroHighBatSectors(newPayloadBlocks);

            var lowDirtyBatSectorIndices = new HashSet<int>();
            foreach (var newBlk in newlyAllocatedLowBlocks)
            {
                lowDirtyBatSectorIndices.Add((vhdxDev.PayloadBlockToBatIndex(newBlk) * 8) / 4096);
            }
            foreach (var unmapBlk in lowBlocksToUnmapSet)
            {
                lowDirtyBatSectorIndices.Add((vhdxDev.PayloadBlockToBatIndex(unmapBlk) * 8) / 4096);
            }
            var lowDirtyBatSectors = (ulong)lowDirtyBatSectorIndices.Count;

            var relocCount = buildPlan.Relocations.Count;
            var cpInterval = relocCount < 32 ? 1 : 4;
            var maxLogDataSectors = (ulong)Math.Max(1, VhdxRawDisk.ComputeMaxDataSectorsForLogLength(vhdxDev.ActiveHeader.LogLength));
            var stage1BTotalSectors = highDirtyBatSectors + lowDirtyBatSectors + 2UL; // + VirtualDiskSize metadata sector + margin
            var stage1BLogTxCount = Math.Max(1UL, (stage1BTotalSectors + maxLogDataSectors - 1UL) / maxLogDataSectors);

            // Exact log pre-image bytes per log transaction: LogLength + 2 * 4096 headers + batchSectors * 4096
            var singleTxOverheadBytes = (ulong)vhdxDev.ActiveHeader.LogLength + (ulong)(VhdxRawDisk.HeaderChecksummedSize * 2);
            var stage1BWalBytes = checked(stage1BLogTxCount * singleTxOverheadBytes + stage1BTotalSectors * 4096UL);

            // SR-11: Exact worst-case per-checkpoint-batch dirty BAT sector accumulation (NO averaging across batches!).
            // Repeated writes touching the same BAT sector across consecutive checkpoint batches each emit a full
            // 4 KiB BAT pre-image + log region + dual headers; simulate each batch's exact worst-case dirty BAT sectors!
            var stage1ACheckpointWalBytes = (ulong)(VhdxRawDisk.HeaderChecksummedSize * 2); // initial pre-write GUID barrier
            ulong stage1ATotalDirtyBatSectorWrites = 0;
            ulong stage1ATotalLogTxCount = 0;
            var blockSizeBytes = (ulong)vhdxDev.BlockSizeBytes;
            var bytesPerContainer = vbr.BytesPerContainer;

            for (var batchStart = 0; batchStart < relocCount; batchStart += cpInterval)
            {
                var batchEnd = Math.Min(relocCount, batchStart + cpInterval);
                var batchDirtyBatSectors = new HashSet<int>();
                for (var rIdx = batchStart; rIdx < batchEnd; rIdx++)
                {
                    var reloc = buildPlan.Relocations[rIdx];
                    if (reloc.AllocatedClusters == 0)
                    {
                        continue;
                    }
                    var dstStart = checked(partOffset + reloc.DestinationBand * bytesPerContainer);
                    var dstEnd = checked(dstStart + bytesPerContainer);
                    var firstBlk = dstStart / blockSizeBytes;
                    var lastBlk = (dstEnd - 1) / blockSizeBytes;
                    for (var blk = firstBlk; blk <= lastBlk; blk++)
                    {
                        // Worst-case: any newly-allocated block dirties its 4 KiB BAT sector at this checkpoint flush
                        if (newlyAllocatedLowBlocks.Contains(blk))
                        {
                            batchDirtyBatSectors.Add((vhdxDev.PayloadBlockToBatIndex(blk) * 8) / 4096);
                        }
                    }
                }

                var batchSectorCount = (ulong)batchDirtyBatSectors.Count;
                if (batchSectorCount > 0)
                {
                    var batchLogTxs = Math.Max(1UL, (batchSectorCount + maxLogDataSectors - 1UL) / maxLogDataSectors);
                    var batchLogPreBytes = Math.Min((ulong)vhdxDev.ActiveHeader.LogLength, (batchSectorCount + 4UL) * 4096UL);
                    stage1ACheckpointWalBytes = checked(
                        stage1ACheckpointWalBytes
                        + batchLogTxs * (batchLogPreBytes + (ulong)(VhdxRawDisk.HeaderChecksummedSize * 2))
                        + batchSectorCount * 4096UL);
                    stage1ATotalDirtyBatSectorWrites = checked(stage1ATotalDirtyBatSectorWrites + batchSectorCount);
                    stage1ATotalLogTxCount = checked(stage1ATotalLogTxCount + batchLogTxs);
                }
                else
                {
                    // Even with 0 dirty BAT sectors, a checkpoint flush still rotates and pre-journals dual headers
                    stage1ACheckpointWalBytes = checked(stage1ACheckpointWalBytes + (ulong)(VhdxRawDisk.HeaderChecksummedSize * 2));
                }
            }
            // Add margin for Stage 1B metadata write barrier flush (2 headers + log region + metadata BAT allocations)
            stage1ACheckpointWalBytes = checked(stage1ACheckpointWalBytes + singleTxOverheadBytes + lowDirtyBatSectors * 4096UL);

            var totalWalFramesEst =
                (relocPreImageBytes / (ulong)ContainerCopyBufferBytes + (ulong)relocCount * 4UL)
                + (ctPagesEst + 256)
                + (stage1ATotalLogTxCount * 4UL + stage1ATotalDirtyBatSectorWrites + (ulong)Math.Max(1, (relocCount + cpInterval - 1) / cpInterval) * 2UL)
                + (stage1BLogTxCount * 4UL + stage1BTotalSectors)
                + 256UL;
            var walFrameOverhead = checked(totalWalFramesEst * 16UL + 4096UL); // 16 B per frame + header + SDDEND seal

            estimatedUndoBytes = checked(
                relocPreImageBytes
                + metadataEstBytes
                + stage1ACheckpointWalBytes
                + stage1BWalBytes
                + walFrameOverhead
                + UndoJournalSafetyHeadroomBytes);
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
            EstimatedStage2HostMoveBytes: estimatedStage2HostMoveBytes,
            EstimatedRequiredTargetHostBytes: estimatedRequiredTargetHostBytes);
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
        => ShrinkVhdx(options, preparedAudit: null);

    internal ReFsInPlaceShrinkResult ShrinkVhdx(ReFsInPlaceShrinkOptions options, PreparedOfflineShrinkAudit? preparedAudit)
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
            stage2CompactionBatchSizeBlocks: options.Stage2CompactionBatchSizeBlocks,
            usePersistentStage1Isolation: options.UsePersistentStage1Isolation,
            preparedAudit: preparedAudit);
    }

    /// <summary>
    /// Resumes an interrupted or paused offline ReFS 3.14 in-place shrink from a verified .shrink-resume.json checkpoint.
    /// Strictly validates target file identity + VHDX header fingerprint BEFORE mutating any byte, refuses half-written
    /// Stage 1B metadata commits (requiring UndoJournal rollback), seamlessly handles Stage 1 persistent isolation,
    /// Stage 1->2 handoff, Stage 2 mini-WAL recovery, and idempotent Stage 2 tail truncation.
    /// </summary>
    public ReFsInPlaceShrinkResult ResumeVhdx(ReFsInPlaceResumeOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var fullCheckpointPath = Path.GetFullPath(options.CheckpointPath);
        var cp = ShrinkResumeCheckpoint.Load(fullCheckpointPath);
        var fullVhdxPath = Path.GetFullPath(cp.VhdxPath);
        var effectivePath = cp.EffectiveVhdxPath;

        if (!File.Exists(effectivePath))
        {
            throw new FileNotFoundException($"Target VHDX referenced by checkpoint not found: '{effectivePath}'.", effectivePath);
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
            stage2CompactionBatchSizeBlocks: options.Stage2CompactionBatchSizeBlocks,
            usePersistentStage1Isolation: !string.IsNullOrWhiteSpace(cp.IsolatedWorkingVhdxPath));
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
        int stage2CompactionBatchSizeBlocks,
        bool usePersistentStage1Isolation = true,
        PreparedOfflineShrinkAudit? preparedAudit = null)
    {
        var ct = cancellationToken;
        if (!preserveCheckpointOnCancel)
        {
            ct.ThrowIfCancellationRequested();
        }

        // SR-27: Refuse any disk mutation if a prior temporary privilege scope failed to restore token state!
        PrivilegeManager.ThrowIfUnrestoredTemporaryPrivilege();

        var isResume = resumeCheckpoint is not null;
        var notes = new List<string>();
        var createdUtc = resumeCheckpoint?.CreatedUtc ?? DateTimeOffset.UtcNow;
        var transactionId = resumeCheckpoint is { TransactionId: var tid } && tid != Guid.Empty ? tid : Guid.NewGuid();
        var miniUndoPath = GetCompactUndoPath(fullVhdxPath, checkpointPath);

        // SR-01 & SR-24: Obtain fail-closed OS file identity and acquire the unified cross-process named lease
        // keyed on its full 256-bit SHA-256 hash BEFORE checking sidecars, renaming, or mutating any byte!
        var leaseTargetPath = isResume ? resumeCheckpoint!.EffectiveVhdxPath : fullVhdxPath;
        var leasedFileIdentity = FileIdentityHelper.GetRequiredFromPath(leaseTargetPath);
        if (isResume && resumeCheckpoint!.TargetFileIdentity.IsValid && !resumeCheckpoint.TargetFileIdentity.Matches(leasedFileIdentity))
        {
            throw new ResumeFingerprintMismatchException(
                checkpointPath,
                fullVhdxPath,
                $"[{ResumeFingerprintMismatchException.DefaultErrorCode}] Target VHDX file identity ({leasedFileIdentity}) does not match checkpoint identity ({resumeCheckpoint.TargetFileIdentity}).");
        }
        using var txLease = FileIdentityHelper.AcquireCrossProcessTransactionLease(
            leasedFileIdentity,
            leaseTargetPath,
            allowInheritedExecutionScope: true);

        // SR-01: Persistent FileId-keyed active transaction index gate (blocks re-entry across ANY StagingDirectory or path alias!)
        if (FileIdentityHelper.TryGetActiveTransaction(leasedFileIdentity, out var existingActiveTx, out var activeTxErr))
        {
            if (activeTxErr is not null)
            {
                throw new InvalidOperationException(
                    $"Refusing to start or resume shrink on '{fullVhdxPath}': {activeTxErr} (SR-01).");
            }
            if (existingActiveTx is not null && (!isResume || existingActiveTx.TransactionId != transactionId))
            {
                if (FileIdentityHelper.HasUnresolvedArtifactsForActiveTransaction(existingActiveTx, out var remaining, out var inaccessible))
                {
                    var detail = inaccessible ?? $"remaining artifact(s): {string.Join(", ", remaining)}";
                    throw new InvalidOperationException(
                        $"Refusing to start a new shrink on '{fullVhdxPath}': persistent FileId index ({leasedFileIdentity}) " +
                        $"records an unfinished transaction {existingActiveTx.TransactionId} ({detail}). " +
                        $"Use '--resume' with '{existingActiveTx.CheckpointPath}' or 'recover' before starting a new shrink (SR-01).");
                }
            }
        }

        // SR-01: A fresh shrink MUST NEVER overwrite or truncate any existing unfinished WAL / checkpoint / mini-WAL!
        if (!isResume)
        {
            if (File.Exists(journalPath) || File.Exists(checkpointPath) || File.Exists(miniUndoPath))
            {
                var existingArtifacts = new List<string>();
                if (File.Exists(checkpointPath)) existingArtifacts.Add(checkpointPath);
                if (File.Exists(journalPath)) existingArtifacts.Add(journalPath);
                if (File.Exists(miniUndoPath)) existingArtifacts.Add(miniUndoPath);
                throw new InvalidOperationException(
                    $"Refusing to start a new shrink on '{fullVhdxPath}': unfinished transaction artifact(s) already exist ({string.Join(", ", existingArtifacts)}). " +
                    "Use '--resume' to continue or 'recover' to inspect/roll back the prior transaction before starting a new shrink.");
            }
        }

        var workingVhdxPath = isResume ? resumeCheckpoint!.EffectiveVhdxPath : fullVhdxPath;
        var currentPhysicalPath = workingVhdxPath;
        var candidateIsolatedPath = !string.IsNullOrWhiteSpace(resumeCheckpoint?.IsolatedWorkingVhdxPath)
            ? Path.GetFullPath(resumeCheckpoint.IsolatedWorkingVhdxPath)
            : (usePersistentStage1Isolation ? FileIdentityHelper.GetIsolatedWorkingPath(fullVhdxPath, transactionId) : null);
        var isWorkingPathDirectoryFlushed = true;
        var stage1HandoffPersisted = false;
        var walWatermarkTracker = new WalWatermarkTracker(
            resumeCheckpoint is not null
                ? Math.Max(resumeCheckpoint.UndoJournalValidLengthBytes, resumeCheckpoint.RequiredUndoJournalLengthBytes)
                : 0L);
        var originalHostSize = resumeCheckpoint?.OriginalHostFileSizeBytes ?? (ulong)new FileInfo(workingVhdxPath).Length;
        var rollbackEntries = 0;

        // SR-01: Atomically register this transaction in the FileId-keyed persistent index BEFORE any rename or mutation!
        void PersistActiveTransactionIndex(string currentWorkingPath)
        {
            FileIdentityHelper.RegisterActiveTransaction(
                new ActiveFileTransactionRecord(
                    Version: ActiveFileTransactionRecord.CurrentVersion,
                    TransactionId: transactionId,
                    VolumeSerialNumber: leasedFileIdentity.VolumeSerialNumber,
                    FileIdLow: leasedFileIdentity.FileIdLow,
                    FileIdHigh: leasedFileIdentity.FileIdHigh,
                    OriginalVhdxPath: fullVhdxPath,
                    WorkingVhdxPath: currentWorkingPath,
                    CheckpointPath: checkpointPath,
                    UndoJournalPath: journalPath,
                    MiniUndoJournalPath: miniUndoPath,
                    CreatedUtc: createdUtc,
                    UpdatedUtc: DateTimeOffset.UtcNow),
                allowSameTransactionUpdate: true);
        }
        PersistActiveTransactionIndex(workingVhdxPath);

        ShrinkResumeCheckpoint? activeCheckpoint = resumeCheckpoint;
        ReFsInPlaceShrinkResult stage1Result;
        ulong stage1JournalPeakBytes = resumeCheckpoint?.Stage1UndoJournalPeakBytes ?? 0;
        ulong unmappedLowBatBlocks = resumeCheckpoint?.UnmappedLowRegionVhdxBlocks ?? 0;
        ulong lowRegionHostBytesReclaimed = resumeCheckpoint?.LowRegionHostBytesReclaimed ?? 0;
        var skippedAlreadyRelocatedContainers = 0;
        ulong stage2PriorCompletedBlocks = 0;
        ulong? stage2OverallTotalBlocks = null;
        var stage2PriorCommittedBatches = resumeCheckpoint?.Stage2CommittedBatchNumber ?? 0;
        var targetFileIdentity = leasedFileIdentity;

        if (resumeCheckpoint is { Phase: ShrinkResumePhase.Stage2CompactingHost or ShrinkResumePhase.Stage2RotatingHeader or ShrinkResumePhase.Stage2TruncatingTail })
        {
            // SR-02 & SR-03: Inspect VHDX under read-only/exclusive verification FIRST before touching any WAL!
            var stage2VhdxPath = fullVhdxPath;
            if (!File.Exists(stage2VhdxPath) && !string.IsNullOrWhiteSpace(resumeCheckpoint.IsolatedWorkingVhdxPath) && File.Exists(resumeCheckpoint.IsolatedWorkingVhdxPath))
            {
                // Crash happened right after Stage 2 checkpoint persisted BEFORE isolated path was renamed back; verify identity & restore now!
                var isoId = FileIdentityHelper.GetRequiredFromPath(resumeCheckpoint.IsolatedWorkingVhdxPath);
                if (resumeCheckpoint.TargetFileIdentity.IsValid && !resumeCheckpoint.TargetFileIdentity.Matches(isoId))
                {
                    throw new ResumeFingerprintMismatchException(
                        checkpointPath,
                        fullVhdxPath,
                        $"Isolated Stage 1 VHDX '{resumeCheckpoint.IsolatedWorkingVhdxPath}' identity ({isoId}) does not match checkpoint ({resumeCheckpoint.TargetFileIdentity}).");
                }
                File.Move(resumeCheckpoint.IsolatedWorkingVhdxPath, stage2VhdxPath, overwrite: false);
                var targetDirFlush = Path.GetDirectoryName(stage2VhdxPath);
                if (!string.IsNullOrEmpty(targetDirFlush)) FileIdentityHelper.FlushDirectoryMetadataOrThrow(targetDirFlush);
                PersistActiveTransactionIndex(stage2VhdxPath);
                activeCheckpoint = activeCheckpoint! with { IsolatedWorkingVhdxPath = null, UpdatedUtc = DateTimeOffset.UtcNow };
                ShrinkResumeCheckpoint.SaveAtomic(checkpointPath, activeCheckpoint);
                notes.Add($"Restored isolated Stage 1 VHDX '{Path.GetFileName(resumeCheckpoint.IsolatedWorkingVhdxPath)}' back to '{stage2VhdxPath}'.");
            }

            // 1. Check if a superseded Stage 1 .shrink-undo remained on disk after Stage 2 checkpoint persisted (SR-03 & SR-22 handoff)
            if (!string.IsNullOrWhiteSpace(resumeCheckpoint.PendingCleanupJournalPath)
                && resumeCheckpoint.PendingCleanupJournalPath.EndsWith(UndoJournal.DefaultFileExtension, StringComparison.OrdinalIgnoreCase)
                && File.Exists(resumeCheckpoint.PendingCleanupJournalPath))
            {
                var oldUndoInfo = UndoJournal.Inspect(resumeCheckpoint.PendingCleanupJournalPath);
                using var checkVhdx = VhdxRawDisk.OpenReadOnly(stage2VhdxPath);
                // SR-22: Verify full-frame CRC integrity + completeness (NEVER skip integrity checks based on identity alone!)
                if (resumeCheckpoint.IsFingerprintMatch(checkVhdx, out _)
                    && oldUndoInfo.IsHeaderValid
                    && oldUndoInfo.IsComplete
                    && oldUndoInfo.IntegrityStatus == UndoJournalIntegrityStatus.Valid
                    && (!oldUndoInfo.RequiresCompletionSeal || oldUndoInfo.IsSealed)
                    && oldUndoInfo.TransactionId != Guid.Empty
                    && resumeCheckpoint.TransactionId != Guid.Empty
                    && oldUndoInfo.TransactionId == resumeCheckpoint.TransactionId
                    && oldUndoInfo.TargetFileIdentity.IsValid
                    && checkVhdx.FileIdentity.IsValid
                    && oldUndoInfo.TargetFileIdentity.Matches(checkVhdx.FileIdentity))
                {
                    File.Delete(resumeCheckpoint.PendingCleanupJournalPath);
                    activeCheckpoint = activeCheckpoint! with { PendingCleanupJournalPath = null, UpdatedUtc = DateTimeOffset.UtcNow };
                    ShrinkResumeCheckpoint.SaveAtomic(checkpointPath, activeCheckpoint);
                    notes.Add($"Idempotently deleted integrity-verified superseded Stage 1 Undo Journal '{Path.GetFileName(resumeCheckpoint.PendingCleanupJournalPath)}' after Stage 2 handoff.");
                }
            }

            // 2. Handle any leftover Stage 2 mini-WAL (.shrink-compact-undo) with STRICT pre-replay identity + full integrity + coupled generation verification (SR-02 & SR-22)!
            var candidateMiniPath = !string.IsNullOrWhiteSpace(resumeCheckpoint.PendingCleanupJournalPath)
                && resumeCheckpoint.PendingCleanupJournalPath.EndsWith(UndoJournal.CompactUndoExtension, StringComparison.OrdinalIgnoreCase)
                && File.Exists(resumeCheckpoint.PendingCleanupJournalPath)
                    ? resumeCheckpoint.PendingCleanupJournalPath
                    : miniUndoPath;

            if (File.Exists(candidateMiniPath))
            {
                var miniInfo = UndoJournal.Inspect(candidateMiniPath);
                bool alreadyMatchesCheckpoint;
                FileIdentityInfo liveIdentity;
                using (var preCheck = VhdxRawDisk.OpenReadOnly(stage2VhdxPath))
                {
                    alreadyMatchesCheckpoint = resumeCheckpoint.IsFingerprintMatch(preCheck, out _);
                    liveIdentity = preCheck.FileIdentity;
                }

                // SR-22: NEVER delete OR replay a mini-WAL without first proving full header, all-frame CRC-32C,
                // and required SDDEND completion seal integrity!
                if (!miniInfo.IsHeaderValid
                    || !miniInfo.IsComplete
                    || miniInfo.IntegrityStatus != UndoJournalIntegrityStatus.Valid
                    || (miniInfo.RequiresCompletionSeal && !miniInfo.IsSealed))
                {
                    throw new InvalidDataException(
                        $"Refusing to process Stage 2 mini-WAL '{candidateMiniPath}': WAL failed full integrity/seal verification " +
                        $"({miniInfo.IntegrityStatus}, complete={miniInfo.IsComplete}, sealed={miniInfo.IsSealed}, requiresSeal={miniInfo.RequiresCompletionSeal}: {miniInfo.FirstErrorMessage}). " +
                        "Preserving mini-WAL for manual review (SR-22).");
                }

                if (resumeCheckpoint.TransactionId == Guid.Empty || miniInfo.TransactionId == Guid.Empty || miniInfo.TransactionId != resumeCheckpoint.TransactionId)
                {
                    throw new InvalidDataException(
                        $"Refusing to resume Stage 2: mini-WAL '{candidateMiniPath}' TransactionId ({miniInfo.TransactionId}) does not match checkpoint TransactionId ({resumeCheckpoint.TransactionId}).");
                }

                if (!miniInfo.TargetFileIdentity.IsValid || !liveIdentity.IsValid || !miniInfo.TargetFileIdentity.Matches(liveIdentity))
                {
                    throw new InvalidOperationException(
                        $"Refusing to process Stage 2 mini-WAL '{candidateMiniPath}': target VHDX file identity ({liveIdentity}) does not match mini-WAL identity ({miniInfo.TargetFileIdentity}).");
                }

                // Case A (SR-03 & SR-22): Crash occurred AFTER checkpoint persisted the committed batch, BEFORE mini-WAL was deleted!
                // Proven by full integrity + matching TxId + matching FileId + exact committed BatchNumber + matching post FileWriteGuid & DataWriteGuid!
                if (alreadyMatchesCheckpoint
                    && miniInfo.JournalKind == UndoJournalKind.Stage2MiniBatUndo
                    && miniInfo.BatchNumber > 0
                    && miniInfo.BatchNumber == resumeCheckpoint.Stage2CommittedBatchNumber
                    && (miniInfo.ExpectedPostFileWriteGuid == Guid.Empty || miniInfo.ExpectedPostFileWriteGuid == resumeCheckpoint.ExpectedFileWriteGuid)
                    && (miniInfo.PreDataWriteGuid == Guid.Empty || miniInfo.PreDataWriteGuid == resumeCheckpoint.ExpectedDataWriteGuid))
                {
                    File.Delete(candidateMiniPath);
                    activeCheckpoint = activeCheckpoint! with { PendingCleanupJournalPath = null, UpdatedUtc = DateTimeOffset.UtcNow };
                    ShrinkResumeCheckpoint.SaveAtomic(checkpointPath, activeCheckpoint);
                    notes.Add($"Idempotently deleted integrity-verified already-committed Stage 2 mini-WAL '{Path.GetFileName(candidateMiniPath)}' (batch #{miniInfo.BatchNumber}).");
                }
                else
                {
                    // Case B (SR-02 & SR-22): Crash occurred mid-batch BEFORE checkpoint updated.
                    // Strictly bind mini-WAL to the EXACT next batch number and exact checkpoint pre-generation tuple before replay!
                    var expectedNextBatch = resumeCheckpoint.Stage2CommittedBatchNumber + 1;
                    if (miniInfo.JournalKind != UndoJournalKind.Stage2MiniBatUndo
                        || miniInfo.BatchNumber != expectedNextBatch
                        || miniInfo.PreSequenceNumber != resumeCheckpoint.ExpectedSequenceNumber
                        || miniInfo.PreFileWriteGuid != resumeCheckpoint.ExpectedFileWriteGuid
                        || miniInfo.PreDataWriteGuid != resumeCheckpoint.ExpectedDataWriteGuid
                        || miniInfo.PreLogGuid != Guid.Empty
                        || miniInfo.OriginalFileLength != resumeCheckpoint.ExpectedHostFileLength
                        || miniInfo.ExpectedPostFileWriteGuid == Guid.Empty
                        || miniInfo.ExpectedBatchLogGuid == Guid.Empty)
                    {
                        throw new InvalidDataException(
                            $"Refusing to replay Stage 2 mini-WAL '{candidateMiniPath}': mini-WAL batch/pre-generation " +
                            $"(Batch={miniInfo.BatchNumber}, PreSeq={miniInfo.PreSequenceNumber}, PreFile={miniInfo.PreFileWriteGuid}, PreData={miniInfo.PreDataWriteGuid}, PreLog={miniInfo.PreLogGuid}, Len={miniInfo.OriginalFileLength:N0}) " +
                            $"does not match checkpoint next batch #{expectedNextBatch} " +
                            $"(Seq={resumeCheckpoint.ExpectedSequenceNumber}, File={resumeCheckpoint.ExpectedFileWriteGuid}, Data={resumeCheckpoint.ExpectedDataWriteGuid}, Len={resumeCheckpoint.ExpectedHostFileLength:N0}) (SR-02).");
                    }

                    // UndoJournal.Rollback verifies fail-closed file identity + exact coupled Stage 2 state transitions on a single exclusive handle BEFORE writing!
                    var recovered = UndoJournal.Rollback(candidateMiniPath, stage2VhdxPath, allowManualIdentityOverride: false);
                    notes.Add($"Verified and replayed interrupted Stage 2 mini-WAL '{Path.GetFileName(candidateMiniPath)}' ({recovered} frame(s) replayed).");

                    // Verify restored VHDX matches the saved checkpoint BEFORE deleting mini-WAL!
                    using (var postReplayCheck = VhdxRawDisk.OpenReadOnly(stage2VhdxPath))
                    {
                        resumeCheckpoint.ValidateFingerprintOrThrow(checkpointPath, postReplayCheck);
                    }

                    File.Delete(candidateMiniPath);
                }
            }

            // 3. Strictly validate VHDX fingerprint before resuming Stage 2, header rotation, or Stage 2 tail truncation
            using (var checkVhdx = VhdxRawDisk.OpenReadOnly(stage2VhdxPath))
            {
                resumeCheckpoint.ValidateFingerprintOrThrow(checkpointPath, checkVhdx);
                targetFileIdentity = checkVhdx.FileIdentity;

                // R2-01: If crash happened during anchored Stage2RotatingHeader window, normalize checkpoint to the observed
                // verified header (either pre-rotation or post-rotation) before continuing Stage 2!
                if (resumeCheckpoint.Phase == ShrinkResumePhase.Stage2RotatingHeader)
                {
                    activeCheckpoint = activeCheckpoint!.WithUpdatedVhdxFingerprint(checkVhdx) with
                    {
                        Phase = ShrinkResumePhase.Stage2CompactingHost,
                        PendingFileWriteGuid = default,
                        PendingSequenceNumber = 0
                    };
                    ShrinkResumeCheckpoint.SaveAtomic(checkpointPath, activeCheckpoint);
                    notes.Add($"Recovered anchored Stage2RotatingHeader transition (observed SequenceNumber={checkVhdx.ActiveHeader.SequenceNumber}, FileWriteGuid={checkVhdx.ActiveHeader.FileWriteGuid}).");
                }
            }

            stage2PriorCompletedBlocks = resumeCheckpoint.Stage2CompletedBlocksMoved;
            stage2OverallTotalBlocks = resumeCheckpoint.Stage2TotalBlocksToMove;
            notes.Add(
                resumeCheckpoint.Phase == ShrinkResumePhase.Stage2TruncatingTail
                    ? $"Resuming Stage 2 tail truncation from checkpoint '{Path.GetFileName(checkpointPath)}' (target host length {resumeCheckpoint.ExpectedTruncatedHostFileLength:N0} B)."
                    : $"Resuming Stage 2 host compaction from checkpoint '{Path.GetFileName(checkpointPath)}' ({stage2PriorCompletedBlocks:N0}/{stage2OverallTotalBlocks:N0} host block(s) already committed).");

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

            if (!compactHostVhdxFile)
            {
                ShrinkResumeCheckpoint.TryDelete(checkpointPath);
                FileIdentityHelper.UnregisterActiveTransaction(targetFileIdentity, transactionId);
            }
        }
        else
        {
            // =========================================================================
            // STAGE 1: UndoJournal-protected logical shrink + refs.sys mount validation
            //          with anchor-before-rename isolation (R2-02), in-handle exclusive lock (SR-01),
            //          deterministic generation whitelist (SR-02), per-barrier WAL watermark (SR-22),
            //          and checkpoint-before-publish handoff (SR-03)
            // =========================================================================
            progress?.Report(new ReFsInPlaceShrinkProgress(
                ReFsInPlaceShrinkPhase.PreCheck, 3, 0, 0, 0, 0,
                isResume
                    ? "Stage 1 (Resume): Validating target file identity, VHDX header fingerprint, Undo Journal CRC, and ReFS 3.14 baseline..."
                    : "Stage 1: Verifying VHDX geometry, GPT, and ReFS 3.14 baseline checksums..."));

            UndoJournal? journal = null;
            VhdxRawDisk? stage1Vhdx = null;
            var journalOwnedByThisTx = false;
            var isolatedByThisRun = false;
            var anchorPersistedByThisRun = false;
            string? activeIsolatedPath = resumeCheckpoint?.IsolatedWorkingVhdxPath;
            Guid allowedTxFileWriteGuid = resumeCheckpoint is { AllowedTxFileWriteGuid: var af } && af != Guid.Empty ? af : Guid.NewGuid();
            Guid allowedTxDataWriteGuid = resumeCheckpoint is { AllowedTxDataWriteGuid: var ad } && ad != Guid.Empty ? ad : Guid.NewGuid();
            ulong allowedMaxSequenceNumber = resumeCheckpoint?.AllowedMaxSequenceNumber ?? 0UL;

            try
            {
                if (resumeCheckpoint is { Phase: ShrinkResumePhase.Stage1IsolatingTarget })
                {
                    // R2-02: Recover seamlessly from crash either BEFORE or AFTER isolation rename (before WAL creation)!
                    var expectedIsolated = !string.IsNullOrWhiteSpace(resumeCheckpoint.IsolatedWorkingVhdxPath)
                        ? Path.GetFullPath(resumeCheckpoint.IsolatedWorkingVhdxPath)
                        : FileIdentityHelper.GetIsolatedWorkingPath(fullVhdxPath, transactionId);

                    var alreadyRenamed = File.Exists(expectedIsolated);
                    var openPath = alreadyRenamed ? expectedIsolated : fullVhdxPath;
                    var exclusiveStream = FileIdentityHelper.OpenExclusiveStreamWithRenameRight(openPath);
                    stage1Vhdx = VhdxRawDisk.OpenReadWriteFromExistingExclusiveStream(openPath, exclusiveStream);
                    resumeCheckpoint.ValidateFingerprintOrThrow(checkpointPath, stage1Vhdx);
                    targetFileIdentity = stage1Vhdx.FileIdentity;
                    originalHostSize = stage1Vhdx.HostFileSizeBytes;
                    if (allowedMaxSequenceNumber == 0)
                    {
                        allowedMaxSequenceNumber = checked(stage1Vhdx.ActiveHeader.SequenceNumber + 262_144UL);
                    }

                    if (!alreadyRenamed && usePersistentStage1Isolation)
                    {
                        FileIdentityHelper.RenameOpenHandleSameDirectory(exclusiveStream.SafeFileHandle, expectedIsolated);
                        // R4-01: Record on-disk physical rename IMMEDIATELY BEFORE flushing parent directory metadata!
                        stage1Vhdx.UpdateFilePathAfterInHandleRename(expectedIsolated);
                        currentPhysicalPath = expectedIsolated;
                        workingVhdxPath = expectedIsolated;
                        activeIsolatedPath = expectedIsolated;
                        isolatedByThisRun = true;
                        isWorkingPathDirectoryFlushed = false;

                        var isoDir = Path.GetDirectoryName(expectedIsolated);
                        if (!string.IsNullOrEmpty(isoDir)) FileIdentityHelper.FlushDirectoryMetadataOrThrow(isoDir);
                        isWorkingPathDirectoryFlushed = true;
                        PersistActiveTransactionIndex(workingVhdxPath);
                        notes.Add($"Resumed Stage1IsolatingTarget anchor and completed atomic in-handle isolation to '{Path.GetFileName(expectedIsolated)}'.");
                    }
                    else
                    {
                        currentPhysicalPath = openPath;
                        workingVhdxPath = openPath;
                        activeIsolatedPath = alreadyRenamed ? expectedIsolated : null;
                        isWorkingPathDirectoryFlushed = true;
                        PersistActiveTransactionIndex(workingVhdxPath);
                        notes.Add($"Resumed Stage1IsolatingTarget anchor with target already at '{Path.GetFileName(workingVhdxPath)}'.");
                    }

                    if (File.Exists(journalPath))
                    {
                        var expectedIsoWalMinLen = Math.Max(resumeCheckpoint.UndoJournalValidLengthBytes, resumeCheckpoint.RequiredUndoJournalLengthBytes);
                        journal = UndoJournal.OpenForAppend(
                            journalPath,
                            workingVhdxPath,
                            expectedValidLength: expectedIsoWalMinLen,
                            expectedTargetFileIdentity: targetFileIdentity,
                            expectedTransactionId: resumeCheckpoint.TransactionId,
                            onBeforeUnsealPauseSeal: unsealedLen =>
                            {
                                var baseCp = activeCheckpoint ?? resumeCheckpoint;
                                var unsealedCp = baseCp with
                                {
                                    UndoJournalValidLengthBytes = unsealedLen,
                                    RequiredUndoJournalLengthBytes = unsealedLen,
                                    UpdatedUtc = DateTimeOffset.UtcNow
                                };
                                ShrinkResumeCheckpoint.SaveAtomic(checkpointPath, unsealedCp);
                                activeCheckpoint = unsealedCp;
                                walWatermarkTracker.ResetAfterUnseal(unsealedLen);
                            });
                        if (journal.ExpectedPostFileWriteGuid != Guid.Empty) allowedTxFileWriteGuid = journal.ExpectedPostFileWriteGuid;
                        if (journal.ExpectedPostDataWriteGuid != Guid.Empty) allowedTxDataWriteGuid = journal.ExpectedPostDataWriteGuid;
                        if (journal.AllowedMaxSequenceNumber > 0) allowedMaxSequenceNumber = journal.AllowedMaxSequenceNumber;
                        journalOwnedByThisTx = true;
                    }
                    else
                    {
                        journal = UndoJournal.Create(
                            journalPath,
                            originalHostSize,
                            targetVhdxPath: workingVhdxPath,
                            transactionId: transactionId,
                            journalKind: UndoJournalKind.Stage1Undo,
                            batchNumber: 0,
                            targetFileIdentity: targetFileIdentity,
                            preSequenceNumber: stage1Vhdx.ActiveHeader.SequenceNumber,
                            preFileWriteGuid: stage1Vhdx.ActiveHeader.FileWriteGuid,
                            preDataWriteGuid: stage1Vhdx.ActiveHeader.DataWriteGuid,
                            overwriteExisting: false,
                            originalVhdxPath: fullVhdxPath,
                            preLogGuid: stage1Vhdx.ActiveHeader.LogGuid,
                            expectedPostFileWriteGuid: allowedTxFileWriteGuid,
                            expectedPostDataWriteGuid: allowedTxDataWriteGuid,
                            allowedMaxSequenceNumber: allowedMaxSequenceNumber);
                        journalOwnedByThisTx = true;
                    }
                }
                else if (resumeCheckpoint is not null)
                {
                    workingVhdxPath = resumeCheckpoint.EffectiveVhdxPath;
                    // Validate fingerprint + file identity strictly BEFORE opening journal or mutating anything
                    stage1Vhdx = VhdxRawDisk.OpenReadWrite(workingVhdxPath);
                    resumeCheckpoint.ValidateFingerprintOrThrow(checkpointPath, stage1Vhdx);
                    targetFileIdentity = stage1Vhdx.FileIdentity;

                    progress?.Report(new ReFsInPlaceShrinkProgress(
                        ReFsInPlaceShrinkPhase.CreatingUndoJournal, 6,
                        resumeCheckpoint.CompletedContainerCount,
                        resumeCheckpoint.RelocationPlan.Count, 0, 0,
                        $"Stage 1 (Resume): Verifying and reopening Undo Journal '{Path.GetFileName(journalPath)}' for append..."));

                    var expectedWalMinLen = Math.Max(resumeCheckpoint.UndoJournalValidLengthBytes, resumeCheckpoint.RequiredUndoJournalLengthBytes);
                    journal = UndoJournal.OpenForAppend(
                        journalPath,
                        workingVhdxPath,
                        expectedValidLength: expectedWalMinLen,
                        expectedTargetFileIdentity: targetFileIdentity,
                        expectedTransactionId: resumeCheckpoint.TransactionId,
                        onBeforeUnsealPauseSeal: unsealedLen =>
                        {
                            var baseCp = activeCheckpoint ?? resumeCheckpoint;
                            var unsealedCp = baseCp with
                            {
                                UndoJournalValidLengthBytes = unsealedLen,
                                RequiredUndoJournalLengthBytes = unsealedLen,
                                UpdatedUtc = DateTimeOffset.UtcNow
                            };
                            ShrinkResumeCheckpoint.SaveAtomic(checkpointPath, unsealedCp);
                            activeCheckpoint = unsealedCp;
                            walWatermarkTracker.ResetAfterUnseal(unsealedLen);
                        });
                    if (journal.ExpectedPostFileWriteGuid != Guid.Empty) allowedTxFileWriteGuid = journal.ExpectedPostFileWriteGuid;
                    if (journal.ExpectedPostDataWriteGuid != Guid.Empty) allowedTxDataWriteGuid = journal.ExpectedPostDataWriteGuid;
                    if (journal.AllowedMaxSequenceNumber > 0) allowedMaxSequenceNumber = journal.AllowedMaxSequenceNumber;
                    else if (allowedMaxSequenceNumber == 0) allowedMaxSequenceNumber = checked(journal.PreSequenceNumber + 262_144UL);
                    journalOwnedByThisTx = true;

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
                    // SR-01 & SR-10: Acquire exclusive handle WITH rename right and keep it continuously held
                    // across pre-check, recovery-anchor persistence, in-handle rename, WAL creation, and Stage 1 execution!
                    var exclusiveStream = FileIdentityHelper.OpenExclusiveStreamWithRenameRight(fullVhdxPath);
                    stage1Vhdx = VhdxRawDisk.OpenReadWriteFromExistingExclusiveStream(fullVhdxPath, exclusiveStream);
                    if (!stage1Vhdx.FileIdentity.Matches(leasedFileIdentity))
                    {
                        throw new InvalidOperationException(
                            $"Target VHDX file identity changed between lease acquisition ({leasedFileIdentity}) and exclusive open ({stage1Vhdx.FileIdentity}); aborting before write (SR-01).");
                    }
                    targetFileIdentity = stage1Vhdx.FileIdentity;
                    originalHostSize = stage1Vhdx.HostFileSizeBytes;
                    var initialHeader = stage1Vhdx.ActiveHeader;
                    allowedMaxSequenceNumber = checked(initialHeader.SequenceNumber + 262_144UL);

                    // R2-02: Persist the durable recovery anchor (.shrink-resume.json with Phase = Stage1IsolatingTarget,
                    // OriginalVhdxPath, WorkingVhdxPath, TargetFileIdentity, and deterministic generation whitelist) BEFORE renaming!
                    if (usePersistentStage1Isolation)
                    {
                        var candidateIsolated = FileIdentityHelper.GetIsolatedWorkingPath(fullVhdxPath, transactionId);
                        var isolationAnchor = new ShrinkResumeCheckpoint(
                            Version: ShrinkResumeCheckpoint.CurrentVersion,
                            VhdxPath: fullVhdxPath,
                            TargetVirtualDiskSizeBytes: targetVirtualDiskSizeBytes,
                            ReclaimExcessMetadataPools: reclaimExcessMetadataPools,
                            ReclaimFreeLowRegionVhdxBlocks: reclaimFreeLowRegionVhdxBlocks,
                            CompactHostVhdxFile: compactHostVhdxFile,
                            UndoJournalPath: journalPath,
                            UndoJournalValidLengthBytes: 0,
                            Phase: ShrinkResumePhase.Stage1IsolatingTarget,
                            ExpectedSequenceNumber: initialHeader.SequenceNumber,
                            ExpectedFileWriteGuid: initialHeader.FileWriteGuid,
                            ExpectedDataWriteGuid: initialHeader.DataWriteGuid,
                            ExpectedHostFileLength: originalHostSize,
                            RelocationPlan: Array.Empty<ReFsContainerRelocationPlan>(),
                            CompletedContainerCount: 0,
                            Stage2TotalBlocksToMove: 0,
                            Stage2CompletedBlocksMoved: 0,
                            WasAlreadyAttached: mountMetadata.WasAlreadyAttached,
                            OriginalMountPaths: mountMetadata.OriginalMountPathsOrEmpty.ToList(),
                            WasAutoAttach: mountMetadata.WasAutoAttach,
                            WasTrustedDevDrive: mountMetadata.WasTrustedDevDrive,
                            OriginalVirtualDiskSizeBytes: stage1Vhdx.VirtualDiskSizeBytes,
                            OriginalHostFileSizeBytes: originalHostSize,
                            CreatedUtc: createdUtc,
                            UpdatedUtc: DateTimeOffset.UtcNow,
                            IsDevDrive: mountMetadata.IsDevDrive,
                            RestoreDriveLetter: mountMetadata.RestoreDriveLetter,
                            TransactionId: transactionId,
                            TargetVolumeSerial: targetFileIdentity.VolumeSerialNumber,
                            TargetFileIdLow: targetFileIdentity.FileIdLow,
                            TargetFileIdHigh: targetFileIdentity.FileIdHigh,
                            IsolatedWorkingVhdxPath: candidateIsolated,
                            AllowedTxFileWriteGuid: allowedTxFileWriteGuid,
                            AllowedTxDataWriteGuid: allowedTxDataWriteGuid,
                            AllowedMaxSequenceNumber: allowedMaxSequenceNumber);

                        ShrinkResumeCheckpoint.SaveAtomic(checkpointPath, isolationAnchor);
                        activeCheckpoint = isolationAnchor;
                        anchorPersistedByThisRun = true;

                        faultInjectionHook?.Invoke("Stage1AfterAnchorBeforeRename");

                        // SR-01 & R4-01: Atomic in-handle rename while continuously holding FileShare.None — zero handle release TOCTOU!
                        // Update physical path state IMMEDIATELY after File.Move/Rename succeeds, BEFORE flushing parent directory!
                        FileIdentityHelper.RenameOpenHandleSameDirectory(exclusiveStream.SafeFileHandle, candidateIsolated);
                        stage1Vhdx.UpdateFilePathAfterInHandleRename(candidateIsolated);
                        currentPhysicalPath = candidateIsolated;
                        workingVhdxPath = candidateIsolated;
                        activeIsolatedPath = candidateIsolated;
                        isolatedByThisRun = true;
                        isWorkingPathDirectoryFlushed = false;

                        var isoDir = Path.GetDirectoryName(candidateIsolated);
                        if (!string.IsNullOrEmpty(isoDir)) FileIdentityHelper.FlushDirectoryMetadataOrThrow(isoDir);
                        isWorkingPathDirectoryFlushed = true;
                        PersistActiveTransactionIndex(workingVhdxPath);
                        notes.Add($"Persisted Stage1IsolatingTarget anchor and isolated target VHDX in-handle as '{Path.GetFileName(candidateIsolated)}'.");

                        faultInjectionHook?.Invoke("Stage1AfterRenameBeforeWalCreate");
                    }
                    else
                    {
                        currentPhysicalPath = fullVhdxPath;
                        workingVhdxPath = fullVhdxPath;
                        activeIsolatedPath = null;
                        isWorkingPathDirectoryFlushed = true;
                    }

                    progress?.Report(new ReFsInPlaceShrinkProgress(
                        ReFsInPlaceShrinkPhase.CreatingUndoJournal, 6, 0, 0, 0, 0,
                        $"Stage 1: Creating WAL-protected Undo Journal '{Path.GetFileName(journalPath)}'..."));

                    journal = UndoJournal.Create(
                        journalPath,
                        originalHostSize,
                        targetVhdxPath: workingVhdxPath,
                        transactionId: transactionId,
                        journalKind: UndoJournalKind.Stage1Undo,
                        batchNumber: 0,
                        targetFileIdentity: targetFileIdentity,
                        preSequenceNumber: initialHeader.SequenceNumber,
                        preFileWriteGuid: initialHeader.FileWriteGuid,
                        preDataWriteGuid: initialHeader.DataWriteGuid,
                        overwriteExisting: false,
                        originalVhdxPath: fullVhdxPath,
                        preLogGuid: initialHeader.LogGuid,
                        expectedPostFileWriteGuid: allowedTxFileWriteGuid,
                        expectedPostDataWriteGuid: allowedTxDataWriteGuid,
                        allowedMaxSequenceNumber: allowedMaxSequenceNumber);
                    journalOwnedByThisTx = true;
                }

                using (var vhdx = stage1Vhdx)
                {
                    stage1Vhdx = null;
                    if (vhdx.HasPendingLog)
                    {
                        throw new InvalidOperationException("VHDX has a pending internal log (LogGuid != 0); cleanly detach first.");
                    }

                    if (!vhdx.FileIdentity.IsValid || !targetFileIdentity.Matches(vhdx.FileIdentity))
                    {
                        throw new InvalidOperationException(
                            $"Target VHDX file identity changed unexpectedly ({targetFileIdentity} -> {vhdx.FileIdentity}); aborting before write.");
                    }
                    targetFileIdentity = vhdx.FileIdentity;

                    Stage1CheckpointCoordinator? stage1CoordinatorRef = null;
                    var journaled = new JournaledVhdxDevice(
                        vhdx,
                        journal,
                        allowedTxFileWriteGuid: allowedTxFileWriteGuid,
                        allowedTxDataWriteGuid: allowedTxDataWriteGuid,
                        transactionId: transactionId,
                        onWalWatermarkPersist: requiredBytes =>
                        {
                            // SR-22: Synchronously update outer WalWatermarkTracker BEFORE inner returns so ANY exception
                            // caught by the outer Stage 1 handler always sees the latest required WAL byte watermark!
                            walWatermarkTracker.Advance(requiredBytes);
                            stage1CoordinatorRef?.PersistRequiredWalWatermark(requiredBytes);
                            if (stage1CoordinatorRef?.CurrentCheckpoint is { } latestCp)
                            {
                                activeCheckpoint = latestCp;
                            }
                        });

                    var stage1Coordinator = new Stage1CheckpointCoordinator(
                        checkpointPath: checkpointPath,
                        logicalOriginalVhdxPath: fullVhdxPath,
                        isolatedWorkingVhdxPath: activeIsolatedPath,
                        transactionId: transactionId,
                        targetFileIdentity: targetFileIdentity,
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
                        resumeCheckpoint: activeCheckpoint ?? resumeCheckpoint,
                        checkpointIntervalOverride: stage1CheckpointIntervalContainers,
                        pauseToken: pauseToken,
                        cancellationToken: ct,
                        preserveCheckpointOnCancel: preserveCheckpointOnCancel,
                        allowedTxFileWriteGuid: allowedTxFileWriteGuid,
                        allowedTxDataWriteGuid: allowedTxDataWriteGuid,
                        allowedMaxSequenceNumber: allowedMaxSequenceNumber,
                        watermarkTracker: walWatermarkTracker,
                        onCheckpointUpdated: updatedCp => activeCheckpoint = updatedCp);
                    stage1CoordinatorRef = stage1Coordinator;

                    // R3-03: Strictly refuse any cross-handle preparedAudit captured on a shared read-only handle.
                    // Only reuse an audit captured on THIS exact continuously-held exclusive FileShare.None VhdxRawDisk handle;
                    // otherwise perform the single authoritative strict audit inside this exclusive handle.
                    var verifiedPreparedAudit = resumeCheckpoint is null
                        && preparedAudit is not null
                        && preparedAudit.MatchesExclusiveHandle(vhdx, targetVirtualDiskSizeBytes, reclaimExcessMetadataPools)
                            ? preparedAudit
                            : null;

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
                        stage1Coordinator,
                        verifiedPreparedAudit);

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
                            ? $"Stage 1: Updating VHDX VirtualDiskSize via internal redo log, clearing high BAT, and unmapping {lowBlocksToUnmap.Count:N0} free low-region VHDX block(s)..."
                            : "Stage 1: Updating VHDX VirtualDiskSize via internal redo log and clearing high BAT entries (host compaction deferred to Stage 2)..."));

                    // 3. Stage 1 VHDX logical shrink via compliant [MS-VHDX] Redo Log (VirtualDiskSize + dirty BAT sectors)
                    //    bound to this transaction's deterministic generation whitelist (SR-02) & per-barrier WAL watermark (SR-22).
                    var logicalRes = vhdx.CommitLogicalShrinkWithoutCompaction(
                        targetVirtualDiskSizeBytes,
                        lowBlocksToUnmap,
                        onBeforeRawFileOverwrite: journaled.RecordRawPreImageIfWithinOriginal,
                        onWalBarrier: journaled.FlushJournalAndPersistWatermark,
                        faultInjectionHook: faultInjectionHook,
                        explicitFileWriteGuid: allowedTxFileWriteGuid,
                        explicitDataWriteGuid: allowedTxDataWriteGuid,
                        logGuidProvider: journaled.DeriveStage1LogGuid);

                    unmappedLowBatBlocks = logicalRes.UnmappedLowBatBlocks;
                    lowRegionHostBytesReclaimed = unmappedLowBatBlocks * vhdx.BlockSizeBytes;

                    // SR-22: Seal Stage 1 UndoJournal with CRC-32C SDDEND completion seal & advance final watermark
                    // once all Stage 1 writes have landed, so whole-frame tail truncation is deterministically detected
                    // during post-verify failure rollback or crash recovery!
                    journal.SealAndFlush();
                    walWatermarkTracker.Advance(journal.CurrentValidLengthBytes);
                    stage1Coordinator.PersistRequiredWalWatermark(journal.CurrentValidLengthBytes);
                    if (stage1Coordinator.CurrentCheckpoint is { } sealedCp)
                    {
                        activeCheckpoint = sealedCp;
                    }

                    stage1JournalPeakBytes = journal.CurrentJournalSizeBytes;

                    notes.Add(
                        $"Stage 1 logical VHDX shrink committed via [MS-VHDX] redo log: virtual {logicalRes.OldVirtualDiskSizeBytes:N0} -> {logicalRes.NewVirtualDiskSizeBytes:N0}, " +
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

                // 4. Stage 1 full 13-tree reopened read-only strict Merkle + GPT verification (verifies AFTER low-region BAT unmap!)
                using (var verifyVhdx = VhdxRawDisk.OpenReadOnly(workingVhdxPath))
                {
                    var verifyGpt = GptDiskParser.Parse(verifyVhdx);
                    var verifyGptErrs = GptDiskParser.ValidateForWrite(verifyGpt);
                    if (verifyGptErrs.Count > 0)
                    {
                        throw new InvalidDataException($"Stage 1 post-shrink GPT verification failed: {string.Join(" | ", verifyGptErrs)}");
                    }
                    var verifyPart = verifyGpt.Partitions.First(p => p.PartitionTypeGuid == GptDiskLayout.BasicDataPartitionTypeGuid);
                    var verifyReader = new ReFsVolumeReader(
                        verifyVhdx,
                        verifyPart.StartingOffsetBytes(verifyGpt.LogicalSectorSizeBytes),
                        verifyPart.LengthBytes(verifyGpt.LogicalSectorSizeBytes));
                    var verifySnap = verifyReader.ReadSnapshotInternal(traverseAllTrees: true, strictChecksumMode: true, compactContainerTables: true);
                    if (!verifySnap.IsValidAndComplete)
                    {
                        var errDetail = string.Join("; ", verifySnap.Trees.SelectMany(t => t.Errors).Take(5));
                        throw new InvalidDataException(
                            $"Stage 1 post-shrink ReFS verification failed (completeness={verifySnap.Completeness}, checksumFailures={verifySnap.TotalChecksumsFailed}, ctMatch={verifySnap.ContainerTablesMatch}, supbConsistent={verifySnap.AllSuperblocksConsistent}, chkpsValid={verifySnap.AllCheckpointsStructurallyValid}): {errDetail}");
                    }
                    stage1Result = stage1Result with
                    {
                        PostShrinkChecksumsVerified = verifySnap.TotalChecksumsVerified,
                        PostShrinkChecksumsFailed = verifySnap.TotalChecksumsFailed
                    };
                }

                // 5. Optional Stage 1 real Windows refs.sys mount verification gate BEFORE publishing original filename or deleting Undo Journal!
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

                    postShrinkMountValidator(workingVhdxPath);
                    mountVerified = true;
                    notes.Add("Stage 1 refs.sys mount verification gate passed.");
                }

                stage1Result = stage1Result with { MountVerificationPassed = mountVerified };

                // Detach read-only mount validator cleanly before capturing final Stage 1 fingerprint
                preStage2Detach?.Invoke(workingVhdxPath);

                // 6. SR-03 Zero-Dead-Window Stage 1 -> Stage 2 handoff:
                //    (a) FIRST atomically persist Stage 2 checkpoint (with post-Stage-1 fingerprint, IsolatedWorkingVhdxPath,
                //        and PendingCleanupJournalPath = journalPath) BEFORE restoring original filename!
                //    (b) SECOND atomically restore isolated working file back to original path and flush directory!
                //    (c) THIRD persist updated checkpoint clearing IsolatedWorkingVhdxPath = null!
                //    (d) FOURTH delete superseded Stage 1 Undo Journal!
                //    (e) FIFTH clear PendingCleanupJournalPath (or delete checkpoint if Stage 2 is disabled)!
                using (var roAfterStage1 = VhdxRawDisk.OpenReadOnly(workingVhdxPath))
                {
                    stage2OverallTotalBlocks = compactHostVhdxFile
                        ? (ulong)roAfterStage1.PlanHostCompaction().Moves.Count
                        : 0UL;

                    activeCheckpoint = BuildStage2Checkpoint(
                        existing: activeCheckpoint,
                        fullVhdxPath: fullVhdxPath,
                        transactionId: transactionId,
                        targetFileIdentity: roAfterStage1.FileIdentity,
                        targetVirtualDiskSizeBytes: targetVirtualDiskSizeBytes,
                        reclaimExcessMetadataPools: reclaimExcessMetadataPools,
                        reclaimFreeLowRegionVhdxBlocks: reclaimFreeLowRegionVhdxBlocks,
                        compactHostVhdxFile: compactHostVhdxFile,
                        mountMetadata: mountMetadata,
                        createdUtc: createdUtc,
                        vhdx: roAfterStage1,
                        stage1Result: stage1Result,
                        stage2TotalBlocks: stage2OverallTotalBlocks.Value,
                        stage2CompletedBlocks: 0,
                        stage2CommittedBatchNumber: 0,
                        pendingCleanupJournalPath: journalPath,
                        isolatedWorkingVhdxPath: activeIsolatedPath);

                    ShrinkResumeCheckpoint.SaveAtomic(checkpointPath, activeCheckpoint);
                    // SR-03: Irreversible Stage 1 -> Stage 2 handoff gate! Once the Stage 2 checkpoint is durably
                    // persisted, ANY subsequent rename/flush/WAL-delete error MUST NEVER fall back to Stage 1 rollback!
                    stage1HandoffPersisted = true;
                }

                faultInjectionHook?.Invoke("Stage1AfterStage2CheckpointBeforeRenameBack");

                if (!string.Equals(workingVhdxPath, fullVhdxPath, StringComparison.OrdinalIgnoreCase) && File.Exists(workingVhdxPath))
                {
                    File.Move(workingVhdxPath, fullVhdxPath, overwrite: false);
                    // R4-01: Record physical on-disk rename IMMEDIATELY BEFORE flushing parent directory metadata!
                    currentPhysicalPath = fullVhdxPath;
                    workingVhdxPath = fullVhdxPath;
                    activeIsolatedPath = null;
                    isWorkingPathDirectoryFlushed = false;

                    var pubDir = Path.GetDirectoryName(fullVhdxPath);
                    if (!string.IsNullOrEmpty(pubDir)) FileIdentityHelper.FlushDirectoryMetadataOrThrow(pubDir);
                    isWorkingPathDirectoryFlushed = true;
                    PersistActiveTransactionIndex(fullVhdxPath);

                    activeCheckpoint = activeCheckpoint with { IsolatedWorkingVhdxPath = null, UpdatedUtc = DateTimeOffset.UtcNow };
                    ShrinkResumeCheckpoint.SaveAtomic(checkpointPath, activeCheckpoint);
                }

                faultInjectionHook?.Invoke("Stage1ToStage2BeforeUndoDelete");

                journal.CommitAndDelete();
                journal = null;

                if (compactHostVhdxFile)
                {
                    activeCheckpoint = activeCheckpoint with { PendingCleanupJournalPath = null, UpdatedUtc = DateTimeOffset.UtcNow };
                    ShrinkResumeCheckpoint.SaveAtomic(checkpointPath, activeCheckpoint);
                }
                else
                {
                    ShrinkResumeCheckpoint.TryDelete(checkpointPath);
                    FileIdentityHelper.UnregisterActiveTransaction(targetFileIdentity, transactionId);
                }
            }
            catch (ResumeFingerprintMismatchException)
            {
                stage1Vhdx?.Dispose();
                if (journal is not null)
                {
                    journal.Dispose();
                    journal = null;
                }
                throw;
            }
            catch (ResumeRequiresRollbackException)
            {
                stage1Vhdx?.Dispose();
                if (journal is not null)
                {
                    journal.Dispose();
                    journal = null;
                }
                throw;
            }
            catch (ShrinkPausedException)
            {
                stage1Vhdx?.Dispose();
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
                stage1Vhdx?.Dispose();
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
                stage1Vhdx?.Dispose();
                if (journal is not null)
                {
                    try { journal.Flush(); } catch { /* ignore */ }
                    journal.Dispose();
                    journal = null;
                }

                // SR-03 & R2-09 & R4-01: IRREVERSIBLE HANDOFF GATE!
                // Once the Stage 2 checkpoint has been durably persisted on disk, Stage 1 is COMMITTED.
                // NEVER fall back into Stage 1 rollback (even if rename-back dir flush or CommitAndDelete fails)!
                // Preserve the Stage 2 checkpoint and return PartialCommit with idempotent cleanup guidance.
                if (stage1HandoffPersisted)
                {
                    var locatedAfterHandoff = ResolveCurrentPhysicalPathByFileIdentity(
                        targetFileIdentity,
                        currentPhysicalPath,
                        workingVhdxPath,
                        activeIsolatedPath,
                        candidateIsolatedPath,
                        fullVhdxPath);
                    var locationHint = locatedAfterHandoff is not null
                        ? $"current verified disk path='{locatedAfterHandoff}', dirFlushed={isWorkingPathDirectoryFlushed}"
                        : "disk path requires FileId inspection";
                    throw new Stage2CompactionFailedException(
                        checkpointPath,
                        fullVhdxPath,
                        committedStage2Batches: 0,
                        $"Stage 1 had already committed and persisted the Stage 2 handoff checkpoint '{checkpointPath}'; " +
                        $"Stage 1 rollback is permanently forbidden ({locationHint}). Pending idempotent cleanup/rename " +
                        $"is recorded in '{checkpointPath}'; run '--resume' to finish cleanup safely (SR-03/R4-01). Cause: {ex.Message}",
                        ex);
                }

                notes.Add($"Stage 1 shrink aborted ({ex.GetType().Name}: {ex.Message}); executing automatic Undo Journal rollback.");

                // R4-01: Relocate the target VHDX on disk by TargetFileIdentity instead of trusting any potentially stale
                // path string (e.g., if File.Move / RenameOpenHandleSameDirectory succeeded right before directory flush threw)!
                var relocatedPath = ResolveCurrentPhysicalPathByFileIdentity(
                    targetFileIdentity,
                    currentPhysicalPath,
                    workingVhdxPath,
                    activeIsolatedPath,
                    candidateIsolatedPath,
                    fullVhdxPath);
                var effectiveRollbackPath = relocatedPath ?? currentPhysicalPath;

                try
                {
                    preRollbackCleanup?.Invoke(effectiveRollbackPath);
                }
                catch
                {
                    // Best effort detach before rollback
                }

                // R2-02 & R2-09 & R4-01 & SR-02 & SR-22: Strict crash-safe rollback ordering:
                //   1) Locate target by FileId; if unlocatable, preserve WAL/anchor and emit RecoveryRequired;
                //   2) On a SINGLE verified exclusive handle (with rename access), replay full-integrity WAL pre-images
                //      verified against the LIVE WalWatermarkTracker high-water mark (never stale outer activeCheckpoint!)
                //      AND atomically rename isolated working file back to original filename;
                //   3) Durably flush parent directory metadata (FlushDirectoryMetadataOrThrow) whenever rename occurred
                //      OR prior directory flush was unconfirmed;
                //   4) Re-verify that fullVhdxPath exists and matches TargetFileIdentity (zero orphan working file);
                //   5) ONLY AFTER directory durability & identity restoration are confirmed, delete WAL, anchor/checkpoint,
                //      and unregister the persistent active-transaction index!
                var rollbackReplayVerified = false;
                var nameRestoreVerified = false;
                var artifactsCleanedCleanly = false;
                var rollbackErrorNote = (string?)null;
                var needsRenameBack = !string.Equals(effectiveRollbackPath, fullVhdxPath, StringComparison.OrdinalIgnoreCase);

                var trackedWalBytes = walWatermarkTracker.CurrentRequiredWalBytes;
                var checkpointWalBytes = activeCheckpoint is not null
                    ? Math.Max(activeCheckpoint.UndoJournalValidLengthBytes, activeCheckpoint.RequiredUndoJournalLengthBytes)
                    : 0L;
                var effectiveRequiredWalBytes = Math.Max(trackedWalBytes, checkpointWalBytes);
                long? expectedMinWalLen = effectiveRequiredWalBytes > 0 ? effectiveRequiredWalBytes : null;

                if (relocatedPath is null)
                {
                    rollbackErrorNote = $"Could not locate target VHDX matching FileId ({targetFileIdentity}) at original or isolated path; preserving all anchors and WAL for manual recovery (R4-01).";
                    notes.Add(rollbackErrorNote);
                }
                else if (journalOwnedByThisTx && File.Exists(journalPath))
                {
                    try
                    {
                        using (var rollbackStream = FileIdentityHelper.OpenExclusiveStreamWithRenameRight(relocatedPath))
                        {
                            var openId = FileIdentityHelper.GetRequiredFromHandle(rollbackStream.SafeFileHandle, relocatedPath);
                            if (!targetFileIdentity.Matches(openId))
                            {
                                throw new InvalidOperationException(
                                    $"Rollback target handle identity ({openId}) does not match transaction identity ({targetFileIdentity}).");
                            }

                            rollbackEntries = UndoJournal.RollbackIntoOpenStream(
                                journalPath,
                                rollbackStream,
                                allowManualIdentityOverride: false,
                                expectedMinValidLength: expectedMinWalLen,
                                allowTruncatedTailAfterExpectedLength: false);
                            rollbackReplayVerified = true;

                            if (needsRenameBack)
                            {
                                FileIdentityHelper.RenameOpenHandleSameDirectory(rollbackStream.SafeFileHandle, fullVhdxPath);
                                currentPhysicalPath = fullVhdxPath;
                                workingVhdxPath = fullVhdxPath;
                                activeIsolatedPath = null;
                                isWorkingPathDirectoryFlushed = false;

                                var restoreDir = Path.GetDirectoryName(fullVhdxPath);
                                if (!string.IsNullOrEmpty(restoreDir))
                                {
                                    FileIdentityHelper.FlushDirectoryMetadataOrThrow(restoreDir);
                                }
                                isWorkingPathDirectoryFlushed = true;
                            }
                            else if (!isWorkingPathDirectoryFlushed)
                            {
                                var restoreDir = Path.GetDirectoryName(fullVhdxPath);
                                if (!string.IsNullOrEmpty(restoreDir))
                                {
                                    FileIdentityHelper.FlushDirectoryMetadataOrThrow(restoreDir);
                                }
                                isWorkingPathDirectoryFlushed = true;
                            }
                        }

                        var restoredId = FileIdentityHelper.TryGetFromPath(fullVhdxPath);
                        nameRestoreVerified = isWorkingPathDirectoryFlushed
                            && File.Exists(fullVhdxPath)
                            && restoredId.IsValid
                            && targetFileIdentity.Matches(restoredId)
                            && (!needsRenameBack || !File.Exists(relocatedPath));

                        if (rollbackReplayVerified && nameRestoreVerified)
                        {
                            faultInjectionHook?.Invoke("Stage1RollbackAfterNameRestoreBeforeArtifactDelete");
                            File.Delete(journalPath);
                            ShrinkResumeCheckpoint.TryDelete(checkpointPath);
                            artifactsCleanedCleanly = !File.Exists(journalPath) && !File.Exists(checkpointPath);
                            if (artifactsCleanedCleanly)
                            {
                                FileIdentityHelper.UnregisterActiveTransaction(targetFileIdentity, transactionId);
                            }
                        }
                    }
                    catch (Exception rbEx)
                    {
                        rollbackErrorNote = rbEx.Message;
                        notes.Add($"Automatic Stage 1 rollback did not complete cleanly (preserving WAL/anchor for recovery): {rbEx.Message}");
                    }
                }
                else if ((anchorPersistedByThisRun || isolatedByThisRun || needsRenameBack) && !File.Exists(journalPath))
                {
                    // Failed after anchor persisted / isolation rename BEFORE WAL created -> zero bytes mutated;
                    // MUST relocate by FileId, restore isolated working name in-handle, and durably flush parent dir BEFORE deleting anchor (R2-02 & R4-01)!
                    try
                    {
                        if (needsRenameBack)
                        {
                            using var renameStream = FileIdentityHelper.OpenExclusiveStreamWithRenameRight(relocatedPath);
                            var openId = FileIdentityHelper.GetRequiredFromHandle(renameStream.SafeFileHandle, relocatedPath);
                            if (!targetFileIdentity.Matches(openId))
                            {
                                throw new InvalidOperationException(
                                    $"Isolated target handle identity ({openId}) does not match transaction identity ({targetFileIdentity}).");
                            }
                            FileIdentityHelper.RenameOpenHandleSameDirectory(renameStream.SafeFileHandle, fullVhdxPath);
                            currentPhysicalPath = fullVhdxPath;
                            workingVhdxPath = fullVhdxPath;
                            activeIsolatedPath = null;
                            isWorkingPathDirectoryFlushed = false;

                            var restoreDir = Path.GetDirectoryName(fullVhdxPath);
                            if (!string.IsNullOrEmpty(restoreDir))
                            {
                                FileIdentityHelper.FlushDirectoryMetadataOrThrow(restoreDir);
                            }
                            isWorkingPathDirectoryFlushed = true;
                        }
                        else if (!isWorkingPathDirectoryFlushed)
                        {
                            var restoreDir = Path.GetDirectoryName(fullVhdxPath);
                            if (!string.IsNullOrEmpty(restoreDir))
                            {
                                FileIdentityHelper.FlushDirectoryMetadataOrThrow(restoreDir);
                            }
                            isWorkingPathDirectoryFlushed = true;
                        }

                        var restoredId = FileIdentityHelper.TryGetFromPath(fullVhdxPath);
                        rollbackReplayVerified = true;
                        nameRestoreVerified = isWorkingPathDirectoryFlushed
                            && File.Exists(fullVhdxPath)
                            && restoredId.IsValid
                            && targetFileIdentity.Matches(restoredId)
                            && (!needsRenameBack || !File.Exists(relocatedPath));

                        if (nameRestoreVerified)
                        {
                            faultInjectionHook?.Invoke("Stage1RollbackAfterNameRestoreBeforeArtifactDelete");
                            ShrinkResumeCheckpoint.TryDelete(checkpointPath);
                            artifactsCleanedCleanly = !File.Exists(checkpointPath);
                            if (artifactsCleanedCleanly)
                            {
                                FileIdentityHelper.UnregisterActiveTransaction(targetFileIdentity, transactionId);
                            }
                        }
                    }
                    catch (Exception rbEx)
                    {
                        rollbackErrorNote = rbEx.Message;
                        notes.Add($"Failed to restore isolated Stage 1 filename cleanly (preserving anchor for recovery): {rbEx.Message}");
                    }
                }
                else if (!isResume && !journalOwnedByThisTx && !isolatedByThisRun && !anchorPersistedByThisRun && !needsRenameBack && isWorkingPathDirectoryFlushed)
                {
                    // Fresh pre-check rejected before any isolation, anchor, or WAL was created -> safe to clean active-tx registration
                    FileIdentityHelper.UnregisterActiveTransaction(targetFileIdentity, transactionId);
                }

                // R2-09: Emit WorkerTerminalState.RolledBack ONLY when full WAL replay + verified same-FileId original path
                // restoration + confirmed directory flush + artifact cleanup ALL succeeded; otherwise emit RecoveryRequired!
                WorkerTerminalState terminalState;
                if (!journalOwnedByThisTx && !isolatedByThisRun && !anchorPersistedByThisRun && !needsRenameBack && isWorkingPathDirectoryFlushed)
                {
                    terminalState = WorkerTerminalState.Rejected;
                }
                else if (rollbackReplayVerified && nameRestoreVerified && artifactsCleanedCleanly)
                {
                    terminalState = WorkerTerminalState.RolledBack;
                }
                else
                {
                    terminalState = WorkerTerminalState.RecoveryRequired;
                }

                var rollbackSummary = terminalState switch
                {
                    WorkerTerminalState.Rejected => $"rejected before write: {ex.Message}",
                    WorkerTerminalState.RolledBack => $"automatically rolled back and verified ({rollbackEntries} journal entries replayed): {ex.Message}",
                    _ => $"rollback incomplete ({rollbackErrorNote ?? "original path identity or cleanup unverified"}; WAL/anchor preserved for manual recovery): {ex.Message}"
                };

                if (ex is OperationCanceledException oce)
                {
                    throw TerminalStateMetadata.Attach(
                        new OperationCanceledException(
                            $"In-place ReFS shrink was cancelled during Stage 1 ({rollbackSummary}).",
                            oce,
                            ct),
                        terminalState,
                        errorCode: terminalState == WorkerTerminalState.RecoveryRequired ? "RECOVERY_REQUIRED" : "CANCELLED");
                }

                throw TerminalStateMetadata.Attach(
                    new InvalidOperationException(
                        $"In-place ReFS shrink failed during Stage 1 ({rollbackSummary})",
                        ex),
                    terminalState,
                    errorCode: terminalState switch
                    {
                        WorkerTerminalState.Rejected => "REFS_INPLACE_PRECHECK_FAILED",
                        WorkerTerminalState.RecoveryRequired => "RECOVERY_REQUIRED",
                        _ => "EXECUTION_FAILED"
                    });
            }
        }

        // =========================================================================
        // STAGE 2: Batched crash-safe host block compaction & idempotent tail truncation
        //          (Anchored pre-write header rotation R2-01 + checkpoint-before-miniWAL-delete SR-03
        //           + [MS-VHDX] Redo Log SR-08 + honest Stage2CompactionFailedException R2-09!)
        // =========================================================================
        ulong stage2BlocksMoved = 0;
        ulong stage2BytesMoved = 0;
        var stage2Cancelled = false;

        if (compactHostVhdxFile)
        {
            try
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
                    FileIdentityHelper.UnregisterActiveTransaction(targetFileIdentity, transactionId);
                    notes.Add("Stage 2 host compaction cancelled before start; Stage 1 shrunk VHDX remains 100% valid.");
                }
                else if (resumeCheckpoint is { Phase: ShrinkResumePhase.Stage2TruncatingTail })
                {
                    // SR-03 & SR-08: Idempotent tail truncation completion with anchored pre-write header update barrier!
                    using (var tailVhdx = VhdxRawDisk.OpenReadWrite(fullVhdxPath))
                    {
                        resumeCheckpoint.ValidateFingerprintOrThrow(checkpointPath, tailVhdx);
                        if (resumeCheckpoint.ExpectedTruncatedHostFileLength > 0
                            && tailVhdx.HostFileSizeBytes > resumeCheckpoint.ExpectedTruncatedHostFileLength)
                        {
                            tailVhdx.TruncateHostFileTail(
                                resumeCheckpoint.ExpectedTruncatedHostFileLength,
                                onBeforePreWriteHeaderRotate: (pendingGuid, pendingSeq) =>
                                {
                                    activeCheckpoint = activeCheckpoint!.WithUpdatedVhdxFingerprint(tailVhdx) with
                                    {
                                        Phase = ShrinkResumePhase.Stage2TruncatingTail,
                                        PendingFileWriteGuid = pendingGuid,
                                        PendingSequenceNumber = pendingSeq,
                                        ExpectedTruncatedHostFileLength = resumeCheckpoint.ExpectedTruncatedHostFileLength
                                    };
                                    ShrinkResumeCheckpoint.SaveAtomic(checkpointPath, activeCheckpoint);
                                },
                                onAfterPreWriteHeaderRotate: newHeader =>
                                {
                                    activeCheckpoint = activeCheckpoint! with
                                    {
                                        Phase = ShrinkResumePhase.Stage2TruncatingTail,
                                        ExpectedSequenceNumber = newHeader.SequenceNumber,
                                        ExpectedFileWriteGuid = newHeader.FileWriteGuid,
                                        ExpectedDataWriteGuid = newHeader.DataWriteGuid,
                                        ExpectedHostFileLength = tailVhdx.HostFileSizeBytes,
                                        PendingFileWriteGuid = default,
                                        PendingSequenceNumber = 0,
                                        ExpectedTruncatedHostFileLength = resumeCheckpoint.ExpectedTruncatedHostFileLength,
                                        UpdatedUtc = DateTimeOffset.UtcNow
                                    };
                                    ShrinkResumeCheckpoint.SaveAtomic(checkpointPath, activeCheckpoint);
                                },
                                faultInjectionHook: faultInjectionHook);
                            notes.Add($"Resumed and completed Stage 2 host tail truncation to {tailVhdx.HostFileSizeBytes:N0} B.");
                        }
                        else
                        {
                            notes.Add($"Stage 2 host tail was already truncated to {tailVhdx.HostFileSizeBytes:N0} B; verified idempotently.");
                        }
                    }
                }
                else
                {
                    var miniBatJournalPath = GetCompactUndoPath(fullVhdxPath, checkpointPath);
                    var effectiveBatchSize = stage2CompactionBatchSizeBlocks > 0 ? stage2CompactionBatchSizeBlocks : 32;
                    VhdxHostCompactionResult compRes;

                    using (var stage2Vhdx = VhdxRawDisk.OpenReadWrite(fullVhdxPath))
                    {
                        if (resumeCheckpoint is { Phase: ShrinkResumePhase.Stage2CompactingHost or ShrinkResumePhase.Stage2RotatingHeader })
                        {
                            // Re-verify fingerprint + file identity under exclusive FileShare.None lock
                            activeCheckpoint!.ValidateFingerprintOrThrow(checkpointPath, stage2Vhdx);
                        }
                        targetFileIdentity = stage2Vhdx.FileIdentity;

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
                                // SR-03: Persist updated checkpoint (with new BatchNumber + PendingCleanupJournalPath) BEFORE deleting mini-WAL!
                                activeCheckpoint = BuildStage2Checkpoint(
                                    existing: activeCheckpoint,
                                    fullVhdxPath: fullVhdxPath,
                                    transactionId: transactionId,
                                    targetFileIdentity: stage2Vhdx.FileIdentity,
                                    targetVirtualDiskSizeBytes: targetVirtualDiskSizeBytes,
                                    reclaimExcessMetadataPools: reclaimExcessMetadataPools,
                                    reclaimFreeLowRegionVhdxBlocks: reclaimFreeLowRegionVhdxBlocks,
                                    compactHostVhdxFile: compactHostVhdxFile,
                                    mountMetadata: mountMetadata,
                                    createdUtc: createdUtc,
                                    vhdx: stage2Vhdx,
                                    stage1Result: stage1Result,
                                    stage2TotalBlocks: batch.TotalBlocksToMove,
                                    stage2CompletedBlocks: batch.CumulativeBlocksMoved,
                                    stage2CommittedBatchNumber: batch.BatchNumber,
                                    pendingCleanupJournalPath: miniBatJournalPath);

                                ShrinkResumeCheckpoint.SaveAtomic(checkpointPath, activeCheckpoint);
                            },
                            faultInjectionHook: faultInjectionHook,
                            cancellationToken: ct,
                            pauseToken: pauseToken,
                            transactionId: transactionId,
                            priorCommittedBatches: stage2PriorCommittedBatches,
                            onBeforeTailTruncate: expectedTruncLen =>
                            {
                                // SR-03: Persist Stage2TruncatingTail + ExpectedTruncatedHostFileLength BEFORE header rotate / SetLength!
                                activeCheckpoint = BuildStage2Checkpoint(
                                    existing: activeCheckpoint,
                                    fullVhdxPath: fullVhdxPath,
                                    transactionId: transactionId,
                                    targetFileIdentity: stage2Vhdx.FileIdentity,
                                    targetVirtualDiskSizeBytes: targetVirtualDiskSizeBytes,
                                    reclaimExcessMetadataPools: reclaimExcessMetadataPools,
                                    reclaimFreeLowRegionVhdxBlocks: reclaimFreeLowRegionVhdxBlocks,
                                    compactHostVhdxFile: compactHostVhdxFile,
                                    mountMetadata: mountMetadata,
                                    createdUtc: createdUtc,
                                    vhdx: stage2Vhdx,
                                    stage1Result: stage1Result,
                                    stage2TotalBlocks: totalBlocksPlanned,
                                    stage2CompletedBlocks: totalBlocksPlanned,
                                    stage2CommittedBatchNumber: (activeCheckpoint?.Stage2CommittedBatchNumber ?? stage2PriorCommittedBatches),
                                    pendingCleanupJournalPath: null,
                                    phaseOverride: ShrinkResumePhase.Stage2TruncatingTail,
                                    expectedTruncatedHostFileLength: expectedTruncLen);

                                ShrinkResumeCheckpoint.SaveAtomic(checkpointPath, activeCheckpoint);
                            },
                            onBeforePreWriteHeaderRotate: (pendingGuid, pendingSeq) =>
                            {
                                // R2-01 & SR-08: Anchor pending FileWriteGuid rotation BEFORE touching headers!
                                var isTrunc = activeCheckpoint?.Phase == ShrinkResumePhase.Stage2TruncatingTail;
                                activeCheckpoint = (activeCheckpoint ?? BuildStage2Checkpoint(
                                    existing: null,
                                    fullVhdxPath: fullVhdxPath,
                                    transactionId: transactionId,
                                    targetFileIdentity: stage2Vhdx.FileIdentity,
                                    targetVirtualDiskSizeBytes: targetVirtualDiskSizeBytes,
                                    reclaimExcessMetadataPools: reclaimExcessMetadataPools,
                                    reclaimFreeLowRegionVhdxBlocks: reclaimFreeLowRegionVhdxBlocks,
                                    compactHostVhdxFile: compactHostVhdxFile,
                                    mountMetadata: mountMetadata,
                                    createdUtc: createdUtc,
                                    vhdx: stage2Vhdx,
                                    stage1Result: stage1Result,
                                    stage2TotalBlocks: totalBlocksPlanned,
                                    stage2CompletedBlocks: stage2PriorCompletedBlocks,
                                    stage2CommittedBatchNumber: stage2PriorCommittedBatches,
                                    pendingCleanupJournalPath: null)).WithUpdatedVhdxFingerprint(stage2Vhdx) with
                                {
                                    Phase = isTrunc ? ShrinkResumePhase.Stage2TruncatingTail : ShrinkResumePhase.Stage2RotatingHeader,
                                    PendingFileWriteGuid = pendingGuid,
                                    PendingSequenceNumber = pendingSeq
                                };
                                ShrinkResumeCheckpoint.SaveAtomic(checkpointPath, activeCheckpoint);
                            },
                            onAfterPreWriteHeaderRotate: newHeader =>
                            {
                                // R2-01 & SR-08: Commit rotated header to checkpoint immediately so batch 1 pause/crash matches verbatim!
                                var isTrunc = activeCheckpoint?.Phase == ShrinkResumePhase.Stage2TruncatingTail;
                                activeCheckpoint = activeCheckpoint! with
                                {
                                    Phase = isTrunc ? ShrinkResumePhase.Stage2TruncatingTail : ShrinkResumePhase.Stage2CompactingHost,
                                    ExpectedSequenceNumber = newHeader.SequenceNumber,
                                    ExpectedFileWriteGuid = newHeader.FileWriteGuid,
                                    ExpectedDataWriteGuid = newHeader.DataWriteGuid,
                                    ExpectedHostFileLength = stage2Vhdx.HostFileSizeBytes,
                                    PendingFileWriteGuid = default,
                                    PendingSequenceNumber = 0,
                                    UpdatedUtc = DateTimeOffset.UtcNow
                                };
                                ShrinkResumeCheckpoint.SaveAtomic(checkpointPath, activeCheckpoint);
                            },
                            createBoundMiniJournalFactory: (path, hostLen, batchNum, batchFileGuid, batchLogGuid) => UndoJournal.Create(
                                journalPath: path,
                                originalTargetFileLength: hostLen,
                                targetVhdxPath: fullVhdxPath,
                                transactionId: transactionId,
                                journalKind: UndoJournalKind.Stage2MiniBatUndo,
                                batchNumber: batchNum,
                                targetFileIdentity: stage2Vhdx.FileIdentity,
                                preSequenceNumber: stage2Vhdx.ActiveHeader.SequenceNumber,
                                preFileWriteGuid: stage2Vhdx.ActiveHeader.FileWriteGuid,
                                preDataWriteGuid: stage2Vhdx.ActiveHeader.DataWriteGuid,
                                overwriteExisting: false,
                                originalVhdxPath: fullVhdxPath,
                                preLogGuid: stage2Vhdx.ActiveHeader.LogGuid,
                                expectedPostFileWriteGuid: batchFileGuid,
                                expectedBatchLogGuid: batchLogGuid,
                                requireCompletionSeal: true,
                                expectedPostDataWriteGuid: stage2Vhdx.ActiveHeader.DataWriteGuid,
                                allowedMaxSequenceNumber: checked(stage2Vhdx.ActiveHeader.SequenceNumber + 4)));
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
                        FileIdentityHelper.UnregisterActiveTransaction(targetFileIdentity, transactionId);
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

                // Stage 2 post-compaction strict verification on reopened VHDX (GPT + VBR + 3 SUPBs + 2 CHKPs + 13 trees)
                using (var postStage2Vhdx = VhdxRawDisk.OpenReadOnly(fullVhdxPath))
                {
                    var verifyGpt = GptDiskParser.Parse(postStage2Vhdx);
                    var verifyGptErrs = GptDiskParser.ValidateForWrite(verifyGpt);
                    if (verifyGptErrs.Count > 0)
                    {
                        throw new InvalidDataException($"Post-Stage-2 GPT verification failed: {string.Join(" | ", verifyGptErrs)}");
                    }
                    var verifyPart = verifyGpt.Partitions.First(p => p.PartitionTypeGuid == GptDiskLayout.BasicDataPartitionTypeGuid);
                    var verifyReader = new ReFsVolumeReader(
                        postStage2Vhdx,
                        verifyPart.StartingOffsetBytes(verifyGpt.LogicalSectorSizeBytes),
                        verifyPart.LengthBytes(verifyGpt.LogicalSectorSizeBytes));
                    var verifySnap = verifyReader.ReadSnapshotInternal(traverseAllTrees: true, strictChecksumMode: true, compactContainerTables: true);
                    if (!verifySnap.IsValidAndComplete)
                    {
                        throw new InvalidDataException(
                            $"Post-Stage-2 ReFS verification failed (completeness={verifySnap.Completeness}, checksumFailures={verifySnap.TotalChecksumsFailed}, ctMatch={verifySnap.ContainerTablesMatch}, supbConsistent={verifySnap.AllSuperblocksConsistent}, chkpsValid={verifySnap.AllCheckpointsStructurallyValid}).");
                    }
                }

                // Stage 2 finished cleanly -> remove checkpoint file and unregister persistent active-tx index
                if (!stage2Cancelled)
                {
                    ShrinkResumeCheckpoint.TryDelete(checkpointPath);
                    FileIdentityHelper.UnregisterActiveTransaction(targetFileIdentity, transactionId);
                }
            }
            catch (Exception ex) when (ex is not ShrinkPausedException
                                        and not SimulatedProcessCrashException
                                        and not ResumeFingerprintMismatchException
                                        and not ResumeRequiresRollbackException
                                        and not OperationCanceledException
                                        and not Stage2CompactionFailedException)
            {
                // SR-03 & R2-09: Stage 1 ALREADY COMMITTED and deleted its Stage 1 Undo Journal.
                // Preserve the Stage 2 checkpoint honestly and throw a structured Stage2CompactionFailedException
                // so ShrinkOrchestrator / IPC NEVER misreports this as a full rollback or blindly remounts!
                var committedBatches = activeCheckpoint?.Stage2CommittedBatchNumber ?? stage2PriorCommittedBatches;
                throw new Stage2CompactionFailedException(
                    checkpointPath,
                    fullVhdxPath,
                    committedBatches,
                    $"Stage 2 host compaction failed after Stage 1 had already committed (committed Stage 2 batches={committedBatches}). " +
                    $"Stage 1 was NOT rolled back; checkpoint '{checkpointPath}' is preserved for inspection or '--resume'. Cause: {ex.Message}",
                    ex);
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
        return FileIdentityHelper.GetDisambiguatedSidecarPath(fullVhdxPath, UndoJournal.CompactUndoExtension, cpDir);
    }

    private static ShrinkResumeCheckpoint BuildStage2Checkpoint(
        ShrinkResumeCheckpoint? existing,
        string fullVhdxPath,
        Guid transactionId,
        FileIdentityInfo targetFileIdentity,
        ulong targetVirtualDiskSizeBytes,
        bool reclaimExcessMetadataPools,
        bool reclaimFreeLowRegionVhdxBlocks,
        bool compactHostVhdxFile,
        ShrinkResumeMountMetadata mountMetadata,
        DateTimeOffset createdUtc,
        VhdxRawDisk vhdx,
        ReFsInPlaceShrinkResult stage1Result,
        ulong stage2TotalBlocks,
        ulong stage2CompletedBlocks,
        int stage2CommittedBatchNumber,
        string? pendingCleanupJournalPath,
        ShrinkResumePhase phaseOverride = ShrinkResumePhase.Stage2CompactingHost,
        ulong expectedTruncatedHostFileLength = 0,
        string? isolatedWorkingVhdxPath = null)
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
            Phase: phaseOverride,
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
            MountVerificationPassed: stage1Result.MountVerificationPassed,
            TransactionId: transactionId,
            TargetVolumeSerial: targetFileIdentity.VolumeSerialNumber,
            TargetFileIdLow: targetFileIdentity.FileIdLow,
            TargetFileIdHigh: targetFileIdentity.FileIdHigh,
            IsolatedWorkingVhdxPath: isolatedWorkingVhdxPath,
            Stage2CommittedBatchNumber: stage2CommittedBatchNumber,
            ExpectedTruncatedHostFileLength: expectedTruncatedHostFileLength,
            PendingCleanupJournalPath: pendingCleanupJournalPath);
    }

    /// <summary>
    /// SR-22: Shared mutable WAL high-water mark tracker updated synchronously on EVERY overwrite barrier
    /// inside inner Stage 1 execution so outer catch handlers ALWAYS enforce the latest required WAL length!
    /// </summary>
    internal sealed class WalWatermarkTracker
    {
        private long _maxRequiredWalBytes;

        public WalWatermarkTracker(long initialRequiredBytes = 0)
        {
            _maxRequiredWalBytes = Math.Max(0L, initialRequiredBytes);
        }

        public long CurrentRequiredWalBytes => Volatile.Read(ref _maxRequiredWalBytes);

        public void Advance(long requiredBytes)
        {
            if (requiredBytes <= 0)
            {
                return;
            }
            long cur;
            do
            {
                cur = Volatile.Read(ref _maxRequiredWalBytes);
                if (requiredBytes <= cur) return;
            }
            while (Interlocked.CompareExchange(ref _maxRequiredWalBytes, requiredBytes, cur) != cur);
        }

        public void ResetAfterUnseal(long unsealedPayloadBytes)
        {
            Volatile.Write(ref _maxRequiredWalBytes, Math.Max(0L, unsealedPayloadBytes));
        }
    }

    /// <summary>
    /// R4-01: Relocates the target VHDX file on disk by verifying OS FileIdentity across candidate paths
    /// (original + isolated working paths), eliminating blind reliance on potentially stale string variables
    /// when a rename succeeded immediately before a directory flush failure.
    /// </summary>
    internal static string? ResolveCurrentPhysicalPathByFileIdentity(
        FileIdentityInfo targetIdentity,
        params string?[] candidatePaths)
    {
        if (!targetIdentity.IsValid || candidatePaths.Length == 0)
        {
            return null;
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in candidatePaths)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            var full = Path.GetFullPath(raw);
            if (!seen.Add(full)) continue;
            var probed = FileIdentityHelper.TryGetFromPath(full);
            if (probed.IsValid && targetIdentity.Matches(probed))
            {
                return full;
            }
        }
        return null;
    }

    /// <summary>
    /// SR-11: Re-verifies full worst-case target host growth + WAL/BAT space budget strictly under the
    /// continuously-held exclusive VHDX handle using handle-based underlying volume identification and strict
    /// directory free-space probing (NEVER falling back to logical drive-letter root!).
    /// </summary>
    internal static void VerifyExclusiveDiskSpaceBudgetOrThrow(
        string targetVhdxPath,
        string undoJournalPath,
        ulong existingUndoJournalBytes,
        ReFsInPlaceShrinkPlan plan)
    {
        var targetDir = Path.GetDirectoryName(Path.GetFullPath(targetVhdxPath))
            ?? throw new IOException($"Cannot resolve parent directory of target VHDX '{targetVhdxPath}' for exclusive space budget verification (SR-11).");
        var journalDir = Path.GetDirectoryName(Path.GetFullPath(undoJournalPath))
            ?? throw new IOException($"Cannot resolve parent directory of Undo Journal '{undoJournalPath}' for exclusive space budget verification (SR-11).");

        var sameVolume = FileIdentityHelper.AreSameVolumeByHandle(targetDir, journalDir);
        var requiredTarget = plan.EstimatedRequiredTargetHostBytes;
        var requiredWal = plan.EstimatedUndoJournalBytes > existingUndoJournalBytes
            ? plan.EstimatedUndoJournalBytes - existingUndoJournalBytes
            : 0UL;

        if (sameVolume)
        {
            var available = FileIdentityHelper.GetAvailableFreeSpaceForDirectoryStrict(targetDir);
            var combinedRequired = checked(requiredTarget + requiredWal);
            if (available < combinedRequired)
            {
                throw new InvalidOperationException(
                    $"Insufficient free space on underlying volume for '{targetDir}' under exclusive pre-write audit: " +
                    $"required {combinedRequired:N0} B (target growth {requiredTarget:N0} B + remaining WAL/BAT budget {requiredWal:N0} B), " +
                    $"available {available:N0} B (SR-11).");
            }
        }
        else
        {
            var targetAvailable = FileIdentityHelper.GetAvailableFreeSpaceForDirectoryStrict(targetDir);
            if (targetAvailable < requiredTarget)
            {
                throw new InvalidOperationException(
                    $"Insufficient free space on target VHDX underlying volume for '{targetDir}' under exclusive pre-write audit: " +
                    $"required {requiredTarget:N0} B, available {targetAvailable:N0} B (SR-11).");
            }

            var walAvailable = FileIdentityHelper.GetAvailableFreeSpaceForDirectoryStrict(journalDir);
            if (walAvailable < requiredWal)
            {
                throw new InvalidOperationException(
                    $"Insufficient free space on Undo Journal underlying volume for '{journalDir}' under exclusive pre-write audit: " +
                    $"required {requiredWal:N0} B, available {walAvailable:N0} B (SR-11).");
            }
        }
    }

    private sealed class Stage1CheckpointCoordinator
    {
        private readonly string _checkpointPath;
        private readonly string _logicalOriginalVhdxPath;
        private readonly string? _isolatedWorkingVhdxPath;
        private readonly Guid _transactionId;
        private readonly FileIdentityInfo _targetFileIdentity;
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
        private readonly Guid _allowedTxFileWriteGuid;
        private readonly Guid _allowedTxDataWriteGuid;
        private readonly ulong _allowedMaxSequenceNumber;
        private readonly WalWatermarkTracker? _watermarkTracker;
        private readonly Action<ShrinkResumeCheckpoint>? _onCheckpointUpdated;

        private IReadOnlyList<ReFsContainerRelocationPlan> _relocationPlan = Array.Empty<ReFsContainerRelocationPlan>();
        private int _checkpointInterval = 1;
        private int _lastPersistedCompletedContainers = -1;
        private long _lastPersistedRequiredWalBytes;

        public ShrinkResumeCheckpoint? CurrentCheckpoint { get; private set; }
        public int InitialCompletedContainers => _resumeCheckpoint?.CompletedContainerCount ?? 0;
        public bool IsPauseRequested =>
            _pauseToken.IsCancellationRequested || (_cancellationToken.IsCancellationRequested && _preserveCheckpointOnCancel);

        public Stage1CheckpointCoordinator(
            string checkpointPath,
            string logicalOriginalVhdxPath,
            string? isolatedWorkingVhdxPath,
            Guid transactionId,
            FileIdentityInfo targetFileIdentity,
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
            bool preserveCheckpointOnCancel,
            Guid allowedTxFileWriteGuid = default,
            Guid allowedTxDataWriteGuid = default,
            ulong allowedMaxSequenceNumber = 0,
            WalWatermarkTracker? watermarkTracker = null,
            Action<ShrinkResumeCheckpoint>? onCheckpointUpdated = null)
        {
            _checkpointPath = checkpointPath;
            _logicalOriginalVhdxPath = logicalOriginalVhdxPath;
            _isolatedWorkingVhdxPath = isolatedWorkingVhdxPath;
            _transactionId = transactionId;
            _targetFileIdentity = targetFileIdentity;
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
            _allowedTxFileWriteGuid = allowedTxFileWriteGuid;
            _allowedTxDataWriteGuid = allowedTxDataWriteGuid;
            _allowedMaxSequenceNumber = allowedMaxSequenceNumber;
            _watermarkTracker = watermarkTracker;
            _onCheckpointUpdated = onCheckpointUpdated;
            _lastPersistedRequiredWalBytes = resumeCheckpoint?.RequiredUndoJournalLengthBytes ?? 0;
            _watermarkTracker?.Advance(_lastPersistedRequiredWalBytes);
            CurrentCheckpoint = resumeCheckpoint;
        }

        /// <summary>
        /// SR-22: Atomically advances and persists RequiredUndoJournalLengthBytes BEFORE any target VHDX bytes
        /// covered by the just-flushed WAL frames are overwritten, closing the whole-frame tail truncation gap!
        /// </summary>
        public void PersistRequiredWalWatermark(long requiredWalBytes)
        {
            _watermarkTracker?.Advance(requiredWalBytes);
            if (requiredWalBytes <= _lastPersistedRequiredWalBytes)
            {
                return;
            }

            if (CurrentCheckpoint is { } existing)
            {
                var updated = existing with
                {
                    UndoJournalPath = _journal.JournalPath,
                    RequiredUndoJournalLengthBytes = Math.Max(existing.RequiredUndoJournalLengthBytes, requiredWalBytes),
                    AllowedTxFileWriteGuid = _allowedTxFileWriteGuid != Guid.Empty ? _allowedTxFileWriteGuid : existing.AllowedTxFileWriteGuid,
                    AllowedTxDataWriteGuid = _allowedTxDataWriteGuid != Guid.Empty ? _allowedTxDataWriteGuid : existing.AllowedTxDataWriteGuid,
                    AllowedMaxSequenceNumber = _allowedMaxSequenceNumber > 0 ? _allowedMaxSequenceNumber : existing.AllowedMaxSequenceNumber,
                    UpdatedUtc = DateTimeOffset.UtcNow
                };
                ShrinkResumeCheckpoint.SaveAtomic(_checkpointPath, updated);
                CurrentCheckpoint = updated;
                _lastPersistedRequiredWalBytes = updated.RequiredUndoJournalLengthBytes;
                _watermarkTracker?.Advance(_lastPersistedRequiredWalBytes);
                _onCheckpointUpdated?.Invoke(updated);
                return;
            }

            // Initialize baseline Stage 1 checkpoint carrying the required watermark even before first container completes
            PersistCheckpoint(ShrinkResumePhase.Stage1RelocatingContainers, Math.Max(0, _lastPersistedCompletedContainers), flushVhdx: false);
        }

        public void InitializeOrValidatePlan(IReadOnlyList<ReFsContainerRelocationPlan> computedRelocations)
        {
            _relocationPlan = computedRelocations;
            _checkpointInterval = _checkpointIntervalOverride > 0
                ? _checkpointIntervalOverride
                : (computedRelocations.Count < 32 ? 1 : 4);

            if (_resumeCheckpoint is not null && _resumeCheckpoint.Phase != ShrinkResumePhase.Stage1IsolatingTarget)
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

            // Persist initial Stage1RelocatingContainers checkpoint (CompletedContainerCount = 0) before relocating container #0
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
                VhdxPath: _logicalOriginalVhdxPath,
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
                RestoreDriveLetter: _mountMetadata.RestoreDriveLetter,
                TransactionId: _transactionId,
                TargetVolumeSerial: _targetFileIdentity.VolumeSerialNumber,
                TargetFileIdLow: _targetFileIdentity.FileIdLow,
                TargetFileIdHigh: _targetFileIdentity.FileIdHigh,
                IsolatedWorkingVhdxPath: _isolatedWorkingVhdxPath,
                RequiredUndoJournalLengthBytes: Math.Max(_lastPersistedRequiredWalBytes, _journal.CurrentValidLengthBytes),
                AllowedTxFileWriteGuid: _allowedTxFileWriteGuid,
                AllowedTxDataWriteGuid: _allowedTxDataWriteGuid,
                AllowedMaxSequenceNumber: _allowedMaxSequenceNumber);

            ShrinkResumeCheckpoint.SaveAtomic(_checkpointPath, cp);
            CurrentCheckpoint = cp;
            _lastPersistedCompletedContainers = completedCount;
            _lastPersistedRequiredWalBytes = cp.RequiredUndoJournalLengthBytes;
            _watermarkTracker?.Advance(_lastPersistedRequiredWalBytes);
            _onCheckpointUpdated?.Invoke(cp);
        }

        private void ThrowPaused(int completedCount)
        {
            // SR-22: Write CRC-32C SDDEND pause seal and update checkpoint watermarks so any whole-frame tail
            // truncation while paused is deterministically detected (UndoJournal.OpenForAppend cleanly unseals on resume).
            _journal.SealAndFlush();
            if (CurrentCheckpoint is { } existing)
            {
                var sealedLen = _journal.CurrentValidLengthBytes;
                var sealedCp = existing with
                {
                    UndoJournalValidLengthBytes = sealedLen,
                    RequiredUndoJournalLengthBytes = Math.Max(existing.RequiredUndoJournalLengthBytes, sealedLen),
                    UpdatedUtc = DateTimeOffset.UtcNow
                };
                ShrinkResumeCheckpoint.SaveAtomic(_checkpointPath, sealedCp);
                CurrentCheckpoint = sealedCp;
                _lastPersistedRequiredWalBytes = sealedCp.RequiredUndoJournalLengthBytes;
                _watermarkTracker?.Advance(_lastPersistedRequiredWalBytes);
                _onCheckpointUpdated?.Invoke(sealedCp);
            }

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
        Stage1CheckpointCoordinator? checkpointCoordinator = null,
        PreparedOfflineShrinkAudit? preparedAudit = null)
    {
        var notes = externalNotes ?? [];
        if (checkpointCoordinator is null)
        {
            cancellationToken.ThrowIfCancellationRequested();
        }

        GptDiskLayout gpt;
        ReFsVolumeReader reader;
        ReFsVolumeSnapshot snap;
        ReFsInPlaceShrinkPlan plan;
        ComputedRelocationModel computed;

        if (preparedAudit is not null && preparedAudit.Computed is not null)
        {
            Interlocked.Increment(ref _preWriteAuditReuseCount);
            gpt = preparedAudit.Gpt;
            plan = preparedAudit.Plan;
            snap = preparedAudit.Snapshot;
            computed = preparedAudit.Computed;
            reader = new ReFsVolumeReader(device, plan.OldPartitionOffsetBytes, plan.OldPartitionLengthBytes);
        }
        else
        {
            gpt = GptDiskParser.Parse(device);
            var dataPart = gpt.Partitions.FirstOrDefault(p => p.PartitionTypeGuid == GptDiskLayout.BasicDataPartitionTypeGuid);
            if (dataPart is null)
            {
                var earlyBlockers = new List<string>(GptDiskParser.ValidateForWrite(gpt));
                if (device is VhdxRawDisk rawVhdx) earlyBlockers.AddRange(rawVhdx.ValidateGeometryForWrite());
                throw new InvalidOperationException($"In-place shrink plan blocked: {string.Join(" | ", earlyBlockers.Count > 0 ? earlyBlockers : ["No GPT Basic Data Partition found."])}");
            }

            var partOff0 = dataPart.StartingOffsetBytes(gpt.LogicalSectorSizeBytes);
            var partLen0 = dataPart.LengthBytes(gpt.LogicalSectorSizeBytes);
            reader = new ReFsVolumeReader(device, partOff0, partLen0);
            var primaryVbr = reader.ReadPrimaryVbr();
            var estTargetContainers = ComputeTargetTotalContainersEstimate(gpt, dataPart, primaryVbr, targetVirtualDiskSizeBytes);

            // Single strict 13-tree baseline audit: captures compact CT7/CT8 + raw rows for surviving/relocated bands
            // + planning tree pages + physical LCNs in ONE pass (eliminates 3-4 redundant full-tree scans!).
            Interlocked.Increment(ref _readSnapshotInvocations);
            snap = reader.ReadSnapshotInternal(
                traverseAllTrees: true,
                strictChecksumMode: true,
                compactContainerTables: true,
                retainRawForTargetContainers: estTargetContainers,
                collectPagesForRoots: PlanCollectedPageRoots,
                collectVisitedPhysicalLcnsForRoots: RebuiltPhysicalLcnRoots,
                preReadPrimaryVbr: primaryVbr);

            plan = PlanOnDeviceCore(
                device,
                gpt,
                reader,
                snap,
                targetVirtualDiskSizeBytes,
                reclaimExcessMetadataPools,
                allowLiveMountedSampling: false,
                reclaimFreeLowRegionVhdxBlocks: true,
                needRawContainerRows: true,
                out var computedOut);

            if (!plan.CanProceed)
            {
                throw new InvalidOperationException($"In-place shrink plan blocked: {string.Join(" | ", plan.Blockers)}");
            }
            if (!snap.IsValidAndComplete)
            {
                var errDetail = string.Join("; ", snap.Trees.SelectMany(t => t.Errors).Take(5));
                throw new InvalidDataException(
                    $"Full 13-tree baseline audit failed (completeness={snap.Completeness}, checksumFailures={snap.TotalChecksumsFailed}, ctMatch={snap.ContainerTablesMatch}, supbConsistent={snap.AllSuperblocksConsistent}): {errDetail}");
            }
            computed = computedOut ?? throw new InvalidOperationException("Internal error: relocation model was not produced for a valid shrink plan.");
        }

        var sectorSize = gpt.LogicalSectorSizeBytes;
        var partOff = plan.OldPartitionOffsetBytes;
        var vbr = snap.PrimaryVbr;
        var cpc = vbr.ClustersPerContainer; // 16,384
        var targetContainers = plan.TargetVolumeTotalContainers;
        var targetClusters = plan.TargetVolumeTotalClusters;

        // SR-11: Re-verify full worst-case BAT/WAL/target space budget strictly under this exclusive handle
        // BEFORE mutating a single byte on disk (refusing logical drive-root fallback if volume probe fails)!
        if (device is JournaledVhdxDevice jdevBudget)
        {
            VerifyExclusiveDiskSpaceBudgetOrThrow(
                jdevBudget.UnderlyingVhdx.FilePath,
                jdevBudget.Journal.JournalPath,
                jdevBudget.Journal.CurrentJournalSizeBytes,
                plan);
        }

        checkpointCoordinator?.InitializeOrValidatePlan(computed.Relocations);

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
        var oldMedPages = GetOrCollectTreePages(reader, snap, 1, isPhysical: false, vbr);
        var oldCaPages = GetOrCollectTreePages(reader, snap, 2, isPhysical: false, vbr);
        var oldR11Pages = GetOrCollectTreePages(reader, snap, 11, isPhysical: false, vbr);

        // Map old PLCNs through any ContainerAlloc band relocation before clearing their 4-cluster bits
        var caRelocOldBandToNewBand = computed.Relocations
            .Where(r => r.ContainerFlags == FlagContainerAllocPool)
            .ToDictionary(r => r.SourceBand, r => r.DestinationBand);

        // SR-06: Verify zero cross-tree ownership conflicts & cross-band segmented pages BEFORE clearing ANY old bit!
        if (snap.RebuiltToNonRebuiltClusterConflicts is { Count: > 0 })
        {
            throw new InvalidDataException(
                $"Refusing to clear rebuilt metadata page bits: detected {snap.RebuiltToNonRebuiltClusterConflicts.Count} cluster(s) shared with non-rebuilt/fixed system owners (e.g. LCN 0x{snap.RebuiltToNonRebuiltClusterConflicts.First():X}).");
        }
        if (snap.CrossBandSegmentedPageErrors is { Count: > 0 })
        {
            throw new InvalidDataException(snap.CrossBandSegmentedPageErrors[0]);
        }

        var smallAllocBandStartsForConflict = computed.FinalSmallAllocBitmaps.Keys.ToHashSet();

        // SR-06: Clear old Root#1/#2/#11 pages by EVERY resolved physical LCN (all 4 individual clusters),
        // proving exclusive ownership (unique across rebuilt pages, single-band non-segmented, disjoint from SmallAlloc,
        // disjoint from non-rebuilt trees/CHKP/SUPB/VBR, and bit currently set to 1 in ContainerAlloc bitmap)!
        var clearedCaClusters = new HashSet<ulong>();
        foreach (var oldPage in oldMedPages.Concat(oldCaPages).Concat(oldR11Pages))
        {
            var resolved = oldPage.AllResolvedPhysicalLcns;
            if (resolved.Count != (int)vbr.ClustersPerMetadataPage)
            {
                throw new InvalidDataException(
                    $"Rebuilt ContainerAlloc page 0x{oldPage.VirtualOrPhysicalLcn:X} resolved {resolved.Count} cluster(s), expected {vbr.ClustersPerMetadataPage} (SR-06).");
            }
            var pageBand = resolved[0] / cpc;
            foreach (var plcn in resolved)
            {
                if (!clearedCaClusters.Add(plcn))
                {
                    throw new InvalidDataException($"Duplicate cluster 0x{plcn:X} claimed by multiple rebuilt ContainerAlloc metadata pages.");
                }
                if (snap.ClusterOwnerMap is { } caOwnerMap
                    && !caOwnerMap.IsRebuiltClusterExclusiveForClearing(plcn, isSmallAllocPool: false, out var caConflict))
                {
                    throw new InvalidDataException($"Refusing to clear ContainerAlloc cluster 0x{plcn:X}: {caConflict}");
                }
                var oldBand = plcn / cpc;
                if (oldBand != pageBand)
                {
                    throw new InvalidDataException($"Rebuilt ContainerAlloc page 0x{oldPage.VirtualOrPhysicalLcn:X} spans multiple bands ({pageBand} vs {oldBand}); cross-band segmented pages are unsupported (SR-06).");
                }
                var offsetInBand = (int)(plcn % cpc);
                if (offsetInBand < 0 || offsetInBand >= (int)cpc)
                {
                    throw new InvalidDataException($"ContainerAlloc cluster offset {offsetInBand} out of bounds for band {oldBand}.");
                }
                var mappedBand = caRelocOldBandToNewBand.TryGetValue(oldBand, out var nb) ? nb : oldBand;
                var bandStart = mappedBand * cpc;
                if (smallAllocBandStartsForConflict.Contains(bandStart))
                {
                    throw new InvalidDataException($"Refusing to clear ContainerAlloc cluster 0x{plcn:X}: mapped band {mappedBand} is owned by SmallAlloc (SR-06/SR-07).");
                }
                if (containerAllocBitmaps.TryGetValue(bandStart, out var bm))
                {
                    if ((bm[offsetInBand >> 3] & (1 << (offsetInBand & 7))) == 0)
                    {
                        throw new InvalidDataException(
                            $"Refusing to clear ContainerAlloc cluster 0x{plcn:X} (band {mappedBand} + {offsetInBand}): allocation bit is already 0 (ownership inconsistency, SR-06).");
                    }
                    ClearBits(bm, offsetInBand, 1);
                }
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
        var caNeededPages = ReFsBPlusTreeBuilder.EstimateTotalPages(caDraftRows, caDescTemplate.Length, ReFsTreeKind.Allocator);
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
        var oldSaPages = GetOrCollectTreePages(reader, snap, 12, isPhysical: true, vbr);
        var ct7TreeAudit = snap.Trees.First(t => t.RootIndex == 7);
        var ct8TreeAudit = snap.Trees.First(t => t.RootIndex == 8);

        var smallAllocBitmaps = computed.FinalSmallAllocBitmaps; // PLCN-start -> 2048B bitmap (only retained low 0x4001 bands)

        // SR-06: Clear old CT7 / CT8 / SmallAlloc pages by EVERY resolved physical LCN individually, proving exclusive
        // ownership (disjoint from clearedCaClusters, disjoint from ContainerAlloc bands, single-band, bit == 1)!
        var containerAllocBandStartsForConflict = containerAllocBitmaps.Keys.ToHashSet();
        var clearedSaClusters = new HashSet<ulong>();
        void ClearOldSaCluster(ulong plcn)
        {
            if (!clearedSaClusters.Add(plcn))
            {
                throw new InvalidDataException($"Duplicate cluster 0x{plcn:X} claimed by multiple rebuilt SmallAlloc metadata pages.");
            }
            if (snap.ClusterOwnerMap is { } saOwnerMap
                && !saOwnerMap.IsRebuiltClusterExclusiveForClearing(plcn, isSmallAllocPool: true, out var saConflict))
            {
                throw new InvalidDataException($"Refusing to clear SmallAlloc cluster 0x{plcn:X}: {saConflict}");
            }
            if (clearedCaClusters.Contains(plcn))
            {
                throw new InvalidDataException($"Cluster 0x{plcn:X} claimed by BOTH ContainerAlloc and SmallAlloc rebuilt trees (SR-06/SR-07).");
            }
            var bandStart = (plcn / cpc) * cpc;
            var offsetInBand = (int)(plcn % cpc);
            if (offsetInBand < 0 || offsetInBand >= (int)cpc)
            {
                throw new InvalidDataException($"SmallAlloc cluster offset {offsetInBand} out of bounds for cluster 0x{plcn:X}.");
            }
            if (containerAllocBandStartsForConflict.Contains(bandStart))
            {
                throw new InvalidDataException($"Refusing to clear SmallAlloc cluster 0x{plcn:X}: band {plcn / cpc} is owned by ContainerAlloc (SR-06/SR-07).");
            }
            if (smallAllocBitmaps.TryGetValue(bandStart, out var bm))
            {
                if ((bm[offsetInBand >> 3] & (1 << (offsetInBand & 7))) == 0)
                {
                    throw new InvalidDataException(
                        $"Refusing to clear SmallAlloc cluster 0x{plcn:X} (band {plcn / cpc} + {offsetInBand}): allocation bit is already 0 (ownership inconsistency, SR-06).");
                }
                ClearBits(bm, offsetInBand, 1);
            }
        }

        if (snap.TreeVisitedPhysicalLcns is not null
            && snap.TreeVisitedPhysicalLcns.TryGetValue(7, out var ct7Plcns)
            && snap.TreeVisitedPhysicalLcns.TryGetValue(8, out var ct8Plcns))
        {
            foreach (var plcn in ct7Plcns) ClearOldSaCluster(plcn);
            foreach (var plcn in ct8Plcns) ClearOldSaCluster(plcn);
        }
        else
        {
            var oldCt7Pages = GetOrCollectTreePages(reader, snap, 7, isPhysical: true, vbr);
            var oldCt8Pages = GetOrCollectTreePages(reader, snap, 8, isPhysical: true, vbr);
            foreach (var oldPage in oldCt7Pages.Concat(oldCt8Pages))
            {
                foreach (var plcn in oldPage.AllResolvedPhysicalLcns)
                {
                    ClearOldSaCluster(plcn);
                }
            }
        }

        foreach (var oldPage in oldSaPages)
        {
            foreach (var plcn in oldPage.AllResolvedPhysicalLcns)
            {
                ClearOldSaCluster(plcn);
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
        var ct7Desc = (byte[])ct7TreeAudit.RootTableDescriptorBytes.Clone();
        BinaryPrimitives.WriteUInt64LittleEndian(ct7Desc.AsSpan(0x20, 8), targetContainers);
        BinaryPrimitives.WriteUInt64LittleEndian(ct7Desc.AsSpan(0x28, 8), maxCid);

        var ct8Desc = (byte[])ct8TreeAudit.RootTableDescriptorBytes.Clone();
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
        var saNeededPages = ReFsBPlusTreeBuilder.EstimateTotalPages(saDraftRows, saDescTemplate.Length, ReFsTreeKind.Allocator);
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

        // SR-05: Strict pre-write assertion that CHKP#0 and CHKP#1 are non-zero, non-overlapping, and strictly within targetClusters!
        if (chkp0Lcn == 0 || chkp1Lcn == 0
            || chkp0Lcn + 4 > targetClusters || chkp1Lcn + 4 > targetClusters
            || Math.Abs((long)chkp0Lcn - (long)chkp1Lcn) < 4)
        {
            throw new InvalidDataException(
                $"Invalid or overlapping Checkpoint target LCNs: CHKP#0=0x{chkp0Lcn:X}, CHKP#1=0x{chkp1Lcn:X}, targetClusters=0x{targetClusters:X}.");
        }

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
        // STEP 6: Full Read-Back Self-Verification (re-parsing on-disk MediumAlloc/CA/SA bitmaps, CT #7/#8,
        //         all 3 SUPBs, BOTH CHKPs, global cluster ownership map, & all 13 trees) BEFORE updating GPT (SR-05)!
        // ------------------------------------------------------------------
        var verifyReader = new ReFsVolumeReader(device, partOff, plan.NewPartitionLengthBytes);
        var postSnap = verifyReader.ReadSnapshotInternal(
            traverseAllTrees: true,
            strictChecksumMode: true,
            compactContainerTables: true,
            collectPagesForRoots: PlanCollectedPageRoots);
        if (!postSnap.IsValidAndComplete)
        {
            var detail = string.Join("; ", postSnap.ChecksumFailures.Take(5).Select(f => $"{f.Context}@0x{f.Lcn:X}")
                .Concat(postSnap.Trees.SelectMany(t => t.Errors).Take(5))
                .Concat((postSnap.StandbyTrees ?? []).SelectMany(t => t.Errors).Take(3))
                .Concat(postSnap.ClusterOwnerMap?.OwnershipConflicts.Take(3) ?? []));
            throw new InvalidDataException(
                $"Post-shrink ReFS self-audit failed (completeness={postSnap.Completeness}, checksumFailures={postSnap.TotalChecksumsFailed}, ctMatch={postSnap.ContainerTablesMatch}, supbConsistent={postSnap.AllSuperblocksConsistent}, chkpsValid={postSnap.AllCheckpointsStructurallyValid}): {detail}");
        }

        // SR-05: Explicitly verify all 3 SUPBs point to exact (chkp0Lcn, chkp1Lcn), both distinct CHKP pages passed,
        // AND re-parse ON-DISK MediumAlloc / ContainerAlloc / SmallAlloc bitmaps against postSnap.ClusterOwnerMap!
        if (postSnap.PrimarySuperblock.CheckpointLcns.Count < 2
            || postSnap.PrimarySuperblock.CheckpointLcns[0] != chkp0Lcn
            || postSnap.PrimarySuperblock.CheckpointLcns[1] != chkp1Lcn
            || postSnap.BackupSuperblock1.CheckpointLcns.Count < 2
            || postSnap.BackupSuperblock1.CheckpointLcns[0] != chkp0Lcn
            || postSnap.BackupSuperblock1.CheckpointLcns[1] != chkp1Lcn
            || postSnap.BackupSuperblock2.CheckpointLcns.Count < 2
            || postSnap.BackupSuperblock2.CheckpointLcns[0] != chkp0Lcn
            || postSnap.BackupSuperblock2.CheckpointLcns[1] != chkp1Lcn
            || postSnap.Checkpoints.Count < 2
            || !postSnap.Checkpoints.All(c => c.IsSelfChecksumValid))
        {
            throw new InvalidDataException(
                $"Post-shrink SUPB/CHKP consistency audit failed (expected CHKP#0=0x{chkp0Lcn:X}, CHKP#1=0x{chkp1Lcn:X}).");
        }
        VerifyPostShrinkSystemClusterAllocations(finalBands, targetContainers, cpc, chkp0Lcn, chkp1Lcn);
        VerifyPostShrinkOnDiskAllocations(postSnap, verifyReader, targetContainers, cpc, chkp0Lcn, chkp1Lcn);
        var postCompactCt7 = postSnap.CompactContainerTable7 is { } postCt7List
            ? CollectionsMarshal.AsSpan(postCt7List)
            : ReadOnlySpan<ReFsCompactContainerEntry>.Empty;
        if ((ulong)postCompactCt7.Length != targetContainers)
        {
            throw new InvalidDataException(
                $"Post-shrink Container Table invariant failed: match={postSnap.ContainerTablesMatch}, count={postCompactCt7.Length}, expected={targetContainers}.");
        }
        for (var i = 0; i < postCompactCt7.Length; i++)
        {
            ref readonly var c = ref postCompactCt7[i];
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

    internal sealed record ComputedRelocationModel(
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

    private struct OldBandState
    {
        public bool Present;
        public ulong ContainerId;
        public uint Flags14;
        public bool HasBitmap;
        public byte[]? BitmapBytes;
        public ulong CachedBitmapAllocatedClusters;
        public ushort MedRowType12;
        public ushort MedField14;
        public ushort MedPinned16;
        public MediumShortRunKind ShortRunKind;

        public readonly ulong AllocatedClusters => HasBitmap && BitmapBytes is not null
            ? CachedBitmapAllocatedClusters
            : ShortRunKind switch
            {
                MediumShortRunKind.AllFree or MediumShortRunKind.FlaggedFree => 0UL,
                MediumShortRunKind.Delegated
                    or MediumShortRunKind.FullData
                    or MediumShortRunKind.FullPinned
                    or MediumShortRunKind.FlaggedFull => 16384UL,
                _ => 16384UL
            };
    }

    internal static ComputedRelocationModel ComputeRelocationPlan(
        ReFsVolumeReader reader,
        ReFsVolumeSnapshot snap,
        ReFsVbr vbr,
        ulong targetContainers,
        bool reclaimExcessMetadataPools,
        out List<string> blockers)
        => ComputeRelocationPlanCore(
            reader,
            snap,
            vbr,
            targetContainers,
            reclaimExcessMetadataPools,
            needRawContainerRows: true,
            out blockers);

    private static ComputedRelocationModel ComputeRelocationPlanCore(
        ReFsVolumeReader reader,
        ReFsVolumeSnapshot snap,
        ReFsVbr vbr,
        ulong targetContainers,
        bool reclaimExcessMetadataPools,
        bool needRawContainerRows,
        out List<string> blockers)
    {
        blockers = [];
        var cpc = vbr.ClustersPerContainer;
        var oldContainers = vbr.TotalContainers;
        var newLastBand = targetContainers - 1;
        var oldLastBand = oldContainers - 1;

        Dictionary<ulong, ReFsContainerMapping>? fallbackCtMap = null;
        Dictionary<ulong, ReFsContainerMapping> GetFallbackCtMap()
            => fallbackCtMap ??= snap.ContainerTable7.ToDictionary(c => c.ContainerId);

        (byte[] RawKey, byte[] RawValue) GetRawContainerRow(ulong cid)
        {
            if (!needRawContainerRows)
            {
                return ([], []);
            }
            if (snap.RetainedRawContainerRows is not null && snap.RetainedRawContainerRows.TryGetValue(cid, out var retained))
            {
                return retained;
            }
            if (snap.ContainerTable7.Count > 0 && GetFallbackCtMap().TryGetValue(cid, out var full))
            {
                return (full.RawKey, full.RawValue);
            }
            return ([], []);
        }

        MutableBandState MaterializeMutableBand(ulong targetBand, in OldBandState src)
        {
            var (rk, rv) = GetRawContainerRow(src.ContainerId);
            return new MutableBandState
            {
                Band = targetBand,
                ContainerId = src.ContainerId,
                Flags14 = src.Flags14,
                RawContainerKey = rk.Length > 0 ? (byte[])rk.Clone() : [],
                RawContainerValue = rv.Length > 0 ? (byte[])rv.Clone() : [],
                HasBitmap = src.HasBitmap,
                BitmapBytes = src.BitmapBytes is not null ? (byte[])src.BitmapBytes.Clone() : null,
                MedRowType12 = src.MedRowType12,
                MedField14 = src.MedField14,
                MedPinned16 = src.MedPinned16,
                ShortRunKind = src.ShortRunKind
            };
        }

        // 1. Load complete band map into compact struct array (zero per-band heap objects for 1M+ containers!) (SR-07 & SR-12)
        var oldBands = new OldBandState[oldContainers];
        if (snap.CompactContainerTable7 is { } compactCt7List)
        {
            var compactCt7 = CollectionsMarshal.AsSpan(compactCt7List);
            for (var i = 0; i < compactCt7.Length; i++)
            {
                ref readonly var c = ref compactCt7[i];
                if (c.PhysicalStartCluster % cpc != 0 || c.PhysicalLengthClusters != cpc)
                {
                    blockers.Add($"Container 0x{c.ContainerId:X} has unaligned extent (start=0x{c.PhysicalStartCluster:X}, len=0x{c.PhysicalLengthClusters:X}, cpc={cpc}).");
                    continue;
                }
                var band = c.PhysicalStartCluster / cpc;
                if (band >= oldContainers)
                {
                    blockers.Add($"Container 0x{c.ContainerId:X} points outside volume (band {band} >= {oldContainers}).");
                    continue;
                }
                if (oldBands[band].Present)
                {
                    blockers.Add($"Container Table collision: both CID 0x{oldBands[band].ContainerId:X} and CID 0x{c.ContainerId:X} map to physical band {band}.");
                    continue;
                }
                oldBands[band].Present = true;
                oldBands[band].ContainerId = c.ContainerId;
                oldBands[band].Flags14 = c.Flags14;
            }
        }
        else
        {
            foreach (var c in snap.ContainerTable7)
            {
                if (c.PhysicalStartCluster % cpc != 0 || c.PhysicalLengthClusters != cpc)
                {
                    blockers.Add($"Container 0x{c.ContainerId:X} has unaligned extent (start=0x{c.PhysicalStartCluster:X}, len=0x{c.PhysicalLengthClusters:X}, cpc={cpc}).");
                    continue;
                }
                var band = c.PhysicalStartCluster / cpc;
                if (band >= oldContainers)
                {
                    blockers.Add($"Container 0x{c.ContainerId:X} points outside volume (band {band} >= {oldContainers}).");
                    continue;
                }
                if (oldBands[band].Present)
                {
                    blockers.Add($"Container Table collision: both CID 0x{oldBands[band].ContainerId:X} and CID 0x{c.ContainerId:X} map to physical band {band}.");
                    continue;
                }
                var f14 = BinaryPrimitives.ReadUInt32LittleEndian(c.RawValue.AsSpan(0x14, 4));
                oldBands[band].Present = true;
                oldBands[band].ContainerId = c.ContainerId;
                oldBands[band].Flags14 = f14;
            }
        }

        for (ulong b = 0; b < oldContainers; b++)
        {
            if (!oldBands[b].Present)
            {
                blockers.Add($"Container Table is missing physical band {b}.");
                if (blockers.Count >= 16) break;
            }
        }

        // Populate MediumAlloc per-band state with strict alignment, overlap, and full-coverage checks (SR-12)
        var medPages = GetOrCollectTreePages(reader, snap, 1, isPhysical: false, vbr, fallbackCtMap);
        var medCovered = new bool[oldContainers];
        foreach (var page in medPages)
        {
            if (page.TreeLevel != 0) continue;
            foreach (var row in page.Rows)
            {
                if (row.IsDeleted) continue;
                if (row.Key.Length != 16 || row.Value.Length < 24)
                {
                    blockers.Add($"Malformed or unsupported MediumAlloc leaf row (keyLen={row.Key.Length}, expected exact 16; valLen={row.Value.Length}, SR-12).");
                    continue;
                }
                var startCluster = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(0, 8));
                var lenClusters = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(8, 8));
                var m10 = BinaryPrimitives.ReadUInt16LittleEndian(row.Value.AsSpan(0x10, 2));
                var m12 = BinaryPrimitives.ReadUInt16LittleEndian(row.Value.AsSpan(0x12, 2));
                var m14 = BinaryPrimitives.ReadUInt16LittleEndian(row.Value.AsSpan(0x14, 2));
                var m16 = BinaryPrimitives.ReadUInt16LittleEndian(row.Value.AsSpan(0x16, 2));

                if (lenClusters == 0 || startCluster % cpc != 0 || lenClusters % cpc != 0
                    || startCluster > vbr.TotalClusters || lenClusters > vbr.TotalClusters - startCluster)
                {
                    blockers.Add($"Unaligned or out-of-range MediumAlloc row [start=0x{startCluster:X}, len=0x{lenClusters:X}] (cpc={cpc}, total=0x{vbr.TotalClusters:X}).");
                    continue;
                }

                if (row.Value.Length > 24)
                {
                    // SR-12: Strictly require canonical 2072-byte MediumAlloc bitmap value (24B header + 2048B bitmap),
                    // exact 1-band cluster length, verified m14 == 0x0218, and verified m12 in {0x0001, 0x0005, 0x0009}.
                    // NEVER silently truncate values > 2072 B or normalize unknown m14/m12!
                    if (row.Value.Length != 24 + 2048 || lenClusters != cpc)
                    {
                        blockers.Add(
                            $"Unsupported MediumAlloc bitmap row length ({row.Value.Length} B, expected exact {24 + 2048} B) or cluster length ({lenClusters}, expected {cpc}) at start=0x{startCluster:X} (SR-12).");
                        continue;
                    }
                    if (m14 != 0x0218 || m12 is not (0x0001 or 0x0005 or 0x0009))
                    {
                        blockers.Add(
                            $"Unsupported MediumAlloc bitmap row metadata (m12=0x{m12:X4}, m14=0x{m14:X4}) at band {startCluster / cpc}; expected m14=0x0218 and m12 in {{0x0001,0x0005,0x0009}} (SR-12).");
                        continue;
                    }

                    var band = startCluster / cpc;
                    if (band < oldContainers)
                    {
                        if (medCovered[band])
                        {
                            blockers.Add($"Overlapping MediumAlloc coverage detected at band {band}.");
                        }
                        medCovered[band] = true;
                        ref var bandSt = ref oldBands[band];
                        if (bandSt.Present)
                        {
                            var bm = row.Value.AsSpan(24, 2048).ToArray();
                            bandSt.HasBitmap = true;
                            bandSt.BitmapBytes = bm;
                            bandSt.CachedBitmapAllocatedClusters = CountSetBits(bm);
                            bandSt.MedRowType12 = m12;
                            bandSt.MedField14 = m14;
                            bandSt.MedPinned16 = m16;
                            bandSt.ShortRunKind = MediumShortRunKind.None;
                        }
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
                        if (b < oldContainers)
                        {
                            if (medCovered[b])
                            {
                                blockers.Add($"Overlapping MediumAlloc coverage detected at band {b}.");
                            }
                            medCovered[b] = true;
                            ref var bandSt = ref oldBands[b];
                            if (bandSt.Present)
                            {
                                bandSt.HasBitmap = false;
                                bandSt.MedRowType12 = m12;
                                bandSt.MedField14 = m14;
                                bandSt.MedPinned16 = m16;
                                bandSt.ShortRunKind = shortKind;
                            }
                        }
                    }
                }
            }
        }

        // Reject any gap or unrecognized MediumAlloc band state before planning or mutating metadata.
        for (ulong b = 0; b < oldContainers; b++)
        {
            if (!medCovered[b])
            {
                blockers.Add($"MediumAlloc is missing coverage for physical band {b}.");
                if (blockers.Count >= 16) break;
                continue;
            }
            ref readonly var st = ref oldBands[b];
            if (!st.Present) continue;
            if (!st.HasBitmap && (st.ShortRunKind == MediumShortRunKind.Unknown || st.ShortRunKind == MediumShortRunKind.None))
            {
                blockers.Add(
                    $"Unsupported or unclassified MediumAlloc row at band {b} (ShortRunKind={st.ShortRunKind}, m12=0x{st.MedRowType12:X4}, m14=0x{st.MedField14:X4}, m16=0x{st.MedPinned16:X4}, f14=0x{st.Flags14:X4}).");
            }
        }

        // 2. SR-07: Global Unique Ownership Audit across ContainerAlloc (Root #2), SmallAlloc (Root #12),
        //    Container Table (#7/#8), MediumAlloc (#1), and the full 13-tree reachability graph!
        var caPages = GetOrCollectTreePages(reader, snap, 2, isPhysical: false, vbr, fallbackCtMap);
        var caBitmaps = new SortedDictionary<ulong, byte[]>();
        foreach (var page in caPages)
        {
            if (page.TreeLevel != 0) continue;
            foreach (var row in page.Rows)
            {
                if (row.IsDeleted) continue;
                if (row.Key.Length != 16 || row.Value.Length != 24 + 2048)
                {
                    blockers.Add($"Unsupported ContainerAlloc (Root #2) leaf row shape (keyLen={row.Key.Length}, valLen={row.Value.Length}; expected 16/2072, SR-07).");
                    continue;
                }
                var st = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(0, 8));
                var ln = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(8, 8));
                if (st % cpc != 0 || ln != cpc || st / cpc >= oldContainers)
                {
                    blockers.Add($"Unaligned or out-of-range ContainerAlloc (Root #2) row [start=0x{st:X}, len=0x{ln:X}] (SR-07).");
                    continue;
                }
                if (caBitmaps.ContainsKey(st))
                {
                    blockers.Add($"Duplicate ContainerAlloc (Root #2) bitmap key at startCluster=0x{st:X} (band {st / cpc}, SR-07).");
                    continue;
                }
                var band = st / cpc;
                ref readonly var ctBand = ref oldBands[band];
                if (!ctBand.Present || ctBand.Flags14 != FlagContainerAllocPool)
                {
                    blockers.Add($"ContainerAlloc (Root #2) claims band {band}, but Container Table reports f14=0x{(ctBand.Present ? ctBand.Flags14 : 0u):X4} (expected 0x4200, SR-07).");
                    continue;
                }
                if (ctBand.HasBitmap || ctBand.ShortRunKind != MediumShortRunKind.Delegated)
                {
                    blockers.Add($"ContainerAlloc (Root #2) claims band {band}, but MediumAlloc does not mark it Delegated (HasBitmap={ctBand.HasBitmap}, Kind={ctBand.ShortRunKind}, SR-07).");
                    continue;
                }
                caBitmaps.Add(st, row.Value.AsSpan(24, 2048).ToArray());
            }
        }

        // SR-06 & SR-07: Track exact per-cluster physical LCNs (all 4 individual clusters per page!),
        // detect intra-pool cross-tree sharing (including CT #7 vs CT #8), reject cross-band segmented pages,
        // and prove exclusive ownership via snap.ClusterOwnerMap before any cluster is slated for clearing!
        var ownerMap = snap.ClusterOwnerMap;
        var oldR11Pages = GetOrCollectTreePages(reader, snap, 11, isPhysical: false, vbr, fallbackCtMap);
        var rebuiltCaClusterSet = new HashSet<ulong>();
        var rebuiltCaBands = new HashSet<ulong>();
        foreach (var p in medPages.Concat(caPages).Concat(oldR11Pages))
        {
            var plcns = p.AllResolvedPhysicalLcns;
            if (plcns.Count > 0)
            {
                var pBand = plcns[0] / cpc;
                foreach (var plcn in plcns)
                {
                    if (plcn / cpc != pBand)
                    {
                        blockers.Add($"Rebuilt ContainerAlloc page 0x{p.VirtualOrPhysicalLcn:X} spans multiple physical bands ({pBand} vs {plcn / cpc}, SR-06).");
                    }
                    if (!rebuiltCaClusterSet.Add(plcn))
                    {
                        blockers.Add($"Intra-pool ContainerAlloc ownership conflict: physical cluster 0x{plcn:X} is claimed by multiple rebuilt ContainerAlloc trees/pages (SR-06/SR-07).");
                    }
                    if (ownerMap is not null && !ownerMap.IsRebuiltClusterExclusiveForClearing(plcn, isSmallAllocPool: false, out var caOwnErr))
                    {
                        blockers.Add($"Rebuilt ContainerAlloc cluster 0x{plcn:X} failed global exclusivity proof: {caOwnErr}");
                    }
                    rebuiltCaBands.Add(plcn / cpc);
                }
            }
        }

        // Load SmallAlloc (Root #12) bitmaps & boot short row [0x24..0x30) with strict key/length/disjointness validation (SR-07)!
        var saPages = GetOrCollectTreePages(reader, snap, 12, isPhysical: true, vbr, fallbackCtMap);
        var rebuiltSaClusterSet = new HashSet<ulong>();
        var rebuiltSaBands = new HashSet<ulong>();
        var saOwnershipBlockers = new List<string>();
        void TrackRebuiltSaCluster(ulong plcn, string sourceLabel)
        {
            if (!rebuiltSaClusterSet.Add(plcn))
            {
                saOwnershipBlockers.Add($"Intra-pool SmallAlloc ownership conflict: physical cluster 0x{plcn:X} is shared across multiple rebuilt {sourceLabel} trees/pages (e.g., CT #7 vs CT #8, SR-06/SR-07).");
            }
            if (ownerMap is not null && !ownerMap.IsRebuiltClusterExclusiveForClearing(plcn, isSmallAllocPool: true, out var saOwnErr))
            {
                saOwnershipBlockers.Add($"Rebuilt SmallAlloc cluster 0x{plcn:X} failed global exclusivity proof: {saOwnErr}");
            }
            rebuiltSaBands.Add(plcn / cpc);
        }

        if (snap.TreeVisitedPhysicalLcns is not null
            && snap.TreeVisitedPhysicalLcns.TryGetValue(7, out var ct7Plcns)
            && snap.TreeVisitedPhysicalLcns.TryGetValue(8, out var ct8Plcns))
        {
            foreach (var plcn in ct7Plcns) TrackRebuiltSaCluster(plcn, "CT #7");
            foreach (var plcn in ct8Plcns) TrackRebuiltSaCluster(plcn, "CT #8");
        }
        else
        {
            var ct7Pages = GetOrCollectTreePages(reader, snap, 7, isPhysical: true, vbr, fallbackCtMap);
            var ct8Pages = GetOrCollectTreePages(reader, snap, 8, isPhysical: true, vbr, fallbackCtMap);
            foreach (var p in ct7Pages.Concat(ct8Pages))
            {
                var plcns = p.AllResolvedPhysicalLcns;
                if (plcns.Count > 0)
                {
                    var pBand = plcns[0] / cpc;
                    foreach (var plcn in plcns)
                    {
                        if (plcn / cpc != pBand)
                        {
                            blockers.Add($"Rebuilt ContainerTable page 0x{p.VirtualOrPhysicalLcn:X} spans multiple physical bands ({pBand} vs {plcn / cpc}, SR-06).");
                        }
                        TrackRebuiltSaCluster(plcn, "ContainerTable");
                    }
                }
            }
        }
        foreach (var p in saPages)
        {
            var plcns = p.AllResolvedPhysicalLcns;
            if (plcns.Count > 0)
            {
                var pBand = plcns[0] / cpc;
                foreach (var plcn in plcns)
                {
                    if (plcn / cpc != pBand)
                    {
                        blockers.Add($"Rebuilt SmallAlloc page 0x{p.VirtualOrPhysicalLcn:X} spans multiple physical bands ({pBand} vs {plcn / cpc}, SR-06).");
                    }
                    TrackRebuiltSaCluster(plcn, "SmallAlloc #12");
                }
            }
        }
        if (saOwnershipBlockers.Count > 0)
        {
            blockers.AddRange(saOwnershipBlockers);
        }

        if (rebuiltCaClusterSet.Overlaps(rebuiltSaClusterSet))
        {
            var overlap = rebuiltCaClusterSet.First(rebuiltSaClusterSet.Contains);
            blockers.Add($"Cross-allocator ownership conflict: physical cluster 0x{overlap:X} belongs to both ContainerAlloc and SmallAlloc rebuilt trees (SR-06/SR-07).");
        }

        var saBitmaps = new SortedDictionary<ulong, byte[]>();
        ReFsBuiltLeafRow? saBootRow = null;
        foreach (var page in saPages)
        {
            if (page.TreeLevel != 0) continue;
            foreach (var row in page.Rows)
            {
                if (row.IsDeleted) continue;
                if (row.Key.Length != 16)
                {
                    blockers.Add($"Malformed SmallAlloc (Root #12) leaf row key length {row.Key.Length} (expected 16, SR-07).");
                    continue;
                }
                var st = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(0, 8));
                var ln = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(8, 8));
                if (st == 0x24 && ln == 0x0C && row.Value.Length >= 26)
                {
                    if (saBootRow is not null)
                    {
                        blockers.Add("Duplicate SmallAlloc boot row [0x24..0x30) detected (SR-07).");
                        continue;
                    }
                    // Preserve boot [0x24..0x30) 12-cluster entry, marking it clean/free since CT7/CT8/SmallAlloc will live in Band 1+
                    var cleanVal = (byte[])row.Value.Clone();
                    BinaryPrimitives.WriteUInt16LittleEndian(cleanVal.AsSpan(0x10, 2), 0x000C);
                    BinaryPrimitives.WriteUInt16LittleEndian(cleanVal.AsSpan(0x12, 2), 0x0001);
                    BinaryPrimitives.WriteUInt16LittleEndian(cleanVal.AsSpan(0x14, 2), 0x0118);
                    BinaryPrimitives.WriteUInt16LittleEndian(cleanVal.AsSpan(0x16, 2), 0x0000);
                    cleanVal[24] = 0x00;
                    cleanVal[25] = 0xF0;
                    saBootRow = new ReFsBuiltLeafRow((byte[])row.Key.Clone(), cleanVal);
                    continue;
                }

                if (row.Value.Length != 24 + 2048 || st % cpc != 0 || ln != cpc || st / cpc >= oldContainers)
                {
                    blockers.Add($"Unsupported or unaligned SmallAlloc (Root #12) leaf row [start=0x{st:X}, len=0x{ln:X}, valLen={row.Value.Length}] (SR-07).");
                    continue;
                }
                if (saBitmaps.ContainsKey(st))
                {
                    blockers.Add($"Duplicate SmallAlloc (Root #12) bitmap key at startCluster=0x{st:X} (band {st / cpc}, SR-07).");
                    continue;
                }
                var band = st / cpc;
                if (caBitmaps.ContainsKey(st))
                {
                    blockers.Add($"Sub-allocator ownership conflict: band {band} is claimed by BOTH ContainerAlloc (Root #2) and SmallAlloc (Root #12) (SR-07).");
                    continue;
                }
                ref readonly var ctBand = ref oldBands[band];
                // Real Windows 11 ReFS 3.14 SmallAlloc bands carry CT f14=0x4001 (pinned pool) OR occasionally
                // f14=0x4000 (delegated non-pinned SmallAlloc band, verified on Windows 11 Build 26300),
                // ALWAYS paired with MediumAlloc Delegated (m16=0xFFFF) or FullPinned — NEVER Free(0x2000),
                // ContainerAlloc(0x4200), PartialData(0x0000), or MediumAlloc FullData(m16=0)!
                if (!ctBand.Present || ctBand.Flags14 is not (FlagSmallAllocPool or FlagFullData))
                {
                    blockers.Add($"SmallAlloc (Root #12) claims band {band}, but Container Table reports f14=0x{(ctBand.Present ? ctBand.Flags14 : 0u):X4} (expected 0x4001 or delegated 0x4000, SR-07).");
                    continue;
                }
                if (ctBand.HasBitmap || ctBand.ShortRunKind is not (MediumShortRunKind.Delegated or MediumShortRunKind.FullPinned))
                {
                    blockers.Add($"SmallAlloc (Root #12) claims band {band}, but MediumAlloc does not mark it Delegated/FullPinned (HasBitmap={ctBand.HasBitmap}, Kind={ctBand.ShortRunKind}, SR-07).");
                    continue;
                }
                saBitmaps.Add(st, row.Value.AsSpan(24, 2048).ToArray());
            }
        }

        // Identify CHKP#0 and CHKP#1 bands and validate distinctness + 4-cluster reservation bounds (SR-05)
        var origChkp0Lcn = snap.PrimarySuperblock.CheckpointLcns.Count > 0 ? snap.PrimarySuperblock.CheckpointLcns[0] : 0UL;
        var origChkp1Lcn = snap.PrimarySuperblock.CheckpointLcns.Count > 1 ? snap.PrimarySuperblock.CheckpointLcns[1] : 0UL;
        if (origChkp0Lcn == 0 || origChkp1Lcn == 0
            || origChkp0Lcn + 4 > vbr.TotalClusters || origChkp1Lcn + 4 > vbr.TotalClusters
            || Math.Abs((long)origChkp0Lcn - (long)origChkp1Lcn) < 4)
        {
            blockers.Add($"Invalid, out-of-bounds, or overlapping 4-cluster Checkpoint LCNs in Primary SUPB: CHKP#0=0x{origChkp0Lcn:X}, CHKP#1=0x{origChkp1Lcn:X}.");
        }
        var origChkp0Band = origChkp0Lcn / cpc;
        var origChkp1Band = origChkp1Lcn / cpc;

        var nonRebuiltVisitedBands = snap.VisitedNonRebuiltSystemBands ?? (IReadOnlySet<ulong>)new HashSet<ulong>();

        var caLiveNonRebuiltBands = new HashSet<ulong>();
        var caEmptyBands = new List<ulong>();
        foreach (var kv in caBitmaps)
        {
            var bandStart = kv.Key;
            var band = bandStart / cpc;
            var hasOtherLive = band == 0
                || band == oldLastBand
                || band == origChkp0Band
                || band == origChkp1Band
                || nonRebuiltVisitedBands.Contains(band)
                || saBitmaps.ContainsKey(bandStart)
                || rebuiltSaBands.Contains(band);
            if (!hasOtherLive)
            {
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
            }
            if (hasOtherLive) caLiveNonRebuiltBands.Add(band);
            else caEmptyBands.Add(band);
        }

        var saPinnedNonRebuiltBands = new HashSet<ulong>();
        var saEmptyOrRebuiltOnlyBands = new List<ulong>();
        foreach (var kv in saBitmaps)
        {
            var bandStart = kv.Key;
            var band = bandStart / cpc;
            var hasOtherLive = band == 0
                || band == oldLastBand
                || band == origChkp0Band
                || band == origChkp1Band
                || nonRebuiltVisitedBands.Contains(band)
                || caBitmaps.ContainsKey(bandStart)
                || rebuiltCaBands.Contains(band);
            if (!hasOtherLive)
            {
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
            }
            if (hasOtherLive) saPinnedNonRebuiltBands.Add(band);
            else saEmptyOrRebuiltOnlyBands.Add(band);
        }

        // SR-07: Cross-validate Container Table f14=0x2000 (Free) AND every claimed physical cluster in the global
        // ownerMap against MediumAlloc, ContainerAlloc, SmallAlloc, non-tree extents, and MLog bands BEFORE planning!
        if (ownerMap is not null)
        {
            for (ulong b = 0; b < oldContainers; b++)
            {
                ref readonly var st = ref oldBands[b];
                if (!st.Present) continue;
                if (st.Flags14 is FlagMlogPrimary or FlagMlogSecondary
                    || (st.Flags14 == FlagSmallAllocPool && !saBitmaps.ContainsKey(b * cpc)))
                {
                    ownerMap.RecordMlogBand(b);
                }
            }

            // Every claimed physical cluster in Active Checkpoint (VBR/SUPB/CHKPs/all 13 trees/ObjectSubtrees)
            // MUST be marked allocated in MediumAlloc AND its sub-allocator bitmap (CA/SA)!
            // For historical VirtualClock-1 Standby-only COW pages, Windows refs.sys legitimately frees superseded
            // pages in Active sub-allocator bitmaps when ActiveCheckpoint commits; still verify their MediumAlloc band
            // is not marked free for non-rebuilt trees (and ValidateOldTailBandExclusivity guards oldLastBand!).
            var bitmapMismatchCount = 0;
            foreach (var (band, off, plcn, ownerLabel, isTreePage, isPhysicalTree, isStandbyOnly, isRebuiltRoot) in ownerMap.EnumerateAllClaimedClusters())
            {
                if (band >= oldContainers || !oldBands[band].Present)
                {
                    blockers.Add($"Global ownership contradiction: {ownerLabel} claims cluster 0x{plcn:X} in missing/out-of-range band {band} (SR-07).");
                    if (++bitmapMismatchCount >= 8) break;
                    continue;
                }
                ref readonly var st = ref oldBands[band];
                var maAllocated = st.HasBitmap && st.BitmapBytes is not null
                    ? (st.BitmapBytes[off >> 3] & (1 << (off & 7))) != 0
                    : st.ShortRunKind is not (MediumShortRunKind.AllFree or MediumShortRunKind.FlaggedFree or MediumShortRunKind.Unknown or MediumShortRunKind.None);
                if (!maAllocated)
                {
                    // Skip ONLY Standby-only COW-superseded rebuilt tree pages whose old cluster was already freed in Active
                    if (!(isStandbyOnly && isRebuiltRoot))
                    {
                        blockers.Add(
                            $"Allocator contradiction (SR-05/SR-07): {ownerLabel} occupies physical cluster 0x{plcn:X} (Band {band}+{off}), " +
                            $"but MediumAlloc marks it FREE (HasBitmap={st.HasBitmap}, Kind={st.ShortRunKind}).");
                        if (++bitmapMismatchCount >= 8) break;
                    }
                    continue;
                }
                if (isStandbyOnly)
                {
                    // Historical VirtualClock-1 Standby COW pages are not required to remain set in Active's CA/SA bitmaps
                    continue;
                }
                if (isTreePage && !isPhysicalTree && caBitmaps.TryGetValue(band * cpc, out var caBm))
                {
                    if ((caBm[off >> 3] & (1 << (off & 7))) == 0)
                    {
                        blockers.Add($"Allocator contradiction (SR-07): {ownerLabel} occupies cluster 0x{plcn:X} (Band {band}+{off}) in ContainerAlloc band, but ContainerAlloc bitmap bit is 0.");
                        if (++bitmapMismatchCount >= 8) break;
                    }
                }
                else if (isTreePage && isPhysicalTree && saBitmaps.TryGetValue(band * cpc, out var saBm))
                {
                    if ((saBm[off >> 3] & (1 << (off & 7))) == 0)
                    {
                        blockers.Add($"Allocator contradiction (SR-07): {ownerLabel} occupies cluster 0x{plcn:X} (Band {band}+{off}) in SmallAlloc band, but SmallAlloc bitmap bit is 0.");
                        if (++bitmapMismatchCount >= 8) break;
                    }
                }
            }

            // Every decoded non-tree file/object extent band AND every bit in its per-cluster bitset MUST be allocated in CT & MediumAlloc!
            foreach (var extBand in ownerMap.NonTreeExtentBands)
            {
                if (extBand >= oldContainers || !oldBands[extBand].Present)
                {
                    blockers.Add($"Non-tree extent references out-of-range/missing band {extBand} (SR-07).");
                    continue;
                }
                ref readonly var st = ref oldBands[extBand];
                if (st.Flags14 == FlagFreeContainer || st.AllocatedClusters == 0)
                {
                    blockers.Add(
                        $"Non-tree extent contradiction (SR-07): decoded file extent references band {extBand}, " +
                        $"but Container Table / MediumAlloc marks it empty/free (f14=0x{st.Flags14:X4}, AllocatedClusters={st.AllocatedClusters}).");
                }
            }

            var extClusterMismatchCount = 0;
            foreach (var (extBand, extBm) in ownerMap.EnumerateNonTreeExtentBandBitsets())
            {
                if (extBand >= oldContainers || !oldBands[extBand].Present)
                {
                    continue; // Already reported above
                }
                ref readonly var st = ref oldBands[extBand];
                if (st.HasBitmap && st.BitmapBytes is not null)
                {
                    var len = Math.Min(extBm.Length, st.BitmapBytes.Length);
                    for (var bi = 0; bi < len; bi++)
                    {
                        var unallocMask = (byte)(extBm[bi] & ~st.BitmapBytes[bi]);
                        if (unallocMask != 0)
                        {
                            var bitInByte = BitOperations.TrailingZeroCount(unallocMask);
                            var off = (bi << 3) + bitInByte;
                            var plcn = extBand * cpc + (ulong)off;
                            blockers.Add(
                                $"Non-tree extent contradiction (SR-07): decoded file extent occupies physical cluster 0x{plcn:X} (Band {extBand}+{off}), " +
                                "but MediumAlloc bitmap marks that cluster FREE.");
                            if (++extClusterMismatchCount >= 8) break;
                        }
                    }
                    if (extClusterMismatchCount >= 8) break;
                }
                else if (st.ShortRunKind is MediumShortRunKind.AllFree or MediumShortRunKind.FlaggedFree or MediumShortRunKind.Unknown or MediumShortRunKind.None)
                {
                    blockers.Add(
                        $"Non-tree extent contradiction (SR-07): decoded file extent occupies clusters in band {extBand}, " +
                        $"but MediumAlloc short-run marks it FREE/Unknown (Kind={st.ShortRunKind}).");
                    if (++extClusterMismatchCount >= 8) break;
                }
            }
        }

        for (ulong b = 0; b < oldContainers; b++)
        {
            ref readonly var st = ref oldBands[b];
            if (!st.Present) continue;
            if (st.Flags14 == FlagFreeContainer)
            {
                var medNonEmpty = st.AllocatedClusters != 0
                    || (!st.HasBitmap && st.ShortRunKind is not (MediumShortRunKind.AllFree or MediumShortRunKind.FlaggedFree));
                if (medNonEmpty)
                {
                    blockers.Add($"Logical contradiction at band {b}: Container Table marks f14=0x2000 (Free) but MediumAlloc reports AllocatedClusters={st.AllocatedClusters}, ShortRunKind={st.ShortRunKind}.");
                }
                if (nonRebuiltVisitedBands.Contains(b)
                    || rebuiltCaBands.Contains(b)
                    || rebuiltSaBands.Contains(b)
                    || (ownerMap is not null && ownerMap.HasAnyOwnerInBand(b)))
                {
                    blockers.Add($"Logical contradiction at band {b}: Container Table marks f14=0x2000 (Free) but live system tree/SUPB/CHKP/Standby/extent references reside in this band (SR-07).");
                }
                if (caBitmaps.ContainsKey(b * cpc) || saBitmaps.ContainsKey(b * cpc))
                {
                    blockers.Add($"Logical contradiction at band {b}: Container Table marks f14=0x2000 (Free) but sub-allocator bitmap tracks this band.");
                }
            }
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
        // Only empty bands explicitly tracked in ContainerAlloc (Root #2) or SmallAlloc (Root #12) AND proven free
        // across CT, MediumAlloc, both sub-allocators, and all 13 trees may be reclaimed (SR-07).
        var reclaimedCaSet = new HashSet<ulong>(reclaimedCaBands);
        var reclaimedSaSet = new HashSet<ulong>(reclaimedSaBands);

        var chkp0NeedsReloc = origChkp0Band >= newLastBand;
        var chkp1NeedsReloc = origChkp1Band >= newLastBand;

        // SR-07: Strict multi-source agreement before ANY band can enter free destination / tail discard / unmap:
        // No reclaimedSet bypass — every reclaimed band MUST also pass full cross-pool, non-rebuilt, Standby, extent, MLog, and CHKP checks!
        bool IsProvenReclaimedPoolBand(ulong bandIdx, in OldBandState st)
        {
            if (bandIdx == 0 || bandIdx == oldLastBand || bandIdx == origChkp0Band || bandIdx == origChkp1Band) return false;
            if (nonRebuiltVisitedBands.Contains(bandIdx)) return false;
            if (ownerMap is not null && (ownerMap.NonRebuiltOwnedBands.Contains(bandIdx) || ownerMap.NonTreeExtentBands.Contains(bandIdx) || ownerMap.MlogBands.Contains(bandIdx)))
            {
                return false;
            }

            if (reclaimedCaSet.Contains(bandIdx))
            {
                return st.Flags14 == FlagContainerAllocPool
                    && caBitmaps.ContainsKey(bandIdx * cpc)
                    && !saBitmaps.ContainsKey(bandIdx * cpc)
                    && !caLiveNonRebuiltBands.Contains(bandIdx)
                    && !saPinnedNonRebuiltBands.Contains(bandIdx)
                    && !rebuiltSaBands.Contains(bandIdx);
            }
            if (reclaimedSaSet.Contains(bandIdx))
            {
                return (st.Flags14 is FlagSmallAllocPool or FlagFullData)
                    && !st.HasBitmap
                    && (st.ShortRunKind is MediumShortRunKind.Delegated or MediumShortRunKind.FullPinned)
                    && saBitmaps.ContainsKey(bandIdx * cpc)
                    && !caBitmaps.ContainsKey(bandIdx * cpc)
                    && !saPinnedNonRebuiltBands.Contains(bandIdx)
                    && !caLiveNonRebuiltBands.Contains(bandIdx)
                    && !rebuiltCaBands.Contains(bandIdx);
            }
            return false;
        }

        bool IsProvenEmptyContainer(ulong bandIdx, in OldBandState st) =>
            bandIdx > 0
            && bandIdx != oldLastBand
            && bandIdx != origChkp0Band
            && bandIdx != origChkp1Band
            && !nonRebuiltVisitedBands.Contains(bandIdx)
            && (ownerMap is null || !ownerMap.HasAnyOwnerInBand(bandIdx))
            && !caBitmaps.ContainsKey(bandIdx * cpc)
            && !saBitmaps.ContainsKey(bandIdx * cpc)
            && !caLiveNonRebuiltBands.Contains(bandIdx)
            && !saPinnedNonRebuiltBands.Contains(bandIdx)
            && !rebuiltCaBands.Contains(bandIdx)
            && !rebuiltSaBands.Contains(bandIdx)
            && st.AllocatedClusters == 0
            && ((st.Flags14 == FlagFreeContainer && (st.HasBitmap || st.ShortRunKind == MediumShortRunKind.AllFree))
                || (st.Flags14 == FlagPartialData && st.HasBitmap));

        // 5. Build compactly-ordered low free destination bands in [1 .. newLastBand - 1]
        var rawFreeLowBands = new List<ulong>();
        for (ulong b = 1; b < newLastBand; b++)
        {
            ref readonly var st = ref oldBands[b];
            if (!st.Present) continue;
            if (IsProvenEmptyContainer(b, in st) || IsProvenReclaimedPoolBand(b, in st))
            {
                rawFreeLowBands.Add(b);
            }
        }

        var neededRelocSlots = 0;
        var hasLowCaPool = retainedCaBands.Any(b => b < newLastBand);
        var hasLowSaPool = retainedSaBands.Any(b => b < newLastBand);
        var willRelocateHighCaPool = false;
        var chkp0InOldLast = origChkp0Band == oldLastBand;
        var chkp1InOldLast = origChkp1Band == oldLastBand;
        if (chkp0InOldLast) neededRelocSlots++;
        if (chkp1InOldLast) neededRelocSlots++;

        for (ulong b = newLastBand; b < oldContainers; b++)
        {
            if (b == oldLastBand) continue;
            ref readonly var src = ref oldBands[b];
            if (!src.Present) continue;
            if (IsProvenEmptyContainer(b, in src) || IsProvenReclaimedPoolBand(b, in src)) continue;
            if (b != origChkp0Band && b != origChkp1Band && saPinnedNonRebuiltBands.Contains(b)) continue;
            neededRelocSlots++;
            if (b == origChkp0Band && b == origChkp1Band)
            {
                // Both checkpoints co-located in the same high band: prefer a second free band for fault-domain isolation when dedicated
                neededRelocSlots++;
            }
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
        finalBands[0] = oldBands[0].Present ? MaterializeMutableBand(0, in oldBands[0]) : MakeFreeBandState(0, 0, [], []); // Band 0 fixed

        for (ulong b = 1; b < newLastBand; b++)
        {
            ref readonly var st = ref oldBands[b];
            if (!st.Present) continue;
            if (IsProvenReclaimedPoolBand(b, in st) || (st.Flags14 == FlagPartialData && IsProvenEmptyContainer(b, in st)))
            {
                var (rk, rv) = GetRawContainerRow(st.ContainerId);
                finalBands[b] = MakeFreeBandState(b, st.ContainerId, rk, rv);
            }
            else
            {
                finalBands[b] = MaterializeMutableBand(b, in st);
            }
        }

        // Reserve newLastBand for the tail Backup SUPB/VBR container (reusing oldLastBand's CID!)
        // SR-05: Strict exclusive verification of oldLastBand — NEVER collapse or discard a non-bitmap short-run
        // (FullData / Delegated / FullPinned / FlaggedFull) or non-FlagSystemFixed old tail band!
        ref readonly var oldLastState = ref oldBands[oldLastBand];
        if (!oldLastState.Present)
        {
            blockers.Add($"Old tail band {oldLastBand} is missing from Container Table (SR-05).");
        }
        else
        {
            if (oldLastState.Flags14 != FlagSystemFixed)
            {
                blockers.Add(
                    $"Old tail band {oldLastBand} has unexpected Container Table flags f14=0x{oldLastState.Flags14:X4} (expected FlagSystemFixed 0x0001); refusing to collapse or drop active contents (SR-05).");
            }
            if (!oldLastState.HasBitmap || oldLastState.BitmapBytes is null)
            {
                blockers.Add(
                    $"Old tail band {oldLastBand} has non-bitmap MediumAlloc state (ShortRunKind={oldLastState.ShortRunKind}, f14=0x{oldLastState.Flags14:X4}); " +
                    "cannot prove band contains only tail Backup SUPB/VBR clusters — refusing to skip relocation or discard (SR-05).");
            }
            else
            {
                if (caBitmaps.ContainsKey(oldLastBand * cpc) || saBitmaps.ContainsKey(oldLastBand * cpc)
                    || rebuiltCaBands.Contains(oldLastBand) || rebuiltSaBands.Contains(oldLastBand))
                {
                    blockers.Add($"Old tail band {oldLastBand} is referenced by sub-allocator or rebuilt B+ tree pages; cannot safely collapse to Backup SUPB/VBR-only tail band (SR-05).");
                }

                // SR-05: Per-cluster ownership proof across the ENTIRE oldLastBand via global ClusterOwnerMap
                // (catches non-rebuilt tree pages, Standby-only pages, rebuilt pages, extents, and CHKP overlap
                // even if MediumAlloc omitted their bitmap bits!)
                if (ownerMap is not null
                    && !ownerMap.ValidateOldTailBandExclusivity(
                        oldLastBand,
                        chkp0InOldLast ? origChkp0Lcn : null,
                        chkp1InOldLast ? origChkp1Lcn : null,
                        out var tailOwnerErrors))
                {
                    blockers.AddRange(tailOwnerErrors);
                }

                var nonTailBits = 0;
                var chkp0OffInLast = chkp0InOldLast ? (int)(origChkp0Lcn % cpc) : -1;
                var chkp1OffInLast = chkp1InOldLast ? (int)(origChkp1Lcn % cpc) : -1;
                if (chkp0OffInLast >= 0 && chkp0OffInLast + 4 > (int)cpc - 4)
                {
                    blockers.Add($"CHKP#0 (+{chkp0OffInLast}) in old tail band {oldLastBand} overlaps tail Backup SUPB/VBR [cpc-4..cpc-1] or crosses band boundary (SR-05).");
                }
                if (chkp1OffInLast >= 0 && chkp1OffInLast + 4 > (int)cpc - 4)
                {
                    blockers.Add($"CHKP#1 (+{chkp1OffInLast}) in old tail band {oldLastBand} overlaps tail Backup SUPB/VBR [cpc-4..cpc-1] or crosses band boundary (SR-05).");
                }
                for (var bit = 0; bit < (int)cpc - 4; bit++)
                {
                    if ((oldLastState.BitmapBytes[bit >> 3] & (1 << (bit & 7))) != 0)
                    {
                        var inChkp0 = chkp0OffInLast >= 0 && bit >= chkp0OffInLast && bit < chkp0OffInLast + 4;
                        var inChkp1 = chkp1OffInLast >= 0 && bit >= chkp1OffInLast && bit < chkp1OffInLast + 4;
                        if (!inChkp0 && !inChkp1) nonTailBits++;
                    }
                }
                if (nonTailBits > 0)
                {
                    blockers.Add($"Old tail band {oldLastBand} contains {nonTailBits} active non-SUPB/non-CHKP cluster(s); cannot safely collapse to Backup SUPB/VBR-only tail band.");
                }
                // Verify tail Backup SUPB2 (cpc-3), Backup SUPB1 (cpc-2), and Backup VBR (cpc-1) are marked allocated in bitmap
                for (var tBit = (int)cpc - 3; tBit < (int)cpc; tBit++)
                {
                    if ((oldLastState.BitmapBytes[tBit >> 3] & (1 << (tBit & 7))) == 0)
                    {
                        blockers.Add($"Old tail band {oldLastBand} MediumAlloc bitmap does not mark tail fixed cluster +{tBit} allocated (SR-05).");
                        break;
                    }
                }
            }

            var (lastRk, lastRv) = GetRawContainerRow(oldLastState.ContainerId);
            finalBands[newLastBand] = MakeTailSystemBandState(newLastBand, oldLastState.ContainerId, lastRk, lastRv, cpc);
        }

        // 7. Collect every band at >= newLastBand that MUST be relocated into freeLowBands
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

        // SR-05: Explicitly relocate CHKP#0 / CHKP#1 if either resided inside oldLastBand!
        if (chkp0InOldLast || chkp1InOldLast)
        {
            if (chkp0InOldLast)
            {
                if (freeLowBands.Count == 0)
                {
                    blockers.Add($"Insufficient low free bands below {newLastBand} to relocate CHKP#0 from old tail band {oldLastBand}.");
                }
                else
                {
                    var dstBand = freeLowBands.Dequeue();
                    var prevDst = finalBands[dstBand];
                    finalChkp0Lcn = dstBand * cpc + 0x20;
                    finalBands[dstBand] = MakeCheckpointBandState(dstBand, prevDst.ContainerId, prevDst.RawContainerKey, prevDst.RawContainerValue, 0x20);
                }
            }
            if (chkp1InOldLast)
            {
                if (freeLowBands.Count == 0)
                {
                    blockers.Add($"Insufficient low free bands below {newLastBand} to relocate CHKP#1 from old tail band {oldLastBand}.");
                }
                else
                {
                    var dstBand = freeLowBands.Dequeue();
                    var prevDst = finalBands[dstBand];
                    finalChkp1Lcn = dstBand * cpc + 0x20;
                    finalBands[dstBand] = MakeCheckpointBandState(dstBand, prevDst.ContainerId, prevDst.RawContainerKey, prevDst.RawContainerValue, 0x20);
                }
            }
        }

        for (ulong b = newLastBand; b < oldContainers; b++)
        {
            if (b == oldLastBand) continue; // Handled above as newLastBand + oldLastBand CHKP relocation
            ref readonly var src = ref oldBands[b];
            if (!src.Present) continue;
            if (IsProvenEmptyContainer(b, in src) || IsProvenReclaimedPoolBand(b, in src)) continue;

            // SR-05: Checkpoint band relocation with strict non-aliasing and co-resident data preservation!
            var hasChkp0 = b == origChkp0Band;
            var hasChkp1 = b == origChkp1Band;
            if (hasChkp0 || hasChkp1)
            {
                var off0 = hasChkp0 ? (int)(origChkp0Lcn % cpc) : -1;
                var off1 = hasChkp1 ? (int)(origChkp1Lcn % cpc) : -1;

                // Determine whether this band has ANY active clusters outside the CHKP page(s)
                var hasCoResidentData = !src.HasBitmap || src.BitmapBytes is null || src.Flags14 != FlagSystemFixed
                    || (ownerMap is not null && ownerMap.HasNonCheckpointOwnerInBand(b));
                if (!hasCoResidentData && src.BitmapBytes is not null)
                {
                    var chkpClusters = (hasChkp0 ? 4UL : 0UL) + (hasChkp1 ? 4UL : 0UL);
                    if (src.AllocatedClusters > chkpClusters)
                    {
                        hasCoResidentData = true;
                    }
                    else
                    {
                        for (var bit = 0; bit < (int)cpc; bit++)
                        {
                            if ((src.BitmapBytes[bit >> 3] & (1 << (bit & 7))) != 0)
                            {
                                var in0 = off0 >= 0 && bit >= off0 && bit < off0 + 4;
                                var in1 = off1 >= 0 && bit >= off1 && bit < off1 + 4;
                                if (!in0 && !in1)
                                {
                                    hasCoResidentData = true;
                                    break;
                                }
                            }
                        }
                    }
                }

                if (freeLowBands.Count == 0)
                {
                    blockers.Add($"Insufficient low free bands below {newLastBand} to relocate Checkpoint band {b}.");
                    break;
                }

                if (hasCoResidentData)
                {
                    // Preserve the ENTIRE band (bitmap, CID, flags, and all non-CHKP co-resident active clusters)!
                    // Because origChkp0Lcn != origChkp1Lcn, preserving their in-band offsets keeps them strictly disjoint!
                    var dstBand = freeLowBands.Dequeue();
                    finalBands[dstBand] = MaterializeMutableBand(dstBand, in src);
                    if (hasChkp0) finalChkp0Lcn = dstBand * cpc + (ulong)off0;
                    if (hasChkp1) finalChkp1Lcn = dstBand * cpc + (ulong)off1;
                    totalRelocBytes += cpc * ClusterSize4K;
                    relocations.Add(new ReFsContainerRelocationPlan(src.ContainerId, src.Flags14, b, dstBand, src.AllocatedClusters));
                }
                else if (hasChkp0 && hasChkp1)
                {
                    // Both CHKP#0 and CHKP#1 live in a dedicated CHKP-only band: allocate TWO strictly disjoint locations!
                    // Only split across two separate bands when enough low free bands remain for required CA/SA pools.
                    var (srcRk, srcRv) = GetRawContainerRow(src.ContainerId);
                    var dstBand0 = freeLowBands.Dequeue();
                    var minPoolsStillNeeded = (finalCaBitmaps.Count == 0 && !willRelocateHighCaPool ? 1 : 0)
                        + (finalSaBitmaps.Count == 0 ? 1 : 0);
                    if (freeLowBands.Count > minPoolsStillNeeded)
                    {
                        var dstBand1 = freeLowBands.Dequeue();
                        var prevDst1 = finalBands[dstBand1];
                        finalChkp0Lcn = dstBand0 * cpc + 0x20;
                        finalChkp1Lcn = dstBand1 * cpc + 0x20;
                        finalBands[dstBand0] = MakeCheckpointBandState(dstBand0, src.ContainerId, srcRk, srcRv, 0x20);
                        finalBands[dstBand1] = MakeCheckpointBandState(dstBand1, prevDst1.ContainerId, prevDst1.RawContainerKey, prevDst1.RawContainerValue, 0x20);
                        relocations.Add(new ReFsContainerRelocationPlan(src.ContainerId, src.Flags14, b, dstBand0, 4));
                    }
                    else
                    {
                        // Single remaining low band: place CHKP#0 at +0x20 and CHKP#1 at strictly non-overlapping +0x40
                        finalChkp0Lcn = dstBand0 * cpc + 0x20;
                        finalChkp1Lcn = dstBand0 * cpc + 0x40;
                        var bm = new byte[2048];
                        SetBits(bm, 0x20, 4);
                        SetBits(bm, 0x40, 4);
                        finalBands[dstBand0] = new MutableBandState
                        {
                            Band = dstBand0,
                            ContainerId = src.ContainerId,
                            Flags14 = FlagSystemFixed,
                            RawContainerKey = srcRk.Length > 0 ? (byte[])srcRk.Clone() : [],
                            RawContainerValue = srcRv.Length > 0 ? (byte[])srcRv.Clone() : [],
                            HasBitmap = true,
                            BitmapBytes = bm,
                            MedRowType12 = 1,
                            MedField14 = 0x0218,
                            MedPinned16 = 8
                        };
                        relocations.Add(new ReFsContainerRelocationPlan(src.ContainerId, src.Flags14, b, dstBand0, 8));
                    }
                }
                else
                {
                    // Single dedicated CHKP-only band (verified zero co-resident data above)
                    var (srcRk, srcRv) = GetRawContainerRow(src.ContainerId);
                    var dstBand = freeLowBands.Dequeue();
                    var newChkpLcn = dstBand * cpc + 0x20;
                    if (hasChkp0) finalChkp0Lcn = newChkpLcn;
                    if (hasChkp1) finalChkp1Lcn = newChkpLcn;

                    finalBands[dstBand] = MakeCheckpointBandState(dstBand, src.ContainerId, srcRk, srcRv, 0x20);
                    relocations.Add(new ReFsContainerRelocationPlan(src.ContainerId, src.Flags14, b, dstBand, 4));
                }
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
            finalBands[dst] = MaterializeMutableBand(dst, in src);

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

        // SR-05 final sanity validation on planned CHKP#0 & CHKP#1 locations
        if (blockers.Count == 0)
        {
            var targetClustersPlanned = targetContainers * cpc;
            if (finalChkp0Lcn == 0 || finalChkp1Lcn == 0
                || finalChkp0Lcn + 4 > targetClustersPlanned || finalChkp1Lcn + 4 > targetClustersPlanned
                || Math.Abs((long)finalChkp0Lcn - (long)finalChkp1Lcn) < 4)
            {
                blockers.Add($"Planned Checkpoint LCNs are invalid or overlapping: CHKP#0=0x{finalChkp0Lcn:X}, CHKP#1=0x{finalChkp1Lcn:X}, targetClusters=0x{targetClustersPlanned:X}.");
            }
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

                if (b.MedField14 != 0x0218 || b.MedRowType12 is not (0x0001 or 0x0005 or 0x0009))
                {
                    throw new InvalidDataException(
                        $"Refusing to silently normalize unknown MediumAlloc bitmap fields (m12=0x{b.MedRowType12:X4}, m14=0x{b.MedField14:X4}) at band {i} (SR-12).");
                }

                var key = MakeRangeKey(startCluster, cpc);
                var val = new byte[24 + 2048];
                key.CopyTo(val, 0);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x10, 2), (ushort)zeros);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x12, 2), b.MedRowType12);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x14, 2), b.MedField14);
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

    internal static byte[] BuildMediumAllocatorRootDescriptor(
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

        // SR-12: Verify existing Allocation Region Table shape before updating and preserve trailing bytes beyond 0x84!
        if (desc.Length >= 0x84)
        {
            var origStart0 = BinaryPrimitives.ReadUInt64LittleEndian(origTemplate.AsSpan(0x60, 8));
            var origLen0 = BinaryPrimitives.ReadUInt64LittleEndian(origTemplate.AsSpan(0x68, 8));
            var origType0 = BinaryPrimitives.ReadUInt16LittleEndian(origTemplate.AsSpan(0x70, 2));
            var origStart1 = BinaryPrimitives.ReadUInt64LittleEndian(origTemplate.AsSpan(0x72, 8));
            var origLen1 = BinaryPrimitives.ReadUInt64LittleEndian(origTemplate.AsSpan(0x7A, 8));
            var origType1 = BinaryPrimitives.ReadUInt16LittleEndian(origTemplate.AsSpan(0x82, 2));

            var isEmptyTemplate = origLen0 == 0 && origType0 == 0 && origLen1 == 0 && origType1 == 0;
            var isKnownTwoEntryLayout = origStart0 == 0 && origType0 == 0x0029
                && (origLen1 == 0 || (origStart1 == origLen0 && origType1 == 0x0129));

            if (!isEmptyTemplate && !isKnownTwoEntryLayout)
            {
                throw new InvalidDataException(
                    $"Unrecognized MediumAlloc Root Descriptor Allocation Region Table at +0x60 " +
                    $"(E0=[0x{origStart0:X}, len=0x{origLen0:X}, type=0x{origType0:X4}], E1=[0x{origStart1:X}, len=0x{origLen1:X}, type=0x{origType1:X4}]); refusing to overwrite unknown region layout.");
            }

            // Update ONLY the verified 36-byte Allocation Region Table [0x60..0x83], preserving any trailing bytes at >= 0x84 verbatim!
            desc.AsSpan(0x60, 0x24).Clear();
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

    private static void VerifyPostShrinkSystemClusterAllocations(
        MutableBandState[] finalBands,
        ulong targetContainers,
        uint cpc,
        ulong chkp0Lcn,
        ulong chkp1Lcn)
    {
        void EnsureClusterRangeAllocated(ulong startLcn, int count, string label)
        {
            var band = startLcn / cpc;
            var offset = (int)(startLcn % cpc);
            if (band >= targetContainers || finalBands[band] is not { } st)
            {
                throw new InvalidDataException($"Post-shrink {label} band {band} is out of target volume bounds ({targetContainers}).");
            }
            if (st.HasBitmap && st.BitmapBytes is not null)
            {
                for (var k = 0; k < count; k++)
                {
                    var bit = offset + k;
                    if (bit < 0 || bit >= (int)cpc || (st.BitmapBytes[bit >> 3] & (1 << (bit & 7))) == 0)
                    {
                        throw new InvalidDataException($"Post-shrink MediumAlloc bitmap does not mark {label} cluster 0x{startLcn + (ulong)k:X} allocated (SR-05).");
                    }
                }
            }
            else if (st.ShortRunKind is MediumShortRunKind.AllFree or MediumShortRunKind.FlaggedFree)
            {
                throw new InvalidDataException($"Post-shrink MediumAlloc marks {label} band {band} as free (SR-05).");
            }
        }

        EnsureClusterRangeAllocated(chkp0Lcn, 4, "CHKP#0");
        EnsureClusterRangeAllocated(chkp1Lcn, 4, "CHKP#1");
        EnsureClusterRangeAllocated((targetContainers - 1) * cpc + (cpc - 4), 4, "TailBackupSupbVbr");
    }

    /// <summary>
    /// SR-05: Parses ON-DISK MediumAlloc (Root #1), ContainerAlloc (Root #2), and SmallAlloc (Root #12)
    /// leaf pages freshly read back from disk in <paramref name="postSnap"/> and cross-checks EVERY cluster
    /// in <see cref="ReFsVolumeSnapshot.ClusterOwnerMap"/> plus Primary VBR/SUPB, both 4-cluster CHKP spans,
    /// and the new tail Backup SUPB2/SUPB1/VBR span before committing GPT!
    /// </summary>
    private static void VerifyPostShrinkOnDiskAllocations(
        ReFsVolumeSnapshot postSnap,
        ReFsVolumeReader reader,
        ulong targetContainers,
        uint cpc,
        ulong chkp0Lcn,
        ulong chkp1Lcn)
    {
        var vbr = postSnap.PrimaryVbr;
        var medPages = GetOrCollectTreePages(reader, postSnap, 1, isPhysical: false, vbr);
        var caPages = GetOrCollectTreePages(reader, postSnap, 2, isPhysical: false, vbr);
        var saPages = GetOrCollectTreePages(reader, postSnap, 12, isPhysical: true, vbr);

        var onDiskMedBitmaps = new Dictionary<ulong, byte[]>();
        var onDiskMedShortKind = new Dictionary<ulong, MediumShortRunKind>();

        foreach (var page in medPages)
        {
            if (page.TreeLevel != 0) continue;
            foreach (var row in page.Rows)
            {
                if (row.IsDeleted) continue;
                if (row.Key.Length != 16 || row.Value.Length < 24)
                {
                    throw new InvalidDataException($"Post-shrink on-disk MediumAlloc row has invalid shape (keyLen={row.Key.Length}, valLen={row.Value.Length}, SR-05/SR-12).");
                }
                var startCluster = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(0, 8));
                var lenClusters = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(8, 8));
                if (lenClusters == 0 || startCluster % cpc != 0 || lenClusters % cpc != 0)
                {
                    throw new InvalidDataException($"Post-shrink on-disk MediumAlloc row is unaligned [0x{startCluster:X}, len=0x{lenClusters:X}] (SR-05).");
                }
                if (row.Value.Length == 24 + 2048 && lenClusters == cpc)
                {
                    onDiskMedBitmaps[startCluster / cpc] = row.Value.AsSpan(24, 2048).ToArray();
                }
                else if (row.Value.Length == 24)
                {
                    var m10 = BinaryPrimitives.ReadUInt16LittleEndian(row.Value.AsSpan(0x10, 2));
                    var m12 = BinaryPrimitives.ReadUInt16LittleEndian(row.Value.AsSpan(0x12, 2));
                    var m14 = BinaryPrimitives.ReadUInt16LittleEndian(row.Value.AsSpan(0x14, 2));
                    var m16 = BinaryPrimitives.ReadUInt16LittleEndian(row.Value.AsSpan(0x16, 2));
                    var startBand = startCluster / cpc;
                    var count = lenClusters / cpc;
                    var kind = ClassifyMediumShortRun(m10, m12, m14, m16, count);
                    for (ulong k = 0; k < count; k++)
                    {
                        onDiskMedShortKind[startBand + k] = kind;
                    }
                }
                else
                {
                    throw new InvalidDataException($"Post-shrink on-disk MediumAlloc row has unexpected value length {row.Value.Length} (SR-05/SR-12).");
                }
            }
        }

        var onDiskCaBitmaps = new Dictionary<ulong, byte[]>();
        foreach (var page in caPages)
        {
            if (page.TreeLevel != 0) continue;
            foreach (var row in page.Rows)
            {
                if (row.IsDeleted || row.Key.Length != 16 || row.Value.Length != 24 + 2048) continue;
                var st = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(0, 8));
                onDiskCaBitmaps[st / cpc] = row.Value.AsSpan(24, 2048).ToArray();
            }
        }

        var onDiskSaBitmaps = new Dictionary<ulong, byte[]>();
        foreach (var page in saPages)
        {
            if (page.TreeLevel != 0) continue;
            foreach (var row in page.Rows)
            {
                if (row.IsDeleted || row.Key.Length != 16 || row.Value.Length != 24 + 2048) continue;
                var st = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(0, 8));
                onDiskSaBitmaps[st / cpc] = row.Value.AsSpan(24, 2048).ToArray();
            }
        }

        void EnsureOnDiskMediumAllocated(ulong plcn, string label)
        {
            var band = plcn / cpc;
            var off = (int)(plcn % cpc);
            if (band >= targetContainers)
            {
                throw new InvalidDataException($"Post-shrink on-disk audit: {label} cluster 0x{plcn:X} (band {band}) exceeds targetContainers {targetContainers} (SR-05).");
            }
            if (onDiskMedBitmaps.TryGetValue(band, out var bm))
            {
                if ((bm[off >> 3] & (1 << (off & 7))) == 0)
                {
                    throw new InvalidDataException($"Post-shrink on-disk MediumAlloc bitmap leaves {label} cluster 0x{plcn:X} (band {band}+{off}) UNALLOCATED (SR-05).");
                }
                return;
            }
            if (!onDiskMedShortKind.TryGetValue(band, out var kind)
                || kind is MediumShortRunKind.AllFree or MediumShortRunKind.FlaggedFree or MediumShortRunKind.Unknown or MediumShortRunKind.None)
            {
                throw new InvalidDataException($"Post-shrink on-disk MediumAlloc marks {label} band {band} free/missing (kind={kind}, SR-05).");
            }
        }

        EnsureOnDiskMediumAllocated(0, "PrimaryVBR");
        EnsureOnDiskMediumAllocated(ReFsVolumeReader.PrimarySuperblockLcn, "PrimarySUPB");
        for (ulong k = 0; k < 4; k++) EnsureOnDiskMediumAllocated(chkp0Lcn + k, "CHKP#0");
        for (ulong k = 0; k < 4; k++) EnsureOnDiskMediumAllocated(chkp1Lcn + k, "CHKP#1");
        var tailBase = (targetContainers - 1) * cpc + (cpc - 4);
        for (ulong k = 0; k < 4; k++) EnsureOnDiskMediumAllocated(tailBase + k, "TailBackupSupbVbr");

        if (postSnap.ClusterOwnerMap is { } postOwnerMap)
        {
            if (postOwnerMap.BudgetExceeded || postOwnerMap.OwnershipConflicts.Count > 0)
            {
                throw new InvalidDataException(
                    $"Post-shrink on-disk global cluster ownership audit failed (budgetExceeded={postOwnerMap.BudgetExceeded}, conflicts={postOwnerMap.OwnershipConflicts.Count}): " +
                    $"{string.Join("; ", postOwnerMap.OwnershipConflicts.Take(4))} (SR-05/SR-07).");
            }

            foreach (var (band, off, plcn, ownerLabel, isTreePage, isPhysicalTree, isStandbyOnly, isRebuiltRoot) in postOwnerMap.EnumerateAllClaimedClusters())
            {
                if (isStandbyOnly && isRebuiltRoot) continue;
                EnsureOnDiskMediumAllocated(plcn, ownerLabel);
                if (isStandbyOnly) continue;
                if (isTreePage && !isPhysicalTree && onDiskCaBitmaps.TryGetValue(band, out var caBm))
                {
                    if ((caBm[off >> 3] & (1 << (off & 7))) == 0)
                    {
                        throw new InvalidDataException($"Post-shrink on-disk ContainerAlloc bitmap leaves {ownerLabel} cluster 0x{plcn:X} UNALLOCATED (SR-05/SR-07).");
                    }
                }
                else if (isTreePage && isPhysicalTree && onDiskSaBitmaps.TryGetValue(band, out var saBm))
                {
                    if ((saBm[off >> 3] & (1 << (off & 7))) == 0)
                    {
                        throw new InvalidDataException($"Post-shrink on-disk SmallAlloc bitmap leaves {ownerLabel} cluster 0x{plcn:X} UNALLOCATED (SR-05/SR-07).");
                    }
                }
            }

            foreach (var (extBand, extBm) in postOwnerMap.EnumerateNonTreeExtentBandBitsets())
            {
                if (extBand >= targetContainers)
                {
                    throw new InvalidDataException($"Post-shrink on-disk audit: NonTreeExtent band {extBand} exceeds targetContainers {targetContainers} (SR-07).");
                }
                if (onDiskMedBitmaps.TryGetValue(extBand, out var medBm))
                {
                    var len = Math.Min(extBm.Length, medBm.Length);
                    for (var bi = 0; bi < len; bi++)
                    {
                        var unallocMask = (byte)(extBm[bi] & ~medBm[bi]);
                        if (unallocMask != 0)
                        {
                            var bitInByte = BitOperations.TrailingZeroCount(unallocMask);
                            var off = (bi << 3) + bitInByte;
                            var plcn = extBand * cpc + (ulong)off;
                            throw new InvalidDataException($"Post-shrink on-disk MediumAlloc bitmap leaves NonTreeExtent cluster 0x{plcn:X} (band {extBand}+{off}) UNALLOCATED (SR-05/SR-07).");
                        }
                    }
                }
                else if (!onDiskMedShortKind.TryGetValue(extBand, out var kind)
                    || kind is MediumShortRunKind.AllFree or MediumShortRunKind.FlaggedFree or MediumShortRunKind.Unknown or MediumShortRunKind.None)
                {
                    throw new InvalidDataException($"Post-shrink on-disk MediumAlloc marks NonTreeExtent band {extBand} free/missing (kind={kind}, SR-05/SR-07).");
                }
            }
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
