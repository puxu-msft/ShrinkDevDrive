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
            if (RecordVirtualRangePreImages(virtualOffset, length))
            {
                FlushJournalAndPersistWatermark();
            }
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
    /// Adaptive Stage 1 checkpoint cadence (reduces repeated dual-header/log flush barriers on large disks
    /// while preserving immediate checkpoint flush on pause requests and honoring explicit positive overrides):
    /// &lt; 32 containers: every 1; 32..127 containers: every 8; &gt;= 128 containers: every 16.
    /// </summary>
    internal static int ResolveStage1CheckpointInterval(int relocationCount, int checkpointIntervalOverride = 0)
    {
        if (checkpointIntervalOverride > 0)
        {
            return checkpointIntervalOverride;
        }

        return relocationCount switch
        {
            < 32 => 1,
            < 128 => 8,
            _ => 16
        };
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
        public int CheckpointIntervalOverride => _checkpointIntervalOverride;
        public int CheckpointInterval => _checkpointInterval;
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
            _checkpointInterval = ResolveStage1CheckpointInterval(computedRelocations.Count, _checkpointIntervalOverride);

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

}
