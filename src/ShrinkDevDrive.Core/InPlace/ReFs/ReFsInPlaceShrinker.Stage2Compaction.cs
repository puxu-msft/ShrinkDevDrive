using ShrinkDevDrive.Core.InPlace.Gpt;
using ShrinkDevDrive.Core.InPlace.Vhdx;

namespace ShrinkDevDrive.Core.InPlace.ReFs;

public sealed partial class ReFsInPlaceShrinker
{
    private static ReFsInPlaceShrinkResult RecoverAndPrepareStage2Resume(
        ShrinkResumeCheckpoint resumeCheckpoint,
        string fullVhdxPath,
        string checkpointPath,
        string miniUndoPath,
        Guid transactionId,
        bool compactHostVhdxFile,
        ulong originalHostSize,
        ulong stage1JournalPeakBytes,
        ulong unmappedLowBatBlocks,
        ulong lowRegionHostBytesReclaimed,
        List<string> notes,
        Action<string> persistActiveTransactionIndex,
        ref ShrinkResumeCheckpoint? activeCheckpoint,
        ref FileIdentityInfo targetFileIdentity,
        out ulong stage2PriorCompletedBlocks,
        out ulong? stage2OverallTotalBlocks)
    {
        ReFsInPlaceShrinkResult stage1Result;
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
            persistActiveTransactionIndex(stage2VhdxPath);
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
        return stage1Result;
    }

    private static (ulong Stage2BlocksMoved, ulong Stage2BytesMoved, bool Stage2Cancelled) ExecuteStage2CompactionPhase(
        string fullVhdxPath,
        string checkpointPath,
        Guid transactionId,
        ulong targetVirtualDiskSizeBytes,
        bool reclaimExcessMetadataPools,
        bool reclaimFreeLowRegionVhdxBlocks,
        bool compactHostVhdxFile,
        ShrinkResumeMountMetadata mountMetadata,
        DateTimeOffset createdUtc,
        ulong originalHostSize,
        ShrinkResumeCheckpoint? resumeCheckpoint,
        ReFsInPlaceShrinkResult stage1Result,
        ulong stage2PriorCompletedBlocks,
        ulong? stage2OverallTotalBlocks,
        int stage2PriorCommittedBatches,
        int stage2CompactionBatchSizeBlocks,
        Action<string>? faultInjectionHook,
        Action<string>? preStage2Detach,
        IProgress<ReFsInPlaceShrinkProgress>? progress,
        CancellationToken ct,
        CancellationToken pauseToken,
        bool preserveCheckpointOnCancel,
        List<string> notes,
        ShrinkResumeCheckpoint? activeCheckpoint,
        FileIdentityInfo targetFileIdentity)
    {
        ulong stage2BlocksMoved = 0;
        ulong stage2BytesMoved = 0;
        var stage2Cancelled = false;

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
                FileIdentityHelper.TryPruneStaleActiveTransactionRecordsThrottled();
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
        return (stage2BlocksMoved, stage2BytesMoved, stage2Cancelled);
    }
}
