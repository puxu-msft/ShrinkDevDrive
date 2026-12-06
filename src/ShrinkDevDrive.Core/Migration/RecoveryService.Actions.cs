using System.Runtime.InteropServices;
using ShrinkDevDrive.Core.InPlace;
using ShrinkDevDrive.Core.InPlace.Vhdx;
using ShrinkDevDrive.Core.Ipc;
using ShrinkDevDrive.Core.Native;
using ShrinkDevDrive.Core.VirtualDisk;

namespace ShrinkDevDrive.Core.Migration;

public sealed partial class RecoveryService
{
    public SwapJournal RollbackJournal(string journalPath, bool deleteJournalAfterRollback = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(journalPath);
        PrivilegeManager.ThrowIfUnrestoredTemporaryPrivilege();
        var fullJournalPath = Path.GetFullPath(journalPath);
        if (!TransactionalSwapManager.TryReadAndVerifyJournal(fullJournalPath, out var parsedJournal, out var parseErr) || parsedJournal is null)
        {
            throw new InvalidDataException($"Invalid or unsupported swap journal '{fullJournalPath}': {parseErr}");
        }

        if (parsedJournal.State == SwapTransactionState.Committed)
        {
            throw new InvalidOperationException($"Refusing to roll back already-Committed swap journal '{fullJournalPath}'.");
        }

        var rolledBack = _swapManager.RecoverOrRollback(
            fullJournalPath,
            preRollbackCleanup: pathToDetach =>
            {
                // SR-02 / SR-17 / SR-19: Verify target file belongs to THIS swap transaction on an open handle
                // and detach directly via the pinned IVerifiedVirtualDiskHandle!
                if (!TransactionalSwapManager.IsTargetPathOwnedBySwapTransaction(parsedJournal, pathToDetach))
                {
                    throw new InvalidOperationException(
                        $"Refusing to detach '{pathToDetach}' prior to swap rollback: target file identity does not belong to swap transaction '{parsedJournal.TransactionId}'.");
                }

                var expectedId = FileIdentityHelper.TryGetFromPath(pathToDetach);
                VerifyTargetAndDetachPinnedIfAttached(
                    Path.GetFullPath(pathToDetach),
                    expectedId,
                    additionalVerifyOnOpenStream: null,
                    allowIdentityOverride: !expectedId.IsValid);
            });

        if (deleteJournalAfterRollback && File.Exists(fullJournalPath))
        {
            File.Delete(fullJournalPath);
        }

        return rolledBack;
    }

    public SwapJournal RetryCommittedSwapCleanup(string journalPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(journalPath);
        PrivilegeManager.ThrowIfUnrestoredTemporaryPrivilege();
        return _swapManager.CompleteCommittedCleanup(journalPath);
    }

    public int RollbackUndoJournal(string undoJournalPath, bool deleteJournalAfterRollback = true) =>
        RollbackUndoJournal(undoJournalPath, deleteJournalAfterRollback, allowDifferentFileIdentityOverride: false);

    public int RollbackUndoJournal(
        string undoJournalPath,
        bool deleteJournalAfterRollback,
        bool allowDifferentFileIdentityOverride) =>
        RollbackUndoJournal(
            undoJournalPath,
            deleteJournalAfterRollback,
            allowDifferentFileIdentityOverride,
            requireVerifiedCheckpointWatermark: false);

    public int RollbackUndoJournal(
        string undoJournalPath,
        bool deleteJournalAfterRollback,
        bool allowDifferentFileIdentityOverride,
        bool requireVerifiedCheckpointWatermark)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(undoJournalPath);
        PrivilegeManager.ThrowIfUnrestoredTemporaryPrivilege();
        var fullPath = Path.GetFullPath(undoJournalPath);
        var info = UndoJournal.Inspect(fullPath);

        // SR-02: Hard-refuse standalone replay of Stage 2 mini-WAL (.shrink-compact-undo / Stage2MiniBatUndo)!
        // Stage 2 mini-WALs may ONLY be replayed or retired through the unified resume path bound to
        // TransactionId + TargetFileIdentity + BatchNumber + next-batch checkpoint.
        if (info.JournalKind == UndoJournalKind.Stage2MiniBatUndo
            || fullPath.EndsWith(UndoJournal.CompactUndoExtension, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                $"STAGE2_MINI_WAL_STANDALONE_FORBIDDEN: Refusing standalone rollback of Stage 2 mini-WAL '{fullPath}'. " +
                "Stage 2 mini-WALs may ONLY be handled by the unified resume path bound to TransactionId, TargetFileIdentity, BatchNumber, and the next-batch checkpoint (SR-02).");
        }

        if (!info.IsHeaderValid)
        {
            throw new InvalidDataException($"Undo journal header is corrupted: '{fullPath}'.");
        }
        if (info.IntegrityStatus is UndoJournalIntegrityStatus.CorruptedFrame or UndoJournalIntegrityStatus.InvalidFrameBounds)
        {
            throw new InvalidDataException($"Undo journal '{fullPath}' is corrupted ({info.IntegrityStatus}: {info.FirstErrorMessage}).");
        }
        if (info.RequiresCompletionSeal && !info.IsSealed)
        {
            throw new InvalidDataException($"Undo journal '{fullPath}' is missing its required SDDEND completion seal.");
        }
        if (string.IsNullOrWhiteSpace(info.TargetVhdxPath) && string.IsNullOrWhiteSpace(info.OriginalVhdxPath))
        {
            throw new InvalidOperationException($"Undo journal '{fullPath}' does not record a target VHDX path.");
        }

        // Check associated checkpoint with strict TransactionId + TargetFileIdentity + watermark verification (SR-08, SR-22, R2-02)
        var anchorTargetPath = info.TargetVhdxPath ?? info.OriginalVhdxPath!;
        var preliminaryOrigPath = !string.IsNullOrWhiteSpace(info.OriginalVhdxPath)
            ? Path.GetFullPath(info.OriginalVhdxPath)
            : Path.GetFullPath(anchorTargetPath);
        var preliminaryEffectiveTarget = !string.IsNullOrWhiteSpace(info.TargetVhdxPath) && File.Exists(info.TargetVhdxPath)
            ? Path.GetFullPath(info.TargetVhdxPath)
            : File.Exists(preliminaryOrigPath)
                ? preliminaryOrigPath
                : Path.GetFullPath(anchorTargetPath);

        // SR-03 recovery consistency gate: Refuse to replay a superseded Stage 1 .shrink-undo whenever ANY
        // persisted Stage 2 checkpoint (Stage2RotatingHeader / Stage2CompactingHost / Stage2TruncatingTail)
        // exists for this target — even if live fingerprint mismatches or VHDX read fails!
        if (info.JournalKind == UndoJournalKind.Stage1Undo
            && TryFindSupersedingStage2Checkpoint(
                fullPath,
                preliminaryEffectiveTarget,
                preliminaryOrigPath,
                info.TargetFileIdentity,
                out var supersedingCpPath,
                out var supersedingPhase,
                out var supersedingFpVerified,
                out var supersedingDetail))
        {
            throw new InvalidOperationException(
                $"Refusing to roll back superseded Stage 1 undo journal '{fullPath}': Stage 1 has already committed and a persisted Stage 2 checkpoint ({supersedingPhase}: '{supersedingCpPath}', fingerprintVerified={supersedingFpVerified}{(string.IsNullOrWhiteSpace(supersedingDetail) ? string.Empty : $", {supersedingDetail}")}) exists for '{preliminaryEffectiveTarget}' (SR-03). Resume Stage 2 or manually inspect/clean the expired WAL.");
        }

        var cpResolution = ResolveAssociatedCheckpointForUndo(fullPath, info, preliminaryEffectiveTarget, preliminaryOrigPath);
        if (cpResolution.Status is AssociatedCheckpointStatus.CorruptedCheckpoint
            or AssociatedCheckpointStatus.IdentityOrTransactionMismatch
            or AssociatedCheckpointStatus.InvalidOrMissingWatermark)
        {
            throw new InvalidOperationException(
                $"CHECKPOINT_WATERMARK_UNVERIFIED: Refusing to roll back undo journal '{fullPath}': {cpResolution.FailureReason}. All WAL and checkpoint artifacts have been preserved for manual review (SR-22).");
        }

        var associatedCp = cpResolution.Checkpoint;
        var associatedCpPath = cpResolution.CheckpointPath;
        if (requireVerifiedCheckpointWatermark
            && associatedCp is null
            && info.ValidEntryCount > 0
            && !info.IsSealed)
        {
            throw new InvalidOperationException(
                $"CHECKPOINT_WATERMARK_UNVERIFIED: Refusing unsealed undo journal '{fullPath}' rollback without a verified matching checkpoint watermark; preserving all artifacts for manual review (SR-22).");
        }

        var originalVhdxPath = associatedCp is not null
            ? Path.GetFullPath(associatedCp.VhdxPath)
            : preliminaryOrigPath;
        var effectiveTarget = !string.IsNullOrWhiteSpace(info.TargetVhdxPath) && File.Exists(info.TargetVhdxPath)
            ? Path.GetFullPath(info.TargetVhdxPath)
            : associatedCp is not null && File.Exists(associatedCp.EffectiveVhdxPath)
                ? associatedCp.EffectiveVhdxPath
                : File.Exists(originalVhdxPath)
                    ? originalVhdxPath
                    : throw new FileNotFoundException($"Target VHDX recorded in undo journal not found: '{anchorTargetPath}'.", anchorTargetPath);

        // Re-check SR-03 against resolved effectiveTarget if it resolved via associatedCp
        if (info.JournalKind == UndoJournalKind.Stage1Undo
            && !string.Equals(effectiveTarget, preliminaryEffectiveTarget, StringComparison.OrdinalIgnoreCase)
            && TryFindSupersedingStage2Checkpoint(
                fullPath,
                effectiveTarget,
                originalVhdxPath,
                info.TargetFileIdentity,
                out var resolvedSupersedingCp,
                out var resolvedSupersedingPhase,
                out var resolvedSupersedingFp,
                out var resolvedSupersedingDetail))
        {
            throw new InvalidOperationException(
                $"Refusing to roll back superseded Stage 1 undo journal '{fullPath}': Stage 1 has already committed and a persisted Stage 2 checkpoint ({resolvedSupersedingPhase}: '{resolvedSupersedingCp}', fingerprintVerified={resolvedSupersedingFp}{(string.IsNullOrWhiteSpace(resolvedSupersedingDetail) ? string.Empty : $", {resolvedSupersedingDetail}")}) exists for '{effectiveTarget}' (SR-03).");
        }

        // SR-02 & SR-17: Fail-closed verification of live TargetFileIdentity AND VHDX header generation on a SINGLE
        // pinned open file object + pinned IVerifiedVirtualDiskHandle strictly BEFORE detaching!
        if (!allowDifferentFileIdentityOverride)
        {
            if (!info.TargetFileIdentity.IsValid)
            {
                throw new InvalidOperationException(
                    $"Refusing to detach or roll back '{effectiveTarget}': undo journal '{fullPath}' does not record a valid OS file identity (legacy or unbound WAL, SR-02).");
            }
        }

        VerifyTargetAndDetachPinnedIfAttached(
            effectiveTarget,
            info.TargetFileIdentity,
            additionalVerifyOnOpenStream: allowDifferentFileIdentityOverride
                ? null
                : _ =>
                {
                    if (!UndoJournal.TryVerifyTargetGenerationReadOnly(info, effectiveTarget, out var genMismatch))
                    {
                        throw new InvalidOperationException(
                            $"Refusing to detach or roll back '{effectiveTarget}': {genMismatch}");
                    }
                },
            allowIdentityOverride: allowDifferentFileIdentityOverride);

        var expectedMinValidLen = associatedCp is not null
            ? Math.Max(associatedCp.UndoJournalValidLengthBytes, associatedCp.RequiredUndoJournalLengthBytes)
            : (long?)null;

        var entriesReplayed = UndoJournal.Rollback(
            fullPath,
            effectiveTarget,
            allowManualIdentityOverride: allowDifferentFileIdentityOverride,
            expectedMinValidLength: expectedMinValidLen,
            allowTruncatedTailAfterExpectedLength: associatedCp is not null);

        // R2-02: If target was isolated under a temporary Stage 1 working filename (.shrink-inprogress-*),
        // atomically restore originalVhdxPath, durably flush parent directory metadata, and verify FileIdentity
        // BEFORE deleting the WAL or checkpoint anchor!
        // If originalVhdxPath is ALREADY occupied by another file, NEVER delete WAL or checkpoint!
        var expectedTargetId = info.TargetFileIdentity.IsValid
            ? info.TargetFileIdentity
            : (associatedCp?.TargetFileIdentity ?? default);

        if (!string.Equals(effectiveTarget, originalVhdxPath, StringComparison.OrdinalIgnoreCase))
        {
            if (File.Exists(originalVhdxPath))
            {
                throw new OperationTerminalStateException(
                    WorkerTerminalState.RecoveryRequired,
                    $"ISOLATED_RESTORE_TARGET_OCCUPIED: Replayed {entriesReplayed} undo frame(s) onto isolated VHDX '{effectiveTarget}', " +
                    $"but original path '{originalVhdxPath}' is occupied by another file. " +
                    $"Preserved undo journal '{fullPath}' and checkpoint/anchor so the isolated VHDX remains locatable for manual recovery (R2-02).",
                    errorCode: "ISOLATED_RESTORE_TARGET_OCCUPIED");
            }

            if (!File.Exists(effectiveTarget))
            {
                throw new OperationTerminalStateException(
                    WorkerTerminalState.RecoveryRequired,
                    $"ISOLATED_RESTORE_MISSING: Isolated VHDX '{effectiveTarget}' disappeared before restoration to '{originalVhdxPath}'. Preserved WAL and checkpoint anchor (R2-02).",
                    errorCode: "ISOLATED_RESTORE_MISSING");
            }

            var effectiveDir = Path.GetDirectoryName(effectiveTarget);
            var restoreDir = Path.GetDirectoryName(originalVhdxPath);
            if (!string.IsNullOrEmpty(effectiveDir)
                && string.Equals(effectiveDir, restoreDir, StringComparison.OrdinalIgnoreCase))
            {
                using (var exclusiveStream = FileIdentityHelper.OpenExclusiveStreamWithRenameRight(effectiveTarget))
                {
                    var handleId = FileIdentityHelper.GetRequiredFromHandle(exclusiveStream.SafeFileHandle, effectiveTarget);
                    if (!allowDifferentFileIdentityOverride && expectedTargetId.IsValid && !expectedTargetId.Matches(handleId))
                    {
                        throw new OperationTerminalStateException(
                            WorkerTerminalState.RecoveryRequired,
                            $"ISOLATED_RESTORE_IDENTITY_DRIFT: Isolated VHDX handle identity ({handleId}) drifted from expected identity ({expectedTargetId}) before restore rename. Preserved WAL and checkpoint anchor (R2-02).",
                            errorCode: "ISOLATED_RESTORE_IDENTITY_DRIFT");
                    }

                    FileIdentityHelper.RenameOpenHandleSameDirectory(exclusiveStream.SafeFileHandle, originalVhdxPath);
                }
            }
            else
            {
                File.Move(effectiveTarget, originalVhdxPath, overwrite: false);
            }

            // R2-02: Directory metadata flush MUST succeed BEFORE deleting WAL or locating checkpoint!
            if (!string.IsNullOrEmpty(restoreDir))
            {
                FileIdentityHelper.FlushDirectoryMetadataOrThrow(restoreDir);
            }

            // Verify restored file exists at originalVhdxPath with matching FileIdentity before clearing locating records!
            var postRestoreId = FileIdentityHelper.TryGetFromPath(originalVhdxPath);
            if (!postRestoreId.IsValid || (!allowDifferentFileIdentityOverride && expectedTargetId.IsValid && !expectedTargetId.Matches(postRestoreId)))
            {
                throw new OperationTerminalStateException(
                    WorkerTerminalState.RecoveryRequired,
                    $"ISOLATED_RESTORE_VERIFICATION_FAILED: Could not confirm restored file identity at '{originalVhdxPath}' (observed={postRestoreId}, expected={expectedTargetId}). Preserved WAL and checkpoint anchor (R2-02).",
                    errorCode: "ISOLATED_RESTORE_VERIFICATION_FAILED");
            }
        }

        if (deleteJournalAfterRollback && File.Exists(fullPath))
        {
            File.Delete(fullPath);
        }

        // Clean up any associated .shrink-resume.json checkpoint now that the VHDX has been durably restored to pre-shrink state
        if (associatedCpPath is not null)
        {
            ShrinkResumeCheckpoint.TryDelete(associatedCpPath);
        }
        CleanupAssociatedCheckpointsAfterRollback(fullPath, originalVhdxPath, info.TransactionId, expectedTargetId);

        // SR-01 cross-track seam: clear the persistent FileId-keyed active-tx index once rollback and artifact cleanup settle.
        var rollbackTargetId = info.TargetFileIdentity.IsValid
            ? info.TargetFileIdentity
            : (associatedCp?.TargetFileIdentity.IsValid == true
                ? associatedCp.TargetFileIdentity
                : FileIdentityHelper.TryGetFromPath(originalVhdxPath));
        var rollbackTxId = info.TransactionId != Guid.Empty
            ? info.TransactionId
            : (associatedCp?.TransactionId ?? Guid.Empty);
        var journalRemoved = !File.Exists(fullPath);
        var restoredToOriginal = string.Equals(effectiveTarget, originalVhdxPath, StringComparison.OrdinalIgnoreCase)
            || (!File.Exists(effectiveTarget) && File.Exists(originalVhdxPath));
        TryUnregisterActiveTransactionIfSettled(
            rollbackTargetId,
            rollbackTxId,
            requireNoRemainingArtifacts: !(deleteJournalAfterRollback && journalRemoved && restoredToOriginal));

        return entriesReplayed;
    }

    /// <summary>
    /// Safely restores a VHDX isolated under a <see cref="ShrinkResumePhase.Stage1IsolatingTarget"/> recovery anchor
    /// (<c>.shrink-inprogress-*.vhdx</c>) back to its original filename and cleans up the unused anchor checkpoint
    /// after fail-closed OS file identity and VHDX header fingerprint verification (R2-02 &amp; SR-02 &amp; SR-17).
    /// </summary>
    public string RestoreIsolatedCheckpoint(string checkpointPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(checkpointPath);
        PrivilegeManager.ThrowIfUnrestoredTemporaryPrivilege();
        var fullCpPath = Path.GetFullPath(checkpointPath);
        var cp = ShrinkResumeCheckpoint.Load(fullCpPath);
        if (cp.Phase != ShrinkResumePhase.Stage1IsolatingTarget)
        {
            throw new InvalidOperationException(
                $"Refusing RestoreIsolatedCheckpoint on '{fullCpPath}': checkpoint phase is '{cp.Phase}', expected '{ShrinkResumePhase.Stage1IsolatingTarget}'.");
        }

        if (!string.IsNullOrWhiteSpace(cp.UndoJournalPath) && File.Exists(cp.UndoJournalPath))
        {
            var undoInfo = UndoJournal.Inspect(cp.UndoJournalPath);
            if (!undoInfo.IsHeaderValid || !undoInfo.IsComplete || undoInfo.ValidEntryCount > 0)
            {
                throw new InvalidOperationException(
                    $"Refusing RestoreIsolatedCheckpoint on '{fullCpPath}': non-empty or invalid undo journal '{cp.UndoJournalPath}' exists; run RollbackUndoJournal instead.");
            }
        }

        var originalPath = Path.GetFullPath(cp.VhdxPath);
        var effectivePath = cp.EffectiveVhdxPath;
        if (!File.Exists(effectivePath))
        {
            throw new FileNotFoundException($"Target VHDX referenced by Stage1IsolatingTarget anchor not found: '{effectivePath}'.", effectivePath);
        }

        // SR-02 & SR-17: Fail-closed file identity + VHDX header fingerprint check on a pinned file object
        // + pinned IVerifiedVirtualDiskHandle BEFORE detaching or moving!
        if (!cp.TargetFileIdentity.IsValid)
        {
            throw new InvalidOperationException(
                $"Refusing RestoreIsolatedCheckpoint on '{fullCpPath}': checkpoint does not record a valid TargetFileIdentity (SR-02).");
        }

        VerifyTargetAndDetachPinnedIfAttached(
            effectivePath,
            cp.TargetFileIdentity,
            additionalVerifyOnOpenStream: _ =>
            {
                using var ro = VhdxRawDisk.OpenReadOnly(effectivePath);
                cp.ValidateFingerprintOrThrow(fullCpPath, ro);
            },
            allowIdentityOverride: false);

        if (!string.Equals(effectivePath, originalPath, StringComparison.OrdinalIgnoreCase))
        {
            if (File.Exists(originalPath))
            {
                throw new IOException(
                    $"Cannot restore isolated VHDX '{effectivePath}' back to '{originalPath}': a different file already exists at the original path.");
            }

            var effectiveDir = Path.GetDirectoryName(effectivePath);
            var originalDir = Path.GetDirectoryName(originalPath);
            if (!string.IsNullOrEmpty(effectiveDir)
                && string.Equals(effectiveDir, originalDir, StringComparison.OrdinalIgnoreCase))
            {
                // R2-02: Perform atomic in-handle rename on the verified exclusive FileIdentity handle!
                using (var exclusiveStream = FileIdentityHelper.OpenExclusiveStreamWithRenameRight(effectivePath))
                {
                    var handleId = FileIdentityHelper.GetRequiredFromHandle(exclusiveStream.SafeFileHandle, effectivePath);
                    if (!cp.TargetFileIdentity.Matches(handleId))
                    {
                        throw new InvalidOperationException(
                            $"Refusing RestoreIsolatedCheckpoint on '{fullCpPath}': exclusive handle identity ({handleId}) drifted from anchor identity ({cp.TargetFileIdentity}).");
                    }
                    if ((ulong)exclusiveStream.Length != cp.ExpectedHostFileLength)
                    {
                        throw new InvalidOperationException(
                            $"Refusing RestoreIsolatedCheckpoint on '{fullCpPath}': exclusive handle length ({exclusiveStream.Length}) drifted from expected anchor length ({cp.ExpectedHostFileLength}).");
                    }

                    FileIdentityHelper.RenameOpenHandleSameDirectory(exclusiveStream.SafeFileHandle, originalPath);
                }

                // R2-02: Directory flush MUST succeed before deleting the anchor checkpoint!
                FileIdentityHelper.FlushDirectoryMetadataOrThrow(originalDir!);
            }
            else
            {
                File.Move(effectivePath, originalPath, overwrite: false);
                if (!string.IsNullOrEmpty(originalDir))
                {
                    FileIdentityHelper.FlushDirectoryMetadataOrThrow(originalDir);
                }
            }

            var restoredId = FileIdentityHelper.TryGetFromPath(originalPath);
            if (!restoredId.IsValid || !cp.TargetFileIdentity.Matches(restoredId))
            {
                throw new IOException(
                    $"RestoreIsolatedCheckpoint verification failed for '{originalPath}': restored file identity ({restoredId}) does not match anchor identity ({cp.TargetFileIdentity}). Anchor preserved.");
            }
        }
        else if (!string.IsNullOrWhiteSpace(cp.IsolatedWorkingVhdxPath))
        {
            // R4-01: File may already be at originalPath after an earlier rename whose parent directory flush failed;
            // durably flush parent directory metadata BEFORE deleting the preserved Stage1IsolatingTarget anchor!
            var originalDir = Path.GetDirectoryName(originalPath);
            if (!string.IsNullOrEmpty(originalDir))
            {
                FileIdentityHelper.FlushDirectoryMetadataOrThrow(originalDir);
            }
        }

        if (!string.IsNullOrWhiteSpace(cp.UndoJournalPath) && File.Exists(cp.UndoJournalPath))
        {
            CleanupUndoJournal(cp.UndoJournalPath, forceAllowCorruptOrPending: false);
        }

        ShrinkResumeCheckpoint.TryDelete(fullCpPath);
        TryUnregisterActiveTransactionIfSettled(cp.TargetFileIdentity, cp.TransactionId, requireNoRemainingArtifacts: false);
        return originalPath;
    }

    /// <summary>
    /// SR-17: Opens a single read-only handle pinning the target file object, verifies OS <see cref="FileIdentityInfo"/>
    /// on that handle, runs optional header/generation checks, checks attach status, and if attached opens a pinned
    /// <see cref="IVerifiedVirtualDiskHandle"/>, confirms the path identity still matches the open handle, and detaches
    /// directly through the pinned virtual disk handle instead of re-opening by path multiple times.
    /// When <c>OpenVirtualDisk</c> reports <see cref="VirtualDiskAttachQueryState.QueryFailed"/> (for example, a VHDX
    /// whose header was mid-write corrupted before WAL rollback or an incomplete staging file), falls back to proving
    /// non-attachment via an exclusive <c>FileShare.None</c> handle probe with matching <see cref="FileIdentityInfo"/>
    /// (failing closed if exclusive access is denied or identity drifted).
    /// </summary>
    private bool VerifyTargetAndDetachPinnedIfAttached(
        string fullTargetPath,
        FileIdentityInfo expectedIdentity,
        Action<FileStream>? additionalVerifyOnOpenStream,
        bool allowIdentityOverride)
    {
        FileIdentityInfo verifiedHandleId;
        VirtualDiskAttachStatus attachStatus;

        using (var pinnedFile = new FileStream(
            fullTargetPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete,
            bufferSize: 4096,
            FileOptions.RandomAccess))
        {
            verifiedHandleId = FileIdentityHelper.GetFromHandle(pinnedFile.SafeFileHandle);
            if (!allowIdentityOverride)
            {
                if (!expectedIdentity.IsValid)
                {
                    throw new InvalidOperationException(
                        $"Refusing to detach or modify '{fullTargetPath}': expected OS file identity is missing (SR-02).");
                }
                if (!verifiedHandleId.IsValid)
                {
                    throw new InvalidOperationException(
                        $"Refusing to detach or modify '{fullTargetPath}': unable to read live OS file identity from open handle to verify against ({expectedIdentity}).");
                }
                if (!expectedIdentity.Matches(verifiedHandleId))
                {
                    throw new InvalidOperationException(
                        $"Refusing to detach or roll back '{fullTargetPath}': live target file identity ({verifiedHandleId}) does not match expected identity ({expectedIdentity}); target file may have been replaced.");
                }
            }

            additionalVerifyOnOpenStream?.Invoke(pinnedFile);

            attachStatus = _vhdx.GetAttachStatus(fullTargetPath);
            if (attachStatus.IsConfirmedDetached)
            {
                return false;
            }

            if (attachStatus.IsConfirmedAttached)
            {
                using var verifiedDisk = _vhdx.OpenVerifiedAttachedHandle(fullTargetPath);
                if (verifiedDisk is null)
                {
                    return false;
                }

                // Re-verify path identity against our STILL-OPEN pinned file handle before detaching!
                if (!allowIdentityOverride && verifiedHandleId.IsValid)
                {
                    var postOpenId = FileIdentityHelper.TryGetFromPath(fullTargetPath);
                    if (!postOpenId.IsValid || !verifiedHandleId.Matches(postOpenId))
                    {
                        throw new InvalidOperationException(
                            $"Refusing to detach '{fullTargetPath}': target file identity drifted while opening virtual disk handle (pinned={verifiedHandleId}, current={postOpenId}, SR-17).");
                    }
                }

                verifiedDisk.Detach();
                Thread.Sleep(300);
                return true;
            }
        }

        // attachStatus.State == QueryFailed (e.g., corrupted/truncated VHDX header needing WAL rollback or staging cleanup):
        // Prove the file is genuinely NOT attached by vhdmp.sys via an exclusive FileShare.None open + FileIdentity check!
        try
        {
            using var exclusiveProbe = new FileStream(
                fullTargetPath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.None,
                bufferSize: 4096,
                FileOptions.None);
            if (!allowIdentityOverride && verifiedHandleId.IsValid)
            {
                var probeId = FileIdentityHelper.GetFromHandle(exclusiveProbe.SafeFileHandle);
                if (!probeId.IsValid || !verifiedHandleId.Matches(probeId))
                {
                    throw new InvalidOperationException(
                        $"Refusing operation on '{fullTargetPath}': file identity drifted during exclusive non-attachment verification (pinned={verifiedHandleId}, exclusive={probeId}, SR-17).");
                }
            }
            return false;
        }
        catch (InvalidOperationException)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                $"Cannot confirm detach state for '{fullTargetPath}': virtual disk attach query failed ({attachStatus.Diagnostic ?? $"Win32 error {attachStatus.Win32ErrorCode}"}) and exclusive non-attachment probe failed ({ex.Message}).",
                ex);
        }
    }

    private static bool HasSiblingCheckpointOrUndoReferencingVhdx(string fullVhdxPath)
    {
        var dir = Path.GetDirectoryName(fullVhdxPath);
        if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir))
        {
            return false;
        }

        foreach (var cpFile in Directory.EnumerateFiles(dir, $"*{ShrinkResumeCheckpoint.DefaultFileExtension}", SearchOption.TopDirectoryOnly))
        {
            if (ShrinkResumeCheckpoint.TryLoad(cpFile, out var cp, out _) && cp is not null)
            {
                if (string.Equals(Path.GetFullPath(cp.VhdxPath), fullVhdxPath, StringComparison.OrdinalIgnoreCase)
                    || (!string.IsNullOrWhiteSpace(cp.IsolatedWorkingVhdxPath)
                        && string.Equals(Path.GetFullPath(cp.IsolatedWorkingVhdxPath), fullVhdxPath, StringComparison.OrdinalIgnoreCase)))
                {
                    return true;
                }
            }
        }

        foreach (var undoFile in Directory.EnumerateFiles(dir, "*.shrink-*undo*", SearchOption.TopDirectoryOnly).Where(IsUndoJournalFileName))
        {
            var info = UndoJournal.Inspect(undoFile);
            if ((!string.IsNullOrWhiteSpace(info.TargetVhdxPath)
                    && string.Equals(Path.GetFullPath(info.TargetVhdxPath), fullVhdxPath, StringComparison.OrdinalIgnoreCase))
                || (!string.IsNullOrWhiteSpace(info.OriginalVhdxPath)
                    && string.Equals(Path.GetFullPath(info.OriginalVhdxPath), fullVhdxPath, StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }
        }

        return false;
    }

    private enum AssociatedCheckpointStatus
    {
        NoneFound,
        VerifiedMatch,
        CorruptedCheckpoint,
        IdentityOrTransactionMismatch,
        InvalidOrMissingWatermark
    }

    private sealed record AssociatedCheckpointResolution(
        AssociatedCheckpointStatus Status,
        ShrinkResumeCheckpoint? Checkpoint,
        string? CheckpointPath,
        string? FailureReason);

    /// <summary>
    /// SR-22: Resolves an associated <see cref="ShrinkResumeCheckpoint"/> for an undo journal by verifying
    /// <see cref="ShrinkResumeCheckpoint.TransactionId"/> and <see cref="ShrinkResumeCheckpoint.TargetFileIdentity"/>
    /// strictly match the WAL before extracting the rollback watermark. Any corrupted checkpoint, mismatched
    /// transaction/file identity, or unmet watermark fails closed rather than silently passing a null watermark!
    /// </summary>
    private static AssociatedCheckpointResolution ResolveAssociatedCheckpointForUndo(
        string fullUndoPath,
        UndoJournalHeaderInfo info,
        string effectiveTargetPath,
        string originalVhdxPath)
    {
        var dirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var undoDir = Path.GetDirectoryName(fullUndoPath);
        if (!string.IsNullOrEmpty(undoDir)) dirs.Add(undoDir);
        var targetDir = Path.GetDirectoryName(effectiveTargetPath);
        if (!string.IsNullOrEmpty(targetDir)) dirs.Add(targetDir);
        var origDir = Path.GetDirectoryName(originalVhdxPath);
        if (!string.IsNullOrEmpty(origDir)) dirs.Add(origDir);

        // Also check the checkpoint directory recorded in persistent ActiveFileTransactionRecord if present on disk.
        if (info.TargetFileIdentity.IsValid
            && FileIdentityHelper.TryGetActiveTransaction(info.TargetFileIdentity, out var activeTx, out _)
            && activeTx is not null
            && !string.IsNullOrWhiteSpace(activeTx.CheckpointPath)
            && File.Exists(activeTx.CheckpointPath))
        {
            var txCpDir = Path.GetDirectoryName(Path.GetFullPath(activeTx.CheckpointPath));
            if (!string.IsNullOrEmpty(txCpDir)) dirs.Add(txCpDir);
        }

        var fullEffective = Path.GetFullPath(effectiveTargetPath);
        var fullOrig = Path.GetFullPath(originalVhdxPath);
        var origFileName = Path.GetFileName(fullOrig);
        var targetFileName = Path.GetFileName(fullEffective);
        var undoBaseName = Path.GetFileName(fullUndoPath);
        if (undoBaseName.EndsWith(UndoJournal.DefaultFileExtension, StringComparison.OrdinalIgnoreCase))
        {
            undoBaseName = undoBaseName[..^UndoJournal.DefaultFileExtension.Length];
        }

        string? corruptedCpFile = null;
        string? corruptedCpErr = null;
        string? mismatchReason = null;

        foreach (var dir in dirs)
        {
            if (!Directory.Exists(dir)) continue;
            foreach (var cpFile in Directory.EnumerateFiles(dir, $"*{ShrinkResumeCheckpoint.DefaultFileExtension}", SearchOption.TopDirectoryOnly))
            {
                if (!ShrinkResumeCheckpoint.TryLoad(cpFile, out var cp, out var loadErr) || cp is null)
                {
                    var cpName = Path.GetFileName(cpFile);
                    var likelyAssociated = cpName.StartsWith(origFileName, StringComparison.OrdinalIgnoreCase)
                        || cpName.StartsWith(targetFileName, StringComparison.OrdinalIgnoreCase)
                        || (!string.IsNullOrWhiteSpace(undoBaseName) && cpName.StartsWith(undoBaseName, StringComparison.OrdinalIgnoreCase));
                    if (likelyAssociated && corruptedCpFile is null)
                    {
                        corruptedCpFile = cpFile;
                        corruptedCpErr = loadErr;
                    }
                    continue;
                }

                var matchesUndoPath = !string.IsNullOrWhiteSpace(cp.UndoJournalPath)
                    && string.Equals(Path.GetFullPath(cp.UndoJournalPath), fullUndoPath, StringComparison.OrdinalIgnoreCase);

                var cpOrig = Path.GetFullPath(cp.VhdxPath);
                var cpEff = cp.EffectiveVhdxPath;
                var matchesTargetPath = string.Equals(cpOrig, fullOrig, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(cpOrig, fullEffective, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(cpEff, fullOrig, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(cpEff, fullEffective, StringComparison.OrdinalIgnoreCase);
                var matchesTargetId = cp.TargetFileIdentity.IsValid
                    && info.TargetFileIdentity.IsValid
                    && cp.TargetFileIdentity.Matches(info.TargetFileIdentity);

                if (!matchesUndoPath && !matchesTargetPath && !matchesTargetId)
                {
                    continue;
                }

                // Ignore Stage 2 checkpoints here (handled by SR-03 gate before SR-22 watermark resolution).
                if (IsStage2Phase(cp.Phase))
                {
                    continue;
                }

                // Verify TransactionId binding (SR-22):
                // - If BOTH record TransactionId, they MUST match exactly!
                // - If checkpoint records TransactionId while WAL has none, refuse!
                if (cp.TransactionId != Guid.Empty)
                {
                    if (info.TransactionId == Guid.Empty || cp.TransactionId != info.TransactionId)
                    {
                        mismatchReason =
                            $"Checkpoint '{Path.GetFileName(cpFile)}' TransactionId ({cp.TransactionId}) does not match undo journal TransactionId ({info.TransactionId})";
                        continue;
                    }
                }

                // Verify TargetFileIdentity binding (SR-22):
                // - If BOTH record TargetFileIdentity, they MUST match exactly!
                // - If checkpoint records TargetFileIdentity while WAL has none, refuse!
                if (cp.TargetFileIdentity.IsValid)
                {
                    if (!info.TargetFileIdentity.IsValid || !cp.TargetFileIdentity.Matches(info.TargetFileIdentity))
                    {
                        mismatchReason =
                            $"Checkpoint '{Path.GetFileName(cpFile)}' TargetFileIdentity ({cp.TargetFileIdentity}) does not match undo journal TargetFileIdentity ({info.TargetFileIdentity})";
                        continue;
                    }
                }

                // If the checkpoint did not point at this WAL path directly, require it to at least share exact TransactionId + TargetFileIdentity!
                if (!matchesUndoPath && (cp.TransactionId == Guid.Empty || !cp.TargetFileIdentity.IsValid))
                {
                    mismatchReason =
                        $"Checkpoint '{Path.GetFileName(cpFile)}' targets the same VHDX without matching UndoJournalPath/TransactionId/TargetFileIdentity";
                    continue;
                }

                // Verified exact match! Now enforce watermark invariants.
                var watermark = Math.Max(cp.UndoJournalValidLengthBytes, cp.RequiredUndoJournalLengthBytes);
                if (info.ValidEntryCount > 0 && cp.Phase != ShrinkResumePhase.Stage1IsolatingTarget && watermark <= 0)
                {
                    return new AssociatedCheckpointResolution(
                        AssociatedCheckpointStatus.InvalidOrMissingWatermark,
                        cp,
                        cpFile,
                        $"Matched checkpoint '{Path.GetFileName(cpFile)}' (phase={cp.Phase}) has missing/zero WAL watermark while undo journal contains {info.ValidEntryCount} frame(s)");
                }

                if (watermark > 0 && info.LastValidOffset < watermark)
                {
                    return new AssociatedCheckpointResolution(
                        AssociatedCheckpointStatus.InvalidOrMissingWatermark,
                        cp,
                        cpFile,
                        $"Undo journal verified length ({info.LastValidOffset:N0} B) is shorter than checkpoint '{Path.GetFileName(cpFile)}' watermark ({watermark:N0} B)");
                }

                return new AssociatedCheckpointResolution(AssociatedCheckpointStatus.VerifiedMatch, cp, cpFile, null);
            }
        }

        if (mismatchReason is not null)
        {
            return new AssociatedCheckpointResolution(
                AssociatedCheckpointStatus.IdentityOrTransactionMismatch,
                null,
                null,
                mismatchReason);
        }

        if (corruptedCpFile is not null)
        {
            return new AssociatedCheckpointResolution(
                AssociatedCheckpointStatus.CorruptedCheckpoint,
                null,
                corruptedCpFile,
                $"Associated checkpoint '{Path.GetFileName(corruptedCpFile)}' could not be parsed ({corruptedCpErr ?? "corrupted"})");
        }

        return new AssociatedCheckpointResolution(AssociatedCheckpointStatus.NoneFound, null, null, null);
    }

    private static bool IsUndoJournalFileName(string p) =>
        p.EndsWith(UndoJournal.DefaultFileExtension, StringComparison.OrdinalIgnoreCase)
        || p.EndsWith(UndoJournal.CompactUndoExtension, StringComparison.OrdinalIgnoreCase)
        || p.EndsWith(".shrink-undo.journal", StringComparison.OrdinalIgnoreCase);

    public bool CleanupUndoJournal(string undoJournalPath) =>
        CleanupUndoJournal(undoJournalPath, forceAllowCorruptOrPending: false);

    /// <summary>
    /// Deletes an undo journal ONLY when it is verified intact, complete, empty (0 valid pre-image records),
    /// and NOT an orphaned Stage 2 mini-WAL (SR-22). Corrupted, truncated, non-empty, or orphaned mini-WAL
    /// journals are preserved and rejected unless <paramref name="forceAllowCorruptOrPending"/> is explicitly true.
    /// </summary>
    public bool CleanupUndoJournal(string undoJournalPath, bool forceAllowCorruptOrPending)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(undoJournalPath);
        PrivilegeManager.ThrowIfUnrestoredTemporaryPrivilege();
        var fullPath = Path.GetFullPath(undoJournalPath);
        if (!IsUndoJournalFileName(fullPath))
        {
            throw new ArgumentException($"Refusing to delete file that does not match undo journal pattern: '{fullPath}'.", nameof(undoJournalPath));
        }

        if (!File.Exists(fullPath))
        {
            return false;
        }

        var info = UndoJournal.Inspect(fullPath);
        if (!forceAllowCorruptOrPending)
        {
            var isMiniWal = info.JournalKind == UndoJournalKind.Stage2MiniBatUndo
                || fullPath.EndsWith(UndoJournal.CompactUndoExtension, StringComparison.OrdinalIgnoreCase);
            if (!info.IsHeaderValid || !info.IsComplete || info.IntegrityStatus != UndoJournalIntegrityStatus.Valid
                || info.ValidEntryCount > 0 || isMiniWal)
            {
                throw new InvalidOperationException(
                    $"MANUAL REVIEW REQUIRED: Refusing to auto-delete undo journal '{fullPath}' " +
                    $"(headerValid={info.IsHeaderValid}, complete={info.IsComplete}, status={info.IntegrityStatus}, entries={info.ValidEntryCount}, kind={info.JournalKind}).");
            }
        }

        File.Delete(fullPath);
        if (info.IsHeaderValid)
        {
            TryUnregisterActiveTransactionIfSettled(info.TargetFileIdentity, info.TransactionId, requireNoRemainingArtifacts: true);
        }
        return true;
    }

    /// <summary>
    /// Safely deletes a stale or abandoned .shrink-resume.json checkpoint file without ever touching
    /// any associated .shrink-undo journal that may still be needed for rollback.
    /// </summary>
    public bool CleanupResumeCheckpoint(string checkpointPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(checkpointPath);
        PrivilegeManager.ThrowIfUnrestoredTemporaryPrivilege();
        var fullPath = Path.GetFullPath(checkpointPath);
        if (!fullPath.EndsWith(ShrinkResumeCheckpoint.DefaultFileExtension, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException(
                $"Refusing to delete file that does not match '{ShrinkResumeCheckpoint.DefaultFileExtension}' pattern: '{fullPath}'.",
                nameof(checkpointPath));
        }

        if (!File.Exists(fullPath))
        {
            return false;
        }

        ShrinkResumeCheckpoint.TryLoad(fullPath, out var loadedCp, out _);
        ShrinkResumeCheckpoint.TryDelete(fullPath);
        var deleted = !File.Exists(fullPath);
        if (deleted && loadedCp is not null)
        {
            TryUnregisterActiveTransactionIfSettled(loadedCp.TargetFileIdentity, loadedCp.TransactionId, requireNoRemainingArtifacts: true);
        }
        return deleted;
    }

    private static void TryUnregisterActiveTransactionIfSettled(
        FileIdentityInfo targetIdentity,
        Guid transactionId,
        bool requireNoRemainingArtifacts)
    {
        if (!targetIdentity.IsValid)
        {
            return;
        }

        if (!FileIdentityHelper.TryGetActiveTransaction(targetIdentity, out var existing, out var readErr)
            || readErr is not null
            || existing is null)
        {
            return;
        }

        if (transactionId != Guid.Empty && existing.TransactionId != transactionId)
        {
            return;
        }

        if (requireNoRemainingArtifacts
            && FileIdentityHelper.HasUnresolvedArtifactsForActiveTransaction(existing, out _, out _))
        {
            return;
        }

        var expectedTxId = transactionId != Guid.Empty ? transactionId : existing.TransactionId;
        FileIdentityHelper.UnregisterActiveTransaction(targetIdentity, expectedTxId);
    }

    private static void CleanupAssociatedCheckpointsAfterRollback(
        string undoJournalPath,
        string targetVhdxPath,
        Guid transactionId,
        FileIdentityInfo targetFileIdentity)
    {
        var dirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var undoDir = Path.GetDirectoryName(undoJournalPath);
        var targetDir = Path.GetDirectoryName(targetVhdxPath);
        if (!string.IsNullOrEmpty(undoDir) && Directory.Exists(undoDir)) dirs.Add(undoDir);
        if (!string.IsNullOrEmpty(targetDir) && Directory.Exists(targetDir)) dirs.Add(targetDir);

        var fullUndo = Path.GetFullPath(undoJournalPath);
        var fullTarget = Path.GetFullPath(targetVhdxPath);

        foreach (var dir in dirs)
        {
            foreach (var cpFile in Directory.EnumerateFiles(dir, $"*{ShrinkResumeCheckpoint.DefaultFileExtension}", SearchOption.TopDirectoryOnly))
            {
                if (ShrinkResumeCheckpoint.TryLoad(cpFile, out var cp, out _) && cp is not null)
                {
                    if (IsStage2Phase(cp.Phase))
                    {
                        continue;
                    }
                    if (transactionId != Guid.Empty && cp.TransactionId != Guid.Empty && cp.TransactionId != transactionId)
                    {
                        continue;
                    }
                    if (targetFileIdentity.IsValid && cp.TargetFileIdentity.IsValid && !targetFileIdentity.Matches(cp.TargetFileIdentity))
                    {
                        continue;
                    }

                    var matchesUndo = !string.IsNullOrWhiteSpace(cp.UndoJournalPath)
                        && string.Equals(Path.GetFullPath(cp.UndoJournalPath), fullUndo, StringComparison.OrdinalIgnoreCase);
                    var matchesTarget = !string.IsNullOrWhiteSpace(cp.VhdxPath)
                        && string.Equals(Path.GetFullPath(cp.VhdxPath), fullTarget, StringComparison.OrdinalIgnoreCase);
                    if (matchesUndo || matchesTarget)
                    {
                        ShrinkResumeCheckpoint.TryDelete(cpFile);
                    }
                }
            }
        }
    }

    public RecoveryActionResult CleanupOrphanStagingFiles(
        IReadOnlyList<string> stagingFilePaths,
        IReadOnlySet<string>? protectedPaths = null) =>
        CleanupOrphanStagingFiles(stagingFilePaths, protectedPaths, protectedFileIdentities: null);

    public RecoveryActionResult CleanupOrphanStagingFiles(
        IReadOnlyList<string> stagingFilePaths,
        IReadOnlySet<string>? protectedPaths,
        IReadOnlySet<string>? protectedFileIdentities)
    {
        var candidates = new List<ApprovedStagingCleanupCandidate>(stagingFilePaths.Count);
        foreach (var rawPath in stagingFilePaths)
        {
            var full = Path.GetFullPath(rawPath);
            var id = File.Exists(full) ? FileIdentityHelper.TryGetFromPath(full) : default;
            candidates.Add(new ApprovedStagingCleanupCandidate(
                Path: full,
                ApprovedFileIdentity: id,
                SourceVhdxPath: null,
                SourceDirectory: null));
        }

        return CleanupOrphanStagingFilesInternal(candidates, protectedPaths, protectedFileIdentities);
    }

    internal RecoveryActionResult CleanupOrphanStagingFilesInternal(
        IReadOnlyList<ApprovedStagingCleanupCandidate> stagingCandidates,
        IReadOnlySet<string>? protectedPaths,
        IReadOnlySet<string>? protectedFileIdentities)
    {
        PrivilegeManager.ThrowIfUnrestoredTemporaryPrivilege();
        var cleaned = new List<string>();
        var notes = new List<string>();

        foreach (var candidate in stagingCandidates)
        {
            var full = Path.GetFullPath(candidate.Path);
            var fileName = Path.GetFileName(full);

            if (!fileName.Contains(".shrink-staging-", StringComparison.OrdinalIgnoreCase)
                || !fileName.EndsWith(".vhdx", StringComparison.OrdinalIgnoreCase))
            {
                notes.Add($"Skipped '{full}': does not match safe '.shrink-staging-*.vhdx' pattern.");
                continue;
            }

            if (protectedPaths is not null && protectedPaths.Contains(full))
            {
                notes.Add($"Skipped '{full}': referenced by an active incomplete transaction. Roll back or complete the transaction first.");
                continue;
            }

            if (!File.Exists(full))
            {
                continue;
            }

            if (!candidate.ApprovedFileIdentity.IsValid)
            {
                notes.Add($"DRIFT_REJECTED: Refusing to delete staging file '{full}': missing valid ApprovedFileIdentity binding (SR-21).");
                continue;
            }

            // Preliminary provenance discovery to assemble the FULL cross-process lease set (staging + source VHDX, R2-07).
            var prelimProv = EvaluateStagingProvenanceAndActivity(
                full,
                explicitTargetPath: candidate.SourceVhdxPath,
                knownJournals: null,
                extraScanDirs: string.IsNullOrWhiteSpace(candidate.SourceDirectory) ? null : [candidate.SourceDirectory]);

            if (!prelimProv.ProvenanceVerified)
            {
                notes.Add($"PROVENANCE_UNVERIFIED / MANUAL REVIEW REQUIRED: Refusing to delete staging file '{full}': {prelimProv.DiagnosticReason}");
                continue;
            }

            var leaseKeys = new HashSet<string>(StringComparer.Ordinal)
            {
                FileIdentityHelper.FormatCanonicalIdentityKey(candidate.ApprovedFileIdentity)
            };
            var liveIdBeforeLease = FileIdentityHelper.TryGetFromPath(full);
            if (!liveIdBeforeLease.IsValid || !candidate.ApprovedFileIdentity.Matches(liveIdBeforeLease))
            {
                notes.Add($"DRIFT_REJECTED: Staging file '{full}' identity drifted before lock acquisition (approved={candidate.ApprovedFileIdentity}, live={liveIdBeforeLease}); preserved untouched (SR-21).");
                continue;
            }

            var resolvedSourceVhdx = prelimProv.SourceVhdxPath ?? candidate.SourceVhdxPath;
            if (!string.IsNullOrWhiteSpace(resolvedSourceVhdx) && File.Exists(resolvedSourceVhdx))
            {
                var srcId = FileIdentityHelper.TryGetFromPath(resolvedSourceVhdx);
                if (srcId.IsValid)
                {
                    leaseKeys.Add(FileIdentityHelper.FormatCanonicalIdentityKey(srcId));
                }
            }

            // R2-07: Check persistent Unknown-state barriers unconditionally, then acquire ALL target+source lease keys
            // not already held by the enclosing execution scope so re-verification, detach, and same-handle delete
            // run inside ONE atomic locked critical section!
            if (CrossProcessTargetLease.HasPersistentUnknownState(leaseKeys, out var unknownKey, out _))
            {
                notes.Add($"Skipped '{full}': target or source '{unknownKey}' is locked by a persistent cross-process Unknown-state barrier.");
                continue;
            }

            var keysToAcquire = leaseKeys
                .Where(k => !CrossProcessTargetLease.IsKeyCoveredByExecutionScope(k))
                .OrderBy(k => k, StringComparer.Ordinal)
                .ToList();

            CrossProcessTargetLease.CrossProcessTargetLeaseHandle? criticalSectionLease = null;
            if (keysToAcquire.Count > 0
                && !CrossProcessTargetLease.TryAcquire(keysToAcquire, out criticalSectionLease, out _))
            {
                notes.Add($"Skipped '{full}': staging file or its source VHDX is currently held by an active cross-process lease.");
                continue;
            }

            try
            {
                using var leaseScope = criticalSectionLease is { LockedKeys.Count: > 0 }
                    ? CrossProcessTargetLease.EnterExecutionScope(criticalSectionLease.LockedKeys)
                    : null;

                // Re-verify protected file identities, provenance, corrupted journals, and active transactions UNDER the held lease!
                var approvedIdStr = FormatFileIdentity(candidate.ApprovedFileIdentity);
                if (protectedFileIdentities is not null
                    && !string.IsNullOrEmpty(approvedIdStr)
                    && protectedFileIdentities.Contains(approvedIdStr))
                {
                    notes.Add($"Skipped '{full}': file identity ({approvedIdStr}) is referenced by an active transaction.");
                    continue;
                }

                var verifiedProv = EvaluateStagingProvenanceAndActivity(
                    full,
                    explicitTargetPath: resolvedSourceVhdx,
                    knownJournals: null,
                    extraScanDirs: string.IsNullOrWhiteSpace(candidate.SourceDirectory) ? null : [candidate.SourceDirectory]);
                if (!verifiedProv.ProvenanceVerified)
                {
                    notes.Add($"PROVENANCE_UNVERIFIED / MANUAL REVIEW REQUIRED: Refusing to delete staging file '{full}': {verifiedProv.DiagnosticReason}");
                    continue;
                }
                if (verifiedProv.SourceDirectoryHasCorruptedJournal)
                {
                    notes.Add($"Skipped '{full}': staging or source directory contains a corrupted swap journal requiring manual review.");
                    continue;
                }
                if (verifiedProv.ReferencedByActiveTransaction)
                {
                    notes.Add($"Skipped '{full}': referenced by an active incomplete transaction in '{verifiedProv.SourceDirectory ?? Path.GetDirectoryName(full)}'.");
                    continue;
                }
                if (verifiedProv.ContendedByCrossProcessLease)
                {
                    notes.Add($"Skipped '{full}': staging file or its source VHDX is currently held by an active cross-process lease.");
                    continue;
                }

                // SR-21: Optional deterministic test hook to simulate path/identity swap right before final detach/delete.
                BeforeFinalStagingDeleteHookForTest?.Invoke(full);

                // SR-17 & SR-21: Verify ApprovedFileIdentity on a pinned open file handle and detach via
                // IVerifiedVirtualDiskHandle (never blind path Detach!).
                var detachedByUs = false;
                try
                {
                    detachedByUs = VerifyTargetAndDetachPinnedIfAttached(
                        full,
                        candidate.ApprovedFileIdentity,
                        additionalVerifyOnOpenStream: null,
                        allowIdentityOverride: false);
                    if (detachedByUs)
                    {
                        notes.Add($"Detached orphan staging VHDX '{full}' via verified handle prior to deletion.");
                    }
                }
                catch (InvalidOperationException driftEx)
                {
                    notes.Add($"DRIFT_REJECTED: Refused to detach/delete staging file '{full}': {driftEx.Message}");
                    continue;
                }

                // SR-21: Delete ONLY via same-handle FileDispositionInfo after verifying ApprovedFileIdentity on the open exclusive handle!
                if (!TransactionalSwapManager.TryDeleteVerifiedFileByIdentity(full, candidate.ApprovedFileIdentity, out var deleteDiag))
                {
                    notes.Add($"DRIFT_REJECTED: Refused to delete staging file '{full}' (detached={detachedByUs}): {deleteDiag}");
                    continue;
                }

                var provSidecar = GetStagingProvenanceSidecarPath(full);
                if (File.Exists(provSidecar))
                {
                    try { File.Delete(provSidecar); } catch { /* best effort */ }
                }
                cleaned.Add(full);
            }
            finally
            {
                criticalSectionLease?.Dispose();
            }
        }

        return new RecoveryActionResult(Array.Empty<string>(), cleaned, notes);
    }
}
