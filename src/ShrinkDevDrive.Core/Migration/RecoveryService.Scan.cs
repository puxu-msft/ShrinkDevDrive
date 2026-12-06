using ShrinkDevDrive.Core.InPlace;
using ShrinkDevDrive.Core.InPlace.Vhdx;
using ShrinkDevDrive.Core.Ipc;

namespace ShrinkDevDrive.Core.Migration;

public sealed partial class RecoveryService
{
    private RecoveryScanResult ExecuteScopedScan(RecoveryScanContext ctx)
    {
        var full = ctx.InputFullPath;
        var scanDir = ctx.ScanDir;
        var scanScope = ctx.ScanScope;
        var searchOption = ctx.SearchOption;
        var singleJournalFilter = ctx.SingleJournalFilter;
        var singleUndoFilter = ctx.SingleUndoFilter;
        var singleCheckpointFilter = ctx.SingleCheckpointFilter;
        var singleVhdxTargetPath = ctx.SingleVhdxTargetPath;
        var vhdxBasePrefix = ctx.VhdxBasePrefix;

        var journals = new List<DiscoveredJournal>();
        var undoJournals = new List<DiscoveredUndoJournal>();
        var resumeCheckpoints = new List<DiscoveredResumeCheckpoint>();
        var stagingFiles = new List<OrphanStagingFile>();
        var backups = new List<RetainedBackupFile>();

        var singleVhdxIdentity = singleVhdxTargetPath is not null && File.Exists(singleVhdxTargetPath)
            ? FileIdentityHelper.TryGetFromPath(singleVhdxTargetPath)
            : default;

        // 1. Discover rebuild swap journals (.shrink-journal.json) strictly scoped (SR-19 & SR-21)
        IEnumerable<string> journalCandidates;
        if (singleJournalFilter is not null)
        {
            journalCandidates = [singleJournalFilter];
        }
        else if (scanScope == RecoveryScanScope.SingleArtifactFile)
        {
            journalCandidates = [];
        }
        else if (scanScope == RecoveryScanScope.SingleVhdxFile && singleVhdxTargetPath is not null)
        {
            var directJ = singleVhdxTargetPath + ".shrink-journal.json";
            journalCandidates = File.Exists(directJ) ? [directJ] : [];
        }
        else
        {
            journalCandidates = Directory.EnumerateFiles(scanDir, "*.shrink-journal.json", searchOption).ToArray();
        }

        var activeJournalReferencedPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var jPath in journalCandidates.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var journalArtifactId = TryGetFileIdentityString(jPath);
            if (!TransactionalSwapManager.TryReadAndVerifyJournal(jPath, out var parsed, out var parseErr) || parsed is null)
            {
                // SR-19 & R2-04: Corrupted, unreadable, unknown SchemaVersion, or unknown-state swap journals
                // MUST enter NeedsManualReview isolation (never silently skipped or auto-rolled back!).
                var placeholder = new SwapJournal(
                    OriginalPath: singleVhdxTargetPath ?? jPath,
                    NewPath: string.Empty,
                    BackupPath: string.Empty,
                    State: SwapTransactionState.Prepared,
                    UpdatedUtc: File.GetLastWriteTimeUtc(jPath));
                journals.Add(new DiscoveredJournal(
                    JournalPath: jPath,
                    Journal: placeholder,
                    OriginalExists: false,
                    NewExists: false,
                    BackupExists: false,
                    NeedsRollback: false,
                    RecommendedAction: $"MANUAL REVIEW REQUIRED: Swap journal '{Path.GetFileName(jPath)}' is corrupted, unsupported, or failed verification ({parseErr}); preserved and excluded from automatic cleanup.",
                    IsCorrupted: true,
                    NeedsManualReview: true,
                    CorruptionReason: parseErr,
                    ArtifactFileIdentity: journalArtifactId));
                continue;
            }

            var origExists = File.Exists(parsed.OriginalPath);
            var newExists = File.Exists(parsed.NewPath);
            var backupExists = File.Exists(parsed.BackupPath);

            // SR-19: Reconcile actual file positions alongside persisted state (never mark missing original as safe to clean!)
            var isMidMoveState = parsed.State is SwapTransactionState.MovingOriginalToBackup
                or SwapTransactionState.OriginalBackedUp
                or SwapTransactionState.MovingNewToOriginal
                or SwapTransactionState.Swapped;
            var needsRollback = (isMidMoveState && (!origExists || backupExists))
                || (parsed.State == SwapTransactionState.Prepared && !origExists && backupExists);
            var needsManualReview = (!origExists && !backupExists && parsed.State != SwapTransactionState.Committed);

            if (needsRollback || needsManualReview || isMidMoveState || parsed.State == SwapTransactionState.Prepared)
            {
                if (!string.IsNullOrWhiteSpace(parsed.NewPath)) activeJournalReferencedPaths.Add(Path.GetFullPath(parsed.NewPath));
                if (!string.IsNullOrWhiteSpace(parsed.BackupPath)) activeJournalReferencedPaths.Add(Path.GetFullPath(parsed.BackupPath));
            }

            var needsCommittedCleanupRetry = parsed.State == SwapTransactionState.Committed
                && (parsed.CommittedCleanupPending
                    || (parsed.DeleteBackupOnCommit && backupExists)
                    || (!string.IsNullOrWhiteSpace(parsed.PartialPath) && File.Exists(parsed.PartialPath)));

            var recommended = needsManualReview
                ? "MANUAL REVIEW REQUIRED: Both original and backup VHDX are missing for an uncommitted swap journal; do not delete automatically."
                : needsRollback
                    ? $"Rollback required ({parsed.State}): reconcile replacement/backup and restore original VHDX."
                    : needsCommittedCleanupRetry
                        ? "Swap already committed with pending post-commit cleanup; retry idempotent cleanup to remove owned copies and finalize journal (never rolls back)."
                        : parsed.State switch
                        {
                            SwapTransactionState.Prepared => "Swap never moved original file; safe to clean up staging file and stale journal.",
                            SwapTransactionState.RolledBack => "Already rolled back; safe to delete journal and any leftover staging file.",
                            SwapTransactionState.Committed => "Already committed; stale journal can be deleted.",
                            _ => "MANUAL REVIEW REQUIRED: Inspect manually."
                        };

            var targetIdentityStr = FormatFileIdentity(parsed.OriginalFileIdentity)
                ?? (origExists ? TryGetFileIdentityString(parsed.OriginalPath) : null);
            var txIdStr = parsed.TransactionId != Guid.Empty ? parsed.TransactionId.ToString("D") : null;

            journals.Add(new DiscoveredJournal(
                JournalPath: jPath,
                Journal: parsed,
                OriginalExists: origExists,
                NewExists: newExists,
                BackupExists: backupExists,
                NeedsRollback: needsRollback,
                RecommendedAction: recommended,
                IsCorrupted: false,
                NeedsManualReview: needsManualReview,
                ArtifactFileIdentity: journalArtifactId,
                TargetFileIdentity: targetIdentityStr,
                TransactionId: txIdStr,
                NeedsCommittedCleanupRetry: needsCommittedCleanupRetry));
        }

        // 1b. Discover in-place ReFS undo journals (*.shrink-undo / *.shrink-undo.journal / *.shrink-compact-undo)
        //     In SingleVhdxFile scope, match ONLY journals whose recorded TargetVhdxPath or FileIdentity belongs to THIS VHDX (SR-21)!
        IEnumerable<string> undoCandidates;
        if (singleUndoFilter is not null)
        {
            undoCandidates = [singleUndoFilter];
        }
        else if (scanScope == RecoveryScanScope.SingleArtifactFile)
        {
            undoCandidates = [];
        }
        else if (scanScope == RecoveryScanScope.SingleVhdxFile && singleVhdxTargetPath is not null)
        {
            var matchedUndos = new List<string>();
            var directNames = new[]
            {
                singleVhdxTargetPath + UndoJournal.DefaultFileExtension,
                singleVhdxTargetPath + UndoJournal.CompactUndoExtension,
                singleVhdxTargetPath + ".shrink-undo.journal"
            };
            foreach (var d in directNames)
            {
                if (File.Exists(d)) matchedUndos.Add(d);
            }

            var expectedIsolatedStem = $"{Path.GetFileNameWithoutExtension(singleVhdxTargetPath)}.shrink-inprogress-";
            foreach (var candidate in Directory.EnumerateFiles(scanDir, "*.shrink-*undo*", SearchOption.TopDirectoryOnly).Where(IsUndoJournalFileName))
            {
                if (matchedUndos.Contains(candidate, StringComparer.OrdinalIgnoreCase)) continue;
                var info = UndoJournal.Inspect(candidate);
                var matchesPath = (!string.IsNullOrWhiteSpace(info.TargetVhdxPath)
                        && (string.Equals(Path.GetFullPath(info.TargetVhdxPath), singleVhdxTargetPath, StringComparison.OrdinalIgnoreCase)
                            || (string.Equals(Path.GetDirectoryName(Path.GetFullPath(info.TargetVhdxPath)), scanDir, StringComparison.OrdinalIgnoreCase)
                                && Path.GetFileName(info.TargetVhdxPath).StartsWith(expectedIsolatedStem, StringComparison.OrdinalIgnoreCase))))
                    || (!string.IsNullOrWhiteSpace(info.OriginalVhdxPath)
                        && string.Equals(Path.GetFullPath(info.OriginalVhdxPath), singleVhdxTargetPath, StringComparison.OrdinalIgnoreCase));
                var matchesId = singleVhdxIdentity.IsValid && info.TargetFileIdentity.IsValid && singleVhdxIdentity.Matches(info.TargetFileIdentity);
                if (matchesPath || matchesId)
                {
                    matchedUndos.Add(candidate);
                }
            }
            undoCandidates = matchedUndos;
        }
        else
        {
            undoCandidates = Directory.EnumerateFiles(scanDir, "*.shrink-*undo*", searchOption)
                .Where(IsUndoJournalFileName);
        }

        foreach (var uPath in undoCandidates.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var info = UndoJournal.Inspect(uPath);
            var resolvedTargetPath = !string.IsNullOrWhiteSpace(info.TargetVhdxPath) && File.Exists(info.TargetVhdxPath)
                ? Path.GetFullPath(info.TargetVhdxPath)
                : !string.IsNullOrWhiteSpace(info.OriginalVhdxPath) && File.Exists(info.OriginalVhdxPath)
                    ? Path.GetFullPath(info.OriginalVhdxPath)
                    : info.TargetVhdxPath;
            var targetExists = !string.IsNullOrWhiteSpace(resolvedTargetPath) && File.Exists(resolvedTargetPath);
            var targetAttached = targetExists && !string.IsNullOrEmpty(_vhdx.TryGetPhysicalPath(resolvedTargetPath!));

            // SR-02: Fail-closed file identity AND VHDX header generation check matching UndoJournal.Rollback!
            var hasValidJournalIdentity = info.TargetFileIdentity.IsValid;
            var identityMatches = false;
            if (targetExists && hasValidJournalIdentity)
            {
                var liveId = FileIdentityHelper.TryGetFromPath(resolvedTargetPath!);
                identityMatches = liveId.IsValid && info.TargetFileIdentity.Matches(liveId);
            }

            var generationOk = true;
            string? generationMismatchReason = null;
            if (targetExists && identityMatches && info.IsHeaderValid && info.IsComplete)
            {
                generationOk = UndoJournal.TryVerifyTargetGenerationReadOnly(info, resolvedTargetPath!, out generationMismatchReason);
            }

            var isOrphanCompactMiniWal = info.JournalKind == UndoJournalKind.Stage2MiniBatUndo
                || uPath.EndsWith(UndoJournal.CompactUndoExtension, StringComparison.OrdinalIgnoreCase);

            // SR-03 recovery consistency gate: If a persisted Stage 2 checkpoint exists for the same target VHDX,
            // Stage 1 has ALREADY committed — NEVER restore auto-rollback eligibility to an old Stage 1 .shrink-undo,
            // even if live fingerprint mismatches or the VHDX cannot be read right now!
            string supersedingCpPath = string.Empty;
            ShrinkResumePhase supersedingPhase = default;
            bool supersedingFpVerified = false;
            string? supersedingDetail = null;
            var supersededByStage2 = !isOrphanCompactMiniWal
                && targetExists
                && TryFindSupersedingStage2Checkpoint(
                    uPath,
                    resolvedTargetPath!,
                    info.OriginalVhdxPath,
                    info.TargetFileIdentity,
                    out supersedingCpPath,
                    out supersedingPhase,
                    out supersedingFpVerified,
                    out supersedingDetail);

            // SR-22: Verify any associated checkpoint's TransactionId, TargetFileIdentity, and WAL watermark!
            // If an associated checkpoint is corrupted/unreadable, mismatched, or has an unmet watermark,
            // refuse blind null-watermark auto-replay and flag NeedsManualReview!
            AssociatedCheckpointResolution? checkpointAssoc = null;
            if (!isOrphanCompactMiniWal && !supersededByStage2 && info.IsHeaderValid && targetExists)
            {
                var origForAssoc = !string.IsNullOrWhiteSpace(info.OriginalVhdxPath)
                    ? Path.GetFullPath(info.OriginalVhdxPath)
                    : resolvedTargetPath!;
                checkpointAssoc = ResolveAssociatedCheckpointForUndo(uPath, info, resolvedTargetPath!, origForAssoc);
            }
            var checkpointWatermarkInvalid = checkpointAssoc is
            {
                Status: AssociatedCheckpointStatus.CorruptedCheckpoint
                    or AssociatedCheckpointStatus.IdentityOrTransactionMismatch
                    or AssociatedCheckpointStatus.InvalidOrMissingWatermark
            };

            // SR-22 & SR-02 & SR-03: Corrupted, truncated, unsealed, unbound/identity-mismatched, generation-diverged,
            // missing-target, superseded-by-Stage-2, checkpoint-watermark-invalid, or orphaned mini-WAL journals
            // MUST be flagged NeedsManualReview=true and NEVER auto-replayed or auto-deleted!
            var isCorruptOrIncomplete = !info.IsHeaderValid || !info.IsComplete || info.IntegrityStatus != UndoJournalIntegrityStatus.Valid
                || (info.RequiresCompletionSeal && !info.IsSealed);
            var needsManualReview = isCorruptOrIncomplete || !targetExists || !hasValidJournalIdentity || !identityMatches
                || !generationOk || isOrphanCompactMiniWal || supersededByStage2 || checkpointWatermarkInvalid;
            var needsRollback = !needsManualReview && info.ValidEntryCount > 0;

            var advice = !info.IsHeaderValid
                ? $"MANUAL REVIEW REQUIRED: Corrupted undo journal header ({info.FirstErrorMessage}); preserved and excluded from automatic cleanup."
                : info.RequiresCompletionSeal && !info.IsSealed
                    ? $"MANUAL REVIEW REQUIRED: Undo journal is missing its required SDDEND completion seal (validOffset={info.LastValidOffset:N0}); preserved and excluded from automatic cleanup."
                    : !info.IsComplete
                        ? $"MANUAL REVIEW REQUIRED: Undo journal has {info.IntegrityStatus} at offset {info.FirstErrorOffset:N0} ({info.FirstErrorMessage}); preserved and excluded from automatic cleanup."
                        : !targetExists
                            ? "MANUAL REVIEW REQUIRED: Target VHDX not found at recorded working or original path; preserved until manually verified."
                            : !hasValidJournalIdentity
                                ? "MANUAL REVIEW REQUIRED: Undo journal does not record a valid OS file identity (legacy or unbound WAL); refusing automatic rollback or deletion (SR-02)."
                                : !identityMatches
                                    ? "MANUAL REVIEW REQUIRED: Target VHDX file identity does not match journal header (file may have been replaced); refusing automatic rollback or deletion."
                                    : supersededByStage2
                                        ? $"MANUAL REVIEW REQUIRED: Superseded Stage 1 undo journal — Stage 1 already committed and a persisted Stage 2 checkpoint ({supersedingPhase}: '{Path.GetFileName(supersedingCpPath)}', fingerprintVerified={supersedingFpVerified}{(string.IsNullOrWhiteSpace(supersedingDetail) ? string.Empty : $", {supersedingDetail}")}) exists; refusing replay (SR-03). Resume Stage 2 or manually inspect/clean this expired WAL."
                                        : checkpointWatermarkInvalid
                                            ? $"MANUAL REVIEW REQUIRED: Associated checkpoint verification failed ({checkpointAssoc!.FailureReason}); refusing automatic rollback without verified watermark and preserving all artifacts (SR-22)."
                                            : !generationOk
                                                ? $"MANUAL REVIEW REQUIRED: Target VHDX generation/length diverged from undo journal ({generationMismatchReason}); refusing automatic rollback."
                                                : isOrphanCompactMiniWal
                                                    ? "MANUAL REVIEW REQUIRED: Orphaned Stage 2 mini-WAL (.shrink-compact-undo) detected; resume via checkpoint or inspect VHDX manually before cleaning."
                                                    : info.ValidEntryCount == 0
                                                        ? "Valid empty undo journal (aborted before mutating VHDX); safe to delete."
                                                        : targetAttached
                                                            ? "Incomplete in-place shrink detected; detach target VHDX and roll back undo journal to restore byte-identical original."
                                                            : "Incomplete in-place shrink detected; roll back undo journal to restore byte-identical original VHDX.";

            var undoArtifactId = TryGetFileIdentityString(uPath);
            var undoTargetId = FormatFileIdentity(info.TargetFileIdentity)
                ?? (targetExists ? TryGetFileIdentityString(resolvedTargetPath) : null);
            var undoTxId = info.TransactionId != Guid.Empty ? info.TransactionId.ToString("D") : null;

            undoJournals.Add(new DiscoveredUndoJournal(
                JournalPath: info.JournalPath,
                TargetVhdxPath: resolvedTargetPath,
                OriginalFileLengthBytes: info.OriginalFileLength,
                JournalSizeBytes: info.JournalFileSizeBytes,
                CreatedUtc: info.CreatedUtc,
                ValidEntryCount: info.ValidEntryCount,
                IsHeaderValid: info.IsHeaderValid,
                TargetExists: targetExists,
                TargetIsAttached: targetAttached,
                NeedsRollback: needsRollback,
                RecommendedAction: advice,
                NeedsManualReview: needsManualReview,
                IntegrityStatus: info.IntegrityStatus,
                LastValidOffset: info.LastValidOffset,
                JournalKind: info.JournalKind,
                ArtifactFileIdentity: undoArtifactId,
                TargetFileIdentity: undoTargetId,
                TransactionId: undoTxId,
                OriginalVhdxPath: info.OriginalVhdxPath));
        }

        // 1c. Discover resumable in-place shrink checkpoints (*.shrink-resume.json) strictly scoped (SR-21 & R2-02)
        IEnumerable<string> checkpointCandidates;
        if (singleCheckpointFilter is not null)
        {
            checkpointCandidates = [singleCheckpointFilter];
        }
        else if (scanScope == RecoveryScanScope.SingleArtifactFile)
        {
            checkpointCandidates = [];
        }
        else if (scanScope == RecoveryScanScope.SingleVhdxFile && singleVhdxTargetPath is not null)
        {
            var matchedCps = new List<string>();
            var directCp = singleVhdxTargetPath + ShrinkResumeCheckpoint.DefaultFileExtension;
            if (File.Exists(directCp)) matchedCps.Add(directCp);
            foreach (var candidate in Directory.EnumerateFiles(scanDir, $"*{ShrinkResumeCheckpoint.DefaultFileExtension}", SearchOption.TopDirectoryOnly))
            {
                if (matchedCps.Contains(candidate, StringComparer.OrdinalIgnoreCase)) continue;
                if (ShrinkResumeCheckpoint.TryLoad(candidate, out var cp, out _) && cp is not null)
                {
                    var matchesOrig = string.Equals(Path.GetFullPath(cp.VhdxPath), singleVhdxTargetPath, StringComparison.OrdinalIgnoreCase);
                    var matchesIso = !string.IsNullOrWhiteSpace(cp.IsolatedWorkingVhdxPath)
                        && string.Equals(Path.GetFullPath(cp.IsolatedWorkingVhdxPath), singleVhdxTargetPath, StringComparison.OrdinalIgnoreCase);
                    var matchesId = singleVhdxIdentity.IsValid && cp.TargetFileIdentity.IsValid && singleVhdxIdentity.Matches(cp.TargetFileIdentity);
                    if (matchesOrig || matchesIso || matchesId)
                    {
                        matchedCps.Add(candidate);
                    }
                }
            }
            checkpointCandidates = matchedCps;
        }
        else
        {
            checkpointCandidates = Directory.EnumerateFiles(scanDir, $"*{ShrinkResumeCheckpoint.DefaultFileExtension}", searchOption);
        }

        foreach (var cpPath in checkpointCandidates.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            resumeCheckpoints.Add(InspectResumeCheckpoint(cpPath));
        }

        // 2. Discover orphan staging files (*.shrink-staging-*.vhdx)
        //    In SingleArtifactFile scope, skip unrelated directory staging files!
        if (scanScope != RecoveryScanScope.SingleArtifactFile)
        {
            var stagingPattern = vhdxBasePrefix is not null
                ? $"{vhdxBasePrefix}.shrink-staging-*.vhdx"
                : "*.shrink-staging-*.vhdx";

            foreach (var sPath in Directory.EnumerateFiles(scanDir, stagingPattern, searchOption))
            {
                var fi = new FileInfo(sPath);
                var isAttached = !string.IsNullOrEmpty(_vhdx.TryGetPhysicalPath(sPath));
                var prov = EvaluateStagingProvenanceAndActivity(
                    sPath,
                    explicitTargetPath: null,
                    knownJournals: journals,
                    extraScanDirs: [scanDir]);
                var referencedByActive = activeJournalReferencedPaths.Contains(Path.GetFullPath(sPath))
                    || prov.ReferencedByActiveTransaction
                    || prov.ContendedByCrossProcessLease;
                stagingFiles.Add(new OrphanStagingFile(
                    Path: sPath,
                    SizeBytes: (ulong)fi.Length,
                    LastWriteUtc: fi.LastWriteTimeUtc,
                    IsAttached: isAttached,
                    ReferencedByActiveJournal: referencedByActive,
                    ArtifactFileIdentity: TryGetFileIdentityString(sPath),
                    ProvenanceVerified: prov.ProvenanceVerified,
                    NeedsManualReview: !prov.ProvenanceVerified || prov.SourceDirectoryHasCorruptedJournal,
                    SourceVhdxPath: prov.SourceVhdxPath,
                    DiagnosticReason: prov.DiagnosticReason));
            }

            // 3. Discover retained backup files (*.shrink-backup-*.vhdx) for visibility (never auto-deleted)
            var backupPattern = vhdxBasePrefix is not null
                ? $"{vhdxBasePrefix}.shrink-backup-*.vhdx"
                : "*.shrink-backup-*.vhdx";

            foreach (var bPath in Directory.EnumerateFiles(scanDir, backupPattern, searchOption))
            {
                var fi = new FileInfo(bPath);
                backups.Add(new RetainedBackupFile(bPath, (ulong)fi.Length, fi.LastWriteTimeUtc));
            }
        }

        return new RecoveryScanResult(full, journals, stagingFiles, backups, undoJournals, resumeCheckpoints, scanScope);
    }

    private sealed record StagingProvenanceEvaluation(
        bool ProvenanceVerified,
        string? SourceVhdxPath,
        string? SourceDirectory,
        bool ReferencedByActiveTransaction,
        bool SourceDirectoryHasCorruptedJournal,
        bool ContendedByCrossProcessLease,
        string? DiagnosticReason);

    private static string? TryExtractStagingBaseName(string fileName)
    {
        var markerIdx = fileName.IndexOf(".shrink-staging-", StringComparison.OrdinalIgnoreCase);
        if (markerIdx <= 0)
        {
            return null;
        }
        return fileName[..markerIdx];
    }

    /// <summary>
    /// R2-07: Verifies source provenance for an orphan staging file, scans BOTH the staging directory AND
    /// the verified source directory for live/corrupted swap journals, resume checkpoints, and undo journals,
    /// and checks cross-process object leases on both the staging file and its source VHDX.
    /// Fails closed (ProvenanceVerified = false) if no credible source can be established.
    /// </summary>
    private static StagingProvenanceEvaluation EvaluateStagingProvenanceAndActivity(
        string stagingPath,
        string? explicitTargetPath,
        IReadOnlyList<DiscoveredJournal>? knownJournals,
        IEnumerable<string>? extraScanDirs)
    {
        var fullStaging = Path.GetFullPath(stagingPath);
        var stagingDir = Path.GetDirectoryName(fullStaging);
        var fileName = Path.GetFileName(fullStaging);
        var liveStagingId = TryGetFileIdentityString(fullStaging);

        string? resolvedSourceVhdx = null;
        string? resolvedSourceDir = null;
        var provenanceVerified = false;
        string? provenanceFailReason = null;

        // 1. Check verified provenance sidecar (.shrink-provenance.json) first (explicit external-directory provenance)
        if (TryReadVerifiedStagingProvenance(fullStaging, out var sidecar, out var sidecarErr) && sidecar is not null)
        {
            resolvedSourceVhdx = Path.GetFullPath(sidecar.SourceVhdxPath);
            resolvedSourceDir = Path.GetDirectoryName(resolvedSourceVhdx);
            provenanceVerified = !string.IsNullOrWhiteSpace(resolvedSourceDir) && Directory.Exists(resolvedSourceDir);
        }
        else if (File.Exists(GetStagingProvenanceSidecarPath(fullStaging)))
        {
            provenanceFailReason = $"invalid provenance sidecar ({sidecarErr})";
        }

        // 2. Check explicit verified target path from approved manifest / rollback item
        if (!provenanceVerified && !string.IsNullOrWhiteSpace(explicitTargetPath))
        {
            var fullTarget = Path.GetFullPath(explicitTargetPath);
            var targetDir = Directory.Exists(fullTarget) ? fullTarget : Path.GetDirectoryName(fullTarget);
            if (!string.IsNullOrWhiteSpace(targetDir) && Directory.Exists(targetDir))
            {
                resolvedSourceVhdx = Directory.Exists(fullTarget) ? null : fullTarget;
                resolvedSourceDir = targetDir;
                provenanceVerified = true;
            }
        }

        // 3. Check co-located source VHDX (<baseName>.vhdx) in the SAME directory as the staging file
        if (!provenanceVerified && !string.IsNullOrWhiteSpace(stagingDir))
        {
            var baseName = TryExtractStagingBaseName(fileName);
            if (!string.IsNullOrWhiteSpace(baseName))
            {
                var coLocatedVhdx = Path.Combine(stagingDir, baseName + ".vhdx");
                if (File.Exists(coLocatedVhdx))
                {
                    resolvedSourceVhdx = coLocatedVhdx;
                    resolvedSourceDir = stagingDir;
                    provenanceVerified = true;
                }
            }
        }

        // 4. Check known or co-located swap journals referencing this staging file (by path or FileIdentity)
        var dirsToInspect = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrWhiteSpace(stagingDir)) dirsToInspect.Add(stagingDir);
        if (!string.IsNullOrWhiteSpace(resolvedSourceDir)) dirsToInspect.Add(resolvedSourceDir);
        if (extraScanDirs is not null)
        {
            foreach (var d in extraScanDirs)
            {
                if (!string.IsNullOrWhiteSpace(d) && Directory.Exists(d)) dirsToInspect.Add(Path.GetFullPath(d));
            }
        }

        if (!provenanceVerified && knownJournals is not null)
        {
            foreach (var dj in knownJournals)
            {
                if (dj.IsCorrupted) continue;
                var matchesPath = !string.IsNullOrWhiteSpace(dj.Journal.NewPath)
                    && string.Equals(Path.GetFullPath(dj.Journal.NewPath), fullStaging, StringComparison.OrdinalIgnoreCase);
                var matchesId = !string.IsNullOrEmpty(liveStagingId)
                    && (string.Equals(FormatFileIdentity(dj.Journal.NewFileIdentity), liveStagingId, StringComparison.OrdinalIgnoreCase)
                        || string.Equals(FormatFileIdentity(dj.Journal.SwappedNewFileIdentity), liveStagingId, StringComparison.OrdinalIgnoreCase)
                        || string.Equals(FormatFileIdentity(dj.Journal.RestoredNewFileIdentity), liveStagingId, StringComparison.OrdinalIgnoreCase));
                if (matchesPath || matchesId)
                {
                    resolvedSourceVhdx = Path.GetFullPath(dj.Journal.OriginalPath);
                    resolvedSourceDir = Path.GetDirectoryName(resolvedSourceVhdx);
                    if (!string.IsNullOrWhiteSpace(resolvedSourceDir)) dirsToInspect.Add(resolvedSourceDir);
                    provenanceVerified = !string.IsNullOrWhiteSpace(resolvedSourceDir) && Directory.Exists(resolvedSourceDir);
                    break;
                }
            }
        }

        if (!provenanceVerified)
        {
            foreach (var dir in dirsToInspect.ToList())
            {
                foreach (var jPath in Directory.EnumerateFiles(dir, "*.shrink-journal.json", SearchOption.TopDirectoryOnly))
                {
                    if (!TransactionalSwapManager.TryReadAndVerifyJournal(jPath, out var parsed, out _) || parsed is null)
                    {
                        continue;
                    }
                    var matchesPath = !string.IsNullOrWhiteSpace(parsed.NewPath)
                        && string.Equals(Path.GetFullPath(parsed.NewPath), fullStaging, StringComparison.OrdinalIgnoreCase);
                    var matchesId = !string.IsNullOrEmpty(liveStagingId)
                        && (string.Equals(FormatFileIdentity(parsed.NewFileIdentity), liveStagingId, StringComparison.OrdinalIgnoreCase)
                            || string.Equals(FormatFileIdentity(parsed.SwappedNewFileIdentity), liveStagingId, StringComparison.OrdinalIgnoreCase)
                            || string.Equals(FormatFileIdentity(parsed.RestoredNewFileIdentity), liveStagingId, StringComparison.OrdinalIgnoreCase));
                    if (matchesPath || matchesId)
                    {
                        resolvedSourceVhdx = Path.GetFullPath(parsed.OriginalPath);
                        resolvedSourceDir = Path.GetDirectoryName(resolvedSourceVhdx);
                        if (!string.IsNullOrWhiteSpace(resolvedSourceDir)) dirsToInspect.Add(resolvedSourceDir);
                        provenanceVerified = !string.IsNullOrWhiteSpace(resolvedSourceDir) && Directory.Exists(resolvedSourceDir);
                        break;
                    }
                }
                if (provenanceVerified) break;
            }
        }

        // Scan ALL relevant directories (stagingDir + verified sourceDir + extraScanDirs) for live/corrupted references
        var protection = CollectLiveActiveProtection(dirsToInspect);
        var hasCorrupt = dirsToInspect.Any(d => protection.DirectoriesWithCorruptedSwapJournals.Contains(d));
        var referencedByActive = protection.ProtectedPaths.Contains(fullStaging)
            || (!string.IsNullOrEmpty(liveStagingId) && protection.ProtectedFileIdentities.Contains(liveStagingId));

        // Cross-process object lease check on staging file AND verified source VHDX (R2-07 & SR-24)
        var leaseKeysToCheck = new List<string>();
        if (!string.IsNullOrEmpty(liveStagingId))
        {
            leaseKeysToCheck.Add(liveStagingId);
        }
        if (!string.IsNullOrWhiteSpace(resolvedSourceVhdx) && File.Exists(resolvedSourceVhdx))
        {
            var srcId = TryGetFileIdentityString(resolvedSourceVhdx);
            if (!string.IsNullOrEmpty(srcId))
            {
                leaseKeysToCheck.Add(srcId);
            }
        }
        var contendedByLease = leaseKeysToCheck.Count > 0
            && CrossProcessTargetLease.IsAnyKeyCurrentlyContended(leaseKeysToCheck);

        string? diag = null;
        if (!provenanceVerified)
        {
            diag = $"External-directory staging file has no co-located source VHDX, verified provenance sidecar, or verified swap journal source ({provenanceFailReason ?? "unprovenanced"}); cannot prove no active transaction in another directory references it (R2-07).";
        }
        else if (hasCorrupt)
        {
            diag = "Staging or source directory contains a corrupted swap journal requiring manual review.";
        }
        else if (referencedByActive)
        {
            diag = "Staging file is referenced by an active incomplete swap/resume/undo transaction.";
        }
        else if (contendedByLease)
        {
            diag = "Staging file or its source VHDX is currently locked by an active cross-process lease.";
        }

        return new StagingProvenanceEvaluation(
            ProvenanceVerified: provenanceVerified,
            SourceVhdxPath: resolvedSourceVhdx,
            SourceDirectory: resolvedSourceDir,
            ReferencedByActiveTransaction: referencedByActive,
            SourceDirectoryHasCorruptedJournal: hasCorrupt,
            ContendedByCrossProcessLease: contendedByLease,
            DiagnosticReason: diag);
    }

    /// <summary>
    /// SR-03 recovery consistency gate: checks whether ANY persisted Stage 2 checkpoint (Stage2RotatingHeader /
    /// Stage2CompactingHost / Stage2TruncatingTail) targeting this VHDX already exists.
    /// Once a persisted Stage 2 checkpoint exists for the target, Stage 1 has ALREADY committed: NEVER restore
    /// automatic write/rollback eligibility to an old Stage 1 .shrink-undo even if live fingerprint mismatches
    /// or the target VHDX cannot be opened read-only (mark NeedsManualReview instead!).
    /// </summary>
    private bool TryFindSupersedingStage2Checkpoint(
        string undoJournalPath,
        string targetVhdxPath,
        string? originalVhdxPath,
        FileIdentityInfo undoTargetIdentity,
        out string supersedingCheckpointPath,
        out ShrinkResumePhase supersedingPhase,
        out bool fingerprintVerified,
        out string? diagnosticDetail)
    {
        supersedingCheckpointPath = string.Empty;
        supersedingPhase = default;
        fingerprintVerified = false;
        diagnosticDetail = null;

        if (string.IsNullOrWhiteSpace(targetVhdxPath))
        {
            return false;
        }

        var fullTarget = Path.GetFullPath(targetVhdxPath);
        var fullOriginal = !string.IsNullOrWhiteSpace(originalVhdxPath)
            ? Path.GetFullPath(originalVhdxPath)
            : fullTarget;
        var targetExists = File.Exists(fullTarget);
        var liveTargetId = targetExists ? FileIdentityHelper.TryGetFromPath(fullTarget) : default;
        var referenceId = liveTargetId.IsValid ? liveTargetId : undoTargetIdentity;

        var candidateDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var undoDir = Path.GetDirectoryName(Path.GetFullPath(undoJournalPath));
        if (!string.IsNullOrEmpty(undoDir) && Directory.Exists(undoDir)) candidateDirs.Add(undoDir);
        var targetDir = Path.GetDirectoryName(fullTarget);
        if (!string.IsNullOrEmpty(targetDir) && Directory.Exists(targetDir)) candidateDirs.Add(targetDir);
        var origDir = Path.GetDirectoryName(fullOriginal);
        if (!string.IsNullOrEmpty(origDir) && Directory.Exists(origDir)) candidateDirs.Add(origDir);

        foreach (var dir in candidateDirs)
        {
            foreach (var cpPath in Directory.EnumerateFiles(dir, $"*{ShrinkResumeCheckpoint.DefaultFileExtension}", SearchOption.TopDirectoryOnly))
            {
                if (!ShrinkResumeCheckpoint.TryLoad(cpPath, out var cp, out _) || cp is null)
                {
                    continue;
                }

                if (!IsStage2Phase(cp.Phase))
                {
                    continue;
                }

                var cpEffective = cp.EffectiveVhdxPath;
                var cpOrigFull = Path.GetFullPath(cp.VhdxPath);
                var pathMatch = string.Equals(cpOrigFull, fullTarget, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(cpOrigFull, fullOriginal, StringComparison.OrdinalIgnoreCase)
                    || (!string.IsNullOrWhiteSpace(cpEffective)
                        && (string.Equals(Path.GetFullPath(cpEffective), fullTarget, StringComparison.OrdinalIgnoreCase)
                            || string.Equals(Path.GetFullPath(cpEffective), fullOriginal, StringComparison.OrdinalIgnoreCase)));
                var idMatch = referenceId.IsValid
                    && ((cp.TargetFileIdentity.IsValid && cp.TargetFileIdentity.Matches(referenceId))
                        || (!cp.TargetFileIdentity.IsValid && pathMatch));
                if (!pathMatch && !idMatch)
                {
                    continue;
                }

                // If both Stage 2 checkpoint and WAL carry valid TargetFileIdentity and they explicitly refer
                // to DIFFERENT files, skip (not the same file object).
                if (cp.TargetFileIdentity.IsValid && undoTargetIdentity.IsValid && !cp.TargetFileIdentity.Matches(undoTargetIdentity))
                {
                    continue;
                }

                // SR-03: Persisted Stage 2 checkpoint exists for this target -> ALWAYS supersede Stage 1 WAL!
                // Live fingerprint mismatch or read-only open failure does NOT re-enable old Stage 1 rollback!
                supersedingCheckpointPath = Path.GetFullPath(cpPath);
                supersedingPhase = cp.Phase;

                if (targetExists)
                {
                    try
                    {
                        using var ro = VhdxRawDisk.OpenReadOnly(fullTarget);
                        fingerprintVerified = cp.IsFingerprintMatch(ro, out var fpDiag);
                        if (!fingerprintVerified)
                        {
                            diagnosticDetail = $"live fingerprint mismatch ({fpDiag ?? "modified after Stage 1 commit"}); manual review required";
                        }
                    }
                    catch (Exception ex)
                    {
                        fingerprintVerified = false;
                        diagnosticDetail = $"target VHDX could not be verified read-only ({ex.Message}); manual review required";
                    }
                }
                else
                {
                    diagnosticDetail = "target VHDX missing/inaccessible; manual review required";
                }

                return true;
            }
        }

        return false;
    }

    private sealed record LiveActiveProtectionSet(
        HashSet<string> ProtectedPaths,
        HashSet<string> ProtectedFileIdentities,
        HashSet<string> ProtectedUndoPaths,
        HashSet<string> DirectoriesWithCorruptedSwapJournals);

    private static LiveActiveProtectionSet CollectLiveActiveProtection(IEnumerable<string> directories)
    {
        var protectedPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var protectedFileIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var protectedUndoPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var corruptDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddProtectedPath(string? p)
        {
            if (string.IsNullOrWhiteSpace(p)) return;
            var full = Path.GetFullPath(p);
            protectedPaths.Add(full);
            var idStr = TryGetFileIdentityString(full);
            if (!string.IsNullOrEmpty(idStr))
            {
                protectedFileIds.Add(idStr);
            }
        }

        foreach (var rawDir in directories.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (string.IsNullOrWhiteSpace(rawDir) || !Directory.Exists(rawDir)) continue;
            var dir = Path.GetFullPath(rawDir);

            // 1. Live swap journals (*.shrink-journal.json)
            foreach (var jPath in Directory.EnumerateFiles(dir, "*.shrink-journal.json", SearchOption.TopDirectoryOnly))
            {
                if (!TransactionalSwapManager.TryReadAndVerifyJournal(jPath, out var parsed, out _) || parsed is null)
                {
                    corruptDirs.Add(dir);
                    continue;
                }

                // Protect ALL active/unsettled/manual-review swap references (anything not cleanly Committed or RolledBack)
                if (parsed.State is not (SwapTransactionState.Committed or SwapTransactionState.RolledBack))
                {
                    AddProtectedPath(parsed.OriginalPath);
                    AddProtectedPath(parsed.NewPath);
                    AddProtectedPath(parsed.BackupPath);

                    var origId = FormatFileIdentity(parsed.OriginalFileIdentity);
                    var newId = FormatFileIdentity(parsed.NewFileIdentity);
                    var bkId = FormatFileIdentity(parsed.BackupFileIdentity);
                    var swappedId = FormatFileIdentity(parsed.SwappedNewFileIdentity);
                    if (origId is not null) protectedFileIds.Add(origId);
                    if (newId is not null) protectedFileIds.Add(newId);
                    if (bkId is not null) protectedFileIds.Add(bkId);
                    if (swappedId is not null) protectedFileIds.Add(swappedId);
                }
            }

            // 2. Live resume checkpoints (*.shrink-resume.json)
            foreach (var cpPath in Directory.EnumerateFiles(dir, $"*{ShrinkResumeCheckpoint.DefaultFileExtension}", SearchOption.TopDirectoryOnly))
            {
                if (!ShrinkResumeCheckpoint.TryLoad(cpPath, out var cp, out _) || cp is null)
                {
                    corruptDirs.Add(dir);
                    continue;
                }

                AddProtectedPath(cp.VhdxPath);
                AddProtectedPath(cp.IsolatedWorkingVhdxPath);
                if (!string.IsNullOrWhiteSpace(cp.UndoJournalPath))
                {
                    var fullUndo = Path.GetFullPath(cp.UndoJournalPath);
                    protectedUndoPaths.Add(fullUndo);
                    AddProtectedPath(fullUndo);
                }
                if (!string.IsNullOrWhiteSpace(cp.PendingCleanupJournalPath))
                {
                    AddProtectedPath(cp.PendingCleanupJournalPath);
                }
            }

            // 3. Live undo journals (*.shrink-undo / *.shrink-compact-undo / *.shrink-undo.journal)
            foreach (var uPath in Directory.EnumerateFiles(dir, "*.shrink-*undo*", SearchOption.TopDirectoryOnly).Where(IsUndoJournalFileName))
            {
                var info = UndoJournal.Inspect(uPath);
                if (!info.IsHeaderValid || !info.IsComplete || info.ValidEntryCount > 0 || info.JournalKind == UndoJournalKind.Stage2MiniBatUndo)
                {
                    AddProtectedPath(info.TargetVhdxPath);
                    AddProtectedPath(info.OriginalVhdxPath);
                    var targetId = FormatFileIdentity(info.TargetFileIdentity);
                    if (targetId is not null) protectedFileIds.Add(targetId);
                }
            }
        }

        return new LiveActiveProtectionSet(protectedPaths, protectedFileIds, protectedUndoPaths, corruptDirs);
    }


    private DiscoveredResumeCheckpoint InspectResumeCheckpoint(string checkpointPath)
    {
        var fullCpPath = Path.GetFullPath(checkpointPath);
        var fi = new FileInfo(fullCpPath);
        if (!ShrinkResumeCheckpoint.TryLoad(fullCpPath, out var cp, out var loadError) || cp is null)
        {
            return new DiscoveredResumeCheckpoint(
                CheckpointPath: fullCpPath,
                VhdxPath: string.Empty,
                Phase: ShrinkResumePhase.Stage1RelocatingContainers,
                TargetVirtualDiskSizeBytes: 0,
                OriginalVirtualDiskSizeBytes: 0,
                OriginalHostFileSizeBytes: 0,
                CompletedSteps: 0,
                TotalSteps: 0,
                CompletedContainers: 0,
                TotalContainers: 0,
                Stage2CompletedBlocks: 0,
                Stage2TotalBlocks: 0,
                UndoJournalPath: null,
                TargetExists: false,
                TargetIsAttached: false,
                FingerprintMatches: false,
                UndoJournalIntact: false,
                CanResume: false,
                CanRollback: false,
                WasAlreadyAttached: false,
                OriginalMountPaths: Array.Empty<string>(),
                CreatedUtc: fi.Exists ? fi.CreationTimeUtc : DateTimeOffset.UtcNow,
                UpdatedUtc: fi.Exists ? fi.LastWriteTimeUtc : DateTimeOffset.UtcNow,
                DiagnosticMessage: $"Corrupted or unreadable checkpoint file: {loadError}",
                RecommendedAction: "MANUAL REVIEW REQUIRED: Inspect target VHDX and any associated .shrink-undo journal before removing this corrupted checkpoint.",
                NeedsManualReview: true,
                ArtifactFileIdentity: TryGetFileIdentityString(fullCpPath));
        }

        var fullVhdx = Path.GetFullPath(cp.VhdxPath);
        var effectiveVhdx = cp.EffectiveVhdxPath;
        var targetExists = File.Exists(effectiveVhdx);
        var targetAttached = targetExists && !string.IsNullOrEmpty(_vhdx.TryGetPhysicalPath(effectiveVhdx));

        var fingerprintMatches = false;
        string? fingerprintDetails = null;
        if (targetExists)
        {
            try
            {
                using var roVhdx = VhdxRawDisk.OpenReadOnly(effectiveVhdx);
                fingerprintMatches = cp.IsFingerprintMatch(roVhdx, out fingerprintDetails);
            }
            catch (Exception ex)
            {
                fingerprintMatches = false;
                fingerprintDetails = $"Failed to open VHDX read-only for fingerprint check: {ex.Message}";
            }
        }

        var hasUndoPath = !string.IsNullOrWhiteSpace(cp.UndoJournalPath);
        var undoPathFull = hasUndoPath ? Path.GetFullPath(cp.UndoJournalPath) : null;
        var undoExists = undoPathFull is not null && File.Exists(undoPathFull);
        var undoIntact = false;
        var undoIdentityMatches = true;
        var undoEntryCount = 0;
        string? undoDiag = null;
        if (undoExists)
        {
            var undoInfo = UndoJournal.Inspect(undoPathFull!);
            undoEntryCount = undoInfo.ValidEntryCount;
            // SR-22: Compare against verified LastValidOffset (NEVER raw JournalFileSizeBytes!) and RequiredUndoJournalLengthBytes!
            var requiredWalLen = Math.Max(cp.UndoJournalValidLengthBytes, cp.RequiredUndoJournalLengthBytes);
            var validLengthOk = undoInfo.LastValidOffset >= requiredWalLen;
            var statusOk = (undoInfo.IntegrityStatus == UndoJournalIntegrityStatus.Valid
                    || (undoInfo.IntegrityStatus == UndoJournalIntegrityStatus.TruncatedTail && validLengthOk))
                && (!undoInfo.RequiresCompletionSeal || undoInfo.IsSealed);
            if (targetExists)
            {
                var liveId = FileIdentityHelper.TryGetFromPath(effectiveVhdx);
                undoIdentityMatches = undoInfo.TargetFileIdentity.IsValid
                    && liveId.IsValid
                    && undoInfo.TargetFileIdentity.Matches(liveId);
            }
            var undoGenerationOk = !targetExists
                || !undoIdentityMatches
                || UndoJournal.TryVerifyTargetGenerationReadOnly(undoInfo, effectiveVhdx, out _);
            undoIntact = undoInfo.IsHeaderValid && statusOk && validLengthOk && undoIdentityMatches && undoGenerationOk
                && (undoInfo.ValidEntryCount > 0 || cp.CompletedContainerCount == 0);
            if (!undoIntact)
            {
                undoDiag = !undoInfo.IsHeaderValid
                    ? "Associated .shrink-undo journal header is corrupted."
                    : !undoIdentityMatches
                        ? "Associated .shrink-undo file identity is missing or does not match current target VHDX."
                        : !undoGenerationOk
                            ? "Associated .shrink-undo VHDX generation does not match current target VHDX."
                            : $"Associated .shrink-undo failed integrity check ({undoInfo.IntegrityStatus}, sealed={undoInfo.IsSealed}, validOffset={undoInfo.LastValidOffset:N0} < expected={requiredWalLen:N0}).";
            }
        }
        else if (cp.Phase is ShrinkResumePhase.Stage1RelocatingContainers or ShrinkResumePhase.Stage1CommittingMetadata)
        {
            undoDiag = "Associated .shrink-undo journal file is missing.";
        }

        var cpDir = Path.GetDirectoryName(fullCpPath);
        var miniCompactUndoPath = !string.IsNullOrWhiteSpace(cp.PendingCleanupJournalPath)
            && cp.PendingCleanupJournalPath.EndsWith(UndoJournal.CompactUndoExtension, StringComparison.OrdinalIgnoreCase)
            ? Path.GetFullPath(cp.PendingCleanupJournalPath)
            : FileIdentityHelper.GetDisambiguatedSidecarPath(fullVhdx, UndoJournal.CompactUndoExtension, cpDir);
        if (!File.Exists(miniCompactUndoPath) && !string.IsNullOrEmpty(cpDir))
        {
            var legacyMini = Path.Combine(cpDir, Path.GetFileName(fullVhdx) + UndoJournal.CompactUndoExtension);
            if (File.Exists(legacyMini)) miniCompactUndoPath = legacyMini;
        }

        // SR-02 & SR-22: Fail-closed validation of mini-WAL identity, seal, transaction ID, and VHDX generation BEFORE allowing Stage 2 recovery!
        var hasRecoverableCompactUndo = false;
        if (cp.Phase is ShrinkResumePhase.Stage2CompactingHost or ShrinkResumePhase.Stage2RotatingHeader
            && File.Exists(miniCompactUndoPath) && targetExists)
        {
            var miniInfo = UndoJournal.Inspect(miniCompactUndoPath);
            var liveId = FileIdentityHelper.TryGetFromPath(effectiveVhdx);
            var miniIdOk = miniInfo.TargetFileIdentity.IsValid && liveId.IsValid && miniInfo.TargetFileIdentity.Matches(liveId);
            var miniTxOk = cp.TransactionId != Guid.Empty && miniInfo.TransactionId != Guid.Empty && miniInfo.TransactionId == cp.TransactionId;
            var miniSealOk = !miniInfo.RequiresCompletionSeal || miniInfo.IsSealed;
            var miniGenOk = miniIdOk && miniInfo.IsHeaderValid && miniInfo.IsComplete && miniSealOk
                && UndoJournal.TryVerifyTargetGenerationReadOnly(miniInfo, effectiveVhdx, out _);
            hasRecoverableCompactUndo = miniGenOk && miniTxOk && miniInfo.ValidEntryCount > 0;
        }

        var totalContainers = cp.RelocationPlan.Count;
        var isStage2Phase = cp.Phase is ShrinkResumePhase.Stage2CompactingHost
            or ShrinkResumePhase.Stage2RotatingHeader
            or ShrinkResumePhase.Stage2TruncatingTail;
        var completedSteps = isStage2Phase
            ? (int)Math.Min(int.MaxValue, cp.Stage2CompletedBlocksMoved)
            : cp.CompletedContainerCount;
        var totalSteps = isStage2Phase
            ? (int)Math.Min(int.MaxValue, cp.Stage2TotalBlocksToMove)
            : totalContainers;

        bool canResume;
        bool canRollback;
        bool needsManualReview = false;
        string diag;
        string advice;

        switch (cp.Phase)
        {
            case ShrinkResumePhase.Stage1IsolatingTarget:
                // R2-02: Durable recovery anchor saved BEFORE in-handle isolation rename and BEFORE WAL mutations.
                // Allows seamless resume OR clean restoration back to original VHDX filename when zero bytes were mutated!
                var isCurrentlyIsolated = !string.Equals(effectiveVhdx, fullVhdx, StringComparison.OrdinalIgnoreCase);
                var walRequirementMet = !undoExists || (undoIntact && undoIdentityMatches);
                canResume = targetExists && !targetAttached && fingerprintMatches && walRequirementMet;
                canRollback = targetExists && fingerprintMatches && (!undoExists || (undoIntact && undoIdentityMatches));
                if (!targetExists)
                {
                    needsManualReview = true;
                    diag = $"Stage1IsolatingTarget recovery anchor references missing VHDX (original='{fullVhdx}', isolated='{cp.IsolatedWorkingVhdxPath ?? "(none)"}').";
                    advice = "MANUAL REVIEW REQUIRED: Verify VHDX file location before cleaning up this anchor.";
                }
                else if (targetAttached)
                {
                    diag = isCurrentlyIsolated
                        ? $"Isolated working VHDX '{Path.GetFileName(effectiveVhdx)}' (original '{Path.GetFileName(fullVhdx)}') is currently attached."
                        : $"Target VHDX '{Path.GetFileName(fullVhdx)}' is currently attached under a Stage1IsolatingTarget anchor.";
                    advice = fingerprintMatches
                        ? "Detach the VHDX first, then resume Stage 1 or restore the original filename cleanly."
                        : "MANUAL REVIEW REQUIRED: VHDX header changed since Stage1IsolatingTarget anchor was recorded; inspect manually.";
                    if (!fingerprintMatches) needsManualReview = true;
                }
                else if (!fingerprintMatches)
                {
                    needsManualReview = true;
                    diag = $"Stage1IsolatingTarget VHDX fingerprint mismatch ({fingerprintDetails}); refusing automatic resume or rename.";
                    advice = "MANUAL REVIEW REQUIRED: Inspect VHDX manually before moving or deleting this anchor.";
                }
                else if (!walRequirementMet)
                {
                    needsManualReview = true;
                    diag = $"Stage1IsolatingTarget anchor has an invalid associated .shrink-undo journal: {undoDiag}";
                    advice = "MANUAL REVIEW REQUIRED: Inspect the associated .shrink-undo journal before resuming or restoring.";
                }
                else if (undoExists && undoEntryCount > 0)
                {
                    diag = isCurrentlyIsolated
                        ? $"Stage1IsolatingTarget anchor points to isolated VHDX '{Path.GetFileName(effectiveVhdx)}' (original '{Path.GetFileName(fullVhdx)}') with intact .shrink-undo ({undoEntryCount} frame(s))."
                        : $"Stage1IsolatingTarget anchor for '{Path.GetFileName(fullVhdx)}' has intact .shrink-undo ({undoEntryCount} frame(s)).";
                    advice = "Resume Stage 1 cleanly, or roll back via .shrink-undo to restore the byte-identical original filename.";
                }
                else
                {
                    diag = isCurrentlyIsolated
                        ? $"Interrupted during Stage 1 target isolation: '{Path.GetFileName(effectiveVhdx)}' is verified byte-identical to original '{Path.GetFileName(fullVhdx)}' (0 mutations)."
                        : $"Interrupted right after persisting Stage1IsolatingTarget anchor for '{Path.GetFileName(fullVhdx)}' (before rename, 0 mutations).";
                    advice = isCurrentlyIsolated
                        ? "Resume to continue Stage 1 shrink, or run recovery rollback/restore to atomically rename the isolated VHDX back to its original filename."
                        : "Resume to continue Stage 1 shrink, or run recovery rollback/restore to clean up the unused anchor.";
                }
                break;

            case ShrinkResumePhase.Stage1RelocatingContainers:
                // Allow rollback whenever the exact same target file still exists and the .shrink-undo journal is intact,
                // even if a mid-container crash mutated the VHDX header after the last checkpoint (making resume unsafe).
                canRollback = targetExists && undoIntact && undoIdentityMatches;
                canResume = targetExists && !targetAttached && fingerprintMatches && undoIntact;
                if (!targetExists)
                {
                    needsManualReview = true;
                    diag = $"Target VHDX not found at '{effectiveVhdx}'.";
                    advice = "MANUAL REVIEW REQUIRED: Verify VHDX path before cleaning up this checkpoint.";
                }
                else if (targetAttached)
                {
                    diag = $"Target VHDX is currently attached. Progress saved at {cp.CompletedContainerCount}/{totalContainers} container(s); fingerprint {(fingerprintMatches ? "matches" : "MISMATCH (" + fingerprintDetails + ")")}.";
                    advice = fingerprintMatches
                        ? "Detach the VHDX first, then resume from checkpoint or roll back via .shrink-undo."
                        : "MANUAL REVIEW REQUIRED: VHDX header changed since last checkpoint; detach and inspect or roll back via .shrink-undo.";
                    if (!fingerprintMatches) needsManualReview = true;
                }
                else if (!undoIdentityMatches)
                {
                    needsManualReview = true;
                    diag = $"Target VHDX file identity does not match the undo journal header (file may have been replaced).";
                    advice = "MANUAL REVIEW REQUIRED: Refusing automatic resume or rollback onto a different file.";
                }
                else if (!fingerprintMatches)
                {
                    needsManualReview = true;
                    diag = $"VHDX header fingerprint mismatch ({fingerprintDetails}). Mid-step interruption or external write detected; resume is blocked.";
                    advice = canRollback
                        ? "Resume is blocked; roll back via .shrink-undo to restore the byte-identical pre-shrink disk (inspect first if externally mounted)."
                        : "MANUAL REVIEW REQUIRED: Inspect target VHDX manually before any recovery or cleanup.";
                }
                else if (!undoIntact)
                {
                    needsManualReview = true;
                    diag = $"Stage 1 checkpoint cannot safely resume: {undoDiag}";
                    advice = "MANUAL REVIEW REQUIRED: Locate or verify the original .shrink-undo journal; do not delete automatically.";
                }
                else
                {
                    diag = $"Stage 1A paused cleanly at {cp.CompletedContainerCount}/{totalContainers} container(s); VHDX header fingerprint verified and .shrink-undo intact.";
                    advice = "Resume to continue relocating remaining containers seamlessly, or roll back to restore the original disk byte-for-byte.";
                }
                break;

            case ShrinkResumePhase.Stage1CommittingMetadata:
                canResume = false;
                canRollback = targetExists && undoIntact && undoIdentityMatches;
                if (!canRollback) needsManualReview = true;
                diag = !targetExists
                    ? $"Interrupted during Stage 1B metadata commit; target VHDX not found at '{effectiveVhdx}'."
                    : undoIntact
                        ? "Interrupted during Stage 1B atomic metadata commit window; direct resume is forbidden to prevent half-written metadata."
                        : $"Interrupted during Stage 1B metadata commit and .shrink-undo is unavailable ({undoDiag}).";
                advice = canRollback
                    ? "Roll back via .shrink-undo to atomically restore the byte-identical original VHDX."
                    : "MANUAL REVIEW REQUIRED: Inspect target VHDX manually; do not resume a half-committed Stage 1B metadata window.";
                break;

            case ShrinkResumePhase.Stage2CompactingHost:
                canRollback = false;
                canResume = targetExists && !targetAttached && (fingerprintMatches || hasRecoverableCompactUndo);
                if (!targetExists)
                {
                    needsManualReview = true;
                    diag = $"Stage 2 compaction checkpoint references missing VHDX '{effectiveVhdx}'.";
                    advice = "MANUAL REVIEW REQUIRED: Verify if the VHDX was moved or deleted.";
                }
                else if (targetAttached)
                {
                    diag = $"Stage 1 already committed; Stage 2 compaction paused at {cp.Stage2CompletedBlocksMoved}/{cp.Stage2TotalBlocksToMove} host block(s), but VHDX is currently attached.";
                    advice = "Detach the VHDX first if you want to resume Stage 2 host compaction (note: mounting RW mutates VHDX headers).";
                }
                else if (!fingerprintMatches && hasRecoverableCompactUndo)
                {
                    diag = $"Interrupted during Stage 2 mini BAT journal commit ({cp.Stage2CompletedBlocksMoved}/{cp.Stage2TotalBlocksToMove} block(s)); verified mini-WAL will auto-recover on resume.";
                    advice = "Resume to verify generation, replay the Stage 2 mini BAT journal, and finish compacting remaining host blocks.";
                }
                else if (!fingerprintMatches)
                {
                    needsManualReview = true;
                    diag = $"Stage 2 VHDX header fingerprint mismatch ({fingerprintDetails}). The disk was already externally mounted or modified after Stage 1 committed.";
                    advice = "MANUAL REVIEW REQUIRED: Verify VHDX health before manually cleaning this checkpoint.";
                }
                else
                {
                    diag = $"Stage 1 committed; Stage 2 host compaction paused cleanly at {cp.Stage2CompletedBlocksMoved}/{cp.Stage2TotalBlocksToMove} host block(s); VHDX header fingerprint verified.";
                    advice = "Resume to finish moving remaining high-offset host blocks and truncate the host file tail.";
                }
                break;

            case ShrinkResumePhase.Stage2RotatingHeader:
                // R2-01: Anchored pre-write FileWriteGuid header rotation window; IsFingerprintMatch accepts
                // pre-rotation, mid-rotation (seq+1), and completed rotation (PendingSequenceNumber) states!
                canRollback = false;
                canResume = targetExists && !targetAttached && (fingerprintMatches || hasRecoverableCompactUndo);
                if (!targetExists)
                {
                    needsManualReview = true;
                    diag = $"Stage 2 header-rotation checkpoint references missing VHDX '{effectiveVhdx}'.";
                    advice = "MANUAL REVIEW REQUIRED: Verify if the VHDX was moved or deleted.";
                }
                else if (targetAttached)
                {
                    diag = $"Stage 1 committed; interrupted during anchored Stage 2 header rotation, and VHDX is currently attached.";
                    advice = "Detach the VHDX first, then resume to normalize header generation and complete Stage 2 host compaction.";
                }
                else if (!fingerprintMatches && !hasRecoverableCompactUndo)
                {
                    needsManualReview = true;
                    diag = $"Stage 2 header-rotation fingerprint mismatch ({fingerprintDetails}). The disk may have been externally modified.";
                    advice = "MANUAL REVIEW REQUIRED: Inspect target VHDX health before cleaning this checkpoint.";
                }
                else
                {
                    diag = $"Stage 1 committed; interrupted during anchored Stage 2 FileWriteGuid header rotation ({cp.Stage2CompletedBlocksMoved}/{cp.Stage2TotalBlocksToMove} block(s)); VHDX header verified within anchored rotation window.";
                    advice = "Resume to normalize the rotated VHDX header generation and finish Stage 2 host compaction.";
                }
                break;

            case ShrinkResumePhase.Stage2TruncatingTail:
                canRollback = false;
                canResume = targetExists && !targetAttached && fingerprintMatches;
                if (!canResume) needsManualReview = true;
                diag = !targetExists
                    ? $"Stage 2 tail truncation checkpoint references missing VHDX '{effectiveVhdx}'."
                    : fingerprintMatches
                        ? "Stage 2 block compaction committed; interrupted around final host tail truncation (idempotently resumable)."
                        : $"Stage 2 tail truncation fingerprint mismatch ({fingerprintDetails}).";
                advice = canResume
                    ? "Resume to idempotently finish tail truncation, verify ReFS/GPT integrity, and remove checkpoint."
                    : "MANUAL REVIEW REQUIRED: Inspect target VHDX manually.";
                break;

            default:
                canResume = false;
                canRollback = false;
                needsManualReview = true;
                diag = $"Unknown checkpoint phase '{cp.Phase}'.";
                advice = "MANUAL REVIEW REQUIRED: Inspect manually.";
                break;
        }

        return new DiscoveredResumeCheckpoint(
            CheckpointPath: fullCpPath,
            VhdxPath: fullVhdx,
            Phase: cp.Phase,
            TargetVirtualDiskSizeBytes: cp.TargetVirtualDiskSizeBytes,
            OriginalVirtualDiskSizeBytes: cp.OriginalVirtualDiskSizeBytes,
            OriginalHostFileSizeBytes: cp.OriginalHostFileSizeBytes,
            CompletedSteps: completedSteps,
            TotalSteps: totalSteps,
            CompletedContainers: cp.CompletedContainerCount,
            TotalContainers: totalContainers,
            Stage2CompletedBlocks: cp.Stage2CompletedBlocksMoved,
            Stage2TotalBlocks: cp.Stage2TotalBlocksToMove,
            UndoJournalPath: undoPathFull,
            TargetExists: targetExists,
            TargetIsAttached: targetAttached,
            FingerprintMatches: fingerprintMatches,
            UndoJournalIntact: undoIntact,
            CanResume: canResume,
            CanRollback: canRollback,
            WasAlreadyAttached: cp.WasAlreadyAttached,
            OriginalMountPaths: cp.OriginalMountPaths,
            CreatedUtc: cp.CreatedUtc,
            UpdatedUtc: cp.UpdatedUtc,
            DiagnosticMessage: diag,
            RecommendedAction: advice,
            NeedsManualReview: needsManualReview,
            IsolatedWorkingVhdxPath: cp.IsolatedWorkingVhdxPath,
            ArtifactFileIdentity: TryGetFileIdentityString(fullCpPath),
            TargetFileIdentity: targetExists ? TryGetFileIdentityString(effectiveVhdx) : null,
            TransactionId: cp.TransactionId != Guid.Empty ? cp.TransactionId.ToString("D") : null);
    }

}
