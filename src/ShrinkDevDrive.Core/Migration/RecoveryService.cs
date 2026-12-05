using System.Text.Json;
using ShrinkDevDrive.Core.InPlace;
using ShrinkDevDrive.Core.InPlace.Vhdx;
using ShrinkDevDrive.Core.VirtualDisk;

namespace ShrinkDevDrive.Core.Migration;

public sealed record DiscoveredJournal(
    string JournalPath,
    SwapJournal Journal,
    bool OriginalExists,
    bool NewExists,
    bool BackupExists,
    bool NeedsRollback,
    string RecommendedAction);

public sealed record DiscoveredUndoJournal(
    string JournalPath,
    string? TargetVhdxPath,
    ulong OriginalFileLengthBytes,
    ulong JournalSizeBytes,
    DateTimeOffset CreatedUtc,
    int ValidEntryCount,
    bool IsHeaderValid,
    bool TargetExists,
    bool TargetIsAttached,
    bool NeedsRollback,
    string RecommendedAction);

public sealed record DiscoveredResumeCheckpoint(
    string CheckpointPath,
    string VhdxPath,
    ShrinkResumePhase Phase,
    ulong TargetVirtualDiskSizeBytes,
    ulong OriginalVirtualDiskSizeBytes,
    ulong OriginalHostFileSizeBytes,
    int CompletedSteps,
    int TotalSteps,
    int CompletedContainers,
    int TotalContainers,
    ulong Stage2CompletedBlocks,
    ulong Stage2TotalBlocks,
    string? UndoJournalPath,
    bool TargetExists,
    bool TargetIsAttached,
    bool FingerprintMatches,
    bool UndoJournalIntact,
    bool CanResume,
    bool CanRollback,
    bool WasAlreadyAttached,
    IReadOnlyList<string> OriginalMountPaths,
    DateTimeOffset CreatedUtc,
    DateTimeOffset UpdatedUtc,
    string DiagnosticMessage,
    string RecommendedAction);

public sealed record OrphanStagingFile(
    string Path,
    ulong SizeBytes,
    DateTimeOffset LastWriteUtc,
    bool IsAttached,
    bool ReferencedByActiveJournal);

public sealed record RetainedBackupFile(
    string Path,
    ulong SizeBytes,
    DateTimeOffset LastWriteUtc);

public sealed record RecoveryScanResult(
    string ScannedPath,
    IReadOnlyList<DiscoveredJournal> Journals,
    IReadOnlyList<OrphanStagingFile> OrphanStagingFiles,
    IReadOnlyList<RetainedBackupFile> BackupFiles,
    IReadOnlyList<DiscoveredUndoJournal>? UndoJournals = null,
    IReadOnlyList<DiscoveredResumeCheckpoint>? ResumeCheckpoints = null)
{
    public IReadOnlyList<DiscoveredUndoJournal> UndoJournalsOrEmpty => UndoJournals ?? Array.Empty<DiscoveredUndoJournal>();
    public IReadOnlyList<DiscoveredResumeCheckpoint> ResumeCheckpointsOrEmpty => ResumeCheckpoints ?? Array.Empty<DiscoveredResumeCheckpoint>();
}

public sealed record RecoveryActionResult(
    IReadOnlyList<string> RolledBackJournals,
    IReadOnlyList<string> CleanedStagingFiles,
    IReadOnlyList<string> Notes,
    IReadOnlyList<string>? RolledBackUndoJournals = null,
    IReadOnlyList<string>? CleanedUndoJournals = null,
    IReadOnlyList<string>? CleanedResumeCheckpoints = null);

public interface IRecoveryService
{
    RecoveryScanResult Scan(string pathOrDirectory, bool recursive = false);

    SwapJournal RollbackJournal(string journalPath, bool deleteJournalAfterRollback = false);

    int RollbackUndoJournal(string undoJournalPath, bool deleteJournalAfterRollback = true);

    bool CleanupUndoJournal(string undoJournalPath);

    bool CleanupResumeCheckpoint(string checkpointPath);

    RecoveryActionResult CleanupOrphanStagingFiles(
        IReadOnlyList<string> stagingFilePaths,
        IReadOnlySet<string>? protectedPaths = null);
}

/// <summary>
/// Scans and safely recovers residual swap journals (.shrink-journal.json), in-place ReFS undo journals (.shrink-undo),
/// and orphan staging VHDXs.
/// </summary>
public sealed class RecoveryService : IRecoveryService
{
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    private readonly IVirtualDiskService _vhdx;
    private readonly TransactionalSwapManager _swapManager;

    public RecoveryService(IVirtualDiskService? vhdx = null, TransactionalSwapManager? swapManager = null)
    {
        _vhdx = vhdx ?? new VirtualDiskService();
        _swapManager = swapManager ?? new TransactionalSwapManager();
    }

    public RecoveryScanResult Scan(string pathOrDirectory, bool recursive = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pathOrDirectory);
        var full = Path.GetFullPath(pathOrDirectory);

        var journals = new List<DiscoveredJournal>();
        var undoJournals = new List<DiscoveredUndoJournal>();
        var resumeCheckpoints = new List<DiscoveredResumeCheckpoint>();
        var stagingFiles = new List<OrphanStagingFile>();
        var backups = new List<RetainedBackupFile>();

        var searchOption = recursive ? SearchOption.AllDirectories : SearchOption.TopDirectoryOnly;
        string scanDir;
        string? singleJournalFilter = null;
        string? singleUndoFilter = null;
        string? singleCheckpointFilter = null;
        string? vhdxBasePrefix = null;

        if (Directory.Exists(full))
        {
            scanDir = full;
        }
        else if (full.EndsWith(".shrink-journal.json", StringComparison.OrdinalIgnoreCase) && File.Exists(full))
        {
            scanDir = Path.GetDirectoryName(full)!;
            singleJournalFilter = full;
        }
        else if (full.EndsWith(ShrinkResumeCheckpoint.DefaultFileExtension, StringComparison.OrdinalIgnoreCase) && File.Exists(full))
        {
            scanDir = Path.GetDirectoryName(full)!;
            singleCheckpointFilter = full;
        }
        else if ((full.EndsWith(UndoJournal.DefaultFileExtension, StringComparison.OrdinalIgnoreCase)
                  || full.EndsWith(".shrink-undo.journal", StringComparison.OrdinalIgnoreCase))
                 && File.Exists(full))
        {
            scanDir = Path.GetDirectoryName(full)!;
            singleUndoFilter = full;
        }
        else if (File.Exists(full)
                 || File.Exists(full + ".shrink-journal.json")
                 || File.Exists(full + ShrinkResumeCheckpoint.DefaultFileExtension)
                 || File.Exists(full + UndoJournal.DefaultFileExtension)
                 || File.Exists(full + ".shrink-undo.journal"))
        {
            scanDir = Path.GetDirectoryName(full)!;
            vhdxBasePrefix = Path.GetFileNameWithoutExtension(full);
            var directJournal = full + ".shrink-journal.json";
            if (File.Exists(directJournal))
            {
                singleJournalFilter = directJournal;
            }
            var directCheckpoint = full + ShrinkResumeCheckpoint.DefaultFileExtension;
            if (File.Exists(directCheckpoint))
            {
                singleCheckpointFilter = directCheckpoint;
            }
            var directUndo = full + UndoJournal.DefaultFileExtension;
            var legacyUndo = full + ".shrink-undo.journal";
            if (File.Exists(directUndo))
            {
                singleUndoFilter = directUndo;
            }
            else if (File.Exists(legacyUndo))
            {
                singleUndoFilter = legacyUndo;
            }
        }
        else
        {
            throw new FileNotFoundException($"Path not found for recovery scan: {full}", full);
        }

        // 1. Discover rebuild swap journals (.shrink-journal.json)
        var journalCandidates = singleJournalFilter is not null
            ? new[] { singleJournalFilter }
            : (singleUndoFilter is not null || singleCheckpointFilter is not null)
                ? Array.Empty<string>()
                : Directory.EnumerateFiles(scanDir, "*.shrink-journal.json", searchOption).ToArray();

        var activeJournalReferencedPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var jPath in journalCandidates)
        {
            SwapJournal? parsed;
            try
            {
                parsed = JsonSerializer.Deserialize<SwapJournal>(File.ReadAllText(jPath), JsonOptions);
            }
            catch
            {
                continue;
            }

            if (parsed is null) continue;

            var origExists = File.Exists(parsed.OriginalPath);
            var newExists = File.Exists(parsed.NewPath);
            var backupExists = File.Exists(parsed.BackupPath);

            var needsRollback = parsed.State is SwapTransactionState.OriginalBackedUp or SwapTransactionState.Swapped
                && (!origExists || backupExists);

            if (needsRollback)
            {
                activeJournalReferencedPaths.Add(Path.GetFullPath(parsed.NewPath));
                activeJournalReferencedPaths.Add(Path.GetFullPath(parsed.BackupPath));
            }

            var recommended = parsed.State switch
            {
                SwapTransactionState.OriginalBackedUp => "Rollback required: restore backup to original path.",
                SwapTransactionState.Swapped => "Incomplete post-swap validation: rollback to restore original backup.",
                SwapTransactionState.Prepared => "Swap never moved original file; safe to clean up staging file and stale journal.",
                SwapTransactionState.RolledBack => "Already rolled back; safe to delete journal and any leftover staging file.",
                SwapTransactionState.Committed => "Already committed; stale journal can be deleted.",
                _ => "Inspect manually."
            };

            journals.Add(new DiscoveredJournal(
                JournalPath: jPath,
                Journal: parsed,
                OriginalExists: origExists,
                NewExists: newExists,
                BackupExists: backupExists,
                NeedsRollback: needsRollback,
                RecommendedAction: recommended));
        }

        // 1b. Discover in-place ReFS undo journals (*.shrink-undo / *.shrink-undo.journal)
        IEnumerable<string> undoCandidates;
        if (singleUndoFilter is not null)
        {
            undoCandidates = [singleUndoFilter];
        }
        else if (singleJournalFilter is not null)
        {
            undoCandidates = [];
        }
        else if (vhdxBasePrefix is not null)
        {
            undoCandidates = Directory.EnumerateFiles(scanDir, $"{vhdxBasePrefix}*.shrink-undo*", searchOption)
                .Where(p => p.EndsWith(UndoJournal.DefaultFileExtension, StringComparison.OrdinalIgnoreCase)
                            || p.EndsWith(".shrink-undo.journal", StringComparison.OrdinalIgnoreCase));
        }
        else
        {
            undoCandidates = Directory.EnumerateFiles(scanDir, "*.shrink-undo*", searchOption)
                .Where(p => p.EndsWith(UndoJournal.DefaultFileExtension, StringComparison.OrdinalIgnoreCase)
                            || p.EndsWith(".shrink-undo.journal", StringComparison.OrdinalIgnoreCase));
        }

        foreach (var uPath in undoCandidates.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var info = UndoJournal.Inspect(uPath);
            var targetExists = !string.IsNullOrWhiteSpace(info.TargetVhdxPath) && File.Exists(info.TargetVhdxPath);
            var targetAttached = targetExists && !string.IsNullOrEmpty(_vhdx.TryGetPhysicalPath(info.TargetVhdxPath!));
            var needsRollback = info.IsHeaderValid && targetExists && info.ValidEntryCount > 0;
            var advice = !info.IsHeaderValid
                ? "Corrupted or empty undo journal header; safe to clean up after verifying target VHDX."
                : !targetExists
                    ? "Target VHDX file not found at recorded path; verify path before cleaning up undo journal."
                    : info.ValidEntryCount == 0
                        ? "Undo journal has zero recorded writes (aborted before mutating VHDX); safe to delete."
                        : targetAttached
                            ? "Incomplete in-place shrink detected; detach target VHDX and roll back undo journal to restore byte-identical original."
                            : "Incomplete in-place shrink detected; roll back undo journal to restore byte-identical original VHDX.";

            undoJournals.Add(new DiscoveredUndoJournal(
                JournalPath: info.JournalPath,
                TargetVhdxPath: info.TargetVhdxPath,
                OriginalFileLengthBytes: info.OriginalFileLength,
                JournalSizeBytes: info.JournalFileSizeBytes,
                CreatedUtc: info.CreatedUtc,
                ValidEntryCount: info.ValidEntryCount,
                IsHeaderValid: info.IsHeaderValid,
                TargetExists: targetExists,
                TargetIsAttached: targetAttached,
                NeedsRollback: needsRollback,
                RecommendedAction: advice));
        }

        // 1c. Discover resumable in-place shrink checkpoints (*.shrink-resume.json)
        IEnumerable<string> checkpointCandidates;
        if (singleCheckpointFilter is not null)
        {
            checkpointCandidates = [singleCheckpointFilter];
        }
        else if (singleJournalFilter is not null || (singleUndoFilter is not null && vhdxBasePrefix is null))
        {
            checkpointCandidates = [];
        }
        else if (vhdxBasePrefix is not null)
        {
            checkpointCandidates = Directory.EnumerateFiles(scanDir, $"{vhdxBasePrefix}*{ShrinkResumeCheckpoint.DefaultFileExtension}", searchOption);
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
        var stagingPattern = vhdxBasePrefix is not null
            ? $"{vhdxBasePrefix}.shrink-staging-*.vhdx"
            : "*.shrink-staging-*.vhdx";

        foreach (var sPath in Directory.EnumerateFiles(scanDir, stagingPattern, searchOption))
        {
            var fi = new FileInfo(sPath);
            var isAttached = !string.IsNullOrEmpty(_vhdx.TryGetPhysicalPath(sPath));
            stagingFiles.Add(new OrphanStagingFile(
                Path: sPath,
                SizeBytes: (ulong)fi.Length,
                LastWriteUtc: fi.LastWriteTimeUtc,
                IsAttached: isAttached,
                ReferencedByActiveJournal: activeJournalReferencedPaths.Contains(Path.GetFullPath(sPath))));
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

        return new RecoveryScanResult(full, journals, stagingFiles, backups, undoJournals, resumeCheckpoints);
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
                RecommendedAction: "Clean up this corrupted checkpoint file after verifying target VHDX and any associated .shrink-undo journal.");
        }

        var fullVhdx = Path.GetFullPath(cp.VhdxPath);
        var targetExists = File.Exists(fullVhdx);
        var targetAttached = targetExists && !string.IsNullOrEmpty(_vhdx.TryGetPhysicalPath(fullVhdx));

        var fingerprintMatches = false;
        string? fingerprintDetails = null;
        if (targetExists)
        {
            try
            {
                using var roVhdx = VhdxRawDisk.OpenReadOnly(fullVhdx);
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
        var undoIntact = false;
        string? undoDiag = null;
        if (undoPathFull is not null && File.Exists(undoPathFull))
        {
            var undoInfo = UndoJournal.Inspect(undoPathFull);
            var validLengthOk = (long)undoInfo.JournalFileSizeBytes >= cp.UndoJournalValidLengthBytes;
            undoIntact = undoInfo.IsHeaderValid && validLengthOk && (undoInfo.ValidEntryCount > 0 || cp.CompletedContainerCount == 0);
            if (!undoIntact)
            {
                undoDiag = !undoInfo.IsHeaderValid
                    ? "Associated .shrink-undo journal header is corrupted."
                    : "Associated .shrink-undo journal is truncated or missing recorded pre-images.";
            }
        }
        else if (cp.Phase != ShrinkResumePhase.Stage2CompactingHost)
        {
            undoDiag = "Associated .shrink-undo journal file is missing.";
        }

        var cpDir = Path.GetDirectoryName(fullCpPath);
        var miniCompactUndoPath = !string.IsNullOrEmpty(cpDir)
            ? Path.Combine(cpDir, Path.GetFileName(fullVhdx) + UndoJournal.CompactUndoExtension)
            : fullVhdx + UndoJournal.CompactUndoExtension;
        var hasRecoverableCompactUndo = cp.Phase == ShrinkResumePhase.Stage2CompactingHost
            && File.Exists(miniCompactUndoPath)
            && UndoJournal.Inspect(miniCompactUndoPath).IsHeaderValid;

        var totalContainers = cp.RelocationPlan.Count;
        var completedSteps = cp.Phase == ShrinkResumePhase.Stage2CompactingHost
            ? (int)Math.Min(int.MaxValue, cp.Stage2CompletedBlocksMoved)
            : cp.CompletedContainerCount;
        var totalSteps = cp.Phase == ShrinkResumePhase.Stage2CompactingHost
            ? (int)Math.Min(int.MaxValue, cp.Stage2TotalBlocksToMove)
            : totalContainers;

        bool canResume;
        bool canRollback;
        string diag;
        string advice;

        switch (cp.Phase)
        {
            case ShrinkResumePhase.Stage1RelocatingContainers:
                canRollback = targetExists && undoIntact;
                canResume = targetExists && !targetAttached && fingerprintMatches && undoIntact;
                if (!targetExists)
                {
                    diag = $"Target VHDX not found at '{fullVhdx}'.";
                    advice = "Verify VHDX path before cleaning up this stale checkpoint.";
                }
                else if (targetAttached)
                {
                    diag = $"Target VHDX is currently attached. Progress saved at {cp.CompletedContainerCount}/{totalContainers} container(s); fingerprint {(fingerprintMatches ? "matches" : "MISMATCH (" + fingerprintDetails + ")")}.";
                    advice = fingerprintMatches
                        ? "Detach the VHDX first, then resume from checkpoint or roll back via .shrink-undo."
                        : "VHDX was externally mounted/modified (fingerprint mismatch); detach and roll back via .shrink-undo or inspect manually.";
                }
                else if (!fingerprintMatches)
                {
                    diag = $"VHDX header fingerprint mismatch ({fingerprintDetails}). External mount or write detected; resuming is blocked.";
                    advice = canRollback
                        ? "Do not resume; roll back via .shrink-undo to restore the original disk, or inspect manually."
                        : "Inspect target VHDX manually before cleaning up this checkpoint.";
                }
                else if (!undoIntact)
                {
                    diag = $"Stage 1 checkpoint cannot safely resume: {undoDiag}";
                    advice = "Locate the original .shrink-undo journal or inspect the target VHDX before cleaning up.";
                }
                else
                {
                    diag = $"Stage 1A paused cleanly at {cp.CompletedContainerCount}/{totalContainers} container(s); VHDX header fingerprint verified and .shrink-undo intact.";
                    advice = "Resume to continue relocating remaining containers seamlessly, or roll back to restore the original disk byte-for-byte.";
                }
                break;

            case ShrinkResumePhase.Stage1CommittingMetadata:
                canResume = false;
                canRollback = targetExists && undoIntact;
                diag = !targetExists
                    ? $"Interrupted during Stage 1B metadata commit; target VHDX not found at '{fullVhdx}'."
                    : undoIntact
                        ? "Interrupted during Stage 1B atomic metadata commit window; direct resume is forbidden to prevent half-written metadata."
                        : $"Interrupted during Stage 1B metadata commit and .shrink-undo is unavailable ({undoDiag}).";
                advice = canRollback
                    ? "Roll back via .shrink-undo to atomically restore the byte-identical original VHDX."
                    : "Inspect target VHDX manually; do not resume a half-committed Stage 1B metadata window.";
                break;

            case ShrinkResumePhase.Stage2CompactingHost:
                canRollback = false;
                canResume = targetExists && !targetAttached && (fingerprintMatches || hasRecoverableCompactUndo);
                if (!targetExists)
                {
                    diag = $"Stage 2 compaction checkpoint references missing VHDX '{fullVhdx}'.";
                    advice = "Clean up this stale checkpoint if the VHDX was moved or deleted.";
                }
                else if (targetAttached)
                {
                    diag = $"Stage 1 already committed; Stage 2 compaction paused at {cp.Stage2CompletedBlocksMoved}/{cp.Stage2TotalBlocksToMove} host block(s), but VHDX is currently attached.";
                    advice = "Detach the VHDX first if you want to resume Stage 2 host compaction (note: mounting RW mutates VHDX headers).";
                }
                else if (!fingerprintMatches && hasRecoverableCompactUndo)
                {
                    diag = $"Interrupted during Stage 2 mini BAT journal commit ({cp.Stage2CompletedBlocksMoved}/{cp.Stage2TotalBlocksToMove} block(s)); mini journal will auto-recover on resume.";
                    advice = "Resume to automatically replay the Stage 2 mini BAT journal and finish compacting remaining host blocks.";
                }
                else if (!fingerprintMatches)
                {
                    diag = $"Stage 2 VHDX header fingerprint mismatch ({fingerprintDetails}). The disk was already externally mounted or modified after Stage 1 committed.";
                    advice = "VHDX already contains the committed Stage 1 shrunk volume; verify health and clean up this stale checkpoint.";
                }
                else
                {
                    diag = $"Stage 1 committed; Stage 2 host compaction paused cleanly at {cp.Stage2CompletedBlocksMoved}/{cp.Stage2TotalBlocksToMove} host block(s); VHDX header fingerprint verified.";
                    advice = "Resume to finish moving remaining high-offset host blocks and truncate the host file tail.";
                }
                break;

            default:
                canResume = false;
                canRollback = false;
                diag = $"Unknown checkpoint phase '{cp.Phase}'.";
                advice = "Inspect manually.";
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
            RecommendedAction: advice);
    }

    public SwapJournal RollbackJournal(string journalPath, bool deleteJournalAfterRollback = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(journalPath);
        var fullJournalPath = Path.GetFullPath(journalPath);
        _ = JsonSerializer.Deserialize<SwapJournal>(File.ReadAllText(fullJournalPath), JsonOptions)
            ?? throw new InvalidOperationException($"Invalid journal file: {fullJournalPath}");

        var rolledBack = _swapManager.RecoverOrRollback(
            fullJournalPath,
            preRollbackCleanup: pathToDetach =>
            {
                if (!string.IsNullOrEmpty(_vhdx.TryGetPhysicalPath(pathToDetach)))
                {
                    _vhdx.Detach(pathToDetach);
                    Thread.Sleep(300);
                }
            });

        if (deleteJournalAfterRollback && File.Exists(fullJournalPath))
        {
            File.Delete(fullJournalPath);
        }

        return rolledBack;
    }

    public int RollbackUndoJournal(string undoJournalPath, bool deleteJournalAfterRollback = true)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(undoJournalPath);
        var fullPath = Path.GetFullPath(undoJournalPath);
        var info = UndoJournal.Inspect(fullPath);
        if (!info.IsHeaderValid)
        {
            throw new InvalidDataException($"Undo journal header is corrupted: '{fullPath}'.");
        }
        if (string.IsNullOrWhiteSpace(info.TargetVhdxPath) || !File.Exists(info.TargetVhdxPath))
        {
            throw new FileNotFoundException($"Target VHDX recorded in undo journal not found: '{info.TargetVhdxPath}'.", info.TargetVhdxPath);
        }

        if (!string.IsNullOrEmpty(_vhdx.TryGetPhysicalPath(info.TargetVhdxPath)))
        {
            _vhdx.Detach(info.TargetVhdxPath);
            Thread.Sleep(300);
        }

        var entriesReplayed = UndoJournal.Rollback(fullPath, info.TargetVhdxPath);
        if (deleteJournalAfterRollback && File.Exists(fullPath))
        {
            File.Delete(fullPath);
        }

        // Clean up any associated .shrink-resume.json checkpoint now that the VHDX has been restored to pre-shrink state
        CleanupAssociatedCheckpointsAfterRollback(fullPath, info.TargetVhdxPath);

        return entriesReplayed;
    }

    public bool CleanupUndoJournal(string undoJournalPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(undoJournalPath);
        var fullPath = Path.GetFullPath(undoJournalPath);
        if (!fullPath.EndsWith(UndoJournal.DefaultFileExtension, StringComparison.OrdinalIgnoreCase)
            && !fullPath.EndsWith(".shrink-undo.journal", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException($"Refusing to delete file that does not match '.shrink-undo' pattern: '{fullPath}'.", nameof(undoJournalPath));
        }

        if (!File.Exists(fullPath))
        {
            return false;
        }

        File.Delete(fullPath);
        return true;
    }

    /// <summary>
    /// Safely deletes a stale or abandoned .shrink-resume.json checkpoint file without ever touching
    /// any associated .shrink-undo journal that may still be needed for rollback.
    /// </summary>
    public bool CleanupResumeCheckpoint(string checkpointPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(checkpointPath);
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

        ShrinkResumeCheckpoint.TryDelete(fullPath);
        return !File.Exists(fullPath);
    }

    private static void CleanupAssociatedCheckpointsAfterRollback(string undoJournalPath, string targetVhdxPath)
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
        IReadOnlySet<string>? protectedPaths = null)
    {
        var cleaned = new List<string>();
        var notes = new List<string>();

        foreach (var rawPath in stagingFilePaths)
        {
            var full = Path.GetFullPath(rawPath);
            var fileName = Path.GetFileName(full);

            if (!fileName.Contains(".shrink-staging-", StringComparison.OrdinalIgnoreCase)
                || !fileName.EndsWith(".vhdx", StringComparison.OrdinalIgnoreCase))
            {
                notes.Add($"Skipped '{full}': does not match safe '.shrink-staging-*.vhdx' pattern.");
                continue;
            }

            if (protectedPaths is not null && protectedPaths.Contains(full))
            {
                notes.Add($"Skipped '{full}': referenced by an active incomplete swap journal. Roll back the journal first.");
                continue;
            }

            if (!File.Exists(full))
            {
                continue;
            }

            if (!string.IsNullOrEmpty(_vhdx.TryGetPhysicalPath(full)))
            {
                _vhdx.Detach(full);
                Thread.Sleep(300);
                notes.Add($"Detached orphan staging VHDX '{full}' prior to deletion.");
            }

            File.Delete(full);
            cleaned.Add(full);
        }

        return new RecoveryActionResult(Array.Empty<string>(), cleaned, notes);
    }
}
