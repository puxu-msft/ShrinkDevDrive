using System.Text.Json;
using ShrinkDevDrive.Core.InPlace;
using ShrinkDevDrive.Core.InPlace.Vhdx;
using ShrinkDevDrive.Core.VirtualDisk;

namespace ShrinkDevDrive.Core.Migration;

public enum RecoveryScanScope
{
    Directory,
    SingleVhdxFile,
    SingleArtifactFile
}

public sealed record DiscoveredJournal(
    string JournalPath,
    SwapJournal Journal,
    bool OriginalExists,
    bool NewExists,
    bool BackupExists,
    bool NeedsRollback,
    string RecommendedAction,
    bool IsCorrupted = false,
    bool NeedsManualReview = false,
    string? CorruptionReason = null);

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
    string RecommendedAction,
    bool NeedsManualReview = false,
    UndoJournalIntegrityStatus IntegrityStatus = UndoJournalIntegrityStatus.Valid,
    long LastValidOffset = 0,
    UndoJournalKind JournalKind = UndoJournalKind.Stage1Undo);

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
    string RecommendedAction,
    bool NeedsManualReview = false,
    string? IsolatedWorkingVhdxPath = null);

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

public sealed record RecoveryApprovalManifest(
    IReadOnlyList<string>? ApprovedSwapJournalPaths = null,
    IReadOnlyList<string>? ApprovedUndoJournalPaths = null,
    IReadOnlyList<string>? ApprovedStagingFilePaths = null,
    IReadOnlyList<string>? ApprovedStaleUndoJournalPaths = null,
    IReadOnlyList<string>? ApprovedResumeCheckpointPaths = null);

public sealed record RecoveryScanResult(
    string ScannedPath,
    IReadOnlyList<DiscoveredJournal> Journals,
    IReadOnlyList<OrphanStagingFile> OrphanStagingFiles,
    IReadOnlyList<RetainedBackupFile> BackupFiles,
    IReadOnlyList<DiscoveredUndoJournal>? UndoJournals = null,
    IReadOnlyList<DiscoveredResumeCheckpoint>? ResumeCheckpoints = null,
    RecoveryScanScope Scope = RecoveryScanScope.Directory)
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

    RecoveryActionResult ApplyApprovedManifest(
        RecoveryApprovalManifest manifest,
        bool deleteSwapJournalAfterRollback = false,
        CancellationToken cancellationToken = default) =>
        throw new NotSupportedException("Approved-manifest recovery is not implemented by this recovery service.");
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
        RecoveryScanScope scanScope;
        string? singleJournalFilter = null;
        string? singleUndoFilter = null;
        string? singleCheckpointFilter = null;
        string? singleVhdxTargetPath = null;
        string? vhdxBasePrefix = null;

        if (Directory.Exists(full))
        {
            scanDir = full;
            scanScope = RecoveryScanScope.Directory;
        }
        else if (full.EndsWith(".shrink-journal.json", StringComparison.OrdinalIgnoreCase) && File.Exists(full))
        {
            scanDir = Path.GetDirectoryName(full)!;
            scanScope = RecoveryScanScope.SingleArtifactFile;
            singleJournalFilter = full;
        }
        else if (full.EndsWith(ShrinkResumeCheckpoint.DefaultFileExtension, StringComparison.OrdinalIgnoreCase) && File.Exists(full))
        {
            scanDir = Path.GetDirectoryName(full)!;
            scanScope = RecoveryScanScope.SingleArtifactFile;
            singleCheckpointFilter = full;
        }
        else if (IsUndoJournalFileName(full) && File.Exists(full))
        {
            scanDir = Path.GetDirectoryName(full)!;
            scanScope = RecoveryScanScope.SingleArtifactFile;
            singleUndoFilter = full;
        }
        else if (File.Exists(full)
                 || File.Exists(full + ".shrink-journal.json")
                 || File.Exists(full + ShrinkResumeCheckpoint.DefaultFileExtension)
                 || File.Exists(full + UndoJournal.DefaultFileExtension)
                 || File.Exists(full + UndoJournal.CompactUndoExtension)
                 || File.Exists(full + ".shrink-undo.journal"))
        {
            scanDir = Path.GetDirectoryName(full)!;
            scanScope = RecoveryScanScope.SingleVhdxFile;
            singleVhdxTargetPath = full;
            vhdxBasePrefix = Path.GetFileNameWithoutExtension(full);
            searchOption = SearchOption.TopDirectoryOnly; // Single-file scope never recurses into subdirectories!
        }
        else
        {
            throw new FileNotFoundException($"Path not found for recovery scan: {full}", full);
        }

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
            if (!TransactionalSwapManager.TryReadAndVerifyJournal(jPath, out var parsed, out var parseErr) || parsed is null)
            {
                // SR-19: Corrupted/unreadable swap journals MUST enter NeedsManualReview isolation (never silently skipped!)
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
                    RecommendedAction: $"MANUAL REVIEW REQUIRED: Swap journal '{Path.GetFileName(jPath)}' is corrupted or failed CRC verification ({parseErr}); preserved and excluded from automatic cleanup.",
                    IsCorrupted: true,
                    NeedsManualReview: true,
                    CorruptionReason: parseErr));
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

            if (needsRollback || needsManualReview)
            {
                if (!string.IsNullOrWhiteSpace(parsed.NewPath)) activeJournalReferencedPaths.Add(Path.GetFullPath(parsed.NewPath));
                if (!string.IsNullOrWhiteSpace(parsed.BackupPath)) activeJournalReferencedPaths.Add(Path.GetFullPath(parsed.BackupPath));
            }

            var recommended = needsManualReview
                ? "MANUAL REVIEW REQUIRED: Both original and backup VHDX are missing for an uncommitted swap journal; do not delete automatically."
                : needsRollback
                    ? $"Rollback required ({parsed.State}): reconcile replacement/backup and restore original VHDX."
                    : parsed.State switch
                    {
                        SwapTransactionState.Prepared => "Swap never moved original file; safe to clean up staging file and stale journal.",
                        SwapTransactionState.RolledBack => "Already rolled back; safe to delete journal and any leftover staging file.",
                        SwapTransactionState.Committed => "Already committed; stale journal can be deleted.",
                        _ => "MANUAL REVIEW REQUIRED: Inspect manually."
                    };

            journals.Add(new DiscoveredJournal(
                JournalPath: jPath,
                Journal: parsed,
                OriginalExists: origExists,
                NewExists: newExists,
                BackupExists: backupExists,
                NeedsRollback: needsRollback,
                RecommendedAction: recommended,
                IsCorrupted: false,
                NeedsManualReview: needsManualReview));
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
                var matchesPath = !string.IsNullOrWhiteSpace(info.TargetVhdxPath)
                    && (string.Equals(Path.GetFullPath(info.TargetVhdxPath), singleVhdxTargetPath, StringComparison.OrdinalIgnoreCase)
                        || (string.Equals(Path.GetDirectoryName(Path.GetFullPath(info.TargetVhdxPath)), scanDir, StringComparison.OrdinalIgnoreCase)
                            && Path.GetFileName(info.TargetVhdxPath).StartsWith(expectedIsolatedStem, StringComparison.OrdinalIgnoreCase)));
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
            var targetExists = !string.IsNullOrWhiteSpace(info.TargetVhdxPath) && File.Exists(info.TargetVhdxPath);
            var targetAttached = targetExists && !string.IsNullOrEmpty(_vhdx.TryGetPhysicalPath(info.TargetVhdxPath!));

            var identityMatches = true;
            if (targetExists && info.TargetFileIdentity.IsValid)
            {
                var liveId = FileIdentityHelper.TryGetFromPath(info.TargetVhdxPath!);
                if (liveId.IsValid && !info.TargetFileIdentity.Matches(liveId))
                {
                    identityMatches = false;
                }
            }

            var isOrphanCompactMiniWal = info.JournalKind == UndoJournalKind.Stage2MiniBatUndo
                || uPath.EndsWith(UndoJournal.CompactUndoExtension, StringComparison.OrdinalIgnoreCase);

            // SR-22 & SR-02: Corrupted, truncated, identity-mismatched, missing-target, or orphaned mini-WAL
            // journals MUST be flagged NeedsManualReview=true and NEVER auto-deleted!
            var isCorruptOrIncomplete = !info.IsHeaderValid || !info.IsComplete || info.IntegrityStatus != UndoJournalIntegrityStatus.Valid;
            var needsManualReview = isCorruptOrIncomplete || !targetExists || !identityMatches || isOrphanCompactMiniWal;
            var needsRollback = !needsManualReview && info.ValidEntryCount > 0;

            var advice = !info.IsHeaderValid
                ? $"MANUAL REVIEW REQUIRED: Corrupted undo journal header ({info.FirstErrorMessage}); preserved and excluded from automatic cleanup."
                : !info.IsComplete
                    ? $"MANUAL REVIEW REQUIRED: Undo journal has {info.IntegrityStatus} at offset {info.FirstErrorOffset:N0} ({info.FirstErrorMessage}); preserved and excluded from automatic cleanup."
                    : !targetExists
                        ? "MANUAL REVIEW REQUIRED: Target VHDX not found at recorded path; preserved until manually verified."
                        : !identityMatches
                            ? "MANUAL REVIEW REQUIRED: Target VHDX file identity does not match journal header (file may have been replaced); refusing automatic rollback or deletion."
                            : isOrphanCompactMiniWal
                                ? "MANUAL REVIEW REQUIRED: Orphaned Stage 2 mini-WAL (.shrink-compact-undo) detected; resume via checkpoint or inspect VHDX manually before cleaning."
                                : info.ValidEntryCount == 0
                                    ? "Valid empty undo journal (aborted before mutating VHDX); safe to delete."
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
                RecommendedAction: advice,
                NeedsManualReview: needsManualReview,
                IntegrityStatus: info.IntegrityStatus,
                LastValidOffset: info.LastValidOffset,
                JournalKind: info.JournalKind));
        }

        // 1c. Discover resumable in-place shrink checkpoints (*.shrink-resume.json) strictly scoped (SR-21)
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
                if (ShrinkResumeCheckpoint.TryLoad(candidate, out var cp, out _) && cp is not null
                    && string.Equals(Path.GetFullPath(cp.VhdxPath), singleVhdxTargetPath, StringComparison.OrdinalIgnoreCase))
                {
                    matchedCps.Add(candidate);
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
        }

        return new RecoveryScanResult(full, journals, stagingFiles, backups, undoJournals, resumeCheckpoints, scanScope);
    }

    /// <summary>
    /// Executes recovery strictly against an explicit user-approved manifest of paths (SR-21),
    /// validating each approved item individually without ever re-widening to newly appeared or sibling artifacts!
    /// </summary>
    public RecoveryActionResult ApplyApprovedManifest(
        RecoveryApprovalManifest manifest,
        bool deleteSwapJournalAfterRollback = false,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(manifest);

        var rolledJournals = new List<string>();
        var rolledUndos = new List<string>();
        var cleanedStaging = new List<string>();
        var cleanedUndos = new List<string>();
        var cleanedCheckpoints = new List<string>();
        var notes = new List<string>();
        var protectedPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var rawPath in (manifest.ApprovedSwapJournalPaths ?? Array.Empty<string>()).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            cancellationToken.ThrowIfCancellationRequested();
            var full = Path.GetFullPath(rawPath);
            if (!File.Exists(full))
            {
                notes.Add($"Skipped approved swap journal '{full}' (no longer present).");
                continue;
            }
            var itemScan = Scan(full);
            var item = itemScan.Journals.FirstOrDefault();
            if (item is null || item.IsCorrupted || item.NeedsManualReview)
            {
                notes.Add($"Skipped swap journal '{full}' (requires manual review: {item?.CorruptionReason ?? "corrupt/invalid"}).");
                continue;
            }
            if (!item.NeedsRollback)
            {
                notes.Add($"Skipped swap journal '{full}' (no longer needs rollback; state={item.Journal.State}).");
                continue;
            }
            RollbackJournal(full, deleteJournalAfterRollback: deleteSwapJournalAfterRollback);
            rolledJournals.Add(full);
            notes.Add($"Rolled back approved swap journal '{full}'.");
        }

        foreach (var rawPath in (manifest.ApprovedUndoJournalPaths ?? Array.Empty<string>()).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            cancellationToken.ThrowIfCancellationRequested();
            var full = Path.GetFullPath(rawPath);
            if (!File.Exists(full))
            {
                notes.Add($"Skipped approved undo journal '{full}' (no longer present).");
                continue;
            }
            var itemScan = Scan(full);
            var item = itemScan.UndoJournalsOrEmpty.FirstOrDefault();
            if (item is null || item.NeedsManualReview)
            {
                notes.Add($"Skipped undo journal '{full}' (requires manual review: {item?.RecommendedAction ?? "invalid"}).");
                continue;
            }
            if (!item.NeedsRollback)
            {
                notes.Add($"Skipped undo journal '{full}' (0 valid pre-image frames).");
                continue;
            }
            var replayed = RollbackUndoJournal(full, deleteJournalAfterRollback: true);
            rolledUndos.Add(full);
            notes.Add($"Rolled back approved undo journal '{full}' ({replayed} frame(s) replayed).");
        }

        var approvedStaging = (manifest.ApprovedStagingFilePaths ?? Array.Empty<string>())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Where(File.Exists)
            .ToList();
        if (approvedStaging.Count > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var res = CleanupOrphanStagingFiles(approvedStaging, protectedPaths);
            cleanedStaging.AddRange(res.CleanedStagingFiles);
            notes.AddRange(res.Notes);
        }

        foreach (var rawPath in (manifest.ApprovedStaleUndoJournalPaths ?? Array.Empty<string>()).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            cancellationToken.ThrowIfCancellationRequested();
            var full = Path.GetFullPath(rawPath);
            if (!File.Exists(full)) continue;
            var item = Scan(full).UndoJournalsOrEmpty.FirstOrDefault();
            if (item is null || item.NeedsRollback || item.NeedsManualReview)
            {
                notes.Add($"Preserved undo journal '{full}' (not eligible for automatic cleanup).");
                continue;
            }
            if (CleanupUndoJournal(full))
            {
                cleanedUndos.Add(full);
                notes.Add($"Deleted approved empty undo journal '{full}'.");
            }
        }

        foreach (var rawPath in (manifest.ApprovedResumeCheckpointPaths ?? Array.Empty<string>()).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            cancellationToken.ThrowIfCancellationRequested();
            var full = Path.GetFullPath(rawPath);
            if (!File.Exists(full)) continue;
            var item = Scan(full).ResumeCheckpointsOrEmpty.FirstOrDefault();
            if (item is null || item.CanResume || item.CanRollback || item.NeedsManualReview)
            {
                notes.Add($"Preserved resume checkpoint '{full}' (active or requires manual review).");
                continue;
            }
            if (CleanupResumeCheckpoint(full))
            {
                cleanedCheckpoints.Add(full);
                notes.Add($"Deleted approved stale resume checkpoint '{full}'.");
            }
        }

        return new RecoveryActionResult(
            rolledJournals,
            cleanedStaging,
            notes,
            rolledUndos,
            cleanedUndos,
            cleanedCheckpoints);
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
                NeedsManualReview: true);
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
        var undoIntact = false;
        var undoIdentityMatches = true;
        string? undoDiag = null;
        if (undoPathFull is not null && File.Exists(undoPathFull))
        {
            var undoInfo = UndoJournal.Inspect(undoPathFull);
            // SR-22: Compare against verified LastValidOffset (NEVER raw JournalFileSizeBytes!)
            var validLengthOk = undoInfo.LastValidOffset >= cp.UndoJournalValidLengthBytes;
            var statusOk = undoInfo.IntegrityStatus == UndoJournalIntegrityStatus.Valid
                || (undoInfo.IntegrityStatus == UndoJournalIntegrityStatus.TruncatedTail && validLengthOk);
            if (targetExists && undoInfo.TargetFileIdentity.IsValid)
            {
                var liveId = FileIdentityHelper.TryGetFromPath(effectiveVhdx);
                if (liveId.IsValid && !undoInfo.TargetFileIdentity.Matches(liveId))
                {
                    undoIdentityMatches = false;
                }
            }
            undoIntact = undoInfo.IsHeaderValid && statusOk && validLengthOk && undoIdentityMatches
                && (undoInfo.ValidEntryCount > 0 || cp.CompletedContainerCount == 0);
            if (!undoIntact)
            {
                undoDiag = !undoInfo.IsHeaderValid
                    ? "Associated .shrink-undo journal header is corrupted."
                    : !undoIdentityMatches
                        ? "Associated .shrink-undo file identity does not match current target VHDX."
                        : $"Associated .shrink-undo failed integrity check ({undoInfo.IntegrityStatus}, validOffset={undoInfo.LastValidOffset:N0} < expected={cp.UndoJournalValidLengthBytes:N0}).";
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

        // SR-02: Validate mini-WAL identity + complete integrity + batch generation BEFORE allowing Stage 2 recovery!
        var hasRecoverableCompactUndo = false;
        if (cp.Phase == ShrinkResumePhase.Stage2CompactingHost && File.Exists(miniCompactUndoPath) && targetExists)
        {
            var miniInfo = UndoJournal.Inspect(miniCompactUndoPath);
            var liveId = FileIdentityHelper.TryGetFromPath(effectiveVhdx);
            var miniIdOk = !miniInfo.TargetFileIdentity.IsValid || !liveId.IsValid || miniInfo.TargetFileIdentity.Matches(liveId);
            var miniTxOk = cp.TransactionId == Guid.Empty || miniInfo.TransactionId == Guid.Empty || miniInfo.TransactionId == cp.TransactionId;
            hasRecoverableCompactUndo = miniInfo.IsHeaderValid && miniInfo.IsComplete && miniIdOk && miniTxOk
                && miniInfo.ValidEntryCount > 0;
        }

        var totalContainers = cp.RelocationPlan.Count;
        var isStage2Phase = cp.Phase is ShrinkResumePhase.Stage2CompactingHost or ShrinkResumePhase.Stage2TruncatingTail;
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
            IsolatedWorkingVhdxPath: cp.IsolatedWorkingVhdxPath);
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

    public int RollbackUndoJournal(string undoJournalPath, bool deleteJournalAfterRollback = true) =>
        RollbackUndoJournal(undoJournalPath, deleteJournalAfterRollback, allowDifferentFileIdentityOverride: false);

    public int RollbackUndoJournal(
        string undoJournalPath,
        bool deleteJournalAfterRollback,
        bool allowDifferentFileIdentityOverride)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(undoJournalPath);
        var fullPath = Path.GetFullPath(undoJournalPath);
        var info = UndoJournal.Inspect(fullPath);
        if (!info.IsHeaderValid)
        {
            throw new InvalidDataException($"Undo journal header is corrupted: '{fullPath}'.");
        }
        if (info.IntegrityStatus is UndoJournalIntegrityStatus.CorruptedFrame or UndoJournalIntegrityStatus.InvalidFrameBounds)
        {
            throw new InvalidDataException($"Undo journal '{fullPath}' is corrupted ({info.IntegrityStatus}: {info.FirstErrorMessage}).");
        }
        if (string.IsNullOrWhiteSpace(info.TargetVhdxPath))
        {
            throw new InvalidOperationException($"Undo journal '{fullPath}' does not record a target VHDX path.");
        }

        // Check if an associated checkpoint recorded an isolated working path during Stage 1 (SR-08)
        var (associatedCp, associatedCpPath) = FindAssociatedCheckpointForUndo(fullPath, info.TargetVhdxPath);
        var originalVhdxPath = associatedCp is not null ? Path.GetFullPath(associatedCp.VhdxPath) : Path.GetFullPath(info.TargetVhdxPath);
        var effectiveTarget = File.Exists(info.TargetVhdxPath)
            ? Path.GetFullPath(info.TargetVhdxPath)
            : associatedCp is not null && File.Exists(associatedCp.EffectiveVhdxPath)
                ? associatedCp.EffectiveVhdxPath
                : throw new FileNotFoundException($"Target VHDX recorded in undo journal not found: '{info.TargetVhdxPath}'.", info.TargetVhdxPath);

        if (!string.IsNullOrEmpty(_vhdx.TryGetPhysicalPath(effectiveTarget)))
        {
            _vhdx.Detach(effectiveTarget);
            Thread.Sleep(300);
        }

        var entriesReplayed = UndoJournal.Rollback(
            fullPath,
            effectiveTarget,
            allowManualIdentityOverride: allowDifferentFileIdentityOverride,
            expectedMinValidLength: associatedCp?.UndoJournalValidLengthBytes,
            allowTruncatedTailAfterExpectedLength: associatedCp is not null);

        // If target was isolated under a temporary Stage 1 working filename, atomically restore it to originalVhdxPath!
        if (!string.Equals(effectiveTarget, originalVhdxPath, StringComparison.OrdinalIgnoreCase)
            && File.Exists(effectiveTarget)
            && !File.Exists(originalVhdxPath))
        {
            File.Move(effectiveTarget, originalVhdxPath, overwrite: false);
        }

        if (deleteJournalAfterRollback && File.Exists(fullPath))
        {
            File.Delete(fullPath);
        }

        // Clean up any associated .shrink-resume.json checkpoint now that the VHDX has been restored to pre-shrink state
        if (associatedCpPath is not null)
        {
            ShrinkResumeCheckpoint.TryDelete(associatedCpPath);
        }
        CleanupAssociatedCheckpointsAfterRollback(fullPath, originalVhdxPath);

        return entriesReplayed;
    }

    private static (ShrinkResumeCheckpoint? Checkpoint, string? CheckpointPath) FindAssociatedCheckpointForUndo(string fullUndoPath, string targetVhdxPath)
    {
        var dirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var undoDir = Path.GetDirectoryName(fullUndoPath);
        if (!string.IsNullOrEmpty(undoDir)) dirs.Add(undoDir);
        var targetDir = Path.GetDirectoryName(targetVhdxPath);
        if (!string.IsNullOrEmpty(targetDir)) dirs.Add(targetDir);

        foreach (var dir in dirs)
        {
            if (!Directory.Exists(dir)) continue;
            foreach (var cpFile in Directory.EnumerateFiles(dir, $"*{ShrinkResumeCheckpoint.DefaultFileExtension}", SearchOption.TopDirectoryOnly))
            {
                if (ShrinkResumeCheckpoint.TryLoad(cpFile, out var cp, out _) && cp is not null
                    && !string.IsNullOrWhiteSpace(cp.UndoJournalPath)
                    && string.Equals(Path.GetFullPath(cp.UndoJournalPath), fullUndoPath, StringComparison.OrdinalIgnoreCase))
                {
                    return (cp, cpFile);
                }
            }
        }

        return (null, null);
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
        var fullPath = Path.GetFullPath(undoJournalPath);
        if (!IsUndoJournalFileName(fullPath))
        {
            throw new ArgumentException($"Refusing to delete file that does not match undo journal pattern: '{fullPath}'.", nameof(undoJournalPath));
        }

        if (!File.Exists(fullPath))
        {
            return false;
        }

        if (!forceAllowCorruptOrPending)
        {
            var info = UndoJournal.Inspect(fullPath);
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
