using System.Text.Json;
using ShrinkDevDrive.Core.InPlace;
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
    IReadOnlyList<DiscoveredUndoJournal>? UndoJournals = null)
{
    public IReadOnlyList<DiscoveredUndoJournal> UndoJournalsOrEmpty => UndoJournals ?? Array.Empty<DiscoveredUndoJournal>();
}

public sealed record RecoveryActionResult(
    IReadOnlyList<string> RolledBackJournals,
    IReadOnlyList<string> CleanedStagingFiles,
    IReadOnlyList<string> Notes,
    IReadOnlyList<string>? RolledBackUndoJournals = null,
    IReadOnlyList<string>? CleanedUndoJournals = null);

public interface IRecoveryService
{
    RecoveryScanResult Scan(string pathOrDirectory, bool recursive = false);

    SwapJournal RollbackJournal(string journalPath, bool deleteJournalAfterRollback = false);

    int RollbackUndoJournal(string undoJournalPath, bool deleteJournalAfterRollback = true);

    bool CleanupUndoJournal(string undoJournalPath);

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
        var stagingFiles = new List<OrphanStagingFile>();
        var backups = new List<RetainedBackupFile>();

        var searchOption = recursive ? SearchOption.AllDirectories : SearchOption.TopDirectoryOnly;
        string scanDir;
        string? singleJournalFilter = null;
        string? singleUndoFilter = null;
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
        else if ((full.EndsWith(UndoJournal.DefaultFileExtension, StringComparison.OrdinalIgnoreCase)
                  || full.EndsWith(".shrink-undo.journal", StringComparison.OrdinalIgnoreCase))
                 && File.Exists(full))
        {
            scanDir = Path.GetDirectoryName(full)!;
            singleUndoFilter = full;
        }
        else if (File.Exists(full)
                 || File.Exists(full + ".shrink-journal.json")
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
            : singleUndoFilter is not null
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

        return new RecoveryScanResult(full, journals, stagingFiles, backups, undoJournals);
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
