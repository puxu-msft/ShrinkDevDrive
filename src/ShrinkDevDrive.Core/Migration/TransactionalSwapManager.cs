using System.Text.Json;

namespace ShrinkDevDrive.Core.Migration;

public enum SwapTransactionState
{
    Prepared,
    OriginalBackedUp,
    Swapped,
    Committed,
    RolledBack
}

public sealed record SwapJournal(
    string OriginalPath,
    string NewPath,
    string BackupPath,
    SwapTransactionState State,
    DateTimeOffset UpdatedUtc);

/// <summary>
/// Manages crash-recoverable transactional replacement of a VHDX file with backup retention,
/// cross-volume staging support, pre-rollback detach hooks, and automatic rollback.
/// </summary>
public sealed class TransactionalSwapManager
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    public SwapJournal ExecuteSwap(
        string originalPath,
        string newPath,
        string? explicitBackupPath = null,
        Action<string>? postSwapValidator = null,
        Action<string>? preRollbackCleanup = null,
        bool deleteBackupOnCommit = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(originalPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(newPath);

        var origFull = Path.GetFullPath(originalPath);
        var newFull = Path.GetFullPath(newPath);

        if (!File.Exists(origFull))
        {
            throw new FileNotFoundException($"Original VHDX not found: {origFull}", origFull);
        }
        if (!File.Exists(newFull))
        {
            throw new FileNotFoundException($"Replacement VHDX not found: {newFull}", newFull);
        }

        var dir = Path.GetDirectoryName(origFull)!;
        var baseName = Path.GetFileNameWithoutExtension(origFull);
        var ext = Path.GetExtension(origFull);
        var backupFull = explicitBackupPath is not null
            ? Path.GetFullPath(explicitBackupPath)
            : Path.Combine(dir, $"{baseName}.shrink-backup-{DateTime.UtcNow:yyyyMMddHHmmss}{ext}");

        var backupDir = Path.GetDirectoryName(backupFull);
        if (!string.IsNullOrEmpty(backupDir))
        {
            Directory.CreateDirectory(backupDir);
        }

        var journalPath = origFull + ".shrink-journal.json";

        var journal = new SwapJournal(origFull, newFull, backupFull, SwapTransactionState.Prepared, DateTimeOffset.UtcNow);
        WriteJournal(journalPath, journal);

        try
        {
            // Step 1: Move original -> backup (atomic rename on same volume; verified copy+delete if cross-volume)
            MoveFileSafe(origFull, backupFull);
            journal = journal with { State = SwapTransactionState.OriginalBackedUp, UpdatedUtc = DateTimeOffset.UtcNow };
            WriteJournal(journalPath, journal);

            // Step 2: Move replacement -> original
            MoveFileSafe(newFull, origFull);
            journal = journal with { State = SwapTransactionState.Swapped, UpdatedUtc = DateTimeOffset.UtcNow };
            WriteJournal(journalPath, journal);

            // Step 3: Optional post-swap validation (e.g., open/attach VHDX, restore mount points & trust)
            postSwapValidator?.Invoke(origFull);

            // Step 4: Commit
            journal = journal with { State = SwapTransactionState.Committed, UpdatedUtc = DateTimeOffset.UtcNow };
            WriteJournal(journalPath, journal);

            if (deleteBackupOnCommit && File.Exists(backupFull))
            {
                File.Delete(backupFull);
            }

            if (File.Exists(journalPath))
            {
                File.Delete(journalPath);
            }

            return journal;
        }
        catch
        {
            TryRollbackInternal(journalPath, journal, preRollbackCleanup);
            throw;
        }
    }

    public SwapJournal RecoverOrRollback(string journalPath, Action<string>? preRollbackCleanup = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(journalPath);
        var json = File.ReadAllText(journalPath);
        var journal = JsonSerializer.Deserialize<SwapJournal>(json, JsonOptions)
            ?? throw new InvalidOperationException($"Invalid journal file: {journalPath}");

        return TryRollbackInternal(journalPath, journal, preRollbackCleanup);
    }

    public static bool AreSameVolume(string pathA, string pathB)
    {
        var rootA = Path.GetPathRoot(Path.GetFullPath(pathA));
        var rootB = Path.GetPathRoot(Path.GetFullPath(pathB));
        return !string.IsNullOrEmpty(rootA)
            && string.Equals(rootA, rootB, StringComparison.OrdinalIgnoreCase);
    }

    internal static void MoveFileSafe(string sourcePath, string destinationPath)
    {
        if (AreSameVolume(sourcePath, destinationPath))
        {
            File.Move(sourcePath, destinationPath, overwrite: false);
            return;
        }

        // Cross-volume safe move: stream to a .partial sibling, flush to disk, verify length, rename, then remove source.
        var destDir = Path.GetDirectoryName(destinationPath);
        if (!string.IsNullOrEmpty(destDir))
        {
            Directory.CreateDirectory(destDir);
        }

        var partialPath = destinationPath + ".partial";
        if (File.Exists(partialPath))
        {
            File.Delete(partialPath);
        }

        var expectedLength = new FileInfo(sourcePath).Length;
        try
        {
            using (var src = new FileStream(sourcePath, FileMode.Open, FileAccess.Read, FileShare.Read, 4 * 1024 * 1024, FileOptions.SequentialScan))
            using (var dst = new FileStream(partialPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4 * 1024 * 1024))
            {
                src.CopyTo(dst, 4 * 1024 * 1024);
                dst.Flush(flushToDisk: true);
            }

            var actualLength = new FileInfo(partialPath).Length;
            if (actualLength != expectedLength)
            {
                throw new IOException($"Cross-volume move size mismatch for '{destinationPath}': expected {expectedLength}, copied {actualLength}.");
            }

            File.Move(partialPath, destinationPath, overwrite: false);
            File.Delete(sourcePath);
        }
        catch
        {
            if (File.Exists(partialPath))
            {
                try { File.Delete(partialPath); } catch { /* best effort */ }
            }
            throw;
        }
    }

    private static SwapJournal TryRollbackInternal(
        string journalPath,
        SwapJournal journal,
        Action<string>? preRollbackCleanup)
    {
        // Always invoke pre-rollback cleanup first (e.g., detach swapped VHDX if postSwapValidator attached it)
        // so rollback file moves cannot fail with a sharing violation.
        if (journal.State is SwapTransactionState.Swapped or SwapTransactionState.OriginalBackedUp)
        {
            preRollbackCleanup?.Invoke(journal.OriginalPath);
        }

        var partialOrig = journal.OriginalPath + ".partial";
        if (File.Exists(partialOrig))
        {
            try { File.Delete(partialOrig); } catch { /* best effort */ }
        }

        if (journal.State == SwapTransactionState.Swapped && File.Exists(journal.OriginalPath))
        {
            if (!File.Exists(journal.NewPath))
            {
                MoveFileSafe(journal.OriginalPath, journal.NewPath);
            }
            else if (File.Exists(journal.BackupPath))
            {
                File.Delete(journal.OriginalPath);
            }
        }

        if (journal.State is SwapTransactionState.OriginalBackedUp or SwapTransactionState.Swapped
            && File.Exists(journal.BackupPath)
            && !File.Exists(journal.OriginalPath))
        {
            MoveFileSafe(journal.BackupPath, journal.OriginalPath);
        }

        var rolledBack = journal with { State = SwapTransactionState.RolledBack, UpdatedUtc = DateTimeOffset.UtcNow };
        WriteJournal(journalPath, rolledBack);
        return rolledBack;
    }

    private static void WriteJournal(string journalPath, SwapJournal journal)
    {
        var json = JsonSerializer.Serialize(journal, JsonOptions);
        File.WriteAllText(journalPath, json);
    }
}
