using System.Text;
using System.Text.Json;
using ShrinkDevDrive.Core.InPlace;
using ShrinkDevDrive.Core.InPlace.Vhdx;

namespace ShrinkDevDrive.Core.Migration;

public enum SwapTransactionState
{
    Prepared,
    MovingOriginalToBackup,
    OriginalBackedUp,
    MovingNewToOriginal,
    Swapped,
    Committed,
    RolledBack
}

public sealed record SwapJournal(
    string OriginalPath,
    string NewPath,
    string BackupPath,
    SwapTransactionState State,
    DateTimeOffset UpdatedUtc,
    Guid TransactionId = default,
    ulong OriginalVolumeSerial = 0,
    ulong OriginalFileIdLow = 0,
    ulong OriginalFileIdHigh = 0,
    ulong NewVolumeSerial = 0,
    ulong NewFileIdLow = 0,
    ulong NewFileIdHigh = 0,
    uint? IntegrityCrc32C = null)
{
    public FileIdentityInfo OriginalFileIdentity => new(OriginalVolumeSerial, OriginalFileIdLow, OriginalFileIdHigh);
    public FileIdentityInfo NewFileIdentity => new(NewVolumeSerial, NewFileIdLow, NewFileIdHigh);
}

/// <summary>
/// Manages crash-recoverable transactional replacement of a VHDX file with pre-move persisted intents,
/// OS file-identity reconciliation, atomic .tmp+Flush(true)+Replace CRC-32C journals, backup retention,
/// cross-volume staging support, pre-rollback detach hooks, and automatic rollback (SR-19).
/// </summary>
public sealed class TransactionalSwapManager
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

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
        if (File.Exists(journalPath))
        {
            throw new InvalidOperationException(
                $"Refusing to start swap on '{origFull}': an existing swap journal '{journalPath}' is present. Recover or clean up the prior swap transaction first.");
        }

        var origId = FileIdentityHelper.TryGetFromPath(origFull);
        var newId = FileIdentityHelper.TryGetFromPath(newFull);
        var txId = Guid.NewGuid();

        var journal = new SwapJournal(
            OriginalPath: origFull,
            NewPath: newFull,
            BackupPath: backupFull,
            State: SwapTransactionState.Prepared,
            UpdatedUtc: DateTimeOffset.UtcNow,
            TransactionId: txId,
            OriginalVolumeSerial: origId.VolumeSerialNumber,
            OriginalFileIdLow: origId.FileIdLow,
            OriginalFileIdHigh: origId.FileIdHigh,
            NewVolumeSerial: newId.VolumeSerialNumber,
            NewFileIdLow: newId.FileIdLow,
            NewFileIdHigh: newId.FileIdHigh);
        WriteJournalAtomic(journalPath, journal);

        try
        {
            // Step 1: Persist pre-move intent BEFORE moving original -> backup (SR-19)
            journal = journal with { State = SwapTransactionState.MovingOriginalToBackup, UpdatedUtc = DateTimeOffset.UtcNow };
            WriteJournalAtomic(journalPath, journal);

            MoveFileSafe(origFull, backupFull);

            journal = journal with { State = SwapTransactionState.OriginalBackedUp, UpdatedUtc = DateTimeOffset.UtcNow };
            WriteJournalAtomic(journalPath, journal);

            // Step 2: Persist pre-move intent BEFORE moving replacement -> original (SR-19)
            journal = journal with { State = SwapTransactionState.MovingNewToOriginal, UpdatedUtc = DateTimeOffset.UtcNow };
            WriteJournalAtomic(journalPath, journal);

            MoveFileSafe(newFull, origFull);

            journal = journal with { State = SwapTransactionState.Swapped, UpdatedUtc = DateTimeOffset.UtcNow };
            WriteJournalAtomic(journalPath, journal);

            // Step 3: Optional post-swap validation (e.g., open/attach VHDX, restore mount points & trust)
            postSwapValidator?.Invoke(origFull);

            // Step 4: Durable commit BEFORE optional backup/journal cleanup
            journal = journal with { State = SwapTransactionState.Committed, UpdatedUtc = DateTimeOffset.UtcNow };
            WriteJournalAtomic(journalPath, journal);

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
        if (!TryReadAndVerifyJournal(journalPath, out var journal, out var err) || journal is null)
        {
            throw new InvalidDataException($"Swap journal '{journalPath}' is corrupted or unreadable: {err}");
        }

        return TryRollbackInternal(journalPath, journal, preRollbackCleanup);
    }

    public static bool TryReadAndVerifyJournal(string journalPath, out SwapJournal? journal, out string? error)
    {
        journal = null;
        error = null;
        try
        {
            var json = File.ReadAllText(journalPath, Encoding.UTF8);
            var parsed = JsonSerializer.Deserialize<SwapJournal>(json, JsonOptions);
            if (parsed is null
                || string.IsNullOrWhiteSpace(parsed.OriginalPath)
                || string.IsNullOrWhiteSpace(parsed.NewPath)
                || string.IsNullOrWhiteSpace(parsed.BackupPath))
            {
                error = "Swap journal missing required path fields.";
                return false;
            }

            if (parsed.IntegrityCrc32C.HasValue)
            {
                var expected = ComputeJournalCrc32C(parsed);
                if (expected != parsed.IntegrityCrc32C.Value)
                {
                    error = $"Swap journal CRC-32C mismatch (stored=0x{parsed.IntegrityCrc32C.Value:X8}, computed=0x{expected:X8}).";
                    return false;
                }
            }

            journal = parsed;
            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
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
        // Clean up any partial cross-volume copy tails first
        foreach (var partial in new[] { journal.OriginalPath + ".partial", journal.BackupPath + ".partial" })
        {
            if (File.Exists(partial))
            {
                try { File.Delete(partial); } catch { /* best effort */ }
            }
        }

        var origExists = File.Exists(journal.OriginalPath);
        var backupExists = File.Exists(journal.BackupPath);
        var newExists = File.Exists(journal.NewPath);

        // Always invoke preRollbackCleanup whenever OriginalPath may hold a mounted swapped VHDX!
        if (origExists && (backupExists || journal.State is SwapTransactionState.Swapped or SwapTransactionState.MovingNewToOriginal or SwapTransactionState.OriginalBackedUp))
        {
            preRollbackCleanup?.Invoke(journal.OriginalPath);
        }

        // SR-19: Reconcile actual on-disk file positions + OS file identities rather than trusting State blindly!
        // Case 1: OriginalPath AND BackupPath both exist -> replacement already landed at OriginalPath
        //         (even if crash happened before Swapped was persisted!). Move replacement out before restoring backup!
        if (origExists && backupExists)
        {
            var curOrigId = FileIdentityHelper.TryGetFromPath(journal.OriginalPath);
            var curBackupId = FileIdentityHelper.TryGetFromPath(journal.BackupPath);
            var origIsConfirmedOriginal = journal.OriginalFileIdentity.IsValid && curOrigId.IsValid && journal.OriginalFileIdentity.Matches(curOrigId);
            var backupIsConfirmedOriginal = journal.OriginalFileIdentity.IsValid && curBackupId.IsValid && journal.OriginalFileIdentity.Matches(curBackupId);

            if (origIsConfirmedOriginal && !backupIsConfirmedOriginal)
            {
                // Original never actually left OriginalPath (e.g. crash during cross-volume copy to backup); remove incomplete backup copy!
                File.Delete(journal.BackupPath);
                backupExists = false;
            }
            else
            {
                // Replacement is currently at OriginalPath while original is in BackupPath!
                if (!newExists)
                {
                    MoveFileSafe(journal.OriginalPath, journal.NewPath);
                    newExists = true;
                    origExists = false;
                }
                else
                {
                    // Duplicate replacement exists at both OriginalPath and NewPath; remove OriginalPath so BackupPath can be restored!
                    File.Delete(journal.OriginalPath);
                    origExists = false;
                }
            }
        }

        // Case 2: OriginalPath is missing and BackupPath holds original (covers MovingOriginalToBackup,
        //         OriginalBackedUp, MovingNewToOriginal, Swapped, or even Prepared if move finished pre-crash!).
        if (!origExists && backupExists)
        {
            MoveFileSafe(journal.BackupPath, journal.OriginalPath);
            origExists = true;
            backupExists = false;
        }

        // Verify original file is actually back at OriginalPath before writing RolledBack!
        if (!origExists || !File.Exists(journal.OriginalPath))
        {
            throw new InvalidOperationException(
                $"Swap rollback could not verify restoration of original file '{journal.OriginalPath}' " +
                $"(backupExists={backupExists}, newExists={newExists}, state={journal.State}). Journal preserved for manual review.");
        }

        var rolledBack = journal with { State = SwapTransactionState.RolledBack, UpdatedUtc = DateTimeOffset.UtcNow };
        WriteJournalAtomic(journalPath, rolledBack);
        return rolledBack;
    }

    internal static uint ComputeJournalCrc32C(SwapJournal journal)
    {
        var canonical = journal with { IntegrityCrc32C = null };
        var bytes = JsonSerializer.SerializeToUtf8Bytes(canonical, JsonOptions);
        return VhdxChecksums.ComputeCrc32C(bytes);
    }

    internal static void WriteJournalAtomic(string journalPath, SwapJournal journal)
    {
        var withCrc = journal with { IntegrityCrc32C = ComputeJournalCrc32C(journal) };
        var bytes = JsonSerializer.SerializeToUtf8Bytes(withCrc, JsonOptions);
        var tmpPath = journalPath + ".tmp";
        using (var fs = new FileStream(tmpPath, FileMode.Create, FileAccess.Write, FileShare.None, 4096))
        {
            fs.Write(bytes, 0, bytes.Length);
            fs.Flush(flushToDisk: true);
        }
        File.Move(tmpPath, journalPath, overwrite: true);
    }
}
