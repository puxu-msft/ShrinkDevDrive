using System.Text;
using System.Text.Json;
using ShrinkDevDrive.Core.InPlace;
using ShrinkDevDrive.Core.InPlace.Vhdx;
using ShrinkDevDrive.Core.Native;

namespace ShrinkDevDrive.Core.Migration;

/// <summary>
/// Persisted swap transaction states. Legacy v1 values (0..4) are fixed permanently for backwards compatibility (R2-04);
/// pre-move intent states introduced in v2 use distinct numeric values (10, 11).
/// </summary>
public enum SwapTransactionState
{
    Prepared = 0,
    OriginalBackedUp = 1,
    Swapped = 2,
    Committed = 3,
    RolledBack = 4,
    MovingOriginalToBackup = 10,
    MovingNewToOriginal = 11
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
    uint? IntegrityCrc32C = null,
    int SchemaVersion = SwapJournal.CurrentSchemaVersion,
    bool BackupOwnedByTransaction = false,
    ulong BackupVolumeSerial = 0,
    ulong BackupFileIdLow = 0,
    ulong BackupFileIdHigh = 0,
    ulong SwappedNewVolumeSerial = 0,
    ulong SwappedNewFileIdLow = 0,
    ulong SwappedNewFileIdHigh = 0,
    bool CommittedCleanupPending = false,
    string? CleanupWarning = null)
{
    public const int LegacySchemaVersion = 1;
    public const int CurrentSchemaVersion = 2;

    public FileIdentityInfo OriginalFileIdentity => new(OriginalVolumeSerial, OriginalFileIdLow, OriginalFileIdHigh);
    public FileIdentityInfo NewFileIdentity => new(NewVolumeSerial, NewFileIdLow, NewFileIdHigh);
    public FileIdentityInfo BackupFileIdentity => new(BackupVolumeSerial, BackupFileIdLow, BackupFileIdHigh);
    public FileIdentityInfo SwappedNewFileIdentity => new(SwappedNewVolumeSerial, SwappedNewFileIdLow, SwappedNewFileIdHigh);
}

/// <summary>
/// Manages crash-recoverable transactional replacement of a VHDX file with pre-move persisted intents,
/// OS file-identity reconciliation, atomic .tmp+Flush(true)+Replace CRC-32C journals, backup ownership
/// verification (R2-03), legacy state compatibility (R2-04), strict post-commit cleanup boundaries (SR-19),
/// cross-volume staging support, pre-rollback detach hooks, and automatic rollback.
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
        bool deleteBackupOnCommit = false) =>
        ExecuteSwap(
            originalPath,
            newPath,
            explicitBackupPath,
            postSwapValidator,
            preRollbackCleanup,
            deleteBackupOnCommit,
            postCommitCleanupHook: null);

    internal SwapJournal ExecuteSwap(
        string originalPath,
        string newPath,
        string? explicitBackupPath,
        Action<string>? postSwapValidator,
        Action<string>? preRollbackCleanup,
        bool deleteBackupOnCommit,
        Action<string, string>? postCommitCleanupHook)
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

        if (string.Equals(origFull, newFull, StringComparison.OrdinalIgnoreCase)
            || string.Equals(origFull, backupFull, StringComparison.OrdinalIgnoreCase)
            || string.Equals(newFull, backupFull, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("Swap original, replacement, and backup paths must all be distinct.");
        }

        // R2-03: Refuse before creating a journal or touching disk if backup destination already exists!
        if (File.Exists(backupFull))
        {
            throw new IOException(
                $"Refusing to start swap: backup destination '{backupFull}' already exists and is not owned by this transaction.");
        }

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
        if (!origId.IsValid)
        {
            throw new IOException($"Refusing to start swap: could not determine OS file identity for original file '{origFull}'.");
        }
        if (!newId.IsValid)
        {
            throw new IOException($"Refusing to start swap: could not determine OS file identity for replacement file '{newFull}'.");
        }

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
            NewFileIdHigh: newId.FileIdHigh,
            SchemaVersion: SwapJournal.CurrentSchemaVersion,
            BackupOwnedByTransaction: false);
        WriteJournalAtomic(journalPath, journal);

        var committed = false;
        try
        {
            // Step 1: Persist pre-move intent BEFORE moving original -> backup (SR-19)
            journal = journal with { State = SwapTransactionState.MovingOriginalToBackup, UpdatedUtc = DateTimeOffset.UtcNow };
            WriteJournalAtomic(journalPath, journal);

            MoveFileSafe(
                origFull,
                backupFull,
                onCrossVolumeStaged: stagedId =>
                {
                    // Persist cross-volume backup ownership identity BEFORE publishing backupFull (R2-03)
                    journal = journal with
                    {
                        BackupOwnedByTransaction = true,
                        BackupVolumeSerial = stagedId.VolumeSerialNumber,
                        BackupFileIdLow = stagedId.FileIdLow,
                        BackupFileIdHigh = stagedId.FileIdHigh,
                        UpdatedUtc = DateTimeOffset.UtcNow
                    };
                    WriteJournalAtomic(journalPath, journal);
                },
                onCrossVolumeMoveRejected: () =>
                {
                    journal = journal with
                    {
                        BackupOwnedByTransaction = false,
                        BackupVolumeSerial = 0,
                        BackupFileIdLow = 0,
                        BackupFileIdHigh = 0,
                        UpdatedUtc = DateTimeOffset.UtcNow
                    };
                    WriteJournalAtomic(journalPath, journal);
                });

            var actualBackupId = FileIdentityHelper.TryGetFromPath(backupFull);
            journal = journal with
            {
                State = SwapTransactionState.OriginalBackedUp,
                BackupOwnedByTransaction = true,
                BackupVolumeSerial = actualBackupId.IsValid ? actualBackupId.VolumeSerialNumber : origId.VolumeSerialNumber,
                BackupFileIdLow = actualBackupId.IsValid ? actualBackupId.FileIdLow : origId.FileIdLow,
                BackupFileIdHigh = actualBackupId.IsValid ? actualBackupId.FileIdHigh : origId.FileIdHigh,
                UpdatedUtc = DateTimeOffset.UtcNow
            };
            WriteJournalAtomic(journalPath, journal);

            // Step 2: Persist pre-move intent BEFORE moving replacement -> original (SR-19)
            journal = journal with { State = SwapTransactionState.MovingNewToOriginal, UpdatedUtc = DateTimeOffset.UtcNow };
            WriteJournalAtomic(journalPath, journal);

            MoveFileSafe(
                newFull,
                origFull,
                onCrossVolumeStaged: stagedNewId =>
                {
                    // SR-19: Record actual cross-volume destination FileIdentity BEFORE moving into origFull!
                    journal = journal with
                    {
                        SwappedNewVolumeSerial = stagedNewId.VolumeSerialNumber,
                        SwappedNewFileIdLow = stagedNewId.FileIdLow,
                        SwappedNewFileIdHigh = stagedNewId.FileIdHigh,
                        UpdatedUtc = DateTimeOffset.UtcNow
                    };
                    WriteJournalAtomic(journalPath, journal);
                });

            var actualSwappedNewId = FileIdentityHelper.TryGetFromPath(origFull);
            journal = journal with
            {
                State = SwapTransactionState.Swapped,
                SwappedNewVolumeSerial = actualSwappedNewId.IsValid ? actualSwappedNewId.VolumeSerialNumber : newId.VolumeSerialNumber,
                SwappedNewFileIdLow = actualSwappedNewId.IsValid ? actualSwappedNewId.FileIdLow : newId.FileIdLow,
                SwappedNewFileIdHigh = actualSwappedNewId.IsValid ? actualSwappedNewId.FileIdHigh : newId.FileIdHigh,
                UpdatedUtc = DateTimeOffset.UtcNow
            };
            WriteJournalAtomic(journalPath, journal);

            // Step 3: Optional post-swap validation (e.g., open/attach VHDX, restore mount points & trust)
            postSwapValidator?.Invoke(origFull);

            // Step 4: Durable commit BEFORE optional backup/journal cleanup (SR-19)
            journal = journal with { State = SwapTransactionState.Committed, UpdatedUtc = DateTimeOffset.UtcNow };
            WriteJournalAtomic(journalPath, journal);
            committed = true;
        }
        catch when (!committed)
        {
            TryRollbackInternal(journalPath, journal, preRollbackCleanup);
            throw;
        }

        // SR-19: Once Committed is durably persisted, post-commit cleanup NEVER enters rollback!
        var cleanupErrors = new List<string>();
        try
        {
            postCommitCleanupHook?.Invoke(backupFull, journalPath);
        }
        catch (Exception ex)
        {
            cleanupErrors.Add($"post-commit hook failed: {ex.Message}");
        }

        if (deleteBackupOnCommit && File.Exists(backupFull))
        {
            try
            {
                var curBackupId = FileIdentityHelper.TryGetFromPath(backupFull);
                if (IsConfirmedTransactionOwnedBackup(journal, curBackupId))
                {
                    File.Delete(backupFull);
                }
                else
                {
                    cleanupErrors.Add($"Skipped deleting backup '{backupFull}': file identity does not match transaction-owned backup.");
                }
            }
            catch (Exception ex)
            {
                cleanupErrors.Add($"failed to delete backup '{backupFull}': {ex.Message}");
            }
        }

        if (File.Exists(journalPath))
        {
            try
            {
                File.Delete(journalPath);
            }
            catch (Exception ex)
            {
                cleanupErrors.Add($"failed to delete committed swap journal '{journalPath}': {ex.Message}");
            }
        }

        if (cleanupErrors.Count > 0)
        {
            return journal with
            {
                CommittedCleanupPending = true,
                CleanupWarning = $"Swap committed durably, but idempotent post-commit cleanup did not complete ({string.Join("; ", cleanupErrors)}). The committed VHDX was NOT rolled back; re-run cleanup later."
            };
        }

        return journal;
    }

    public SwapJournal RecoverOrRollback(string journalPath, Action<string>? preRollbackCleanup = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(journalPath);
        if (!TryReadAndVerifyJournal(journalPath, out var journal, out var err) || journal is null)
        {
            throw new InvalidDataException($"Swap journal '{journalPath}' is corrupted or unreadable: {err}");
        }

        if (journal.State == SwapTransactionState.Committed)
        {
            throw new InvalidOperationException(
                $"Refusing to roll back swap journal '{journalPath}': transaction is already Committed. Perform idempotent journal cleanup instead.");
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
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                error = "Swap journal root JSON element must be an object.";
                return false;
            }

            // R2-04: Strictly validate SchemaVersion (accept legacy v1 without SchemaVersion field, or v1/v2; reject unknown versions!)
            var effectiveSchemaVersion = SwapJournal.LegacySchemaVersion;
            if (TryGetPropertyIgnoreCase(doc.RootElement, "SchemaVersion", out var versionProp))
            {
                if (versionProp.ValueKind != JsonValueKind.Number || !versionProp.TryGetInt32(out var rawVersion))
                {
                    error = $"Swap journal has invalid non-integer SchemaVersion '{versionProp}'.";
                    return false;
                }

                if (rawVersion is not (SwapJournal.LegacySchemaVersion or SwapJournal.CurrentSchemaVersion))
                {
                    error = $"Unsupported swap journal SchemaVersion {rawVersion} (supported: 1..{SwapJournal.CurrentSchemaVersion}); manual review required.";
                    return false;
                }

                effectiveSchemaVersion = rawVersion;
            }

            // R2-04: Strictly validate State enum value (reject unknown integer/string values!)
            if (!TryGetPropertyIgnoreCase(doc.RootElement, "State", out var stateProp))
            {
                error = "Swap journal missing required State field.";
                return false;
            }

            if (!TryValidateStateElement(stateProp, effectiveSchemaVersion, out var stateError))
            {
                error = stateError;
                return false;
            }

            var parsed = JsonSerializer.Deserialize<SwapJournal>(json, JsonOptions);
            if (parsed is null
                || string.IsNullOrWhiteSpace(parsed.OriginalPath)
                || string.IsNullOrWhiteSpace(parsed.NewPath)
                || string.IsNullOrWhiteSpace(parsed.BackupPath))
            {
                error = "Swap journal missing required path fields.";
                return false;
            }

            if (!Enum.IsDefined(typeof(SwapTransactionState), parsed.State))
            {
                error = $"Swap journal contains unknown SwapTransactionState value {(int)parsed.State}.";
                return false;
            }

            if (effectiveSchemaVersion == SwapJournal.LegacySchemaVersion && !TryGetPropertyIgnoreCase(doc.RootElement, "SchemaVersion", out _))
            {
                parsed = parsed with { SchemaVersion = SwapJournal.LegacySchemaVersion };
            }

            if (effectiveSchemaVersion >= SwapJournal.CurrentSchemaVersion
                && parsed.TransactionId != Guid.Empty
                && !parsed.IntegrityCrc32C.HasValue)
            {
                error = "v2 swap journal with TransactionId is missing required IntegrityCrc32C checksum.";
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

    private static bool TryGetPropertyIgnoreCase(JsonElement obj, string name, out JsonElement value)
    {
        foreach (var prop in obj.EnumerateObject())
        {
            if (string.Equals(prop.Name, name, StringComparison.OrdinalIgnoreCase))
            {
                value = prop.Value;
                return true;
            }
        }

        value = default;
        return false;
    }

    private static bool TryValidateStateElement(JsonElement stateProp, int schemaVersion, out string? error)
    {
        error = null;
        if (stateProp.ValueKind == JsonValueKind.Number)
        {
            if (!stateProp.TryGetInt32(out var rawInt) || !Enum.IsDefined(typeof(SwapTransactionState), rawInt))
            {
                error = $"Swap journal contains unrecognized integer State value '{stateProp}'.";
                return false;
            }

            if (schemaVersion == SwapJournal.LegacySchemaVersion && rawInt is < 0 or > 4)
            {
                error = $"Legacy v1 swap journal contains invalid State value {rawInt} (expected 0..4).";
                return false;
            }

            return true;
        }

        if (stateProp.ValueKind == JsonValueKind.String)
        {
            var text = stateProp.GetString();
            if (string.IsNullOrWhiteSpace(text)
                || int.TryParse(text, out _)
                || !Enum.TryParse<SwapTransactionState>(text, ignoreCase: true, out var parsed)
                || !Enum.IsDefined(typeof(SwapTransactionState), parsed))
            {
                error = $"Swap journal contains unrecognized string State value '{text}'.";
                return false;
            }

            if (schemaVersion == SwapJournal.LegacySchemaVersion && (int)parsed is < 0 or > 4)
            {
                error = $"Legacy v1 swap journal contains non-v1 State '{text}'.";
                return false;
            }

            return true;
        }

        error = $"Swap journal State field has unsupported JSON kind '{stateProp.ValueKind}'.";
        return false;
    }

    public static bool AreSameVolume(string pathA, string pathB)
    {
        var fullA = Path.GetFullPath(pathA);
        var fullB = Path.GetFullPath(pathB);

        var volA = TryGetVolumeMountRoot(fullA);
        var volB = TryGetVolumeMountRoot(fullB);
        if (!string.IsNullOrEmpty(volA) && !string.IsNullOrEmpty(volB))
        {
            return string.Equals(volA, volB, StringComparison.OrdinalIgnoreCase);
        }

        var rootA = Path.GetPathRoot(fullA);
        var rootB = Path.GetPathRoot(fullB);
        return !string.IsNullOrEmpty(rootA)
            && string.Equals(rootA, rootB, StringComparison.OrdinalIgnoreCase);
    }

    private static string? TryGetVolumeMountRoot(string fullPath)
    {
        var probe = fullPath;
        while (!string.IsNullOrEmpty(probe) && !File.Exists(probe) && !Directory.Exists(probe))
        {
            var parent = Path.GetDirectoryName(probe);
            if (string.IsNullOrEmpty(parent) || string.Equals(parent, probe, StringComparison.OrdinalIgnoreCase))
            {
                break;
            }
            probe = parent;
        }

        if (string.IsNullOrEmpty(probe) || (!File.Exists(probe) && !Directory.Exists(probe)))
        {
            return null;
        }

        var buf = new char[1024];
        if (Kernel32Native.GetVolumePathNameW(probe, buf, (uint)buf.Length))
        {
            var nul = Array.IndexOf(buf, '\0');
            var result = nul >= 0 ? new string(buf, 0, nul) : new string(buf);
            return string.IsNullOrWhiteSpace(result) ? null : result.TrimEnd('\\');
        }

        return null;
    }

    internal static void MoveFileSafe(
        string sourcePath,
        string destinationPath,
        Action<FileIdentityInfo>? onCrossVolumeStaged = null,
        Action? onCrossVolumeMoveRejected = null)
    {
        if (AreSameVolume(sourcePath, destinationPath))
        {
            File.Move(sourcePath, destinationPath, overwrite: false);
            return;
        }

        // Refuse immediately before staging if destination already exists (R2-03)
        if (File.Exists(destinationPath))
        {
            throw new IOException($"Destination file '{destinationPath}' already exists.");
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
        var movedToDest = false;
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

            var stagedId = FileIdentityHelper.TryGetFromPath(partialPath);
            if (stagedId.IsValid)
            {
                onCrossVolumeStaged?.Invoke(stagedId);
            }

            File.Move(partialPath, destinationPath, overwrite: false);
            movedToDest = true;
            File.Delete(sourcePath);
        }
        catch
        {
            if (!movedToDest)
            {
                try { onCrossVolumeMoveRejected?.Invoke(); } catch { /* best effort */ }
            }
            if (File.Exists(partialPath))
            {
                try { File.Delete(partialPath); } catch { /* best effort */ }
            }
            throw;
        }
    }

    private static bool IsConfirmedTransactionOwnedBackup(SwapJournal journal, FileIdentityInfo curBackupId)
    {
        if (!curBackupId.IsValid)
        {
            return false;
        }

        if (journal.OriginalFileIdentity.IsValid && journal.OriginalFileIdentity.Matches(curBackupId))
        {
            return true;
        }

        return journal.BackupOwnedByTransaction
            && journal.BackupFileIdentity.IsValid
            && journal.BackupFileIdentity.Matches(curBackupId);
    }

    private static bool IsConfirmedCrossVolumeOwnedBackupCopy(SwapJournal journal, FileIdentityInfo curBackupId) =>
        journal.BackupOwnedByTransaction
        && curBackupId.IsValid
        && journal.BackupFileIdentity.IsValid
        && journal.BackupFileIdentity.Matches(curBackupId)
        && (!journal.OriginalFileIdentity.IsValid || !journal.OriginalFileIdentity.Matches(curBackupId));

    private static bool IsConfirmedReplacementAtOriginal(SwapJournal journal, FileIdentityInfo curOrigId)
    {
        if (!curOrigId.IsValid)
        {
            return false;
        }

        if (journal.NewFileIdentity.IsValid && journal.NewFileIdentity.Matches(curOrigId))
        {
            return true;
        }

        return journal.SwappedNewFileIdentity.IsValid && journal.SwappedNewFileIdentity.Matches(curOrigId);
    }

    internal static bool IsTargetPathOwnedBySwapTransaction(SwapJournal journal, string targetPath)
    {
        if (!File.Exists(targetPath))
        {
            return false;
        }

        var hasRecordedIds = journal.OriginalFileIdentity.IsValid
            || journal.NewFileIdentity.IsValid
            || journal.BackupFileIdentity.IsValid
            || journal.SwappedNewFileIdentity.IsValid;
        if (!hasRecordedIds)
        {
            // Legacy v1 journals without recorded file identities fall back to path match when in a mid-swap state.
            return journal.State is SwapTransactionState.Swapped
                or SwapTransactionState.MovingNewToOriginal
                or SwapTransactionState.OriginalBackedUp;
        }

        var liveId = FileIdentityHelper.TryGetFromPath(targetPath);
        if (!liveId.IsValid)
        {
            return false;
        }

        return (journal.OriginalFileIdentity.IsValid && journal.OriginalFileIdentity.Matches(liveId))
            || IsConfirmedReplacementAtOriginal(journal, liveId)
            || IsConfirmedTransactionOwnedBackup(journal, liveId);
    }

    private static SwapJournal TryRollbackInternal(
        string journalPath,
        SwapJournal journal,
        Action<string>? preRollbackCleanup)
    {
        if (journal.State == SwapTransactionState.Committed)
        {
            throw new InvalidOperationException(
                $"Refusing to roll back already-Committed swap journal '{journalPath}'.");
        }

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

        var curOrigId = origExists ? FileIdentityHelper.TryGetFromPath(journal.OriginalPath) : default;
        var curBackupId = backupExists ? FileIdentityHelper.TryGetFromPath(journal.BackupPath) : default;

        var hasRecordedIds = journal.OriginalFileIdentity.IsValid
            || journal.NewFileIdentity.IsValid
            || journal.BackupFileIdentity.IsValid
            || journal.SwappedNewFileIdentity.IsValid;

        var origIsConfirmedOriginal = origExists
            && journal.OriginalFileIdentity.IsValid
            && curOrigId.IsValid
            && journal.OriginalFileIdentity.Matches(curOrigId);
        var origIsConfirmedReplacement = origExists && IsConfirmedReplacementAtOriginal(journal, curOrigId);
        var backupIsConfirmedTxBackup = backupExists && IsConfirmedTransactionOwnedBackup(journal, curBackupId);
        var backupIsOwnedCrossVolCopy = backupExists && IsConfirmedCrossVolumeOwnedBackupCopy(journal, curBackupId);

        // Invoke preRollbackCleanup ONLY when OriginalPath may hold this transaction's swapped VHDX (never detach foreign files!).
        var shouldCleanupOrigMount = origExists
            && !origIsConfirmedOriginal
            && (origIsConfirmedReplacement
                || (!hasRecordedIds && (backupExists || journal.State is SwapTransactionState.Swapped or SwapTransactionState.MovingNewToOriginal or SwapTransactionState.OriginalBackedUp)));
        if (shouldCleanupOrigMount)
        {
            preRollbackCleanup?.Invoke(journal.OriginalPath);
        }

        string? preservedForeignBackupWarning = null;

        // SR-19 & R2-03: Reconcile actual on-disk file positions + OS file identities;
        // NEVER delete any backup file whose ownership is not proven by persisted transaction records!
        if (origExists && backupExists)
        {
            if (origIsConfirmedOriginal)
            {
                if (backupIsOwnedCrossVolCopy)
                {
                    // Proven cross-volume backup copy created by THIS transaction before original was removed.
                    File.Delete(journal.BackupPath);
                    backupExists = false;
                }
                else
                {
                    // R2-03: Original never left OriginalPath, and BackupPath is NOT proven owned by this transaction
                    // (e.g. pre-existing backup caused MoveFileSafe(orig, backup) to fail). Preserve BackupPath untouched!
                    preservedForeignBackupWarning =
                        $"Preserved existing backup '{journal.BackupPath}' because it is not owned by swap transaction '{journal.TransactionId}'.";
                }
            }
            else if (backupIsConfirmedTxBackup
                     || (!hasRecordedIds && journal.State is SwapTransactionState.Swapped or SwapTransactionState.MovingNewToOriginal or SwapTransactionState.OriginalBackedUp))
            {
                // Backup holds the original file; verify OriginalPath holds our replacement before moving/removing it!
                if (hasRecordedIds && !origIsConfirmedReplacement)
                {
                    throw new InvalidOperationException(
                        $"Refusing swap rollback on '{journal.OriginalPath}': file at OriginalPath ({curOrigId}) matches neither OriginalFileIdentity ({journal.OriginalFileIdentity}) nor NewFileIdentity ({journal.NewFileIdentity}/{journal.SwappedNewFileIdentity}). Journal and backup preserved for manual review.");
                }

                if (!newExists)
                {
                    MoveFileSafe(journal.OriginalPath, journal.NewPath);
                    newExists = true;
                    origExists = false;
                }
                else
                {
                    // Verify NewPath holds our replacement before deleting the duplicate replacement at OriginalPath!
                    var curNewId = FileIdentityHelper.TryGetFromPath(journal.NewPath);
                    var newIsOurs = !hasRecordedIds
                        || (curNewId.IsValid && ((journal.NewFileIdentity.IsValid && journal.NewFileIdentity.Matches(curNewId))
                            || (journal.SwappedNewFileIdentity.IsValid && journal.SwappedNewFileIdentity.Matches(curNewId))));
                    if (!newIsOurs)
                    {
                        throw new InvalidOperationException(
                            $"Refusing to discard '{journal.OriginalPath}' during rollback: '{journal.NewPath}' does not match recorded replacement identity. Journal preserved for manual review.");
                    }

                    File.Delete(journal.OriginalPath);
                    origExists = false;
                }
            }
            else
            {
                // Neither file can be proven to belong to this transaction -> refuse destructive action!
                throw new InvalidOperationException(
                    $"Refusing swap rollback on '{journal.OriginalPath}': unable to verify ownership of OriginalPath ({curOrigId}) and BackupPath ({curBackupId}) against journal identities. Files and journal preserved for manual review.");
            }
        }

        // Case 2: OriginalPath is missing and BackupPath holds our verified original/backup.
        if (!origExists && backupExists)
        {
            if (hasRecordedIds && !backupIsConfirmedTxBackup)
            {
                throw new InvalidOperationException(
                    $"Refusing to restore '{journal.BackupPath}' to '{journal.OriginalPath}': backup identity ({curBackupId}) does not match recorded original/transaction backup identity. Journal preserved for manual review.");
            }

            MoveFileSafe(journal.BackupPath, journal.OriginalPath);
            origExists = true;
            backupExists = false;
        }

        // Verify original file is actually back at OriginalPath with verified identity before writing RolledBack!
        if (!origExists || !File.Exists(journal.OriginalPath))
        {
            throw new InvalidOperationException(
                $"Swap rollback could not verify restoration of original file '{journal.OriginalPath}' " +
                $"(backupExists={backupExists}, newExists={newExists}, state={journal.State}). Journal preserved for manual review.");
        }

        var finalOrigId = FileIdentityHelper.TryGetFromPath(journal.OriginalPath);
        if (journal.OriginalFileIdentity.IsValid && finalOrigId.IsValid)
        {
            var sameAsOrig = journal.OriginalFileIdentity.Matches(finalOrigId);
            var restoredFromOwnedCrossVol = journal.BackupOwnedByTransaction
                && journal.BackupFileIdentity.IsValid
                && (!journal.OriginalFileIdentity.Matches(journal.BackupFileIdentity));
            if (!sameAsOrig && !restoredFromOwnedCrossVol)
            {
                throw new InvalidOperationException(
                    $"Swap rollback verification failed for '{journal.OriginalPath}': restored file identity ({finalOrigId}) does not match recorded OriginalFileIdentity ({journal.OriginalFileIdentity}). Journal preserved for manual review.");
            }
        }

        var rolledBack = journal with
        {
            State = SwapTransactionState.RolledBack,
            UpdatedUtc = DateTimeOffset.UtcNow,
            CleanupWarning = preservedForeignBackupWarning ?? journal.CleanupWarning
        };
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
        var normalized = journal with { SchemaVersion = SwapJournal.CurrentSchemaVersion };
        var withCrc = normalized with { IntegrityCrc32C = ComputeJournalCrc32C(normalized) };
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
