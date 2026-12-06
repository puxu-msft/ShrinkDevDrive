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
    string? CleanupWarning = null,
    string? PartialPath = null,
    ulong PartialVolumeSerial = 0,
    ulong PartialFileIdLow = 0,
    ulong PartialFileIdHigh = 0,
    bool DeleteBackupOnCommit = false,
    ulong RestoredNewVolumeSerial = 0,
    ulong RestoredNewFileIdLow = 0,
    ulong RestoredNewFileIdHigh = 0)
{
    public const int LegacySchemaVersion = 1;
    public const int CurrentSchemaVersion = 2;

    public FileIdentityInfo OriginalFileIdentity => new(OriginalVolumeSerial, OriginalFileIdLow, OriginalFileIdHigh);
    public FileIdentityInfo NewFileIdentity => new(NewVolumeSerial, NewFileIdLow, NewFileIdHigh);
    public FileIdentityInfo BackupFileIdentity => new(BackupVolumeSerial, BackupFileIdLow, BackupFileIdHigh);
    public FileIdentityInfo SwappedNewFileIdentity => new(SwappedNewVolumeSerial, SwappedNewFileIdLow, SwappedNewFileIdHigh);
    public FileIdentityInfo PartialFileIdentity => new(PartialVolumeSerial, PartialFileIdLow, PartialFileIdHigh);
    public FileIdentityInfo RestoredNewFileIdentity => new(RestoredNewVolumeSerial, RestoredNewFileIdLow, RestoredNewFileIdHigh);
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
        Action<string, string>? postCommitCleanupHook,
        bool forceCrossVolumeCopy = false,
        Action<string>? afterPartialCreatedHook = null)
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
            BackupOwnedByTransaction: false,
            DeleteBackupOnCommit: deleteBackupOnCommit);
        WriteJournalAtomic(journalPath, journal);

        var committed = false;
        try
        {
            // Step 1: Persist pre-move intent BEFORE moving original -> backup (SR-19)
            journal = journal with { State = SwapTransactionState.MovingOriginalToBackup, UpdatedUtc = DateTimeOffset.UtcNow };
            WriteJournalAtomic(journalPath, journal);

            var expectedBackupId = MoveFileSafe(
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
                },
                transactionId: txId,
                onCrossVolumePartialCreated: (partialPath, partialId) =>
                {
                    // R2-03: Persist (PartialPath, PartialFileIdentity) immediately after CreateNew BEFORE writing or deleting!
                    journal = journal with
                    {
                        PartialPath = partialPath,
                        PartialVolumeSerial = partialId.VolumeSerialNumber,
                        PartialFileIdLow = partialId.FileIdLow,
                        PartialFileIdHigh = partialId.FileIdHigh,
                        UpdatedUtc = DateTimeOffset.UtcNow
                    };
                    WriteJournalAtomic(journalPath, journal);
                },
                forceCrossVolumeCopy: forceCrossVolumeCopy,
                afterPartialCreatedHook: afterPartialCreatedHook);

            // SR-19: Strictly require final backup FileIdentity to match the exact moved/published FileIdentity (no blind refresh!)
            var actualBackupId = FileIdentityHelper.TryGetFromPath(backupFull);
            if (!actualBackupId.IsValid || !expectedBackupId.Matches(actualBackupId))
            {
                throw new IOException(
                    $"SR-19 identity verification failed after moving original to backup '{backupFull}': expected={expectedBackupId}, observed={actualBackupId}.");
            }

            journal = journal with
            {
                State = SwapTransactionState.OriginalBackedUp,
                BackupOwnedByTransaction = true,
                BackupVolumeSerial = expectedBackupId.VolumeSerialNumber,
                BackupFileIdLow = expectedBackupId.FileIdLow,
                BackupFileIdHigh = expectedBackupId.FileIdHigh,
                PartialPath = null,
                PartialVolumeSerial = 0,
                PartialFileIdLow = 0,
                PartialFileIdHigh = 0,
                UpdatedUtc = DateTimeOffset.UtcNow
            };
            WriteJournalAtomic(journalPath, journal);

            // Step 2: Persist pre-move intent BEFORE moving replacement -> original (SR-19)
            journal = journal with { State = SwapTransactionState.MovingNewToOriginal, UpdatedUtc = DateTimeOffset.UtcNow };
            WriteJournalAtomic(journalPath, journal);

            var expectedPublishedNewId = MoveFileSafe(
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
                },
                transactionId: txId,
                onCrossVolumePartialCreated: (partialPath, partialId) =>
                {
                    // R2-03: Persist (PartialPath, PartialFileIdentity) immediately after CreateNew BEFORE writing or deleting!
                    journal = journal with
                    {
                        PartialPath = partialPath,
                        PartialVolumeSerial = partialId.VolumeSerialNumber,
                        PartialFileIdLow = partialId.FileIdLow,
                        PartialFileIdHigh = partialId.FileIdHigh,
                        UpdatedUtc = DateTimeOffset.UtcNow
                    };
                    WriteJournalAtomic(journalPath, journal);
                },
                forceCrossVolumeCopy: forceCrossVolumeCopy,
                afterPartialCreatedHook: afterPartialCreatedHook);

            // SR-19: Strictly require final OriginalPath FileIdentity to match the exact bound published FileIdentity!
            var actualSwappedNewId = FileIdentityHelper.TryGetFromPath(origFull);
            if (!actualSwappedNewId.IsValid || !expectedPublishedNewId.Matches(actualSwappedNewId))
            {
                throw new IOException(
                    $"SR-19 identity verification failed after publishing replacement to '{origFull}': expected={expectedPublishedNewId}, observed={actualSwappedNewId}.");
            }

            journal = journal with
            {
                State = SwapTransactionState.Swapped,
                SwappedNewVolumeSerial = expectedPublishedNewId.VolumeSerialNumber,
                SwappedNewFileIdLow = expectedPublishedNewId.FileIdLow,
                SwappedNewFileIdHigh = expectedPublishedNewId.FileIdHigh,
                PartialPath = null,
                PartialVolumeSerial = 0,
                PartialFileIdLow = 0,
                PartialFileIdHigh = 0,
                UpdatedUtc = DateTimeOffset.UtcNow
            };
            WriteJournalAtomic(journalPath, journal);

            // Step 3: Optional post-swap validation (e.g., open/attach VHDX, restore mount points & trust)
            postSwapValidator?.Invoke(origFull);

            // Step 4: Durable commit BEFORE optional backup/journal cleanup (SR-19)
            var hasPostCommitWork = deleteBackupOnCommit
                || postCommitCleanupHook is not null
                || !string.IsNullOrWhiteSpace(journal.PartialPath);
            journal = journal with
            {
                State = SwapTransactionState.Committed,
                DeleteBackupOnCommit = deleteBackupOnCommit,
                CommittedCleanupPending = hasPostCommitWork,
                UpdatedUtc = DateTimeOffset.UtcNow
            };
            WriteJournalAtomic(journalPath, journal);
            FileIdentityHelper.FlushDirectoryMetadataOrThrow(dir);
            committed = true;
        }
        catch when (!committed)
        {
            TryRollbackInternal(journalPath, journal, preRollbackCleanup);
            throw;
        }

        // SR-19: Once Committed is durably persisted, post-commit cleanup NEVER enters rollback,
        // and the Committed swap journal MUST BE RETAINED on disk until ALL known transaction-owned copies are cleanly removed!
        var cleanupErrors = new List<string>();
        try
        {
            postCommitCleanupHook?.Invoke(backupFull, journalPath);
        }
        catch (Exception ex)
        {
            cleanupErrors.Add($"post-commit hook failed: {ex.Message}");
        }

        CleanupOwnedCommittedArtifacts(journal, cleanupErrors);

        if (cleanupErrors.Count > 0)
        {
            var pending = journal with
            {
                CommittedCleanupPending = true,
                CleanupWarning = $"Swap committed durably, but idempotent post-commit cleanup did not complete ({string.Join("; ", cleanupErrors)}). The committed VHDX was NOT rolled back; swap journal preserved for idempotent retry.",
                UpdatedUtc = DateTimeOffset.UtcNow
            };
            try
            {
                WriteJournalAtomic(journalPath, pending);
            }
            catch
            {
                // Committed + CommittedCleanupPending=true journal is already durably persisted on disk.
            }
            return pending;
        }

        // All known transaction-owned copies are confirmed clean -> now safe to remove the committed journal!
        if (File.Exists(journalPath))
        {
            try
            {
                File.Delete(journalPath);
            }
            catch (Exception ex)
            {
                var pending = journal with
                {
                    CommittedCleanupPending = true,
                    CleanupWarning = $"Swap committed durably, but deleting committed swap journal '{journalPath}' failed ({ex.Message}). Re-run idempotent cleanup later.",
                    UpdatedUtc = DateTimeOffset.UtcNow
                };
                return pending;
            }
        }

        return journal with
        {
            CommittedCleanupPending = false,
            PartialPath = null,
            PartialVolumeSerial = 0,
            PartialFileIdLow = 0,
            PartialFileIdHigh = 0,
            CleanupWarning = null
        };
    }

    /// <summary>
    /// Idempotently retries post-commit cleanup for a retained <see cref="SwapTransactionState.Committed"/> journal
    /// (SR-19). NEVER modifies or rolls back <see cref="SwapJournal.OriginalPath"/>; deletes only copies whose
    /// OS FileIdentity matches persisted transaction records, and deletes the journal ONLY once all known copies
    /// are confirmed clean.
    /// </summary>
    public SwapJournal CompleteCommittedCleanup(string journalPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(journalPath);
        var fullJournalPath = Path.GetFullPath(journalPath);
        if (!TryReadAndVerifyJournal(fullJournalPath, out var journal, out var err) || journal is null)
        {
            throw new InvalidDataException($"Swap journal '{fullJournalPath}' is corrupted or unreadable: {err}");
        }

        if (journal.State != SwapTransactionState.Committed)
        {
            throw new InvalidOperationException(
                $"Refusing CompleteCommittedCleanup on '{fullJournalPath}': swap journal state is '{journal.State}', expected 'Committed'.");
        }

        var cleanupErrors = new List<string>();
        CleanupOwnedCommittedArtifacts(journal, cleanupErrors);

        if (cleanupErrors.Count > 0)
        {
            var pending = journal with
            {
                CommittedCleanupPending = true,
                CleanupWarning = $"Committed swap cleanup still pending ({string.Join("; ", cleanupErrors)}). Journal preserved for retry or manual review.",
                UpdatedUtc = DateTimeOffset.UtcNow
            };
            try
            {
                WriteJournalAtomic(fullJournalPath, pending);
            }
            catch
            {
                // Keep existing Committed journal intact if locked.
            }
            return pending;
        }

        if (File.Exists(fullJournalPath))
        {
            File.Delete(fullJournalPath);
        }

        return journal with
        {
            CommittedCleanupPending = false,
            PartialPath = null,
            PartialVolumeSerial = 0,
            PartialFileIdLow = 0,
            PartialFileIdHigh = 0,
            CleanupWarning = null,
            UpdatedUtc = DateTimeOffset.UtcNow
        };
    }

    private static void CleanupOwnedCommittedArtifacts(SwapJournal journal, List<string> cleanupErrors)
    {
        // Clean up any transaction-owned partial copy ONLY if its OS FileIdentity matches persisted PartialFileIdentity (R2-03).
        if (!string.IsNullOrWhiteSpace(journal.PartialPath) && File.Exists(journal.PartialPath))
        {
            if (!TryDeleteVerifiedFileByIdentity(journal.PartialPath, journal.PartialFileIdentity, out var partialDiag))
            {
                cleanupErrors.Add($"failed to clean transaction partial '{journal.PartialPath}': {partialDiag}");
            }
        }

        if (journal.DeleteBackupOnCommit && File.Exists(journal.BackupPath))
        {
            try
            {
                var curBackupId = FileIdentityHelper.TryGetFromPath(journal.BackupPath);
                if (TryGetConfirmedOwnedBackupIdentity(journal, curBackupId, out var expectedBackupId))
                {
                    if (!TryDeleteVerifiedFileByIdentity(journal.BackupPath, expectedBackupId, out var bkDiag))
                    {
                        cleanupErrors.Add($"failed to delete owned backup '{journal.BackupPath}': {bkDiag}");
                    }
                }
                else
                {
                    cleanupErrors.Add($"Skipped deleting backup '{journal.BackupPath}': file identity does not match transaction-owned backup.");
                }
            }
            catch (Exception ex)
            {
                cleanupErrors.Add($"failed to delete backup '{journal.BackupPath}': {ex.Message}");
            }
        }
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

    public static string GetTransactionPartialPath(string destinationPath, Guid transactionId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationPath);
        var effectiveTxId = transactionId == Guid.Empty ? Guid.NewGuid() : transactionId;
        return $"{Path.GetFullPath(destinationPath)}.shrink-tx-{effectiveTxId:N}.partial";
    }

    /// <summary>
    /// Deletes a file ONLY through an exclusive, no-reparse-point handle whose live OS FileIdentity
    /// matches <paramref name="expectedIdentity"/> (R2-03 &amp; SR-19). Any missing identity, reparse point,
    /// or identity mismatch leaves the file completely untouched and returns false with a diagnostic reason.
    /// </summary>
    internal static bool TryDeleteVerifiedFileByIdentity(
        string filePath,
        FileIdentityInfo expectedIdentity,
        out string? diagnosticReason)
    {
        diagnosticReason = null;
        if (string.IsNullOrWhiteSpace(filePath))
        {
            diagnosticReason = "file path is empty";
            return false;
        }

        if (!expectedIdentity.IsValid)
        {
            diagnosticReason = "swap journal does not record a valid FileIdentity for this artifact; preserved untouched";
            return false;
        }

        var full = Path.GetFullPath(filePath);
        using var handle = Kernel32Native.CreateFileW(
            full,
            Kernel32Native.FileReadAttributes | Kernel32Native.DeleteAccess,
            0,
            nint.Zero,
            Kernel32Native.OpenExisting,
            Kernel32Native.FileFlagOpenReparsePoint,
            nint.Zero);

        if (handle.IsInvalid)
        {
            var err = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
            if (err is 2 or 3) // ERROR_FILE_NOT_FOUND / ERROR_PATH_NOT_FOUND
            {
                return true;
            }
            diagnosticReason = $"could not open '{full}' exclusively for identity-verified delete (Win32 error {err})";
            return false;
        }

        if (!Kernel32Native.GetFileInformationByHandleEx(
                handle,
                Kernel32Native.FileBasicInfoClass,
                out Kernel32Native.FileBasicInfoNative basicInfo,
                (uint)System.Runtime.InteropServices.Marshal.SizeOf<Kernel32Native.FileBasicInfoNative>()))
        {
            var err = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
            diagnosticReason = $"failed to query file attributes on '{full}' (Win32 error {err}); preserved untouched";
            return false;
        }

        if ((basicInfo.FileAttributes & Kernel32Native.FileAttributeReparsePoint) != 0)
        {
            diagnosticReason = $"refused to delete reparse-point artifact '{full}'; preserved untouched";
            return false;
        }

        var liveId = FileIdentityHelper.GetFromHandle(handle);
        if (!liveId.IsValid || !expectedIdentity.Matches(liveId))
        {
            diagnosticReason = $"file identity mismatch for '{full}' (expected={expectedIdentity}, live={liveId}); preserved untouched";
            return false;
        }

        var disp = new Kernel32Native.FileDispositionInfoNative { DeleteFile = true };
        if (!Kernel32Native.SetFileInformationByHandle(
                handle,
                Kernel32Native.FileDispositionInfoClass,
                ref disp,
                (uint)System.Runtime.InteropServices.Marshal.SizeOf<Kernel32Native.FileDispositionInfoNative>()))
        {
            var err = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
            diagnosticReason = $"SetFileInformationByHandle(FileDispositionInfo) failed for '{full}' (Win32 error {err})";
            return false;
        }

        return true;
    }

    internal static FileIdentityInfo MoveFileSafe(
        string sourcePath,
        string destinationPath,
        Action<FileIdentityInfo>? onCrossVolumeStaged = null,
        Action? onCrossVolumeMoveRejected = null,
        Guid transactionId = default,
        Action<string, FileIdentityInfo>? onCrossVolumePartialCreated = null,
        bool forceCrossVolumeCopy = false,
        Action<string>? afterPartialCreatedHook = null,
        Action<string>? afterPublishedBeforeSourceDeleteHook = null)
    {
        var fullSrc = Path.GetFullPath(sourcePath);
        var fullDst = Path.GetFullPath(destinationPath);
        var srcDir = Path.GetDirectoryName(fullSrc);
        var destDir = Path.GetDirectoryName(fullDst);

        if (!forceCrossVolumeCopy && AreSameVolume(fullSrc, fullDst))
        {
            var expectedSourceId = FileIdentityHelper.GetRequiredFromPath(fullSrc);
            File.Move(fullSrc, fullDst, overwrite: false);
            if (!string.IsNullOrEmpty(destDir))
            {
                FileIdentityHelper.FlushDirectoryMetadataOrThrow(destDir);
            }
            if (!string.IsNullOrEmpty(srcDir) && !string.Equals(srcDir, destDir, StringComparison.OrdinalIgnoreCase))
            {
                FileIdentityHelper.FlushDirectoryMetadataOrThrow(srcDir);
            }

            var movedId = FileIdentityHelper.TryGetFromPath(fullDst);
            if (!movedId.IsValid || !expectedSourceId.Matches(movedId))
            {
                throw new IOException(
                    $"SR-19 same-volume move identity verification failed for '{fullDst}': expected={expectedSourceId}, observed={movedId}.");
            }

            return movedId;
        }

        // Refuse immediately before staging if destination already exists (R2-03)
        if (File.Exists(fullDst))
        {
            throw new IOException($"Destination file '{fullDst}' already exists.");
        }

        if (!string.IsNullOrEmpty(destDir))
        {
            Directory.CreateDirectory(destDir);
        }

        // R2-03: NEVER use or delete a fixed `<dest>.partial` path! Always use a transaction-unique path
        // opened exclusively with FileMode.CreateNew, capture its OS FileIdentity from the open handle,
        // persist (PartialPath, PartialFileIdentity) to SwapJournal, and ONLY auto-delete in catch if
        // persistent registration into SwapJournal succeeded AND live identity matches!
        var partialPath = GetTransactionPartialPath(fullDst, transactionId);

        var expectedLength = new FileInfo(fullSrc).Length;
        var movedToDest = false;
        var createdPartialOwnedByThisCall = false;
        var partialRegistrationPersisted = false;
        FileIdentityInfo createdPartialId = default;
        FileIdentityInfo sourceHandleId = default;
        try
        {
            using (var src = new FileStream(fullSrc, FileMode.Open, FileAccess.Read, FileShare.Read, 4 * 1024 * 1024, FileOptions.SequentialScan))
            using (var dst = new FileStream(partialPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4 * 1024 * 1024))
            {
                createdPartialOwnedByThisCall = true;
                sourceHandleId = FileIdentityHelper.GetFromHandle(src.SafeFileHandle);
                if (!sourceHandleId.IsValid)
                {
                    throw new IOException($"Refusing cross-volume move: unable to verify OS FileIdentity for source file '{fullSrc}'.");
                }
                createdPartialId = FileIdentityHelper.GetFromHandle(dst.SafeFileHandle);
                if (!createdPartialId.IsValid)
                {
                    throw new IOException($"Refusing cross-volume move: unable to verify OS FileIdentity for created partial file '{partialPath}'.");
                }

                // R2-03: Persist (PartialPath, PartialFileIdentity) durably to SwapJournal BEFORE copying bytes.
                // Auto-deletion on failure is permitted ONLY after this registration callback succeeds!
                if (onCrossVolumePartialCreated is not null)
                {
                    onCrossVolumePartialCreated(partialPath, createdPartialId);
                    partialRegistrationPersisted = true;
                }
                afterPartialCreatedHook?.Invoke(partialPath);

                src.CopyTo(dst, 4 * 1024 * 1024);
                dst.Flush(flushToDisk: true);
            }

            var actualLength = new FileInfo(partialPath).Length;
            if (actualLength != expectedLength)
            {
                throw new IOException($"Cross-volume move size mismatch for '{fullDst}': expected {expectedLength}, copied {actualLength}.");
            }

            var stagedId = FileIdentityHelper.TryGetFromPath(partialPath);
            if (!stagedId.IsValid || !createdPartialId.Matches(stagedId))
            {
                throw new IOException(
                    $"Refusing cross-volume move for '{fullDst}': staged partial '{partialPath}' identity ({stagedId}) no longer matches created identity ({createdPartialId}).");
            }

            onCrossVolumeStaged?.Invoke(createdPartialId);

            File.Move(partialPath, fullDst, overwrite: false);
            movedToDest = true;

            // SR-19: Strict parent directory flush after cross-volume publish rename!
            if (!string.IsNullOrEmpty(destDir))
            {
                FileIdentityHelper.FlushDirectoryMetadataOrThrow(destDir);
            }

            afterPublishedBeforeSourceDeleteHook?.Invoke(fullDst);

            // SR-19: Force exact FileIdentity verification of the published destination file BEFORE deleting source!
            var publishedId = FileIdentityHelper.TryGetFromPath(fullDst);
            if (!publishedId.IsValid || !createdPartialId.Matches(publishedId))
            {
                throw new IOException(
                    $"SR-19 cross-volume publish verification failed for '{fullDst}': published FileIdentity ({publishedId}) does not match staged copy identity ({createdPartialId}); refusing to delete source '{fullSrc}'.");
            }

            // Delete source ONLY via same-handle identity-verified FileDispositionInfo delete (SR-19)!
            if (!TryDeleteVerifiedFileByIdentity(fullSrc, sourceHandleId, out var srcDelDiag))
            {
                throw new IOException(
                    $"SR-19 failed to delete verified source '{fullSrc}' after publishing '{fullDst}': {srcDelDiag}");
            }

            if (!string.IsNullOrEmpty(srcDir))
            {
                FileIdentityHelper.FlushDirectoryMetadataOrThrow(srcDir);
            }

            return publishedId;
        }
        catch (Exception ex)
        {
            if (!movedToDest)
            {
                try { onCrossVolumeMoveRejected?.Invoke(); } catch { /* best effort */ }
            }

            if (!movedToDest && createdPartialOwnedByThisCall && createdPartialId.IsValid && File.Exists(partialPath))
            {
                if (partialRegistrationPersisted)
                {
                    try { _ = TryDeleteVerifiedFileByIdentity(partialPath, createdPartialId, out _); } catch { /* best effort */ }
                }
                else
                {
                    // R2-03: Persistent SwapJournal registration did NOT succeed (missing callback or threw);
                    // preserve the transaction-scoped .partial untouched and report explicitly!
                    throw new IOException(
                        $"PARTIAL_REGISTRATION_NOT_PERSISTED: Cross-volume copy failed before persistent SwapJournal registration completed; " +
                        $"preserved transaction-scoped partial '{partialPath}' (identity={createdPartialId}) untouched for manual/recovery review (R2-03). Cause: {ex.Message}",
                        ex);
                }
            }
            throw;
        }
    }

    private static bool TryGetConfirmedOwnedBackupIdentity(
        SwapJournal journal,
        FileIdentityInfo curBackupId,
        out FileIdentityInfo expectedIdentity)
    {
        expectedIdentity = default;
        if (!curBackupId.IsValid)
        {
            return false;
        }

        if (journal.OriginalFileIdentity.IsValid && journal.OriginalFileIdentity.Matches(curBackupId))
        {
            expectedIdentity = journal.OriginalFileIdentity;
            return true;
        }

        if (journal.BackupOwnedByTransaction
            && journal.BackupFileIdentity.IsValid
            && journal.BackupFileIdentity.Matches(curBackupId))
        {
            expectedIdentity = journal.BackupFileIdentity;
            return true;
        }

        return false;
    }

    private static bool IsConfirmedTransactionOwnedBackup(SwapJournal journal, FileIdentityInfo curBackupId) =>
        TryGetConfirmedOwnedBackupIdentity(journal, curBackupId, out _);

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

        // R2-03: NEVER delete fixed `<path>.partial` files! Clean ONLY a partial file explicitly persisted
        // in SwapJournal AND only when its live OS FileIdentity matches SwapJournal.PartialFileIdentity!
        var preservedWarnings = new List<string>();
        var clearedPartial = false;
        if (!string.IsNullOrWhiteSpace(journal.PartialPath))
        {
            if (!File.Exists(journal.PartialPath))
            {
                clearedPartial = true;
            }
            else if (TryDeleteVerifiedFileByIdentity(journal.PartialPath, journal.PartialFileIdentity, out var partialSkipReason))
            {
                clearedPartial = true;
            }
            else
            {
                preservedWarnings.Add($"Preserved partial file '{journal.PartialPath}': {partialSkipReason}");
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

        FileIdentityInfo restoredNewId = default;
        FileIdentityInfo expectedRestoredOrigId = origIsConfirmedOriginal ? journal.OriginalFileIdentity : default;

        // SR-19 & R2-03: Reconcile actual on-disk file positions + OS file identities;
        // NEVER delete any backup file whose ownership is not proven by persisted transaction records!
        if (origExists && backupExists)
        {
            if (origIsConfirmedOriginal)
            {
                if (backupIsOwnedCrossVolCopy)
                {
                    // Proven cross-volume backup copy created by THIS transaction before original was removed.
                    if (!TryDeleteVerifiedFileByIdentity(journal.BackupPath, journal.BackupFileIdentity, out var bkDelReason))
                    {
                        throw new IOException($"Failed to remove owned cross-volume backup copy '{journal.BackupPath}': {bkDelReason}");
                    }
                    backupExists = false;
                }
                else
                {
                    // R2-03: Original never left OriginalPath, and BackupPath is NOT proven owned by this transaction
                    // (e.g. pre-existing backup caused MoveFileSafe(orig, backup) to fail). Preserve BackupPath untouched!
                    preservedWarnings.Add(
                        $"Preserved existing backup '{journal.BackupPath}' because it is not owned by swap transaction '{journal.TransactionId}'.");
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
                    restoredNewId = MoveFileSafe(
                        journal.OriginalPath,
                        journal.NewPath,
                        transactionId: journal.TransactionId,
                        onCrossVolumePartialCreated: (pPath, pId) =>
                        {
                            journal = journal with
                            {
                                PartialPath = pPath,
                                PartialVolumeSerial = pId.VolumeSerialNumber,
                                PartialFileIdLow = pId.FileIdLow,
                                PartialFileIdHigh = pId.FileIdHigh,
                                UpdatedUtc = DateTimeOffset.UtcNow
                            };
                            WriteJournalAtomic(journalPath, journal);
                        });
                    newExists = true;
                    origExists = false;
                    clearedPartial = true;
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

                    if (hasRecordedIds && curOrigId.IsValid)
                    {
                        var expectedOrigReplId = journal.SwappedNewFileIdentity.IsValid && journal.SwappedNewFileIdentity.Matches(curOrigId)
                            ? journal.SwappedNewFileIdentity
                            : journal.NewFileIdentity;
                        if (!TryDeleteVerifiedFileByIdentity(journal.OriginalPath, expectedOrigReplId, out var delReason))
                        {
                            throw new IOException($"Refusing to discard '{journal.OriginalPath}' during rollback: {delReason}");
                        }
                    }
                    else
                    {
                        File.Delete(journal.OriginalPath);
                    }
                    origExists = false;
                    if (hasRecordedIds && curNewId.IsValid)
                    {
                        restoredNewId = curNewId;
                    }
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

            expectedRestoredOrigId = MoveFileSafe(
                journal.BackupPath,
                journal.OriginalPath,
                transactionId: journal.TransactionId,
                onCrossVolumePartialCreated: (pPath, pId) =>
                {
                    journal = journal with
                    {
                        PartialPath = pPath,
                        PartialVolumeSerial = pId.VolumeSerialNumber,
                        PartialFileIdLow = pId.FileIdLow,
                        PartialFileIdHigh = pId.FileIdHigh,
                        UpdatedUtc = DateTimeOffset.UtcNow
                    };
                    WriteJournalAtomic(journalPath, journal);
                });
            origExists = true;
            backupExists = false;
            clearedPartial = true;
        }

        // SR-19: Strictly verify original file is back at OriginalPath with a VALID FileIdentity matching
        // the EXACT identity of THIS restore/backup copy (NO cross-volume exemption, NO silent bypass when unreadable)!
        if (!origExists || !File.Exists(journal.OriginalPath))
        {
            throw new InvalidOperationException(
                $"Swap rollback could not verify restoration of original file '{journal.OriginalPath}' " +
                $"(backupExists={backupExists}, newExists={newExists}, state={journal.State}). Journal preserved for manual review.");
        }

        var finalOrigId = FileIdentityHelper.TryGetFromPath(journal.OriginalPath);
        if (hasRecordedIds)
        {
            if (!finalOrigId.IsValid)
            {
                throw new InvalidOperationException(
                    $"Swap rollback verification failed for '{journal.OriginalPath}': unable to read final restored OS FileIdentity (SR-19). Journal preserved for manual review.");
            }

            var requiredOrigId = expectedRestoredOrigId.IsValid
                ? expectedRestoredOrigId
                : journal.OriginalFileIdentity;
            if (requiredOrigId.IsValid && !requiredOrigId.Matches(finalOrigId))
            {
                throw new InvalidOperationException(
                    $"Swap rollback verification failed for '{journal.OriginalPath}': restored file identity ({finalOrigId}) does not match exact expected restored identity ({requiredOrigId}) (SR-19). Journal preserved for manual review.");
            }
        }

        // If replacement was already at NewPath (e.g. failed before MovingNewToOriginal) and matches our recorded NewFileIdentity, expose it for verified cleanup.
        if (!restoredNewId.IsValid && newExists && journal.NewFileIdentity.IsValid)
        {
            var curNewId = FileIdentityHelper.TryGetFromPath(journal.NewPath);
            if (curNewId.IsValid && (journal.NewFileIdentity.Matches(curNewId)
                || (journal.SwappedNewFileIdentity.IsValid && journal.SwappedNewFileIdentity.Matches(curNewId))))
            {
                restoredNewId = curNewId;
            }
        }

        var combinedWarning = preservedWarnings.Count > 0
            ? string.Join(" ", preservedWarnings)
            : journal.CleanupWarning;

        var rolledBack = journal with
        {
            State = SwapTransactionState.RolledBack,
            UpdatedUtc = DateTimeOffset.UtcNow,
            CleanupWarning = combinedWarning,
            PartialPath = clearedPartial ? null : journal.PartialPath,
            PartialVolumeSerial = clearedPartial ? 0 : journal.PartialVolumeSerial,
            PartialFileIdLow = clearedPartial ? 0 : journal.PartialFileIdLow,
            PartialFileIdHigh = clearedPartial ? 0 : journal.PartialFileIdHigh,
            RestoredNewVolumeSerial = restoredNewId.VolumeSerialNumber,
            RestoredNewFileIdLow = restoredNewId.FileIdLow,
            RestoredNewFileIdHigh = restoredNewId.FileIdHigh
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
        var journalDir = Path.GetDirectoryName(Path.GetFullPath(journalPath));
        if (!string.IsNullOrEmpty(journalDir))
        {
            FileIdentityHelper.FlushDirectoryMetadataOrThrow(journalDir);
        }
    }
}
