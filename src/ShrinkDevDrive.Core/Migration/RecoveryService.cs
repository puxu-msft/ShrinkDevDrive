using System.Text;
using System.Text.Json;
using ShrinkDevDrive.Core.InPlace;
using ShrinkDevDrive.Core.InPlace.Vhdx;
using ShrinkDevDrive.Core.Ipc;
using ShrinkDevDrive.Core.Native;
using ShrinkDevDrive.Core.VirtualDisk;

namespace ShrinkDevDrive.Core.Migration;

public enum RecoveryScanScope
{
    Directory,
    SingleVhdxFile,
    SingleArtifactFile
}

public enum RecoveryApprovedAction
{
    RollbackSwapJournal,
    RollbackUndoJournal,
    CleanupStagingFile,
    CleanupStaleUndoJournal,
    CleanupResumeCheckpoint,
    RestoreIsolatedCheckpoint,
    CleanupCommittedSwapJournal
}

public sealed record StagingProvenanceRecord(
    string SourceVhdxPath,
    string StagingPath,
    string StagingFileIdentity,
    DateTimeOffset CreatedUtc,
    Guid TransactionId = default,
    string? SourceFileIdentity = null);

public sealed record RecoveryApprovedItem(
    string Path,
    RecoveryApprovedAction ApprovedAction,
    string? ArtifactFileIdentity = null,
    string? TransactionId = null,
    string? TargetPath = null,
    string? TargetFileIdentity = null);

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
    string? CorruptionReason = null,
    string? ArtifactFileIdentity = null,
    string? TargetFileIdentity = null,
    string? TransactionId = null,
    bool NeedsCommittedCleanupRetry = false);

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
    UndoJournalKind JournalKind = UndoJournalKind.Stage1Undo,
    string? ArtifactFileIdentity = null,
    string? TargetFileIdentity = null,
    string? TransactionId = null,
    string? OriginalVhdxPath = null);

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
    string? IsolatedWorkingVhdxPath = null,
    string? ArtifactFileIdentity = null,
    string? TargetFileIdentity = null,
    string? TransactionId = null);

public sealed record OrphanStagingFile(
    string Path,
    ulong SizeBytes,
    DateTimeOffset LastWriteUtc,
    bool IsAttached,
    bool ReferencedByActiveJournal,
    string? ArtifactFileIdentity = null,
    bool ProvenanceVerified = true,
    bool NeedsManualReview = false,
    string? SourceVhdxPath = null,
    string? DiagnosticReason = null);

public sealed record RetainedBackupFile(
    string Path,
    ulong SizeBytes,
    DateTimeOffset LastWriteUtc);

public sealed record RecoveryApprovalManifest(
    IReadOnlyList<string>? ApprovedSwapJournalPaths = null,
    IReadOnlyList<string>? ApprovedUndoJournalPaths = null,
    IReadOnlyList<string>? ApprovedStagingFilePaths = null,
    IReadOnlyList<string>? ApprovedStaleUndoJournalPaths = null,
    IReadOnlyList<string>? ApprovedResumeCheckpointPaths = null,
    IReadOnlyList<RecoveryApprovedItem>? ApprovedItems = null)
{
    public bool HasIdentityBoundItems => ApprovedItems is { Count: > 0 };
}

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
    IReadOnlyList<string>? CleanedResumeCheckpoints = null,
    IReadOnlyList<RecoveryApprovedItem>? RestoredStagingItems = null,
    IReadOnlyList<string>? CleanedCommittedSwapJournals = null);

public interface IRecoveryService
{
    RecoveryScanResult Scan(string pathOrDirectory, bool recursive = false);

    SwapJournal RollbackJournal(string journalPath, bool deleteJournalAfterRollback = false);

    SwapJournal RetryCommittedSwapCleanup(string journalPath) =>
        throw new NotSupportedException("Idempotent CommittedCleanupPending retry is not implemented by this recovery service.");

    int RollbackUndoJournal(string undoJournalPath, bool deleteJournalAfterRollback = true);

    bool CleanupUndoJournal(string undoJournalPath);

    bool CleanupResumeCheckpoint(string checkpointPath);

    string RestoreIsolatedCheckpoint(string checkpointPath) =>
        throw new NotSupportedException("Restoring isolated Stage1IsolatingTarget checkpoints is not implemented by this recovery service.");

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
    public const string StagingProvenanceExtension = ".shrink-provenance.json";

    internal Action<string>? BeforeFinalStagingDeleteHookForTest { get; set; }

    internal sealed record ApprovedStagingCleanupCandidate(
        string Path,
        FileIdentityInfo ApprovedFileIdentity,
        string? SourceVhdxPath,
        string? SourceDirectory);

    internal static bool TryParseCanonicalFileIdentity(string? canonical, out FileIdentityInfo identity)
    {
        identity = default;
        if (string.IsNullOrWhiteSpace(canonical))
        {
            return false;
        }

        var trimmed = canonical.Trim();
        if (!trimmed.StartsWith("FID:", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var parts = trimmed.Split(':');
        if (parts.Length != 4)
        {
            return false;
        }

        if (ulong.TryParse(parts[1], System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture, out var volSerial)
            && ulong.TryParse(parts[2], System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture, out var high)
            && ulong.TryParse(parts[3], System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture, out var low))
        {
            var parsed = new FileIdentityInfo(volSerial, low, high);
            if (parsed.IsValid)
            {
                identity = parsed;
                return true;
            }
        }

        return false;
    }

    private static readonly JsonSerializerOptions ProvenanceJsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

    private readonly IVirtualDiskService _vhdx;
    private readonly TransactionalSwapManager _swapManager;

    public RecoveryService(IVirtualDiskService? vhdx = null, TransactionalSwapManager? swapManager = null)
    {
        _vhdx = vhdx ?? new VirtualDiskService();
        _swapManager = swapManager ?? new TransactionalSwapManager();
    }

    public static string GetStagingProvenanceSidecarPath(string stagingFilePath) =>
        Path.GetFullPath(stagingFilePath) + StagingProvenanceExtension;

    public static string WriteStagingProvenanceSidecar(
        string stagingFilePath,
        string sourceVhdxPath,
        Guid transactionId = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(stagingFilePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(sourceVhdxPath);

        var fullStaging = Path.GetFullPath(stagingFilePath);
        var fullSource = Path.GetFullPath(sourceVhdxPath);
        var stagingId = TryGetFileIdentityString(fullStaging)
            ?? throw new IOException($"Cannot write staging provenance sidecar: unable to query OS FileIdentity for '{fullStaging}'.");
        var sourceId = TryGetFileIdentityString(fullSource);
        var record = new StagingProvenanceRecord(
            SourceVhdxPath: fullSource,
            StagingPath: fullStaging,
            StagingFileIdentity: stagingId,
            CreatedUtc: DateTimeOffset.UtcNow,
            TransactionId: transactionId == Guid.Empty ? Guid.NewGuid() : transactionId,
            SourceFileIdentity: sourceId);
        var sidecarPath = GetStagingProvenanceSidecarPath(fullStaging);
        var tmpPath = sidecarPath + ".tmp";
        var bytes = JsonSerializer.SerializeToUtf8Bytes(record, ProvenanceJsonOptions);
        using (var fs = new FileStream(tmpPath, FileMode.Create, FileAccess.Write, FileShare.None, 4096))
        {
            fs.Write(bytes, 0, bytes.Length);
            fs.Flush(flushToDisk: true);
        }
        File.Move(tmpPath, sidecarPath, overwrite: true);
        return sidecarPath;
    }

    public static bool TryReadVerifiedStagingProvenance(
        string stagingFilePath,
        out StagingProvenanceRecord? record,
        out string? failureReason)
    {
        record = null;
        failureReason = null;
        var fullStaging = Path.GetFullPath(stagingFilePath);
        var sidecarPath = GetStagingProvenanceSidecarPath(fullStaging);
        if (!File.Exists(sidecarPath))
        {
            failureReason = "missing provenance sidecar";
            return false;
        }

        try
        {
            var json = File.ReadAllText(sidecarPath, Encoding.UTF8);
            var parsed = JsonSerializer.Deserialize<StagingProvenanceRecord>(json, ProvenanceJsonOptions);
            if (parsed is null
                || string.IsNullOrWhiteSpace(parsed.SourceVhdxPath)
                || string.IsNullOrWhiteSpace(parsed.StagingFileIdentity))
            {
                failureReason = "provenance sidecar is missing required SourceVhdxPath or StagingFileIdentity";
                return false;
            }

            var liveStagingId = TryGetFileIdentityString(fullStaging);
            if (string.IsNullOrWhiteSpace(liveStagingId)
                || !string.Equals(liveStagingId, parsed.StagingFileIdentity, StringComparison.OrdinalIgnoreCase))
            {
                failureReason = $"provenance StagingFileIdentity mismatch (recorded={parsed.StagingFileIdentity}, live={liveStagingId ?? "unavailable"})";
                return false;
            }

            var sourceDir = Path.GetDirectoryName(Path.GetFullPath(parsed.SourceVhdxPath));
            if (string.IsNullOrWhiteSpace(sourceDir) || !Directory.Exists(sourceDir))
            {
                failureReason = $"recorded source directory '{sourceDir}' does not exist";
                return false;
            }

            record = parsed;
            return true;
        }
        catch (Exception ex)
        {
            failureReason = $"failed to parse provenance sidecar: {ex.Message}";
            return false;
        }
    }

    private static bool IsStage2Phase(ShrinkResumePhase phase) =>
        phase is ShrinkResumePhase.Stage2RotatingHeader
            or ShrinkResumePhase.Stage2CompactingHost
            or ShrinkResumePhase.Stage2TruncatingTail;

    public static string? FormatFileIdentity(FileIdentityInfo id) =>
        id.IsValid ? $"FID:{id.VolumeSerialNumber:X16}:{id.FileIdHigh:X16}:{id.FileIdLow:X16}" : null;

    public static string? TryGetFileIdentityString(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
        {
            return null;
        }
        return FormatFileIdentity(FileIdentityHelper.TryGetFromPath(path));
    }

    /// <summary>
    /// Builds an identity-bound <see cref="RecoveryApprovalManifest"/> directly from a previewed <see cref="RecoveryScanResult"/> (SR-21).
    /// </summary>
    public static RecoveryApprovalManifest BuildApprovalManifest(
        RecoveryScanResult scan,
        bool rollback = true,
        bool cleanupStaging = true)
    {
        ArgumentNullException.ThrowIfNull(scan);

        var items = new List<RecoveryApprovedItem>();
        var swapPaths = new List<string>();
        var undoPaths = new List<string>();
        var stagingPaths = new List<string>();
        var staleUndoPaths = new List<string>();
        var checkpointPaths = new List<string>();

        if (rollback)
        {
            foreach (var j in scan.Journals.Where(j => j.NeedsRollback && !j.IsCorrupted && !j.NeedsManualReview))
            {
                swapPaths.Add(j.JournalPath);
                items.Add(new RecoveryApprovedItem(
                    Path: j.JournalPath,
                    ApprovedAction: RecoveryApprovedAction.RollbackSwapJournal,
                    ArtifactFileIdentity: j.ArtifactFileIdentity ?? TryGetFileIdentityString(j.JournalPath),
                    TransactionId: j.TransactionId,
                    TargetPath: j.Journal.OriginalPath,
                    TargetFileIdentity: j.TargetFileIdentity));
            }

            foreach (var u in scan.UndoJournalsOrEmpty.Where(u => u.NeedsRollback && !u.NeedsManualReview))
            {
                undoPaths.Add(u.JournalPath);
                items.Add(new RecoveryApprovedItem(
                    Path: u.JournalPath,
                    ApprovedAction: RecoveryApprovedAction.RollbackUndoJournal,
                    ArtifactFileIdentity: u.ArtifactFileIdentity ?? TryGetFileIdentityString(u.JournalPath),
                    TransactionId: u.TransactionId,
                    TargetPath: u.TargetVhdxPath,
                    TargetFileIdentity: u.TargetFileIdentity));
            }

            // R2-02: Stage1IsolatingTarget recovery anchor (isolated .shrink-inprogress-* with no non-empty WAL yet)
            // can restore the VHDX back to its original filename and remove the anchor checkpoint cleanly.
            var scheduledUndoSet = undoPaths.Select(Path.GetFullPath).ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var cp in scan.ResumeCheckpointsOrEmpty.Where(cp =>
                cp.Phase == ShrinkResumePhase.Stage1IsolatingTarget && cp.CanRollback && !cp.NeedsManualReview))
            {
                var hasScheduledUndo = !string.IsNullOrWhiteSpace(cp.UndoJournalPath)
                    && scheduledUndoSet.Contains(Path.GetFullPath(cp.UndoJournalPath));
                if (hasScheduledUndo)
                {
                    continue;
                }

                items.Add(new RecoveryApprovedItem(
                    Path: cp.CheckpointPath,
                    ApprovedAction: RecoveryApprovedAction.RestoreIsolatedCheckpoint,
                    ArtifactFileIdentity: cp.ArtifactFileIdentity ?? TryGetFileIdentityString(cp.CheckpointPath),
                    TransactionId: cp.TransactionId,
                    TargetPath: cp.VhdxPath,
                    TargetFileIdentity: cp.TargetFileIdentity));
            }
        }

        if (cleanupStaging)
        {
            var protectedUndoPaths = scan.ResumeCheckpointsOrEmpty
                .Where(cp => !rollback && (cp.CanResume || cp.CanRollback || cp.NeedsManualReview) && !string.IsNullOrWhiteSpace(cp.UndoJournalPath))
                .Select(cp => Path.GetFullPath(cp.UndoJournalPath!))
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            foreach (var s in scan.OrphanStagingFiles.Where(s => !s.NeedsManualReview && s.ProvenanceVerified && (!s.ReferencedByActiveJournal || rollback)))
            {
                stagingPaths.Add(s.Path);
                items.Add(new RecoveryApprovedItem(
                    Path: s.Path,
                    ApprovedAction: RecoveryApprovedAction.CleanupStagingFile,
                    ArtifactFileIdentity: s.ArtifactFileIdentity ?? TryGetFileIdentityString(s.Path),
                    TargetPath: s.SourceVhdxPath));
            }

            foreach (var j in scan.Journals.Where(j => j.NeedsCommittedCleanupRetry && !j.IsCorrupted && !j.NeedsManualReview))
            {
                items.Add(new RecoveryApprovedItem(
                    Path: j.JournalPath,
                    ApprovedAction: RecoveryApprovedAction.CleanupCommittedSwapJournal,
                    ArtifactFileIdentity: j.ArtifactFileIdentity ?? TryGetFileIdentityString(j.JournalPath),
                    TransactionId: j.TransactionId,
                    TargetPath: j.Journal.OriginalPath,
                    TargetFileIdentity: j.TargetFileIdentity));
            }

            foreach (var u in scan.UndoJournalsOrEmpty.Where(u => !u.NeedsRollback && !u.NeedsManualReview))
            {
                if (protectedUndoPaths.Contains(Path.GetFullPath(u.JournalPath)))
                {
                    continue;
                }
                staleUndoPaths.Add(u.JournalPath);
                items.Add(new RecoveryApprovedItem(
                    Path: u.JournalPath,
                    ApprovedAction: RecoveryApprovedAction.CleanupStaleUndoJournal,
                    ArtifactFileIdentity: u.ArtifactFileIdentity ?? TryGetFileIdentityString(u.JournalPath),
                    TransactionId: u.TransactionId,
                    TargetPath: u.TargetVhdxPath,
                    TargetFileIdentity: u.TargetFileIdentity));
            }

            foreach (var cp in scan.ResumeCheckpointsOrEmpty.Where(cp => !cp.CanResume && !cp.CanRollback && !cp.NeedsManualReview))
            {
                checkpointPaths.Add(cp.CheckpointPath);
                items.Add(new RecoveryApprovedItem(
                    Path: cp.CheckpointPath,
                    ApprovedAction: RecoveryApprovedAction.CleanupResumeCheckpoint,
                    ArtifactFileIdentity: cp.ArtifactFileIdentity ?? TryGetFileIdentityString(cp.CheckpointPath),
                    TransactionId: cp.TransactionId,
                    TargetPath: cp.VhdxPath,
                    TargetFileIdentity: cp.TargetFileIdentity));
            }
        }

        return new RecoveryApprovalManifest(
            ApprovedSwapJournalPaths: swapPaths,
            ApprovedUndoJournalPaths: undoPaths,
            ApprovedStagingFilePaths: stagingPaths,
            ApprovedStaleUndoJournalPaths: staleUndoPaths,
            ApprovedResumeCheckpointPaths: checkpointPaths,
            ApprovedItems: items);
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
                 || File.Exists(full + ".shrink-undo.journal")
                 || HasSiblingCheckpointOrUndoReferencingVhdx(full))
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

    /// <summary>
    /// Executes recovery strictly against an explicit user-approved manifest (SR-21 &amp; R2-07).
    /// Verifies each approved item's OS ArtifactFileIdentity, TransactionId, TargetPath/TargetFileIdentity,
    /// and eligibility before acting, and ALWAYS re-scans live transactions (swap journals, resume checkpoints,
    /// and undo journals) before cleaning any staging file so active references can never be deleted.
    /// </summary>
    public RecoveryActionResult ApplyApprovedManifest(
        RecoveryApprovalManifest manifest,
        bool deleteSwapJournalAfterRollback = false,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        PrivilegeManager.ThrowIfUnrestoredTemporaryPrivilege();

        var rolledJournals = new List<string>();
        var rolledUndos = new List<string>();
        var cleanedStaging = new List<string>();
        var cleanedUndos = new List<string>();
        var cleanedCheckpoints = new List<string>();
        var restoredStagingItems = new List<RecoveryApprovedItem>();
        var cleanedCommittedSwapJournals = new List<string>();
        var notes = new List<string>();

        if (manifest.ApprovedItems is { Count: > 0 })
        {
            var distinctItems = manifest.ApprovedItems
                .GroupBy(i => (Path.GetFullPath(i.Path).ToUpperInvariant(), i.ApprovedAction))
                .Select(g => g.First())
                .ToList();

            // Phase 1: Rollbacks first (swap journals, then undo journals) with strict identity/tx/target re-verification
            foreach (var item in distinctItems.Where(i => i.ApprovedAction == RecoveryApprovedAction.RollbackSwapJournal))
            {
                cancellationToken.ThrowIfCancellationRequested();
                var full = Path.GetFullPath(item.Path);
                if (!File.Exists(full))
                {
                    notes.Add($"Skipped approved swap journal '{full}' (no longer present).");
                    continue;
                }
                if (!VerifyArtifactIdentityMatches(full, item.ArtifactFileIdentity, notes))
                {
                    continue;
                }

                var discovered = Scan(full).Journals.FirstOrDefault();
                if (discovered is null || discovered.IsCorrupted || discovered.NeedsManualReview)
                {
                    notes.Add($"Skipped swap journal '{full}' (requires manual review: {discovered?.CorruptionReason ?? "corrupt/invalid"}).");
                    continue;
                }
                if (!VerifyBindingMatches(full, item.TransactionId, discovered.TransactionId, "TransactionId", notes)
                    || !VerifyPathBindingMatches(full, item.TargetPath, discovered.Journal.OriginalPath, notes)
                    || !VerifyOptionalBindingMatches(full, item.TargetFileIdentity, discovered.TargetFileIdentity, "TargetFileIdentity", notes))
                {
                    continue;
                }
                if (!discovered.NeedsRollback)
                {
                    notes.Add($"Skipped swap journal '{full}' (no longer needs rollback; state={discovered.Journal.State}).");
                    continue;
                }

                var rolledJournal = RollbackJournal(full, deleteJournalAfterRollback: deleteSwapJournalAfterRollback);
                rolledJournals.Add(full);
                notes.Add($"Rolled back approved swap journal '{full}'.");

                // SR-21: Record ONLY the exact replacement copy whose identity was verified by THIS successful rollback!
                if (!string.IsNullOrWhiteSpace(rolledJournal.NewPath)
                    && File.Exists(rolledJournal.NewPath)
                    && rolledJournal.RestoredNewFileIdentity.IsValid)
                {
                    var restoredNewFull = Path.GetFullPath(rolledJournal.NewPath);
                    var restoredIdStr = FormatFileIdentity(rolledJournal.RestoredNewFileIdentity);
                    if (!string.IsNullOrEmpty(restoredIdStr))
                    {
                        restoredStagingItems.Add(new RecoveryApprovedItem(
                            Path: restoredNewFull,
                            ApprovedAction: RecoveryApprovedAction.CleanupStagingFile,
                            ArtifactFileIdentity: restoredIdStr,
                            TransactionId: discovered.TransactionId,
                            TargetPath: rolledJournal.OriginalPath,
                            TargetFileIdentity: discovered.TargetFileIdentity));
                    }
                }
            }

            foreach (var item in distinctItems.Where(i => i.ApprovedAction == RecoveryApprovedAction.RollbackUndoJournal))
            {
                cancellationToken.ThrowIfCancellationRequested();
                var full = Path.GetFullPath(item.Path);
                if (!File.Exists(full))
                {
                    notes.Add($"Skipped approved undo journal '{full}' (no longer present).");
                    continue;
                }
                if (!VerifyArtifactIdentityMatches(full, item.ArtifactFileIdentity, notes))
                {
                    continue;
                }

                var discovered = Scan(full).UndoJournalsOrEmpty.FirstOrDefault();
                if (discovered is null || discovered.NeedsManualReview)
                {
                    notes.Add($"Skipped undo journal '{full}' (requires manual review: {discovered?.RecommendedAction ?? "invalid"}).");
                    continue;
                }
                if (!VerifyBindingMatches(full, item.TransactionId, discovered.TransactionId, "TransactionId", notes)
                    || !VerifyPathBindingMatches(full, item.TargetPath, discovered.TargetVhdxPath, notes)
                    || !VerifyOptionalBindingMatches(full, item.TargetFileIdentity, discovered.TargetFileIdentity, "TargetFileIdentity", notes))
                {
                    continue;
                }
                if (!discovered.NeedsRollback)
                {
                    notes.Add($"Skipped undo journal '{full}' (0 valid pre-image frames).");
                    continue;
                }

                var replayed = RollbackUndoJournal(full, deleteJournalAfterRollback: true);
                rolledUndos.Add(full);
                notes.Add($"Rolled back approved undo journal '{full}' ({replayed} frame(s) replayed).");
            }

            foreach (var item in distinctItems.Where(i => i.ApprovedAction == RecoveryApprovedAction.RestoreIsolatedCheckpoint))
            {
                cancellationToken.ThrowIfCancellationRequested();
                var full = Path.GetFullPath(item.Path);
                if (!File.Exists(full))
                {
                    notes.Add($"Skipped approved isolated checkpoint '{full}' (no longer present).");
                    continue;
                }
                if (!VerifyArtifactIdentityMatches(full, item.ArtifactFileIdentity, notes))
                {
                    continue;
                }

                var discovered = Scan(full).ResumeCheckpointsOrEmpty.FirstOrDefault();
                if (discovered is null || discovered.Phase != ShrinkResumePhase.Stage1IsolatingTarget
                    || !discovered.CanRollback || discovered.NeedsManualReview)
                {
                    notes.Add($"Skipped isolated checkpoint '{full}' (not eligible for safe Stage1IsolatingTarget restore: {discovered?.DiagnosticMessage ?? "invalid"}).");
                    continue;
                }
                if (!VerifyBindingMatches(full, item.TransactionId, discovered.TransactionId, "TransactionId", notes)
                    || !VerifyPathBindingMatches(full, item.TargetPath, discovered.VhdxPath, notes)
                    || !VerifyOptionalBindingMatches(full, item.TargetFileIdentity, discovered.TargetFileIdentity, "TargetFileIdentity", notes))
                {
                    continue;
                }

                var restoredPath = RestoreIsolatedCheckpoint(full);
                cleanedCheckpoints.Add(full);
                notes.Add($"Restored isolated Stage1IsolatingTarget VHDX back to '{restoredPath}' and removed anchor '{full}'.");
            }

            // SR-19: Idempotent post-commit cleanup retry for retained Committed swap journals (NEVER rolls back!).
            foreach (var item in distinctItems.Where(i => i.ApprovedAction == RecoveryApprovedAction.CleanupCommittedSwapJournal))
            {
                cancellationToken.ThrowIfCancellationRequested();
                var full = Path.GetFullPath(item.Path);
                if (!File.Exists(full))
                {
                    notes.Add($"Skipped committed swap journal '{full}' (already cleaned).");
                    continue;
                }
                if (!VerifyArtifactIdentityMatches(full, item.ArtifactFileIdentity, notes))
                {
                    continue;
                }

                var discovered = Scan(full).Journals.FirstOrDefault();
                if (discovered is null || discovered.IsCorrupted || discovered.NeedsManualReview
                    || discovered.Journal.State != SwapTransactionState.Committed)
                {
                    notes.Add($"Skipped committed swap journal cleanup '{full}' (not a verified Committed journal: {discovered?.RecommendedAction ?? "invalid"}).");
                    continue;
                }
                if (!VerifyBindingMatches(full, item.TransactionId, discovered.TransactionId, "TransactionId", notes)
                    || !VerifyPathBindingMatches(full, item.TargetPath, discovered.Journal.OriginalPath, notes)
                    || !VerifyOptionalBindingMatches(full, item.TargetFileIdentity, discovered.TargetFileIdentity, "TargetFileIdentity", notes))
                {
                    continue;
                }

                var retryResult = RetryCommittedSwapCleanup(full);
                if (!retryResult.CommittedCleanupPending && !File.Exists(full))
                {
                    cleanedCommittedSwapJournals.Add(full);
                    notes.Add($"Completed idempotent post-commit cleanup and finalized committed swap journal '{full}'.");
                }
                else
                {
                    notes.Add($"Committed swap journal '{full}' still has pending cleanup and was preserved for retry: {retryResult.CleanupWarning}");
                }
            }

            // Phase 2: Re-scan LIVE active transactions across ALL directories referenced by staging, provenance records,
            //          and manifest targets + cross-process lease verification (R2-07)!
            var approvedStagingItems = distinctItems
                .Where(i => i.ApprovedAction == RecoveryApprovedAction.CleanupStagingFile)
                .ToList();
            if (approvedStagingItems.Count > 0)
            {
                var baseDirs = distinctItems
                    .SelectMany(i => new[] { i.Path, i.TargetPath })
                    .Where(p => !string.IsNullOrWhiteSpace(p))
                    .Select(p => Path.GetDirectoryName(Path.GetFullPath(p!)))
                    .Where(d => !string.IsNullOrWhiteSpace(d))
                    .Select(d => d!)
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();

                var verifiedStagingCandidates = new List<ApprovedStagingCleanupCandidate>();
                var allProtectionDirs = new HashSet<string>(baseDirs, StringComparer.OrdinalIgnoreCase);

                foreach (var item in approvedStagingItems)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var full = Path.GetFullPath(item.Path);
                    if (!File.Exists(full))
                    {
                        continue;
                    }
                    if (!VerifyArtifactIdentityMatches(full, item.ArtifactFileIdentity, notes))
                    {
                        continue;
                    }
                    if (!TryParseCanonicalFileIdentity(item.ArtifactFileIdentity, out var approvedFileId))
                    {
                        notes.Add($"DRIFT_REJECTED: Approved staging item '{full}' has invalid ArtifactFileIdentity '{item.ArtifactFileIdentity}'.");
                        continue;
                    }

                    var prov = EvaluateStagingProvenanceAndActivity(
                        full,
                        explicitTargetPath: item.TargetPath,
                        knownJournals: null,
                        extraScanDirs: baseDirs);
                    if (!string.IsNullOrWhiteSpace(prov.SourceDirectory))
                    {
                        allProtectionDirs.Add(prov.SourceDirectory);
                    }
                    if (!prov.ProvenanceVerified)
                    {
                        notes.Add($"PROVENANCE_UNVERIFIED / MANUAL REVIEW REQUIRED: Refusing to delete external staging file '{full}': {prov.DiagnosticReason}");
                        continue;
                    }
                    if (prov.SourceDirectoryHasCorruptedJournal)
                    {
                        notes.Add($"Protected staging file '{full}': source or staging directory contains an unreadable/corrupted swap journal requiring manual review.");
                        continue;
                    }
                    if (prov.ReferencedByActiveTransaction)
                    {
                        notes.Add($"Protected staging file '{full}': referenced by an active incomplete transaction ({prov.DiagnosticReason}).");
                        continue;
                    }
                    if (prov.ContendedByCrossProcessLease)
                    {
                        notes.Add($"Protected staging file '{full}': staging file or its source VHDX is currently held by an active cross-process lease.");
                        continue;
                    }

                    // SR-21 & R2-07: Preserve (Path, ApprovedFileIdentity, SourceVhdxPath, SourceDirectory) all the way
                    // to locked same-handle detach and FileDispositionInfo delete — NEVER downgrade to bare path strings!
                    verifiedStagingCandidates.Add(new ApprovedStagingCleanupCandidate(
                        Path: full,
                        ApprovedFileIdentity: approvedFileId,
                        SourceVhdxPath: prov.SourceVhdxPath,
                        SourceDirectory: prov.SourceDirectory));
                }

                var activeProtection = CollectLiveActiveProtection(allProtectionDirs);
                var safeCandidates = new List<ApprovedStagingCleanupCandidate>();
                foreach (var candidate in verifiedStagingCandidates)
                {
                    var parentDir = Path.GetDirectoryName(candidate.Path);
                    var sourceDir = !string.IsNullOrWhiteSpace(candidate.SourceDirectory)
                        ? Path.GetFullPath(candidate.SourceDirectory)
                        : (!string.IsNullOrWhiteSpace(candidate.SourceVhdxPath) ? Path.GetDirectoryName(Path.GetFullPath(candidate.SourceVhdxPath)) : null);
                    if ((!string.IsNullOrEmpty(parentDir) && activeProtection.DirectoriesWithCorruptedSwapJournals.Contains(parentDir))
                        || (!string.IsNullOrEmpty(sourceDir) && activeProtection.DirectoriesWithCorruptedSwapJournals.Contains(sourceDir)))
                    {
                        notes.Add($"Protected staging file '{candidate.Path}': directory contains an unreadable/corrupted swap journal requiring manual review.");
                        continue;
                    }

                    safeCandidates.Add(candidate);
                }

                if (safeCandidates.Count > 0)
                {
                    var res = CleanupOrphanStagingFilesInternal(
                        safeCandidates,
                        activeProtection.ProtectedPaths,
                        activeProtection.ProtectedFileIdentities);
                    cleanedStaging.AddRange(res.CleanedStagingFiles);
                    notes.AddRange(res.Notes);
                }
            }

            var staleUndoItems = distinctItems
                .Where(i => i.ApprovedAction == RecoveryApprovedAction.CleanupStaleUndoJournal)
                .ToList();
            if (staleUndoItems.Count > 0)
            {
                var undoDirs = staleUndoItems
                    .Select(i => Path.GetDirectoryName(Path.GetFullPath(i.Path)))
                    .Where(d => !string.IsNullOrWhiteSpace(d))
                    .Select(d => d!)
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();
                var activeProtection = CollectLiveActiveProtection(undoDirs);

                foreach (var item in staleUndoItems)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var full = Path.GetFullPath(item.Path);
                    if (!File.Exists(full)) continue;
                    if (!VerifyArtifactIdentityMatches(full, item.ArtifactFileIdentity, notes)) continue;
                    if (activeProtection.ProtectedUndoPaths.Contains(full))
                    {
                        notes.Add($"Preserved undo journal '{full}' (referenced by a live resume checkpoint).");
                        continue;
                    }

                    var discovered = Scan(full).UndoJournalsOrEmpty.FirstOrDefault();
                    if (discovered is null || discovered.NeedsRollback || discovered.NeedsManualReview)
                    {
                        notes.Add($"Preserved undo journal '{full}' (not eligible for automatic cleanup).");
                        continue;
                    }
                    if (!VerifyBindingMatches(full, item.TransactionId, discovered.TransactionId, "TransactionId", notes)
                        || !VerifyPathBindingMatches(full, item.TargetPath, discovered.TargetVhdxPath, notes)
                        || !VerifyOptionalBindingMatches(full, item.TargetFileIdentity, discovered.TargetFileIdentity, "TargetFileIdentity", notes))
                    {
                        continue;
                    }
                    if (CleanupUndoJournal(full))
                    {
                        cleanedUndos.Add(full);
                        notes.Add($"Deleted approved empty undo journal '{full}'.");
                    }
                }
            }

            foreach (var item in distinctItems.Where(i => i.ApprovedAction == RecoveryApprovedAction.CleanupResumeCheckpoint))
            {
                cancellationToken.ThrowIfCancellationRequested();
                var full = Path.GetFullPath(item.Path);
                if (!File.Exists(full)) continue;
                if (!VerifyArtifactIdentityMatches(full, item.ArtifactFileIdentity, notes)) continue;

                var discovered = Scan(full).ResumeCheckpointsOrEmpty.FirstOrDefault();
                if (discovered is null || discovered.CanResume || discovered.CanRollback || discovered.NeedsManualReview)
                {
                    notes.Add($"Preserved resume checkpoint '{full}' (active or requires manual review).");
                    continue;
                }
                if (!VerifyBindingMatches(full, item.TransactionId, discovered.TransactionId, "TransactionId", notes)
                    || !VerifyPathBindingMatches(full, item.TargetPath, discovered.VhdxPath, notes)
                    || !VerifyOptionalBindingMatches(full, item.TargetFileIdentity, discovered.TargetFileIdentity, "TargetFileIdentity", notes))
                {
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
                cleanedCheckpoints,
                restoredStagingItems,
                cleanedCommittedSwapJournals);
        }

        // Legacy path-only manifest fallback (internal direct C# callers): still strictly re-scans live active transactions (R2-07)!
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
            .Select(Path.GetFullPath)
            .Where(File.Exists)
            .ToList();
        if (approvedStaging.Count > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var stagingDirs = approvedStaging
                .Select(Path.GetDirectoryName)
                .Where(d => !string.IsNullOrWhiteSpace(d))
                .Select(d => d!)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            var activeProtection = CollectLiveActiveProtection(stagingDirs);

            var safeStaging = new List<string>();
            foreach (var sp in approvedStaging)
            {
                var parentDir = Path.GetDirectoryName(sp);
                if (!string.IsNullOrEmpty(parentDir) && activeProtection.DirectoriesWithCorruptedSwapJournals.Contains(parentDir))
                {
                    notes.Add($"Protected staging file '{sp}': directory contains an unreadable/corrupted swap journal requiring manual review.");
                    continue;
                }
                safeStaging.Add(sp);
            }

            if (safeStaging.Count > 0)
            {
                var res = CleanupOrphanStagingFiles(
                    safeStaging,
                    activeProtection.ProtectedPaths,
                    activeProtection.ProtectedFileIdentities);
                cleanedStaging.AddRange(res.CleanedStagingFiles);
                notes.AddRange(res.Notes);
            }
        }

        var approvedStaleUndos = (manifest.ApprovedStaleUndoJournalPaths ?? Array.Empty<string>())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Select(Path.GetFullPath)
            .Where(File.Exists)
            .ToList();
        if (approvedStaleUndos.Count > 0)
        {
            var undoDirs = approvedStaleUndos
                .Select(Path.GetDirectoryName)
                .Where(d => !string.IsNullOrWhiteSpace(d))
                .Select(d => d!)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            var activeProtection = CollectLiveActiveProtection(undoDirs);

            foreach (var full in approvedStaleUndos)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (activeProtection.ProtectedUndoPaths.Contains(full))
                {
                    notes.Add($"Preserved undo journal '{full}' (referenced by a live resume checkpoint).");
                    continue;
                }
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
            cleanedCheckpoints,
            restoredStagingItems,
            cleanedCommittedSwapJournals);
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

    private static bool VerifyArtifactIdentityMatches(string fullPath, string? expectedArtifactId, List<string> notes)
    {
        if (string.IsNullOrWhiteSpace(expectedArtifactId))
        {
            notes.Add($"DRIFT_REJECTED: Approved item '{fullPath}' is missing required ArtifactFileIdentity binding.");
            return false;
        }

        var liveId = TryGetFileIdentityString(fullPath);
        if (string.IsNullOrWhiteSpace(liveId) || !string.Equals(expectedArtifactId, liveId, StringComparison.OrdinalIgnoreCase))
        {
            notes.Add($"DRIFT_REJECTED: ArtifactFileIdentity mismatch for '{fullPath}' (approved={expectedArtifactId}, live={liveId ?? "unavailable"}); refusing execution.");
            return false;
        }

        return true;
    }

    private static bool VerifyBindingMatches(string fullPath, string? approved, string? live, string fieldName, List<string> notes)
    {
        if (string.IsNullOrWhiteSpace(approved) && string.IsNullOrWhiteSpace(live))
        {
            return true;
        }
        if (!string.Equals(approved, live, StringComparison.OrdinalIgnoreCase))
        {
            notes.Add($"DRIFT_REJECTED: {fieldName} mismatch for '{fullPath}' (approved={approved ?? "(none)"}, live={live ?? "(none)"}); refusing execution.");
            return false;
        }
        return true;
    }

    private static bool VerifyOptionalBindingMatches(string fullPath, string? approved, string? live, string fieldName, List<string> notes)
    {
        if (string.IsNullOrWhiteSpace(approved))
        {
            return true;
        }
        if (!string.Equals(approved, live, StringComparison.OrdinalIgnoreCase))
        {
            notes.Add($"DRIFT_REJECTED: {fieldName} mismatch for '{fullPath}' (approved={approved}, live={live ?? "(none)"}); refusing execution.");
            return false;
        }
        return true;
    }

    private static bool VerifyPathBindingMatches(string fullPath, string? approvedPath, string? livePath, List<string> notes)
    {
        if (string.IsNullOrWhiteSpace(approvedPath))
        {
            return true;
        }
        if (string.IsNullOrWhiteSpace(livePath))
        {
            notes.Add($"DRIFT_REJECTED: TargetPath missing on live artifact '{fullPath}' (approved={approvedPath}); refusing execution.");
            return false;
        }
        if (!string.Equals(Path.GetFullPath(approvedPath), Path.GetFullPath(livePath), StringComparison.OrdinalIgnoreCase))
        {
            notes.Add($"DRIFT_REJECTED: TargetPath mismatch for '{fullPath}' (approved={approvedPath}, live={livePath}); refusing execution.");
            return false;
        }
        return true;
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
