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
public sealed partial class RecoveryService : IRecoveryService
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


    private sealed record RecoveryScanContext(
        string InputFullPath,
        string ScanDir,
        RecoveryScanScope ScanScope,
        SearchOption SearchOption,
        string? SingleJournalFilter,
        string? SingleUndoFilter,
        string? SingleCheckpointFilter,
        string? SingleVhdxTargetPath,
        string? VhdxBasePrefix);

    public RecoveryScanResult Scan(string pathOrDirectory, bool recursive = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pathOrDirectory);
        var full = Path.GetFullPath(pathOrDirectory);
        var context = ResolveScanScopeContext(full, recursive);
        return ExecuteScopedScan(context);
    }

    private static RecoveryScanContext ResolveScanScopeContext(string full, bool recursive)
    {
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

        return new RecoveryScanContext(
            InputFullPath: full,
            ScanDir: scanDir,
            ScanScope: scanScope,
            SearchOption: searchOption,
            SingleJournalFilter: singleJournalFilter,
            SingleUndoFilter: singleUndoFilter,
            SingleCheckpointFilter: singleCheckpointFilter,
            SingleVhdxTargetPath: singleVhdxTargetPath,
            VhdxBasePrefix: vhdxBasePrefix);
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

}
