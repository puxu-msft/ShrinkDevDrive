using System.Text.Json;
using System.Text.Json.Serialization;
using ShrinkDevDrive.Core.InPlace.ReFs;
using ShrinkDevDrive.Core.InPlace.Vhdx;
using ShrinkDevDrive.Core.Ipc;

namespace ShrinkDevDrive.Core.InPlace;

public enum ShrinkResumePhase
{
    Stage1RelocatingContainers,
    Stage1CommittingMetadata,
    Stage2CompactingHost,
    Stage2TruncatingTail,
    Stage1IsolatingTarget,
    Stage2RotatingHeader
}

/// <summary>
/// Thrown when Stage 2 host compaction or tail truncation fails AFTER Stage 1 has already
/// durably committed and retired its Stage 1 Undo Journal (SR-03 &amp; R2-09).
/// Callers MUST NOT treat this as a rolled-back Stage 1 or blindly remount the VHDX;
/// the Stage 2 checkpoint remains on disk for safe inspection or '--resume'.
/// </summary>
public sealed class Stage2CompactionFailedException : InvalidOperationException, ITerminalStateException
{
    public const string DefaultErrorCode = "STAGE2_COMPACTION_FAILED";

    public string ErrorCode => DefaultErrorCode;
    public WorkerTerminalState TerminalState => WorkerTerminalState.PartialCommit;
    public string? StructuredErrorCode => DefaultErrorCode;
    public string CheckpointPath { get; }
    public string VhdxPath { get; }
    public bool Stage1AlreadyCommitted => true;
    public int CommittedStage2Batches { get; }

    public Stage2CompactionFailedException(
        string checkpointPath,
        string vhdxPath,
        int committedStage2Batches,
        string message,
        Exception? innerException = null)
        : base(message, innerException)
    {
        CheckpointPath = checkpointPath;
        VhdxPath = vhdxPath;
        CommittedStage2Batches = committedStage2Batches;
    }
}

public sealed record ShrinkResumeMountMetadata(
    bool WasAlreadyAttached = false,
    IReadOnlyList<string>? OriginalMountPaths = null,
    bool WasAutoAttach = false,
    bool WasTrustedDevDrive = false,
    bool IsDevDrive = false,
    bool RestoreDriveLetter = true)
{
    public IReadOnlyList<string> OriginalMountPathsOrEmpty => OriginalMountPaths ?? Array.Empty<string>();
}

/// <summary>
/// Thrown when resuming from a .shrink-resume.json checkpoint whose recorded VHDX header fingerprint
/// (SequenceNumber, FileWriteGuid, DataWriteGuid, HostFileLength) does not match the on-disk VHDX,
/// preventing dirty/corrupt resumes after an external mount or write.
/// </summary>
public sealed class ResumeFingerprintMismatchException : InvalidOperationException, ITerminalStateException
{
    public const string DefaultErrorCode = "RESUME_FINGERPRINT_MISMATCH";

    public string ErrorCode => DefaultErrorCode;
    public WorkerTerminalState TerminalState => WorkerTerminalState.Rejected;
    public string? StructuredErrorCode => DefaultErrorCode;
    public string CheckpointPath { get; }
    public string VhdxPath { get; }

    public ResumeFingerprintMismatchException(string checkpointPath, string vhdxPath, string message)
        : base(message)
    {
        CheckpointPath = checkpointPath;
        VhdxPath = vhdxPath;
    }
}

/// <summary>
/// Thrown when a checkpoint was interrupted during an atomic non-resumable window
/// (specifically Stage 1B metadata commit) and must be rolled back via its Undo Journal instead of resumed.
/// </summary>
public sealed class ResumeRequiresRollbackException : InvalidOperationException, ITerminalStateException
{
    public const string DefaultErrorCode = "RESUME_REQUIRES_ROLLBACK";

    public string ErrorCode => DefaultErrorCode;
    public WorkerTerminalState TerminalState => WorkerTerminalState.RecoveryRequired;
    public string? StructuredErrorCode => DefaultErrorCode;
    public string CheckpointPath { get; }
    public string? UndoJournalPath { get; }

    public ResumeRequiresRollbackException(string checkpointPath, string? undoJournalPath, string message)
        : base(message)
    {
        CheckpointPath = checkpointPath;
        UndoJournalPath = undoJournalPath;
    }
}

/// <summary>
/// Thrown when an in-place ReFS shrink is gracefully paused (via PauseToken or PreserveCheckpointOnCancel),
/// leaving a verified, flushed .shrink-resume.json checkpoint on disk ready for seamless resume.
/// </summary>
public sealed class ShrinkPausedException : OperationCanceledException, ITerminalStateException
{
    public const string DefaultErrorCode = "PAUSED";

    public string ErrorCode => DefaultErrorCode;
    public WorkerTerminalState TerminalState => WorkerTerminalState.Paused;
    public string? StructuredErrorCode => DefaultErrorCode;
    public string CheckpointPath { get; }
    public ShrinkResumeCheckpoint Checkpoint { get; }

    public ShrinkPausedException(string checkpointPath, ShrinkResumeCheckpoint checkpoint, string message, CancellationToken token = default)
        : base(message, token)
    {
        CheckpointPath = checkpointPath;
        Checkpoint = checkpoint;
    }
}

/// <summary>
/// Dedicated test/fault-injection exception that simulates an abrupt process crash (SIGKILL / power loss)
/// without running the in-process automatic rollback handler, preserving on-disk checkpoint and undo journal files.
/// </summary>
public sealed class SimulatedProcessCrashException : Exception
{
    public SimulatedProcessCrashException(string message) : base(message) { }
}

/// <summary>
/// Crash-safe, atomically persisted checkpoint for resumable Stage 1 + Stage 2 offline ReFS 3.14 in-place shrink.
/// Persisted as &lt;vhdx&gt;.shrink-resume.json (or inside StagingDirectory) via .tmp + Flush(true) + File.Move(overwrite: true).
/// </summary>
public sealed record ShrinkResumeCheckpoint(
    int Version,
    string VhdxPath,
    ulong TargetVirtualDiskSizeBytes,
    bool ReclaimExcessMetadataPools,
    bool ReclaimFreeLowRegionVhdxBlocks,
    bool CompactHostVhdxFile,
    string UndoJournalPath,
    long UndoJournalValidLengthBytes,
    ShrinkResumePhase Phase,
    ulong ExpectedSequenceNumber,
    Guid ExpectedFileWriteGuid,
    Guid ExpectedDataWriteGuid,
    ulong ExpectedHostFileLength,
    IReadOnlyList<ReFsContainerRelocationPlan> RelocationPlan,
    int CompletedContainerCount,
    ulong Stage2TotalBlocksToMove,
    ulong Stage2CompletedBlocksMoved,
    bool WasAlreadyAttached,
    IReadOnlyList<string> OriginalMountPaths,
    bool WasAutoAttach,
    bool WasTrustedDevDrive,
    ulong OriginalVirtualDiskSizeBytes,
    ulong OriginalHostFileSizeBytes,
    DateTimeOffset CreatedUtc,
    DateTimeOffset UpdatedUtc,
    bool IsDevDrive = false,
    bool RestoreDriveLetter = true,
    ulong OldTotalContainers = 0,
    ulong NewTotalContainers = 0,
    ulong DataBytesRelocated = 0,
    int ReclaimedEmptyContainerAllocBands = 0,
    int ReclaimedEmptySmallAllocBands = 0,
    ulong ReclaimedMetadataPoolBytes = 0,
    ulong UnmappedLowRegionVhdxBlocks = 0,
    ulong LowRegionHostBytesReclaimed = 0,
    ulong Stage1UndoJournalPeakBytes = 0,
    int PostShrinkChecksumsVerified = 0,
    bool MountVerificationPassed = false,
    Guid TransactionId = default,
    ulong TargetVolumeSerial = 0,
    ulong TargetFileIdLow = 0,
    ulong TargetFileIdHigh = 0,
    string? IsolatedWorkingVhdxPath = null,
    int Stage2CommittedBatchNumber = 0,
    ulong ExpectedTruncatedHostFileLength = 0,
    string? PendingCleanupJournalPath = null,
    Guid PendingFileWriteGuid = default,
    ulong PendingSequenceNumber = 0,
    long RequiredUndoJournalLengthBytes = 0,
    Guid AllowedTxFileWriteGuid = default,
    Guid AllowedTxDataWriteGuid = default,
    ulong AllowedMaxSequenceNumber = 0)
{
    public const int CurrentVersion = 1;
    public const string DefaultFileExtension = ".shrink-resume.json";

    [JsonIgnore]
    public FileIdentityInfo TargetFileIdentity => new(TargetVolumeSerial, TargetFileIdLow, TargetFileIdHigh);

    [JsonIgnore]
    public string EffectiveVhdxPath =>
        !string.IsNullOrWhiteSpace(IsolatedWorkingVhdxPath) && File.Exists(IsolatedWorkingVhdxPath)
            ? Path.GetFullPath(IsolatedWorkingVhdxPath)
            : Path.GetFullPath(VhdxPath);

    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) }
    };

    public static string GetDefaultPath(string vhdxPath, string? stagingDirectory = null) =>
        FileIdentityHelper.GetDisambiguatedSidecarPath(vhdxPath, DefaultFileExtension, stagingDirectory);

    public static string? TryFindForVhdx(string vhdxOrCheckpointPath, string? stagingDirectory = null)
    {
        if (string.IsNullOrWhiteSpace(vhdxOrCheckpointPath))
        {
            return null;
        }

        var full = Path.GetFullPath(vhdxOrCheckpointPath);
        if (full.EndsWith(DefaultFileExtension, StringComparison.OrdinalIgnoreCase) && File.Exists(full))
        {
            return full;
        }

        if (!string.IsNullOrWhiteSpace(stagingDirectory))
        {
            var disambiguated = GetDefaultPath(full, stagingDirectory);
            if (File.Exists(disambiguated))
            {
                return disambiguated;
            }

            // Backward compatibility with legacy non-hashed staging checkpoint names
            var legacyStaged = Path.Combine(Path.GetFullPath(stagingDirectory), Path.GetFileName(full) + DefaultFileExtension);
            if (File.Exists(legacyStaged))
            {
                return legacyStaged;
            }
        }

        var adjacent = full + DefaultFileExtension;
        return File.Exists(adjacent) ? adjacent : null;
    }

    public static void SaveAtomic(string checkpointPath, ShrinkResumeCheckpoint checkpoint)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(checkpointPath);
        ArgumentNullException.ThrowIfNull(checkpoint);

        var fullPath = Path.GetFullPath(checkpointPath);
        var dir = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var tmpPath = fullPath + ".tmp";
        var jsonBytes = JsonSerializer.SerializeToUtf8Bytes(checkpoint, JsonOptions);
        using (var fs = new FileStream(tmpPath, FileMode.Create, FileAccess.Write, FileShare.None, 65536, FileOptions.WriteThrough))
        {
            fs.Write(jsonBytes);
            fs.Flush(flushToDisk: true);
        }

        File.Move(tmpPath, fullPath, overwrite: true);

        // SR-03: Strictly flush parent directory metadata via FlushFileBuffers and propagate failure
        // so callers NEVER delete a superseded WAL when directory-entry durability is unproven.
        if (!string.IsNullOrEmpty(dir))
        {
            FileIdentityHelper.FlushDirectoryMetadataOrThrow(dir);
        }

        using var verifyFs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        if (verifyFs.Length != jsonBytes.Length)
        {
            throw new IOException(
                $"Persisted resume checkpoint '{fullPath}' verification failed (length={verifyFs.Length}, expected={jsonBytes.Length}).");
        }

        var readBack = new byte[jsonBytes.Length];
        var readTotal = 0;
        while (readTotal < readBack.Length)
        {
            var n = verifyFs.Read(readBack, readTotal, readBack.Length - readTotal);
            if (n == 0)
            {
                break;
            }
            readTotal += n;
        }
        if (readTotal != jsonBytes.Length || !readBack.AsSpan().SequenceEqual(jsonBytes))
        {
            throw new IOException(
                $"Persisted resume checkpoint '{fullPath}' byte verification failed after atomic replace (SR-03).");
        }
    }

    public static ShrinkResumeCheckpoint Load(string checkpointPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(checkpointPath);
        var fullPath = Path.GetFullPath(checkpointPath);
        if (!File.Exists(fullPath))
        {
            throw new FileNotFoundException($"Resume checkpoint not found: '{fullPath}'.", fullPath);
        }

        var json = File.ReadAllText(fullPath);
        var checkpoint = JsonSerializer.Deserialize<ShrinkResumeCheckpoint>(json, JsonOptions)
            ?? throw new InvalidDataException($"Could not deserialize resume checkpoint '{fullPath}'.");

        if (checkpoint.Version != CurrentVersion)
        {
            throw new InvalidDataException($"Unsupported resume checkpoint version {checkpoint.Version} in '{fullPath}' (expected {CurrentVersion}).");
        }
        if (string.IsNullOrWhiteSpace(checkpoint.VhdxPath))
        {
            throw new InvalidDataException($"Resume checkpoint '{fullPath}' is missing VhdxPath.");
        }

        return checkpoint;
    }

    public static bool TryLoad(string checkpointPath, out ShrinkResumeCheckpoint? checkpoint, out string? error)
    {
        try
        {
            checkpoint = Load(checkpointPath);
            error = null;
            return true;
        }
        catch (Exception ex)
        {
            checkpoint = null;
            error = ex.Message;
            return false;
        }
    }

    public bool IsFingerprintMatch(VhdxRawDisk vhdx, out string? mismatchDetails)
    {
        ArgumentNullException.ThrowIfNull(vhdx);
        var diffs = new List<string>();
        var h = vhdx.ActiveHeader;

        if (TargetFileIdentity.IsValid)
        {
            if (!vhdx.FileIdentity.IsValid)
            {
                diffs.Add($"FileIdentity expected ({TargetFileIdentity}) but live handle identity could not be read");
            }
            else if (!TargetFileIdentity.Matches(vhdx.FileIdentity))
            {
                diffs.Add($"FileIdentity expected ({TargetFileIdentity}) but found ({vhdx.FileIdentity})");
            }
        }

        // R2-01 & SR-08: When an anchored header rotation is pending (Stage2RotatingHeader or Stage2TruncatingTail
        // pre-truncate barrier), accept the pre-rotation state, the mid-rotation single-slot state (seq+1, PendingFileWriteGuid),
        // or the completed rotation state (PendingSequenceNumber, PendingFileWriteGuid).
        var allowsPendingRotation = PendingFileWriteGuid != Guid.Empty
            && PendingSequenceNumber > ExpectedSequenceNumber
            && Phase is ShrinkResumePhase.Stage2RotatingHeader or ShrinkResumePhase.Stage2TruncatingTail;

        var matchedPreRotation = h.SequenceNumber == ExpectedSequenceNumber
            && h.FileWriteGuid == ExpectedFileWriteGuid;
        var matchedPendingRotation = allowsPendingRotation
            && h.FileWriteGuid == PendingFileWriteGuid
            && (h.SequenceNumber == ExpectedSequenceNumber + 1 || h.SequenceNumber == PendingSequenceNumber);

        if (!matchedPreRotation && !matchedPendingRotation)
        {
            if (allowsPendingRotation)
            {
                diffs.Add(
                    $"Header generation expected pre=({ExpectedSequenceNumber}, {ExpectedFileWriteGuid}) " +
                    $"or pending=({ExpectedSequenceNumber + 1}/{PendingSequenceNumber}, {PendingFileWriteGuid}) " +
                    $"but found ({h.SequenceNumber}, {h.FileWriteGuid})");
            }
            else
            {
                if (h.SequenceNumber != ExpectedSequenceNumber)
                {
                    diffs.Add($"SequenceNumber expected {ExpectedSequenceNumber} but found {h.SequenceNumber}");
                }
                if (h.FileWriteGuid != ExpectedFileWriteGuid)
                {
                    diffs.Add($"FileWriteGuid expected {ExpectedFileWriteGuid} but found {h.FileWriteGuid}");
                }
            }
        }

        if (h.DataWriteGuid != ExpectedDataWriteGuid)
        {
            diffs.Add($"DataWriteGuid expected {ExpectedDataWriteGuid} but found {h.DataWriteGuid}");
        }

        var lengthMatches = vhdx.HostFileSizeBytes == ExpectedHostFileLength
            || (Phase == ShrinkResumePhase.Stage2TruncatingTail
                && ExpectedTruncatedHostFileLength > 0
                && vhdx.HostFileSizeBytes == ExpectedTruncatedHostFileLength);
        if (!lengthMatches)
        {
            diffs.Add($"HostFileLength expected {ExpectedHostFileLength:N0} B" +
                (Phase == ShrinkResumePhase.Stage2TruncatingTail && ExpectedTruncatedHostFileLength > 0
                    ? $" (or truncated {ExpectedTruncatedHostFileLength:N0} B)"
                    : string.Empty) +
                $" but found {vhdx.HostFileSizeBytes:N0} B");
        }

        if (diffs.Count == 0)
        {
            mismatchDetails = null;
            return true;
        }

        mismatchDetails = string.Join("; ", diffs);
        return false;
    }

    public void ValidateFingerprintOrThrow(string checkpointPath, VhdxRawDisk vhdx)
    {
        if (!IsFingerprintMatch(vhdx, out var details))
        {
            var hint = Phase == ShrinkResumePhase.Stage2CompactingHost
                ? "The VHDX was externally mounted or modified after Stage 2 paused; inspect the disk manually and clean up the stale checkpoint if healthy."
                : "The VHDX was externally mounted or modified since the checkpoint was saved; resuming is blocked to prevent corruption. Roll back via the Undo Journal or inspect manually.";

            throw new ResumeFingerprintMismatchException(
                checkpointPath,
                VhdxPath,
                $"[{ResumeFingerprintMismatchException.DefaultErrorCode}] VHDX header fingerprint mismatch for '{VhdxPath}': {details}. {hint}");
        }
    }

    public ShrinkResumeCheckpoint WithUpdatedVhdxFingerprint(VhdxRawDisk vhdx, DateTimeOffset? utcNow = null)
    {
        var h = vhdx.ActiveHeader;
        return this with
        {
            ExpectedSequenceNumber = h.SequenceNumber,
            ExpectedFileWriteGuid = h.FileWriteGuid,
            ExpectedDataWriteGuid = h.DataWriteGuid,
            ExpectedHostFileLength = vhdx.HostFileSizeBytes,
            UpdatedUtc = utcNow ?? DateTimeOffset.UtcNow
        };
    }

    public static void TryDelete(string? checkpointPath)
    {
        if (string.IsNullOrWhiteSpace(checkpointPath))
        {
            return;
        }
        try
        {
            var full = Path.GetFullPath(checkpointPath);
            if (File.Exists(full))
            {
                File.Delete(full);
            }
            var tmp = full + ".tmp";
            if (File.Exists(tmp))
            {
                File.Delete(tmp);
            }
        }
        catch
        {
            // Best-effort cleanup
        }
    }
}
