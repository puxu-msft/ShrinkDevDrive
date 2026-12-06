using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using ShrinkDevDrive.Core.InPlace;
using ShrinkDevDrive.Core.Migration;
using ShrinkDevDrive.Core.Native;
using ShrinkDevDrive.Core.Volume;
using ShrinkDevDrive.Core.Workflows;

namespace ShrinkDevDrive.Core.Ipc;

public enum WorkerTerminalState
{
    Unknown,
    Committed,
    Paused,
    RolledBack,
    RecoveryRequired,
    Rejected
}

public enum IpcCommand
{
    Ping,
    Env,
    Discover,
    Inspect,
    InspectLocks,
    Detach,
    TerminateProcess,
    PlanCompact,
    PlanShrink,
    Compact,
    Shrink,
    Resume,
    RecoverScan,
    RecoverApply,
    Pause,
    Cancel
}

public sealed record IpcAuthFrame(
    string Type,
    string AuthToken);

public sealed record IpcRequestFrame(
    string RequestId,
    IpcCommand Command,
    JsonElement? Payload = null);

public sealed record IpcPingPayload(int DelayMs = 0);

public sealed record IpcInspectPayload(
    string VhdxPath,
    bool AttachReadOnly = false);

public sealed record IpcInspectLocksPayload(
    string VhdxOrVolumePath,
    string? StagingDirectory = null,
    bool ProbeActiveVolumeLock = false);

public sealed record IpcDetachPayload(
    string VhdxPath,
    bool ForceDismount = false,
    bool TerminateUserProcesses = false,
    IReadOnlyList<TerminateProcessTarget>? ProcessTargetsToTerminate = null,
    string? StagingDirectory = null);

public sealed record IpcTerminateProcessPayload(
    string TargetVhdxOrVolumePath,
    int ProcessId,
    long CreationTimeFileTime,
    string? ExpectedProcessName = null,
    string? StagingDirectory = null);

public sealed record IpcCompactPayload(
    string VhdxPath,
    bool ReTrimBeforeCompact = true,
    bool ZeroScan = true,
    bool ForceDismount = false,
    bool ProbeActiveVolumeLock = false);

public sealed record IpcShrinkPayload(
    string VhdxPath,
    ulong TargetVirtualSizeBytes,
    ShrinkStrategy Strategy = ShrinkStrategy.Auto,
    bool AllowRebuildFallbackForNtfs = true,
    bool VerifyContentHashes = true,
    bool KeepBackup = true,
    bool RestoreDriveLetter = true,
    bool DowngradeDevDriveToStandardReFs = false,
    bool AllowOnlineSource = false,
    string? StagingDirectory = null,
    bool ReclaimExcessMetadataPools = true,
    bool ReclaimFreeLowRegionVhdxBlocks = true,
    bool PreserveCheckpointOnCancel = false,
    bool ForceDismount = false,
    bool ProbeActiveVolumeLock = false);

public sealed record IpcResumePayload(
    string CheckpointOrVhdxPath,
    bool RestoreDriveLetter = true,
    string? StagingDirectory = null,
    bool PreserveCheckpointOnCancel = false);

public sealed record IpcPausedSummary(
    string CheckpointPath,
    string VhdxPath,
    ShrinkResumePhase Phase,
    int CompletedContainers,
    int TotalContainers,
    ulong Stage2CompletedBlocks,
    ulong Stage2TotalBlocks,
    string Message);

public sealed record IpcRecoverScanPayload(
    string Path,
    bool Recursive = false);

public sealed record IpcRecoverApplyPayload(
    string Path,
    bool Recursive = false,
    bool Rollback = true,
    bool CleanupStaging = true,
    bool DeleteJournal = false,
    RecoveryApprovalManifest? ApprovedManifest = null);

public sealed record IpcProgressPayload(
    string Phase,
    double PercentComplete,
    long FilesProcessed,
    long TotalFiles,
    long HardLinksCreated,
    long ReparsePointsCreated,
    long BytesCopied,
    long TotalBytes,
    string CurrentPath,
    string? Message = null);

public sealed record IpcLogPayload(
    string Level,
    string Message,
    DateTimeOffset TimestampUtc);

public sealed record IpcEventFrame(
    string Type,
    string? RequestId = null,
    IpcProgressPayload? Progress = null,
    IpcLogPayload? Log = null,
    int? ExitCode = null,
    string? ErrorCode = null,
    string? ErrorMessage = null,
    IReadOnlyList<OccupyingProcessInfo>? OccupyingProcesses = null,
    JsonElement? Result = null,
    PrivilegeHardeningReport? PrivilegeHardening = null,
    WorkerTerminalState? TerminalState = null);

public sealed record WorkerEnvResult(
    string OsVersion,
    string DotNetRuntime,
    bool IsAdministrator,
    PrivilegeActivationResult Privileges,
    PrivilegeHardeningReport PrivilegeHardening,
    IReadOnlyList<TokenPrivilegeInfo> TokenPrivileges,
    DevDriveStatus DevDriveStatus,
    IReadOnlyList<AutoAttachVirtualDiskEntry> AutoAttachVirtualDisks);

public sealed record WorkerPingResult(
    string Message,
    int WorkerProcessId,
    bool IsAdministrator,
    PrivilegeHardeningReport PrivilegeHardening,
    IReadOnlyList<TokenPrivilegeInfo> TokenPrivileges);

public static class IpcFrameCodec
{
    public const int MaxFrameSizeBytes = 4 * 1024 * 1024; // 4 MiB hard cap per NDJSON frame

    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = false,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) }
    };

    public static JsonElement? SerializePayloadToElement<T>(T? payload)
    {
        if (payload is null) return null;
        return JsonSerializer.SerializeToElement(payload, JsonOptions);
    }

    public static T DeserializePayload<T>(JsonElement? payload)
    {
        if (payload is null)
        {
            throw new ArgumentException($"Missing required IPC payload for '{typeof(T).Name}'.");
        }

        return payload.Value.Deserialize<T>(JsonOptions)
            ?? throw new InvalidDataException($"Could not deserialize IPC payload as '{typeof(T).Name}'.");
    }

    public static bool VerifyAuthToken(string expectedToken, string? receivedToken)
    {
        if (string.IsNullOrEmpty(expectedToken) || string.IsNullOrEmpty(receivedToken))
        {
            return false;
        }

        var expectedBytes = Encoding.UTF8.GetBytes(expectedToken);
        var receivedBytes = Encoding.UTF8.GetBytes(receivedToken);
        return CryptographicOperations.FixedTimeEquals(expectedBytes, receivedBytes);
    }

    public static async Task WriteFrameAsync<T>(
        Stream stream,
        T frame,
        SemaphoreSlim writeLock,
        CancellationToken cancellationToken = default)
    {
        var jsonBytes = JsonSerializer.SerializeToUtf8Bytes(frame, JsonOptions);
        if (jsonBytes.Length + 1 > MaxFrameSizeBytes)
        {
            throw new InvalidDataException($"Outbound IPC frame size ({jsonBytes.Length + 1} bytes) exceeds limit ({MaxFrameSizeBytes} bytes).");
        }

        var buffer = new byte[jsonBytes.Length + 1];
        Buffer.BlockCopy(jsonBytes, 0, buffer, 0, jsonBytes.Length);
        buffer[^1] = (byte)'\n';

        await writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await stream.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
            await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            writeLock.Release();
        }
    }

    public static async Task<string?> ReadFrameLineAsync(
        Stream stream,
        int maxFrameBytes = MaxFrameSizeBytes,
        CancellationToken cancellationToken = default)
    {
        using var ms = new MemoryStream(capacity: 1024);
        var single = new byte[1];

        while (true)
        {
            var read = await stream.ReadAsync(single, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                return ms.Length == 0 ? null : Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
            }

            var b = single[0];
            if (b == (byte)'\n')
            {
                var len = (int)ms.Length;
                if (len > 0 && ms.GetBuffer()[len - 1] == (byte)'\r')
                {
                    len--;
                }
                return Encoding.UTF8.GetString(ms.GetBuffer(), 0, len);
            }

            if (ms.Length >= maxFrameBytes)
            {
                throw new InvalidDataException($"Inbound IPC frame exceeded maximum allowed size ({maxFrameBytes} bytes).");
            }

            ms.WriteByte(b);
        }
    }

    public static async Task<T?> ReadFrameAsync<T>(
        Stream stream,
        int maxFrameBytes = MaxFrameSizeBytes,
        CancellationToken cancellationToken = default) where T : class
    {
        var line = await ReadFrameLineAsync(stream, maxFrameBytes, cancellationToken).ConfigureAwait(false);
        if (line is null) return null;
        if (string.IsNullOrWhiteSpace(line))
        {
            throw new InvalidDataException("Received empty IPC frame.");
        }

        return JsonSerializer.Deserialize<T>(line, JsonOptions)
            ?? throw new InvalidDataException($"Could not deserialize IPC frame as '{typeof(T).Name}'.");
    }
}
