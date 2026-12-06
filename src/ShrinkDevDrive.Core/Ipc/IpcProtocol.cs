using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using ShrinkDevDrive.Core.InPlace;
using ShrinkDevDrive.Core.Migration;
using ShrinkDevDrive.Core.Native;
using ShrinkDevDrive.Core.Volume;
using ShrinkDevDrive.Core.Workflows;

namespace ShrinkDevDrive.Core.Ipc;

public enum WorkerTerminalState
{
    Unknown,
    Completed,
    Committed,
    Paused,
    RolledBack,
    PartialCommit,
    RecoveryRequired,
    Rejected,
    WorkerStillRunning
}

/// <summary>
/// Implemented by exceptions that carry an authoritative, structured <see cref="WorkerTerminalState"/>
/// instead of forcing IPC/UI layers to guess recovery state from error message text (R2-09).
/// </summary>
public interface ITerminalStateException
{
    WorkerTerminalState TerminalState { get; }
    string? StructuredErrorCode { get; }
}

/// <summary>
/// Attaches and extracts structured <see cref="WorkerTerminalState"/> metadata directly on exceptions
/// (supporting both <see cref="ITerminalStateException"/> types and exact-type BCL exceptions via <see cref="Exception.Data"/>)
/// so IPC/UI layers NEVER guess recovery state from exception message text (R2-09).
/// </summary>
public static class TerminalStateMetadata
{
    private const string TerminalStateKey = "ShrinkDevDrive.TerminalState";
    private const string ErrorCodeKey = "ShrinkDevDrive.StructuredErrorCode";

    public static TException Attach<TException>(
        TException ex,
        WorkerTerminalState state,
        string? errorCode = null)
        where TException : Exception
    {
        ArgumentNullException.ThrowIfNull(ex);
        ex.Data[TerminalStateKey] = state;
        if (!string.IsNullOrWhiteSpace(errorCode))
        {
            ex.Data[ErrorCodeKey] = errorCode;
        }
        return ex;
    }

    public static bool TryGet(Exception ex, out WorkerTerminalState state, out string? errorCode)
    {
        ArgumentNullException.ThrowIfNull(ex);
        if (ex is ITerminalStateException structured)
        {
            state = structured.TerminalState;
            errorCode = structured.StructuredErrorCode;
            return true;
        }

        if (ex.Data.Contains(TerminalStateKey) && ex.Data[TerminalStateKey] is WorkerTerminalState attachedState)
        {
            state = attachedState;
            errorCode = ex.Data[ErrorCodeKey] as string;
            return true;
        }

        state = default;
        errorCode = null;
        return false;
    }
}

public sealed class OperationTerminalStateException : InvalidOperationException, ITerminalStateException
{
    public WorkerTerminalState TerminalState { get; }
    public string? StructuredErrorCode { get; }

    public OperationTerminalStateException(
        WorkerTerminalState terminalState,
        string message,
        string? errorCode = null,
        Exception? innerException = null)
        : base(message, innerException)
    {
        TerminalState = terminalState;
        StructuredErrorCode = errorCode;
    }
}

public sealed class OperationCancelledTerminalStateException : OperationCanceledException, ITerminalStateException
{
    public WorkerTerminalState TerminalState { get; }
    public string? StructuredErrorCode { get; }

    public OperationCancelledTerminalStateException(
        WorkerTerminalState terminalState,
        string message,
        string? errorCode = "CANCELLED",
        Exception? innerException = null)
        : base(message, innerException)
    {
        TerminalState = terminalState;
        StructuredErrorCode = errorCode;
    }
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

/// <summary>
/// Mutual challenge-response client authentication frame (SR-26).
/// Proves possession of the one-time token via HMAC-SHA256 without transmitting the raw token over the pipe.
/// </summary>
public sealed record IpcAuthFrame(
    string Type,
    string? ClientNonce = null,
    string? ClientProof = null,
    string? AuthToken = null,
    string? SessionNonce = null,
    int? WorkerProcessId = null);

public sealed record IpcRequestFrame(
    string RequestId,
    IpcCommand Command,
    JsonElement? Payload = null,
    bool HostLeaseAcquired = false);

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
    string? StagingDirectory = null,
    IReadOnlyList<string>? BoundVolumeGuidPaths = null);

/// <summary>
/// Process termination payload carrying a lossless unsigned decimal string for 64-bit Windows FILETIME (R2-05).
/// </summary>
public sealed record IpcTerminateProcessPayload(
    string TargetVhdxOrVolumePath,
    int ProcessId,
    string CreationTimeFileTime,
    string? ExpectedProcessName = null,
    string? StagingDirectory = null,
    string? RequestorOwnerSid = null,
    int? RequestorSessionId = null,
    IReadOnlyList<string>? BoundVolumeGuidPaths = null);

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

public sealed record IpcStage2FailureSummary(
    string CheckpointPath,
    string VhdxPath,
    bool Stage1AlreadyCommitted,
    int CommittedStage2Batches,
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
    WorkerTerminalState? TerminalState = null,
    string? ServerNonce = null,
    string? ServerProof = null);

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

/// <summary>
/// Lossless JSON converter serializing 64-bit Windows FILETIME values as unsigned decimal strings
/// so JavaScript IEEE-754 numbers (&gt; 2^53 - 1) never truncate precision (R2-05).
/// </summary>
public sealed class LosslessFileTimeJsonConverter : JsonConverter<long>
{
    public override long Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.String)
        {
            var text = reader.GetString();
            if (IpcFrameCodec.TryParseFileTimeText(text, out var parsed))
            {
                return parsed;
            }
            throw new JsonException($"Invalid 64-bit FILETIME decimal string '{text}'.");
        }

        throw new JsonException(
            $"CreationTimeFileTime must be encoded as a lossless unsigned decimal string to prevent IEEE-754 precision loss (received JSON token '{reader.TokenType}').");
    }

    public override void Write(Utf8JsonWriter writer, long value, JsonSerializerOptions options)
    {
        writer.WriteStringValue(value.ToString(CultureInfo.InvariantCulture));
    }
}

public sealed class NullableLosslessFileTimeJsonConverter : JsonConverter<long?>
{
    public override long? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.Null)
        {
            return null;
        }
        if (reader.TokenType == JsonTokenType.String)
        {
            var text = reader.GetString();
            if (string.IsNullOrWhiteSpace(text))
            {
                return null;
            }
            if (IpcFrameCodec.TryParseFileTimeText(text, out var parsed))
            {
                return parsed;
            }
            throw new JsonException($"Invalid 64-bit FILETIME decimal string '{text}'.");
        }

        throw new JsonException(
            $"CreationTimeFileTime must be encoded as a lossless unsigned decimal string (received JSON token '{reader.TokenType}').");
    }

    public override void Write(Utf8JsonWriter writer, long? value, JsonSerializerOptions options)
    {
        if (value is null)
        {
            writer.WriteNullValue();
        }
        else
        {
            writer.WriteStringValue(value.Value.ToString(CultureInfo.InvariantCulture));
        }
    }
}

public static class IpcFrameCodec
{
    public const int MaxFrameSizeBytes = 4 * 1024 * 1024; // 4 MiB hard cap per NDJSON frame
    private static readonly LosslessFileTimeJsonConverter FileTimeConverter = new();
    private static readonly NullableLosslessFileTimeJsonConverter NullableFileTimeConverter = new();

    public static DefaultJsonTypeInfoResolver CreateLosslessFileTimeTypeInfoResolver()
    {
        var resolver = new DefaultJsonTypeInfoResolver();
        resolver.Modifiers.Add(ApplyLosslessFileTimeConverters);
        return resolver;
    }

    private static void ApplyLosslessFileTimeConverters(JsonTypeInfo typeInfo)
    {
        if (typeInfo.Kind != JsonTypeInfoKind.Object)
        {
            return;
        }

        foreach (var prop in typeInfo.Properties)
        {
            if (!string.Equals(prop.Name, "creationTimeFileTime", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (prop.PropertyType == typeof(long))
            {
                prop.CustomConverter = FileTimeConverter;
            }
            else if (prop.PropertyType == typeof(long?))
            {
                prop.CustomConverter = NullableFileTimeConverter;
            }
        }
    }

    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = false,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        TypeInfoResolver = CreateLosslessFileTimeTypeInfoResolver(),
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) }
    };

    public static bool TryParseFileTimeText(string? text, out long fileTime)
    {
        fileTime = 0;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        var trimmed = text.Trim();
        for (var i = 0; i < trimmed.Length; i++)
        {
            if (trimmed[i] is < '0' or > '9')
            {
                return false;
            }
        }

        if (!ulong.TryParse(trimmed, NumberStyles.None, CultureInfo.InvariantCulture, out var unsigned)
            || unsigned == 0
            || unsigned > long.MaxValue)
        {
            return false;
        }

        fileTime = (long)unsigned;
        return true;
    }

    public static string FormatFileTimeText(long fileTime) =>
        fileTime > 0 ? fileTime.ToString(CultureInfo.InvariantCulture) : string.Empty;

    public static string GenerateNonceHex() =>
        Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();

    public static bool IsValidNonceHex(string? nonce)
    {
        if (string.IsNullOrEmpty(nonce) || nonce.Length != 64)
        {
            return false;
        }
        for (var i = 0; i < nonce.Length; i++)
        {
            var c = nonce[i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
            {
                return false;
            }
        }
        return true;
    }

    public static string BuildAuthPipeContext(string pipeName, string? sessionNonce)
    {
        var p = pipeName ?? string.Empty;
        return string.IsNullOrWhiteSpace(sessionNonce) ? p : $"{p}|{sessionNonce.Trim()}";
    }

    public static string ComputeClientAuthProof(string authToken, string clientNonce, string pipeContext = "")
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(authToken);
        ArgumentException.ThrowIfNullOrWhiteSpace(clientNonce);
        var key = Encoding.UTF8.GetBytes(authToken);
        var message = Encoding.UTF8.GetBytes($"sdd-ipc-v2|client|{clientNonce}|{pipeContext ?? string.Empty}");
        return Convert.ToHexString(HMACSHA256.HashData(key, message)).ToLowerInvariant();
    }

    public static string ComputeServerAuthProof(
        string authToken,
        string clientNonce,
        string serverNonce,
        string requestId,
        string pipeContext = "")
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(authToken);
        ArgumentException.ThrowIfNullOrWhiteSpace(clientNonce);
        ArgumentException.ThrowIfNullOrWhiteSpace(serverNonce);
        ArgumentException.ThrowIfNullOrWhiteSpace(requestId);
        var key = Encoding.UTF8.GetBytes(authToken);
        var message = Encoding.UTF8.GetBytes($"sdd-ipc-v2|server|{clientNonce}|{serverNonce}|{requestId}|{pipeContext ?? string.Empty}");
        return Convert.ToHexString(HMACSHA256.HashData(key, message)).ToLowerInvariant();
    }

    public static bool VerifyAuthProof(string expectedHex, string? receivedHex)
    {
        if (string.IsNullOrEmpty(expectedHex) || string.IsNullOrEmpty(receivedHex) || expectedHex.Length != receivedHex.Length)
        {
            return false;
        }

        var expectedBytes = Encoding.UTF8.GetBytes(expectedHex.ToLowerInvariant());
        var receivedBytes = Encoding.UTF8.GetBytes(receivedHex.ToLowerInvariant());
        return CryptographicOperations.FixedTimeEquals(expectedBytes, receivedBytes);
    }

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
