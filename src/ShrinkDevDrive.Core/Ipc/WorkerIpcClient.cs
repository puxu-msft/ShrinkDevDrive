using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Text.Json;
using ShrinkDevDrive.Core.Native;
using ShrinkDevDrive.Core.Volume;

namespace ShrinkDevDrive.Core.Ipc;

public sealed record WorkerLaunchOptions(
    string WorkerExecutablePath,
    bool Elevated = false,
    TimeSpan? ConnectTimeout = null,
    string? TokenDirectory = null);

public sealed record WorkerExecutionOutcome(
    bool Success,
    int ExitCode,
    string? ErrorCode,
    string? ErrorMessage,
    JsonElement? Result,
    IReadOnlyList<OccupyingProcessInfo>? OccupyingProcesses,
    PrivilegeHardeningReport? WorkerPrivileges,
    IReadOnlyList<IpcProgressPayload> ProgressHistory,
    IReadOnlyList<IpcLogPayload> Logs)
{
    public T? DeserializeResult<T>() =>
        Result is { } elem ? elem.Deserialize<T>(IpcFrameCodec.JsonOptions) : default;
}

/// <summary>
/// Host-side Named Pipe IPC server and short-lived worker launcher (supports both non-elevated
/// and UAC-elevated `Verb = "runas"` workers with zero local TCP ports).
/// </summary>
public sealed class WorkerIpcClient
{
    private const int Win32ErrorCancelled = 1223;

    public async Task<WorkerExecutionOutcome> ExecuteAsync(
        IpcCommand command,
        object? payload,
        WorkerLaunchOptions launchOptions,
        Action<IpcProgressPayload>? onProgress = null,
        Action<IpcLogPayload>? onLog = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(launchOptions);
        ArgumentException.ThrowIfNullOrWhiteSpace(launchOptions.WorkerExecutablePath);

        var pipeName = PipeSecurityHelper.GeneratePipeName();
        var authToken = PipeSecurityHelper.GenerateAuthToken();
        var tokenFilePath = PipeSecurityHelper.CreateProtectedTokenFile(authToken, launchOptions.TokenDirectory);

        Process? workerProcess = null;
        try
        {
            using var server = PipeSecurityHelper.CreateRestrictedServerStream(pipeName);
            workerProcess = LaunchWorkerProcess(launchOptions, pipeName, tokenFilePath);

            var connectTimeout = launchOptions.ConnectTimeout ?? TimeSpan.FromSeconds(launchOptions.Elevated ? 60 : 15);
            await WaitForWorkerConnectionAsync(server, workerProcess, connectTimeout, cancellationToken).ConfigureAwait(false);

            var request = new IpcRequestFrame(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: command,
                Payload: IpcFrameCodec.SerializePayloadToElement(payload));

            return await RunServerSessionAsync(
                server,
                authToken,
                request,
                onProgress,
                onLog,
                cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            PipeSecurityHelper.SecureDeleteTokenFile(tokenFilePath);
            if (workerProcess is not null)
            {
                try
                {
                    if (!workerProcess.HasExited)
                    {
                        workerProcess.WaitForExit(3000);
                    }
                }
                catch
                {
                    // Ignore wait errors on elevated processes.
                }
                finally
                {
                    workerProcess.Dispose();
                }
            }
        }
    }

    /// <summary>
    /// Executes the authenticated NDJSON protocol over an already-connected server stream.
    /// Exposed for deterministic unit testing of auth rejection, framing, and cancellation.
    /// </summary>
    public static async Task<WorkerExecutionOutcome> RunServerSessionAsync(
        Stream serverStream,
        string expectedAuthToken,
        IpcRequestFrame request,
        Action<IpcProgressPayload>? onProgress = null,
        Action<IpcLogPayload>? onLog = null,
        CancellationToken cancellationToken = default)
    {
        using var writeLock = new SemaphoreSlim(1, 1);

        // 1. First frame MUST be a valid auth frame matching expectedAuthToken (constant-time comparison).
        var authFrame = await IpcFrameCodec.ReadFrameAsync<IpcAuthFrame>(serverStream, cancellationToken: cancellationToken).ConfigureAwait(false);
        if (authFrame is null
            || !string.Equals(authFrame.Type, "auth", StringComparison.OrdinalIgnoreCase)
            || !IpcFrameCodec.VerifyAuthToken(expectedAuthToken, authFrame.AuthToken))
        {
            throw new UnauthorizedAccessException("IPC worker failed one-time token authentication.");
        }

        await IpcFrameCodec.WriteFrameAsync(
            serverStream,
            new IpcEventFrame(Type: "auth_ok", RequestId: request.RequestId),
            writeLock,
            cancellationToken).ConfigureAwait(false);

        // 2. Dispatch the single business request.
        await IpcFrameCodec.WriteFrameAsync(serverStream, request, writeLock, cancellationToken).ConfigureAwait(false);

        // 3. Forward caller cancellation as a graceful IPC `cancel` frame so the worker triggers CancellationTokenSource.
        using var cancelReg = cancellationToken.Register(() =>
        {
            try
            {
                var cancelFrame = new IpcRequestFrame(request.RequestId, IpcCommand.Cancel);
                IpcFrameCodec.WriteFrameAsync(serverStream, cancelFrame, writeLock, CancellationToken.None)
                    .GetAwaiter().GetResult();
            }
            catch
            {
                // Pipe may already be closing.
            }
        });

        var progressList = new List<IpcProgressPayload>();
        var logs = new List<IpcLogPayload>();

        // 4. Stream events until terminal `result` or `error` frame arrives.
        while (true)
        {
            IpcEventFrame? ev;
            try
            {
                // Use CancellationToken.None here once cancel frame is sent so we cleanly receive the worker's
                // terminal `error(CANCELLED)` frame instead of abruptly breaking the pipe.
                using var readTimeout = cancellationToken.IsCancellationRequested
                    ? new CancellationTokenSource(TimeSpan.FromSeconds(10))
                    : null;
                ev = await IpcFrameCodec.ReadFrameAsync<IpcEventFrame>(
                    serverStream,
                    cancellationToken: readTimeout?.Token ?? CancellationToken.None).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return new WorkerExecutionOutcome(
                    Success: false,
                    ExitCode: 5,
                    ErrorCode: "CANCELLED",
                    ErrorMessage: "Operation cancelled.",
                    Result: null,
                    OccupyingProcesses: null,
                    WorkerPrivileges: null,
                    ProgressHistory: progressList,
                    Logs: logs);
            }

            if (ev is null)
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    return new WorkerExecutionOutcome(
                        Success: false,
                        ExitCode: 5,
                        ErrorCode: "CANCELLED",
                        ErrorMessage: "Worker exited after cancellation.",
                        Result: null,
                        OccupyingProcesses: null,
                        WorkerPrivileges: null,
                        ProgressHistory: progressList,
                        Logs: logs);
                }

                throw new EndOfStreamException("IPC worker disconnected unexpectedly before sending a terminal result.");
            }

            if (string.Equals(ev.Type, "progress", StringComparison.OrdinalIgnoreCase) && ev.Progress is not null)
            {
                progressList.Add(ev.Progress);
                onProgress?.Invoke(ev.Progress);
                continue;
            }

            if (string.Equals(ev.Type, "log", StringComparison.OrdinalIgnoreCase) && ev.Log is not null)
            {
                logs.Add(ev.Log);
                onLog?.Invoke(ev.Log);
                continue;
            }

            if (string.Equals(ev.Type, "result", StringComparison.OrdinalIgnoreCase))
            {
                return new WorkerExecutionOutcome(
                    Success: true,
                    ExitCode: ev.ExitCode ?? 0,
                    ErrorCode: null,
                    ErrorMessage: null,
                    Result: ev.Result,
                    OccupyingProcesses: null,
                    WorkerPrivileges: ev.PrivilegeHardening,
                    ProgressHistory: progressList,
                    Logs: logs);
            }

            if (string.Equals(ev.Type, "error", StringComparison.OrdinalIgnoreCase))
            {
                return new WorkerExecutionOutcome(
                    Success: false,
                    ExitCode: ev.ExitCode ?? 1,
                    ErrorCode: ev.ErrorCode ?? "EXECUTION_FAILED",
                    ErrorMessage: ev.ErrorMessage ?? "Worker reported failure.",
                    Result: null,
                    OccupyingProcesses: ev.OccupyingProcesses,
                    WorkerPrivileges: ev.PrivilegeHardening,
                    ProgressHistory: progressList,
                    Logs: logs);
            }
        }
    }

    private static Process LaunchWorkerProcess(WorkerLaunchOptions options, string pipeName, string tokenFilePath)
    {
        var workerExe = Path.GetFullPath(options.WorkerExecutablePath);
        if (!File.Exists(workerExe))
        {
            throw new FileNotFoundException($"Worker executable not found: '{workerExe}'.", workerExe);
        }

        var args = $"worker --pipe \"{pipeName}\" --token-file \"{tokenFilePath}\"";
        var needUac = options.Elevated && !PrivilegeManager.IsAdministrator();

        var psi = needUac
            ? new ProcessStartInfo
            {
                FileName = workerExe,
                Arguments = args,
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden
            }
            : new ProcessStartInfo
            {
                FileName = workerExe,
                Arguments = args,
                UseShellExecute = false,
                CreateNoWindow = true
            };

        try
        {
            return Process.Start(psi) ?? throw new InvalidOperationException("Failed to start IPC worker process.");
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == Win32ErrorCancelled)
        {
            throw new OperationCanceledException("Administrator elevation (UAC) was cancelled by the user.", ex);
        }
    }

    private static async Task WaitForWorkerConnectionAsync(
        NamedPipeServerStream server,
        Process workerProcess,
        TimeSpan timeout,
        CancellationToken ct)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(timeout);

        var connectTask = server.WaitForConnectionAsync(timeoutCts.Token);
        var exitTask = workerProcess.WaitForExitAsync(timeoutCts.Token);

        var completed = await Task.WhenAny(connectTask, exitTask).ConfigureAwait(false);
        if (completed == exitTask && !connectTask.IsCompletedSuccessfully)
        {
            // Give a brief grace window in case connect completed right as exit fired.
            if (!server.IsConnected)
            {
                var exitCode = SafeGetExitCode(workerProcess);
                throw new InvalidOperationException($"IPC worker exited prematurely (exit code {exitCode}) before connecting to named pipe.");
            }
        }

        await connectTask.ConfigureAwait(false);
    }

    private static int SafeGetExitCode(Process proc)
    {
        try { return proc.ExitCode; } catch { return -1; }
    }
}
