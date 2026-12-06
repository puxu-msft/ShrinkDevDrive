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
    IReadOnlyList<IpcLogPayload> Logs,
    WorkerTerminalState TerminalState = WorkerTerminalState.Unknown)
{
    public T? DeserializeResult<T>() =>
        Result is { } elem ? elem.Deserialize<T>(IpcFrameCodec.JsonOptions) : default;
}

/// <summary>
/// Host-side Named Pipe IPC server and short-lived worker launcher (supports both non-elevated
/// and UAC-elevated `Verb = "runas"` workers with zero local TCP ports, peer PID/SID verification,
/// async bounded control-frame delivery, and overall cancel/pause terminal-state deadlines, SR-18 &amp; SR-26).
/// </summary>
public sealed class WorkerIpcClient
{
    private const int Win32ErrorCancelled = 1223;
    private static readonly TimeSpan ControlWriteTimeout = TimeSpan.FromSeconds(2);

    public async Task<WorkerExecutionOutcome> ExecuteAsync(
        IpcCommand command,
        object? payload,
        WorkerLaunchOptions launchOptions,
        Action<IpcProgressPayload>? onProgress = null,
        Action<IpcLogPayload>? onLog = null,
        CancellationToken cancellationToken = default,
        CancellationToken pauseToken = default)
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
            var needUac = launchOptions.Elevated && !PrivilegeManager.IsAdministrator();
            workerProcess = LaunchWorkerProcess(launchOptions, pipeName, tokenFilePath);

            var connectTimeout = launchOptions.ConnectTimeout ?? TimeSpan.FromSeconds(launchOptions.Elevated ? 60 : 15);
            await WaitForWorkerConnectionAsync(server, workerProcess, connectTimeout, cancellationToken).ConfigureAwait(false);

            // SR-26: Verify local peer PID immediately on connect (exact match on non-UAC direct spawn),
            // then verify peer SID via ImpersonateNamedPipeClient right after reading the auth frame (before auth_ok)!
            _ = PipeSecurityHelper.VerifyConnectedPipeClientPid(server, expectedChildPid: needUac ? null : workerProcess.Id);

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
                cancellationToken,
                pauseToken,
                afterAuthReadHook: () => PipeSecurityHelper.VerifyConnectedPipePeerSid(server)).ConfigureAwait(false);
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
    /// Exposed for deterministic unit testing of auth rejection, framing, and cancellation deadlines (SR-18).
    /// </summary>
    public static async Task<WorkerExecutionOutcome> RunServerSessionAsync(
        Stream serverStream,
        string expectedAuthToken,
        IpcRequestFrame request,
        Action<IpcProgressPayload>? onProgress = null,
        Action<IpcLogPayload>? onLog = null,
        CancellationToken cancellationToken = default,
        CancellationToken pauseToken = default,
        TimeSpan? cancelGraceTimeout = null,
        TimeSpan? pauseGraceTimeout = null,
        Action? afterAuthReadHook = null)
    {
        using var writeLock = new SemaphoreSlim(1, 1);

        var authFrame = await IpcFrameCodec.ReadFrameAsync<IpcAuthFrame>(serverStream, cancellationToken: cancellationToken).ConfigureAwait(false);
        // Verify peer SID via ImpersonateNamedPipeClient now that the first pipe read completed (before auth_ok!)
        afterAuthReadHook?.Invoke();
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

        await IpcFrameCodec.WriteFrameAsync(serverStream, request, writeLock, cancellationToken).ConfigureAwait(false);

        // SR-18: Single overall read deadline CTS activated when Cancel/Pause triggers (NEVER reset by intermediate events!)
        // AND non-blocking async control-frame send with bounded write deadline (ZERO synchronous GetResult()!).
        var effectiveCancelGrace = cancelGraceTimeout ?? TimeSpan.FromSeconds(15);
        var effectivePauseGrace = pauseGraceTimeout ?? TimeSpan.FromSeconds(60);
        using var readDeadlineCts = new CancellationTokenSource();
        var deadlineLock = new object();
        var cancelTriggered = false;
        var pauseTriggered = false;

        void ActivateOverallDeadline(TimeSpan grace, bool isCancel)
        {
            lock (deadlineLock)
            {
                if (isCancel)
                {
                    if (cancelTriggered) return;
                    cancelTriggered = true;
                    try { readDeadlineCts.CancelAfter(grace); } catch (ObjectDisposedException) { }
                }
                else
                {
                    if (pauseTriggered || cancelTriggered) return;
                    pauseTriggered = true;
                    try { readDeadlineCts.CancelAfter(grace); } catch (ObjectDisposedException) { }
                }
            }
        }

        Task SendControlFrameAsync(IpcCommand ctrlCmd) => Task.Run(async () =>
        {
            try
            {
                using var writeTimeout = new CancellationTokenSource(ControlWriteTimeout);
                var ctrlFrame = new IpcRequestFrame(request.RequestId, ctrlCmd);
                await IpcFrameCodec.WriteFrameAsync(serverStream, ctrlFrame, writeLock, writeTimeout.Token).ConfigureAwait(false);
            }
            catch
            {
                // Pipe may already be closing or back-pressured past write deadline.
            }
        }, CancellationToken.None);

        using var pauseReg = pauseToken.Register(() =>
        {
            ActivateOverallDeadline(effectivePauseGrace, isCancel: false);
            _ = SendControlFrameAsync(IpcCommand.Pause);
        });

        using var cancelReg = cancellationToken.Register(() =>
        {
            ActivateOverallDeadline(effectiveCancelGrace, isCancel: true);
            _ = SendControlFrameAsync(IpcCommand.Cancel);
        });

        var progressList = new List<IpcProgressPayload>();
        var logs = new List<IpcLogPayload>();

        while (true)
        {
            IpcEventFrame? ev;
            try
            {
                // Read is bound to the single overall readDeadlineCts — an in-flight read immediately aborts
                // when the overall cancel/pause grace budget expires, even if the worker floods progress frames or stalls!
                ev = await IpcFrameCodec.ReadFrameAsync<IpcEventFrame>(
                    serverStream,
                    cancellationToken: readDeadlineCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (readDeadlineCts.IsCancellationRequested)
            {
                var isCancel = cancellationToken.IsCancellationRequested;
                return new WorkerExecutionOutcome(
                    Success: false,
                    ExitCode: isCancel ? 5 : 6,
                    ErrorCode: isCancel ? "CANCEL_TERMINAL_UNKNOWN" : "PAUSE_TERMINAL_UNKNOWN",
                    ErrorMessage: isCancel
                        ? "Cancellation requested, but worker did not report a confirmed terminal state within the grace deadline. Transaction state is unknown; run Recovery to verify."
                        : "Pause requested, but worker did not confirm a paused checkpoint within the grace deadline. Transaction state is unknown; run Recovery to verify.",
                    Result: null,
                    OccupyingProcesses: null,
                    WorkerPrivileges: null,
                    ProgressHistory: progressList,
                    Logs: logs,
                    TerminalState: WorkerTerminalState.Unknown);
            }

            if (ev is null)
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    // Disconnecting without a terminal frame does NOT prove safe rollback (SR-18)!
                    return new WorkerExecutionOutcome(
                        Success: false,
                        ExitCode: 5,
                        ErrorCode: "CANCEL_TERMINAL_UNKNOWN",
                        ErrorMessage: "Worker disconnected after cancellation without confirming a terminal rollback/commit state. Inspect Recovery before continuing.",
                        Result: null,
                        OccupyingProcesses: null,
                        WorkerPrivileges: null,
                        ProgressHistory: progressList,
                        Logs: logs,
                        TerminalState: WorkerTerminalState.Unknown);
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
                    Logs: logs,
                    TerminalState: ev.TerminalState ?? WorkerTerminalState.Committed);
            }

            if (string.Equals(ev.Type, "error", StringComparison.OrdinalIgnoreCase))
            {
                var inferredState = ev.TerminalState ?? ev.ErrorCode switch
                {
                    "SHRINK_PAUSED" => WorkerTerminalState.Paused,
                    "CANCELLED" => WorkerTerminalState.RolledBack,
                    "PRIVILEGE_HARDENING_FAILED" or "ELEVATION_REQUIRED" or "VOLUME_IN_USE" or "INVALID_INPUT" => WorkerTerminalState.Rejected,
                    _ => WorkerTerminalState.RecoveryRequired
                };
                return new WorkerExecutionOutcome(
                    Success: false,
                    ExitCode: ev.ExitCode ?? 1,
                    ErrorCode: ev.ErrorCode ?? "EXECUTION_FAILED",
                    ErrorMessage: ev.ErrorMessage ?? "Worker reported failure.",
                    Result: ev.Result,
                    OccupyingProcesses: ev.OccupyingProcesses,
                    WorkerPrivileges: ev.PrivilegeHardening,
                    ProgressHistory: progressList,
                    Logs: logs,
                    TerminalState: inferredState);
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
