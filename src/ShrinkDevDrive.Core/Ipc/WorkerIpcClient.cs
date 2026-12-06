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
    string? TokenDirectory = null,
    TimeSpan? WorkerExitTimeout = null,
    bool HostLeaseAcquired = false);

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
    WorkerTerminalState TerminalState = WorkerTerminalState.Unknown,
    bool WorkerProcessExited = true)
{
    public T? DeserializeResult<T>() =>
        Result is { } elem ? elem.Deserialize<T>(IpcFrameCodec.JsonOptions) : default;
}

/// <summary>
/// Host-side Named Pipe IPC server and short-lived worker launcher (supports both non-elevated
/// and UAC-elevated `Verb = "runas"` workers with zero local TCP ports, local-only PIPE_REJECT_REMOTE_CLIENTS,
/// mutual HMAC-SHA256 challenge-response handshake, peer PID/SessionId/SID verification,
/// async bounded control-frame delivery, and verified worker-exit terminal-state barriers, SR-18 &amp; SR-26).
/// </summary>
public sealed class WorkerIpcClient
{
    private const int Win32ErrorCancelled = 1223;
    private static readonly TimeSpan ControlWriteTimeout = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan DefaultWorkerExitTimeout = TimeSpan.FromSeconds(5);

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
            var needUac = launchOptions.Elevated && !PrivilegeManager.IsAdministrator();
            WorkerExecutionOutcome outcome;

            using (var server = PipeSecurityHelper.CreateRestrictedServerStream(pipeName))
            {
                workerProcess = LaunchWorkerProcess(launchOptions, pipeName, tokenFilePath);

                var connectTimeout = launchOptions.ConnectTimeout ?? TimeSpan.FromSeconds(launchOptions.Elevated ? 60 : 15);
                await WaitForWorkerConnectionAsync(server, workerProcess, connectTimeout, cancellationToken).ConfigureAwait(false);

                // SR-26: Verify local peer PID (exact match on non-UAC direct spawn) AND SessionId immediately on connect,
                // then verify peer User SID (+ Admin role on elevated) and one-time token consumption right after reading auth frame!
                _ = PipeSecurityHelper.VerifyConnectedPipeClientPid(server, expectedChildPid: needUac ? null : workerProcess.Id);
                _ = PipeSecurityHelper.VerifyConnectedPipeClientSessionId(server);

                var request = new IpcRequestFrame(
                    RequestId: Guid.NewGuid().ToString("N"),
                    Command: command,
                    Payload: IpcFrameCodec.SerializePayloadToElement(payload),
                    HostLeaseAcquired: launchOptions.HostLeaseAcquired);

                outcome = await RunServerSessionAsync(
                    server,
                    authToken,
                    request,
                    onProgress,
                    onLog,
                    cancellationToken,
                    pauseToken,
                    pipeContext: pipeName,
                    afterAuthReadHook: () =>
                    {
                        PipeSecurityHelper.VerifyConnectedPipePeerSid(server, requireElevated: needUac);
                        if (File.Exists(tokenFilePath))
                        {
                            throw new UnauthorizedAccessException(
                                "Refusing IPC connection: one-time token file was not exclusively consumed and destroyed by the connecting worker.");
                        }
                    }).ConfigureAwait(false);
            }

            // SR-18: Wait for the child worker process to actually exit and CHECK the boolean WaitForExit result!
            // If the worker did not exit within the deadline, surface WorkerStillRunning so callers retain leases & warn honestly.
            var exitTimeout = launchOptions.WorkerExitTimeout ?? DefaultWorkerExitTimeout;
            var exitedConfirmed = WaitForProcessExitConfirmed(workerProcess, exitTimeout);
            return ApplyWorkerExitOutcome(outcome, exitedConfirmed);
        }
        finally
        {
            PipeSecurityHelper.SecureDeleteTokenFile(tokenFilePath);
            workerProcess?.Dispose();
        }
    }

    internal static bool WaitForProcessExitConfirmed(Process workerProcess, TimeSpan timeout)
    {
        try
        {
            if (workerProcess.HasExited)
            {
                return true;
            }
            var ms = Math.Clamp((int)timeout.TotalMilliseconds, 0, int.MaxValue);
            return workerProcess.WaitForExit(ms) && workerProcess.HasExited;
        }
        catch
        {
            // Cannot verify exit status (e.g., restricted handle on elevated worker) -> never assume exited!
            return false;
        }
    }

    internal static WorkerExecutionOutcome ApplyWorkerExitOutcome(WorkerExecutionOutcome outcome, bool workerProcessExited)
    {
        if (workerProcessExited)
        {
            return outcome with { WorkerProcessExited = true };
        }

        var messageSuffix = "Worker process did not exit within the verification deadline; underlying operation state may still be in progress. Transaction artifacts and target leases are retained.";
        var combinedMessage = string.IsNullOrWhiteSpace(outcome.ErrorMessage)
            ? messageSuffix
            : $"{outcome.ErrorMessage} {messageSuffix}";

        return outcome with
        {
            Success = false,
            ExitCode = outcome.ExitCode == 0 ? 1 : outcome.ExitCode,
            ErrorCode = string.IsNullOrWhiteSpace(outcome.ErrorCode) ? "WORKER_STILL_RUNNING" : outcome.ErrorCode,
            ErrorMessage = combinedMessage,
            TerminalState = WorkerTerminalState.WorkerStillRunning,
            WorkerProcessExited = false
        };
    }

    /// <summary>
    /// Executes the mutually authenticated HMAC-SHA256 NDJSON protocol over an already-connected server stream.
    /// Exposed for deterministic unit testing of mutual handshake rejection, framing, and cancellation deadlines (SR-18 &amp; SR-26).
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
        Action? afterAuthReadHook = null,
        string pipeContext = "")
    {
        using var writeLock = new SemaphoreSlim(1, 1);

        // SR-26: Mutual HMAC-SHA256 challenge-response handshake (no raw auth token on the wire!)
        var authFrame = await IpcFrameCodec.ReadFrameAsync<IpcAuthFrame>(serverStream, cancellationToken: cancellationToken).ConfigureAwait(false);
        // Verify peer SID via ImpersonateNamedPipeClient now that the first pipe read completed (before auth_ok!)
        afterAuthReadHook?.Invoke();
        if (authFrame is null
            || !string.Equals(authFrame.Type, "auth", StringComparison.OrdinalIgnoreCase)
            || !IpcFrameCodec.IsValidNonceHex(authFrame.ClientNonce)
            || string.IsNullOrEmpty(authFrame.ClientProof))
        {
            throw new UnauthorizedAccessException("IPC worker failed mutual HMAC challenge-response authentication (invalid auth frame).");
        }

        var expectedClientProof = IpcFrameCodec.ComputeClientAuthProof(expectedAuthToken, authFrame.ClientNonce!, pipeContext);
        if (!IpcFrameCodec.VerifyAuthProof(expectedClientProof, authFrame.ClientProof))
        {
            throw new UnauthorizedAccessException("IPC worker failed mutual HMAC-SHA256 proof verification.");
        }

        var serverNonce = IpcFrameCodec.GenerateNonceHex();
        var serverProof = IpcFrameCodec.ComputeServerAuthProof(
            expectedAuthToken,
            authFrame.ClientNonce!,
            serverNonce,
            request.RequestId,
            pipeContext);

        await IpcFrameCodec.WriteFrameAsync(
            serverStream,
            new IpcEventFrame(
                Type: "auth_ok",
                RequestId: request.RequestId,
                ServerNonce: serverNonce,
                ServerProof: serverProof),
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
                    TerminalState: ev.TerminalState ?? WorkerTerminalState.Completed);
            }

            if (string.Equals(ev.Type, "error", StringComparison.OrdinalIgnoreCase))
            {
                // R2-09: NEVER fabricate RolledBack when the worker did not supply an explicit TerminalState!
                var inferredState = ev.TerminalState ?? ev.ErrorCode switch
                {
                    "SHRINK_PAUSED" or "PAUSED" => WorkerTerminalState.Paused,
                    "PRIVILEGE_HARDENING_FAILED" or "ELEVATION_REQUIRED" or "VOLUME_IN_USE" or "INVALID_INPUT"
                        or "RECOVERY_MANIFEST_REQUIRED" or "TARGET_OPERATION_IN_PROGRESS" => WorkerTerminalState.Rejected,
                    "CANCELLED" => WorkerTerminalState.Unknown,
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
