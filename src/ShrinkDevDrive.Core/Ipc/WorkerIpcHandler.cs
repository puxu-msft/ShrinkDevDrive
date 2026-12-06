using System.IO.Pipes;
using System.Text.Json;
using ShrinkDevDrive.Core.Discovery;
using ShrinkDevDrive.Core.InPlace;
using ShrinkDevDrive.Core.Migration;
using ShrinkDevDrive.Core.Native;
using ShrinkDevDrive.Core.Volume;
using ShrinkDevDrive.Core.Workflows;

namespace ShrinkDevDrive.Core.Ipc;

/// <summary>
/// Short-lived worker endpoint invoked by `shrinkdevdrive worker --pipe <name> --token-file <path>`.
/// Immediately consumes & destroys the one-time token file, actively hardens its process token via
/// SE_PRIVILEGE_REMOVED, authenticates over the local Named Pipe, executes a single request with
/// live progress/log streaming and cancellation support, and exits.
/// </summary>
public sealed class WorkerIpcHandler
{
    internal sealed record CommandSecurityClassification(
        bool HasSideEffects,
        bool RequiresPrivilegeHardeningGate,
        bool AllowTemporarySeDebugForReadOnlyScan,
        bool RequiresTargetLease);

    private readonly IShrinkOrchestrator _orchestrator;
    private readonly IVolumeService _volumeService;
    private readonly IRecoveryService _recoveryService;
    private readonly IVhdxDiscoveryService _discoveryService;
    private readonly Func<PrivilegeHardeningReport> _hardenPrivileges;
    private readonly Func<IDisposable?> _acquireTempSeDebugScope;

    public WorkerIpcHandler(
        IShrinkOrchestrator? orchestrator = null,
        IVolumeService? volumeService = null,
        IRecoveryService? recoveryService = null,
        IVhdxDiscoveryService? discoveryService = null)
        : this(orchestrator, volumeService, recoveryService, discoveryService, hardenPrivileges: null, acquireTempSeDebugScope: null)
    {
    }

    internal WorkerIpcHandler(
        IShrinkOrchestrator? orchestrator,
        IVolumeService? volumeService,
        IRecoveryService? recoveryService,
        IVhdxDiscoveryService? discoveryService,
        Func<PrivilegeHardeningReport>? hardenPrivileges,
        Func<IDisposable?>? acquireTempSeDebugScope)
    {
        _orchestrator = orchestrator ?? new ShrinkOrchestrator();
        _volumeService = volumeService ?? new VolumeService();
        _recoveryService = recoveryService ?? new RecoveryService();
        _discoveryService = discoveryService ?? new VhdxDiscoveryService(volume: _volumeService);
        _hardenPrivileges = hardenPrivileges ?? (() => PrivilegeManager.HardenProcessPrivileges());
        _acquireTempSeDebugScope = acquireTempSeDebugScope ?? (() =>
            PrivilegeManager.IsAdministrator()
                ? PrivilegeManager.AcquireTemporaryPrivilegeScope(AdvApi32Native.SeDebugPrivilege, out _)
                : null);
    }

    /// <summary>
    /// SR-27: Classifies side-effects, strict privilege-hardening gating, temporary SeDebugPrivilege eligibility,
    /// and cross-process target leasing strictly from the request's EFFECTIVE PARAMETERS rather than command name alone.
    /// Any active volume lock probe (<c>ProbeActiveVolumeLock=true</c>), read-only attach (<c>AttachReadOnly=true</c>),
    /// or write/mount/detach action is treated as side-effecting and MUST pass strict privilege hardening without SeDebugPrivilege!
    /// </summary>
    internal static CommandSecurityClassification ClassifyCommandSecurity(IpcRequestFrame request)
    {
        switch (request.Command)
        {
            case IpcCommand.Detach:
            case IpcCommand.TerminateProcess:
            case IpcCommand.Compact:
            case IpcCommand.Shrink:
            case IpcCommand.Resume:
            case IpcCommand.RecoverApply:
                return new CommandSecurityClassification(
                    HasSideEffects: true,
                    RequiresPrivilegeHardeningGate: true,
                    AllowTemporarySeDebugForReadOnlyScan: false,
                    RequiresTargetLease: true);

            case IpcCommand.Inspect:
            {
                var attachRo = true; // fail-closed if payload cannot be parsed
                if (request.Payload is not null)
                {
                    try
                    {
                        attachRo = IpcFrameCodec.DeserializePayload<IpcInspectPayload>(request.Payload).AttachReadOnly;
                    }
                    catch
                    {
                        attachRo = true;
                    }
                }
                return new CommandSecurityClassification(
                    HasSideEffects: attachRo,
                    RequiresPrivilegeHardeningGate: attachRo,
                    AllowTemporarySeDebugForReadOnlyScan: false,
                    RequiresTargetLease: false);
            }

            case IpcCommand.InspectLocks:
            {
                var probeLock = true; // fail-closed if payload cannot be parsed
                if (request.Payload is not null)
                {
                    try
                    {
                        probeLock = IpcFrameCodec.DeserializePayload<IpcInspectLocksPayload>(request.Payload).ProbeActiveVolumeLock;
                    }
                    catch
                    {
                        probeLock = true;
                    }
                }
                return new CommandSecurityClassification(
                    HasSideEffects: probeLock,
                    RequiresPrivilegeHardeningGate: probeLock,
                    AllowTemporarySeDebugForReadOnlyScan: !probeLock,
                    RequiresTargetLease: false);
            }

            case IpcCommand.PlanCompact:
            {
                var probeLock = true; // fail-closed
                if (request.Payload is not null)
                {
                    try
                    {
                        probeLock = IpcFrameCodec.DeserializePayload<IpcCompactPayload>(request.Payload).ProbeActiveVolumeLock;
                    }
                    catch
                    {
                        probeLock = true;
                    }
                }
                return new CommandSecurityClassification(
                    HasSideEffects: probeLock,
                    RequiresPrivilegeHardeningGate: probeLock,
                    AllowTemporarySeDebugForReadOnlyScan: !probeLock,
                    RequiresTargetLease: false);
            }

            case IpcCommand.PlanShrink:
            {
                var probeLock = true; // fail-closed
                if (request.Payload is not null)
                {
                    try
                    {
                        probeLock = IpcFrameCodec.DeserializePayload<IpcShrinkPayload>(request.Payload).ProbeActiveVolumeLock;
                    }
                    catch
                    {
                        probeLock = true;
                    }
                }
                return new CommandSecurityClassification(
                    HasSideEffects: probeLock,
                    RequiresPrivilegeHardeningGate: probeLock,
                    AllowTemporarySeDebugForReadOnlyScan: !probeLock,
                    RequiresTargetLease: false);
            }

            default:
                return new CommandSecurityClassification(
                    HasSideEffects: false,
                    RequiresPrivilegeHardeningGate: false,
                    AllowTemporarySeDebugForReadOnlyScan: false,
                    RequiresTargetLease: false);
        }
    }

    public async Task<int> RunAsync(
        string pipeName,
        string tokenFilePath,
        TimeSpan? connectTimeout = null,
        CancellationToken outerCancellation = default,
        string? sessionNonce = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeName);
        ArgumentException.ThrowIfNullOrWhiteSpace(tokenFilePath);

        // 1. Consume and immediately destroy the one-time auth token file before doing any work.
        var authToken = PipeSecurityHelper.ConsumeTokenFile(tokenFilePath);

        var timeoutMs = (int)(connectTimeout ?? TimeSpan.FromSeconds(15)).TotalMilliseconds;
        using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        await pipe.ConnectAsync(timeoutMs, outerCancellation).ConfigureAwait(false);

        return await RunOverStreamAsync(
            pipe,
            authToken,
            pipeContext: IpcFrameCodec.BuildAuthPipeContext(pipeName, sessionNonce),
            isStreamConnected: () => pipe.IsConnected,
            outerCancellation: outerCancellation,
            sessionNonce: sessionNonce).ConfigureAwait(false);
    }

    /// <summary>
    /// Runs the worker session over an already-connected duplex stream using mutual HMAC-SHA256
    /// challenge-response authentication, per-launch sessionNonce binding (SR-26), parameter-driven
    /// privilege hardening (SR-27), structured terminal-state classification (R2-09),
    /// writer-owned cross-session file-lock leasing (SR-24), and mandatory identity-bound recovery manifests (SR-21).
    /// </summary>
    public async Task<int> RunOverStreamAsync(
        Stream pipe,
        string authToken,
        string pipeContext = "",
        Func<bool>? isStreamConnected = null,
        CancellationToken outerCancellation = default,
        string? sessionNonce = null)
    {
        ArgumentNullException.ThrowIfNull(pipe);
        ArgumentException.ThrowIfNullOrWhiteSpace(authToken);

        using var writeLock = new SemaphoreSlim(1, 1);

        // 2. SR-26: Mutual HMAC-SHA256 challenge-response — prove token possession without sending raw token,
        //    bind per-launch sessionNonce & worker PID, and verify server's HMAC proof before accepting ANY command!
        var clientNonce = IpcFrameCodec.GenerateNonceHex();
        var clientProof = IpcFrameCodec.ComputeClientAuthProof(authToken, clientNonce, pipeContext);
        await IpcFrameCodec.WriteFrameAsync(
            pipe,
            new IpcAuthFrame(
                Type: "auth",
                ClientNonce: clientNonce,
                ClientProof: clientProof,
                SessionNonce: sessionNonce,
                WorkerProcessId: Environment.ProcessId),
            writeLock,
            outerCancellation).ConfigureAwait(false);

        var authAck = await IpcFrameCodec.ReadFrameAsync<IpcEventFrame>(pipe, cancellationToken: outerCancellation).ConfigureAwait(false);
        if (authAck is null
            || !string.Equals(authAck.Type, "auth_ok", StringComparison.OrdinalIgnoreCase)
            || string.IsNullOrWhiteSpace(authAck.RequestId)
            || !IpcFrameCodec.IsValidNonceHex(authAck.ServerNonce)
            || string.IsNullOrEmpty(authAck.ServerProof))
        {
            return 1;
        }

        var expectedServerProof = IpcFrameCodec.ComputeServerAuthProof(
            authToken,
            clientNonce,
            authAck.ServerNonce!,
            authAck.RequestId,
            pipeContext);
        if (!IpcFrameCodec.VerifyAuthProof(expectedServerProof, authAck.ServerProof))
        {
            // Refuse spoofed/unauthenticated server claiming plain "auth_ok" (SR-26)!
            return 1;
        }

        // 3. Read the single business command frame and ensure RequestId matches the authenticated handshake!
        var request = await IpcFrameCodec.ReadFrameAsync<IpcRequestFrame>(pipe, cancellationToken: outerCancellation).ConfigureAwait(false);
        if (request is null)
        {
            _ = _hardenPrivileges();
            return 0;
        }

        if (!string.Equals(request.RequestId, authAck.RequestId, StringComparison.Ordinal))
        {
            return 1;
        }

        // SR-27: Classify side-effects & privilege hardening strictly by EFFECTIVE PARAMETERS!
        var classification = ClassifyCommandSecurity(request);
        var isMutatingCommand = classification.RequiresTargetLease;

        PrivilegeHardeningReport hardeningReport;
        IDisposable? tempDebugScope = null;
        if (classification.AllowTemporarySeDebugForReadOnlyScan)
        {
            tempDebugScope = _acquireTempSeDebugScope();
            var curQuery = PrivilegeManager.GetTokenPrivilegesChecked();
            hardeningReport = new PrivilegeHardeningReport(
                IsAdministrator: PrivilegeManager.IsAdministrator(),
                RetainedPrivileges: curQuery.Privileges.Select(p => p.Name).ToList(),
                RemovedPrivileges: Array.Empty<string>(),
                FailedToRemovePrivileges: Array.Empty<string>(),
                QuerySucceeded: curQuery.Succeeded,
                EnforcementVerified: true);
        }
        else
        {
            hardeningReport = _hardenPrivileges();
            // SR-27: Hard-refuse ANY side-effecting command (including Inspect(AttachReadOnly=true),
            // InspectLocks(ProbeActiveVolumeLock=true), PlanShrink/PlanCompact(ProbeActiveVolumeLock=true),
            // and all write/mount/detach actions) if privilege hardening failed!
            if (classification.RequiresPrivilegeHardeningGate && !hardeningReport.IsFullyHardened)
            {
                await SendErrorAsync(
                    pipe,
                    writeLock,
                    request.RequestId,
                    1,
                    "PRIVILEGE_HARDENING_FAILED",
                    $"Refusing to execute side-effecting command '{request.Command}': {hardeningReport.FailureReason ?? "token privilege hardening verification failed."}",
                    hardeningReport,
                    terminalState: WorkerTerminalState.Rejected).ConfigureAwait(false);
                return 1;
            }

            await EmitLogAsync(
                pipe,
                writeLock,
                requestId: request.RequestId,
                level: "info",
                $"Worker hardened token (IsAdmin={hardeningReport.IsAdministrator}, Retained={hardeningReport.RetainedPrivileges.Count}, Removed={hardeningReport.RemovedPrivileges.Count}, Verified={hardeningReport.IsFullyHardened}).",
                outerCancellation).ConfigureAwait(false);
        }

        // SR-24: The actual executing writer Worker ALWAYS acquires and owns the real cross-session OS file lock!
        // NEVER bypass lock acquisition based on request.HostLeaseAcquired — even if the host exits/crashes,
        // the Worker process continues holding the kernel-enforced exclusive lock file until it finishes!
        CrossProcessTargetLease.CrossProcessTargetLeaseHandle? workerLease = null;
        IDisposable? workerLeaseScope = null;
        if (classification.RequiresTargetLease)
        {
            try
            {
                var leaseKeys = ResolveWorkerLeaseKeys(request);
                if (leaseKeys.Count > 0)
                {
                    if (!CrossProcessTargetLease.TryAcquire(leaseKeys, out workerLease, out var conflictingKey))
                    {
                        PersistentUnknownStateRecord? unknownRec = null;
                        var unknownBlocked = !string.IsNullOrWhiteSpace(conflictingKey)
                            && CrossProcessTargetLease.TryGetPersistentUnknownState(conflictingKey, out unknownRec);
                        var conflictMsg = unknownBlocked
                            ? $"UNKNOWN_STATE_BARRIER: Target '{conflictingKey}' is locked by a persistent cross-process Unknown-state barrier recorded at {unknownRec?.RecordedUtc:O} (state={unknownRec?.TerminalState}, reason={unknownRec?.Reason}). Verify Recovery and explicitly clear the barrier before running mutating operations."
                            : $"Another ShrinkDevDrive process already holds an exclusive operation lease on target '{conflictingKey}'.";
                        await SendErrorAsync(
                            pipe,
                            writeLock,
                            request.RequestId,
                            4,
                            "TARGET_OPERATION_IN_PROGRESS",
                            conflictMsg,
                            hardeningReport,
                            terminalState: WorkerTerminalState.Rejected).ConfigureAwait(false);
                        return 4;
                    }

                    workerLeaseScope = CrossProcessTargetLease.EnterExecutionScope(workerLease!.LockedKeys);
                }
            }
            catch (Exception leaseEx)
            {
                await SendErrorAsync(
                    pipe,
                    writeLock,
                    request.RequestId,
                    2,
                    "INVALID_INPUT",
                    leaseEx.Message,
                    hardeningReport,
                    terminalState: WorkerTerminalState.Rejected).ConfigureAwait(false);
                return 2;
            }
        }

        using var commandCts = CancellationTokenSource.CreateLinkedTokenSource(outerCancellation);
        using var pauseCts = new CancellationTokenSource();

        // 5. Concurrently listen for a pause or cancel frame bound to THIS EXACT RequestId (SR-26)!
        var cancelListener = Task.Run(async () =>
        {
            try
            {
                while (!commandCts.IsCancellationRequested && (isStreamConnected?.Invoke() ?? true))
                {
                    var next = await IpcFrameCodec.ReadFrameAsync<IpcRequestFrame>(pipe, cancellationToken: commandCts.Token).ConfigureAwait(false);
                    if (next is null)
                    {
                        commandCts.Cancel();
                        break;
                    }
                    if (!string.Equals(next.RequestId, request.RequestId, StringComparison.Ordinal))
                    {
                        // Ignore control frames targeting a different RequestId (SR-26).
                        continue;
                    }
                    if (next.Command == IpcCommand.Pause)
                    {
                        pauseCts.Cancel();
                        continue;
                    }
                    if (next.Command == IpcCommand.Cancel)
                    {
                        commandCts.Cancel();
                        break;
                    }
                }
            }
            catch
            {
                // Pipe closed or command finished.
            }
        }, CancellationToken.None);

        try
        {
            var (resultPayload, completedTerminalState) = await ExecuteCommandAsync(
                request,
                hardeningReport,
                pipe,
                writeLock,
                commandCts.Token,
                pauseCts.Token).ConfigureAwait(false);

            if (classification.AllowTemporarySeDebugForReadOnlyScan)
            {
                tempDebugScope?.Dispose();
                tempDebugScope = null;
                hardeningReport = _hardenPrivileges();
            }

            await IpcFrameCodec.WriteFrameAsync(
                pipe,
                new IpcEventFrame(
                    Type: "result",
                    RequestId: request.RequestId,
                    ExitCode: 0,
                    Result: resultPayload,
                    PrivilegeHardening: hardeningReport,
                    TerminalState: completedTerminalState),
                writeLock,
                CancellationToken.None).ConfigureAwait(false);

            return 0;
        }
        catch (Stage2CompactionFailedException ex)
        {
            var summary = new IpcStage2FailureSummary(
                CheckpointPath: ex.CheckpointPath,
                VhdxPath: ex.VhdxPath,
                Stage1AlreadyCommitted: ex.Stage1AlreadyCommitted,
                CommittedStage2Batches: ex.CommittedStage2Batches,
                Message: ex.Message);
            await SendErrorAsync(
                pipe,
                writeLock,
                request.RequestId,
                1,
                ex.ErrorCode,
                ex.Message,
                hardeningReport,
                result: IpcFrameCodec.SerializePayloadToElement(summary),
                terminalState: WorkerTerminalState.PartialCommit).ConfigureAwait(false);
            return 1;
        }
        catch (ShrinkPausedException ex)
        {
            var summary = new IpcPausedSummary(
                CheckpointPath: ex.CheckpointPath,
                VhdxPath: ex.Checkpoint.VhdxPath,
                Phase: ex.Checkpoint.Phase,
                CompletedContainers: ex.Checkpoint.CompletedContainerCount,
                TotalContainers: ex.Checkpoint.RelocationPlan.Count,
                Stage2CompletedBlocks: ex.Checkpoint.Stage2CompletedBlocksMoved,
                Stage2TotalBlocks: ex.Checkpoint.Stage2TotalBlocksToMove,
                Message: ex.Message);
            await SendErrorAsync(
                pipe,
                writeLock,
                request.RequestId,
                6,
                ShrinkPausedException.DefaultErrorCode,
                ex.Message,
                hardeningReport,
                result: IpcFrameCodec.SerializePayloadToElement(summary),
                terminalState: WorkerTerminalState.Paused).ConfigureAwait(false);
            return 6;
        }
        catch (ResumeFingerprintMismatchException ex)
        {
            await SendErrorAsync(pipe, writeLock, request.RequestId, 2, ex.ErrorCode, ex.Message, hardeningReport, terminalState: WorkerTerminalState.Rejected).ConfigureAwait(false);
            return 2;
        }
        catch (ResumeRequiresRollbackException ex)
        {
            await SendErrorAsync(pipe, writeLock, request.RequestId, 2, ex.ErrorCode, ex.Message, hardeningReport, terminalState: WorkerTerminalState.RecoveryRequired).ConfigureAwait(false);
            return 2;
        }
        catch (ElevationRequiredException ex)
        {
            await SendErrorAsync(pipe, writeLock, request.RequestId, 3, "ELEVATION_REQUIRED", ex.Message, hardeningReport, terminalState: WorkerTerminalState.Rejected).ConfigureAwait(false);
            return 3;
        }
        catch (VolumeInUseException ex)
        {
            await SendErrorAsync(pipe, writeLock, request.RequestId, 4, "VOLUME_IN_USE", ex.Message, hardeningReport, ex.OccupyingProcesses, terminalState: WorkerTerminalState.Rejected).ConfigureAwait(false);
            return 4;
        }
        catch (OperationCanceledException ex)
        {
            // R2-09: NEVER guess RolledBack from exception text! Use structured terminal-state metadata or conservative PartialCommit/RecoveryRequired.
            var cancelState = ClassifyFailureTerminalState(request, ex, isMutatingCommand);
            var errCode = TerminalStateMetadata.TryGet(ex, out _, out var structuredCode) && !string.IsNullOrWhiteSpace(structuredCode)
                ? structuredCode
                : "CANCELLED";
            await SendErrorAsync(pipe, writeLock, request.RequestId, 5, errCode, ex.Message, hardeningReport, terminalState: cancelState).ConfigureAwait(false);
            return 5;
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException or FileNotFoundException or UnauthorizedAccessException)
        {
            var code = ex.Message.StartsWith("RECOVERY_MANIFEST_REQUIRED", StringComparison.OrdinalIgnoreCase)
                ? "RECOVERY_MANIFEST_REQUIRED"
                : "INVALID_INPUT";
            await SendErrorAsync(pipe, writeLock, request.RequestId, 2, code, ex.Message, hardeningReport, terminalState: WorkerTerminalState.Rejected).ConfigureAwait(false);
            return 2;
        }
        catch (Exception ex)
        {
            // R2-09: NEVER guess RolledBack from ex.Message.Contains("rolled back")!
            var errState = ClassifyFailureTerminalState(request, ex, isMutatingCommand);
            var errCode = TerminalStateMetadata.TryGet(ex, out _, out var structuredCode) && !string.IsNullOrWhiteSpace(structuredCode)
                ? structuredCode
                : "EXECUTION_FAILED";
            await SendErrorAsync(pipe, writeLock, request.RequestId, 1, errCode, ex.Message, hardeningReport, terminalState: errState).ConfigureAwait(false);
            return 1;
        }
        finally
        {
            workerLeaseScope?.Dispose();
            workerLease?.Dispose();
            // SR-27: Always restore/disable temporary SeDebugPrivilege in finally even on exception!
            tempDebugScope?.Dispose();
            commandCts.Cancel();
            try { await Task.WhenAny(cancelListener, Task.Delay(100)).ConfigureAwait(false); } catch { /* ignore */ }
        }
    }

    internal static WorkerTerminalState ClassifyFailureTerminalState(IpcRequestFrame request, Exception ex, bool isMutatingCommand)
    {
        if (TerminalStateMetadata.TryGet(ex, out var structuredState, out _))
        {
            return structuredState;
        }

        if (!isMutatingCommand)
        {
            return WorkerTerminalState.Rejected;
        }

        // Check structured persisted checkpoint phase (NEVER exception wording!) to detect Stage 1 committed / Stage 2 partial state.
        if (HasPersistedStage2Checkpoint(request))
        {
            return WorkerTerminalState.PartialCommit;
        }

        return WorkerTerminalState.RecoveryRequired;
    }

    private static bool HasPersistedStage2Checkpoint(IpcRequestFrame request)
    {
        try
        {
            string? cpPath = null;
            if (request.Command == IpcCommand.Resume && request.Payload is not null)
            {
                var p = IpcFrameCodec.DeserializePayload<IpcResumePayload>(request.Payload);
                cpPath = ShrinkResumeCheckpoint.TryFindForVhdx(p.CheckpointOrVhdxPath, p.StagingDirectory);
            }
            else if (request.Command == IpcCommand.Shrink && request.Payload is not null)
            {
                var p = IpcFrameCodec.DeserializePayload<IpcShrinkPayload>(request.Payload);
                cpPath = ShrinkResumeCheckpoint.TryFindForVhdx(p.VhdxPath, p.StagingDirectory);
            }

            if (cpPath is not null && ShrinkResumeCheckpoint.TryLoad(cpPath, out var cp, out _) && cp is not null)
            {
                return cp.Phase is ShrinkResumePhase.Stage2CompactingHost
                    or ShrinkResumePhase.Stage2RotatingHeader
                    or ShrinkResumePhase.Stage2TruncatingTail;
            }
        }
        catch
        {
            // Fall back to RecoveryRequired if checkpoint state cannot be read.
        }

        return false;
    }

    private static IReadOnlyList<string> ResolveWorkerLeaseKeys(IpcRequestFrame request)
    {
        if (request.Payload is null)
        {
            return Array.Empty<string>();
        }

        return request.Command switch
        {
            IpcCommand.Compact => CrossProcessTargetLease.ExpandLeaseKeys(IpcFrameCodec.DeserializePayload<IpcCompactPayload>(request.Payload).VhdxPath),
            IpcCommand.Shrink => CrossProcessTargetLease.ExpandLeaseKeys(IpcFrameCodec.DeserializePayload<IpcShrinkPayload>(request.Payload).VhdxPath),
            IpcCommand.Detach => CrossProcessTargetLease.ExpandLeaseKeys(IpcFrameCodec.DeserializePayload<IpcDetachPayload>(request.Payload).VhdxPath),
            IpcCommand.TerminateProcess => CrossProcessTargetLease.ExpandLeaseKeys(IpcFrameCodec.DeserializePayload<IpcTerminateProcessPayload>(request.Payload).TargetVhdxOrVolumePath),
            IpcCommand.Resume => ResolveResumeLeaseKeys(IpcFrameCodec.DeserializePayload<IpcResumePayload>(request.Payload)),
            IpcCommand.RecoverApply => ResolveRecoverApplyLeaseKeys(IpcFrameCodec.DeserializePayload<IpcRecoverApplyPayload>(request.Payload)),
            _ => Array.Empty<string>()
        };
    }

    private static IReadOnlyList<string> ResolveResumeLeaseKeys(IpcResumePayload payload)
    {
        var resolvedCp = ShrinkResumeCheckpoint.TryFindForVhdx(payload.CheckpointOrVhdxPath, payload.StagingDirectory)
            ?? payload.CheckpointOrVhdxPath;
        return CrossProcessTargetLease.ExpandLeaseKeys(resolvedCp);
    }

    private static IReadOnlyList<string> ResolveRecoverApplyLeaseKeys(IpcRecoverApplyPayload payload) =>
        CrossProcessTargetLease.ExpandLeaseKeys(payload.Path, payload.ApprovedManifest);

    private async Task<(JsonElement? Payload, WorkerTerminalState TerminalState)> ExecuteCommandAsync(
        IpcRequestFrame request,
        PrivilegeHardeningReport hardening,
        Stream pipe,
        SemaphoreSlim writeLock,
        CancellationToken ct,
        CancellationToken pauseToken)
    {
        switch (request.Command)
        {
            case IpcCommand.Ping:
            {
                var payload = request.Payload is not null
                    ? IpcFrameCodec.DeserializePayload<IpcPingPayload>(request.Payload)
                    : new IpcPingPayload();

                if (payload.DelayMs > 0)
                {
                    await EmitProgressAsync(pipe, writeLock, request.RequestId, new IpcProgressPayload(
                        "Ping", 25, 0, 1, 0, 0, 0, 0, string.Empty, "Worker active; awaiting delay/cancel."), ct).ConfigureAwait(false);
                    await Task.Delay(payload.DelayMs, ct).ConfigureAwait(false);
                }

                var ping = new WorkerPingResult(
                    Message: "pong",
                    WorkerProcessId: Environment.ProcessId,
                    IsAdministrator: hardening.IsAdministrator,
                    PrivilegeHardening: hardening,
                    TokenPrivileges: PrivilegeManager.GetTokenPrivileges());
                return (IpcFrameCodec.SerializePayloadToElement(ping), WorkerTerminalState.Completed);
            }

            case IpcCommand.Env:
            {
                var privs = PrivilegeManager.TryEnableMigrationPrivileges();
                var env = new WorkerEnvResult(
                    OsVersion: Environment.OSVersion.ToString(),
                    DotNetRuntime: Environment.Version.ToString(),
                    IsAdministrator: privs.IsAdministrator,
                    Privileges: privs,
                    PrivilegeHardening: hardening,
                    TokenPrivileges: PrivilegeManager.GetTokenPrivileges(),
                    DevDriveStatus: _volumeService.QueryDevDriveStatus(),
                    AutoAttachVirtualDisks: _volumeService.GetAutoAttachVirtualDisks());
                return (IpcFrameCodec.SerializePayloadToElement(env), WorkerTerminalState.Completed);
            }

            case IpcCommand.Discover:
            {
                var report = await Task.Run(() => _discoveryService.Discover(ct), ct).ConfigureAwait(false);
                return (IpcFrameCodec.SerializePayloadToElement(report), WorkerTerminalState.Completed);
            }

            case IpcCommand.Inspect:
            {
                var p = IpcFrameCodec.DeserializePayload<IpcInspectPayload>(request.Payload);
                var report = await Task.Run(() => _orchestrator.Inspect(p.VhdxPath, p.AttachReadOnly), ct).ConfigureAwait(false);
                return (IpcFrameCodec.SerializePayloadToElement(report), WorkerTerminalState.Completed);
            }

            case IpcCommand.InspectLocks:
            {
                var p = IpcFrameCodec.DeserializePayload<IpcInspectLocksPayload>(request.Payload);
                var report = await Task.Run(() => _orchestrator.InspectLocks(p.VhdxOrVolumePath, p.StagingDirectory, p.ProbeActiveVolumeLock), ct).ConfigureAwait(false);
                return (IpcFrameCodec.SerializePayloadToElement(report), WorkerTerminalState.Completed);
            }

            case IpcCommand.Detach:
            {
                var p = IpcFrameCodec.DeserializePayload<IpcDetachPayload>(request.Payload);
                var opts = new DetachWorkflowOptions(
                    VhdxPath: p.VhdxPath,
                    ForceDismount: p.ForceDismount,
                    TerminateUserProcesses: p.TerminateUserProcesses,
                    ProcessTargetsToTerminate: p.ProcessTargetsToTerminate,
                    StagingDirectory: p.StagingDirectory,
                    BoundVolumeGuidPaths: p.BoundVolumeGuidPaths);
                await EmitProgressAsync(pipe, writeLock, request.RequestId, new IpcProgressPayload(
                    "Detaching", 20, 0, 1, 0, 0, 0, 0, p.VhdxPath,
                    p.ForceDismount ? "Force-flushing, invalidating open handles, and detaching VHDX..." : "Gently flushing and detaching VHDX..."), ct).ConfigureAwait(false);
                var detachProgress = CreateMigrationProgressForwarder(pipe, writeLock, request.RequestId);
                var res = await Task.Run(() => _orchestrator.DetachVhdx(opts, detachProgress, ct), ct).ConfigureAwait(false);
                await EmitProgressAsync(pipe, writeLock, request.RequestId, new IpcProgressPayload(
                    "Completed", 100, 1, 1, 0, 0, 0, 0, p.VhdxPath, "VHDX detached."), ct).ConfigureAwait(false);
                return (IpcFrameCodec.SerializePayloadToElement(res), WorkerTerminalState.Completed);
            }

            case IpcCommand.TerminateProcess:
            {
                var p = IpcFrameCodec.DeserializePayload<IpcTerminateProcessPayload>(request.Payload);
                if (!IpcFrameCodec.TryParseFileTimeText(p.CreationTimeFileTime, out var parsedFileTime))
                {
                    throw new ArgumentException(
                        $"Invalid lossless 64-bit CreationTimeFileTime decimal string '{p.CreationTimeFileTime}'.");
                }
                var target = new TerminateProcessTarget(
                    p.ProcessId,
                    parsedFileTime,
                    p.ExpectedProcessName,
                    RequestorOwnerSid: p.RequestorOwnerSid,
                    RequestorSessionId: p.RequestorSessionId,
                    BoundVolumeGuidPaths: p.BoundVolumeGuidPaths);
                var outcome = await Task.Run(() => _orchestrator.TerminateOccupyingProcess(p.TargetVhdxOrVolumePath, target, p.StagingDirectory, ct), ct).ConfigureAwait(false);
                return (IpcFrameCodec.SerializePayloadToElement(outcome), WorkerTerminalState.Completed);
            }

            case IpcCommand.PlanCompact:
            {
                var p = IpcFrameCodec.DeserializePayload<IpcCompactPayload>(request.Payload);
                var opts = new CompactWorkflowOptions(p.VhdxPath, p.ReTrimBeforeCompact, p.ZeroScan, p.ForceDismount, p.ProbeActiveVolumeLock);
                var plan = await Task.Run(() => _orchestrator.PlanCompact(opts, ct), ct).ConfigureAwait(false);
                return (IpcFrameCodec.SerializePayloadToElement(plan), WorkerTerminalState.Completed);
            }

            case IpcCommand.PlanShrink:
            {
                var p = IpcFrameCodec.DeserializePayload<IpcShrinkPayload>(request.Payload);
                var opts = ToShrinkOptions(p);
                var plan = await Task.Run(() => _orchestrator.PlanShrink(opts, ct), ct).ConfigureAwait(false);
                return (IpcFrameCodec.SerializePayloadToElement(plan), WorkerTerminalState.Completed);
            }

            case IpcCommand.Compact:
            {
                var p = IpcFrameCodec.DeserializePayload<IpcCompactPayload>(request.Payload);
                var opts = new CompactWorkflowOptions(p.VhdxPath, p.ReTrimBeforeCompact, p.ZeroScan, p.ForceDismount, p.ProbeActiveVolumeLock);
                await EmitProgressAsync(pipe, writeLock, request.RequestId, new IpcProgressPayload(
                    "Compacting", 10, 0, 1, 0, 0, 0, 0, p.VhdxPath, "Running ReTrim and CompactVirtualDisk..."), ct).ConfigureAwait(false);
                var res = await Task.Run(() => _orchestrator.Compact(opts, ct), ct).ConfigureAwait(false);
                await EmitProgressAsync(pipe, writeLock, request.RequestId, new IpcProgressPayload(
                    "Completed", 100, 1, 1, 0, 0, 0, 0, p.VhdxPath, "Compact completed."), ct).ConfigureAwait(false);
                return (IpcFrameCodec.SerializePayloadToElement(res), WorkerTerminalState.Completed);
            }

            case IpcCommand.Shrink:
            {
                var p = IpcFrameCodec.DeserializePayload<IpcShrinkPayload>(request.Payload);
                var opts = ToShrinkOptions(p, pauseToken);
                var progress = CreateMigrationProgressForwarder(pipe, writeLock, request.RequestId);

                var res = await Task.Run(() => _orchestrator.Shrink(opts, progress, ct), ct).ConfigureAwait(false);
                var terminal = res.InPlaceResult?.Stage2CompactionCancelled == true
                    ? WorkerTerminalState.PartialCommit
                    : WorkerTerminalState.Completed;
                return (IpcFrameCodec.SerializePayloadToElement(res), terminal);
            }

            case IpcCommand.Resume:
            {
                var p = IpcFrameCodec.DeserializePayload<IpcResumePayload>(request.Payload);
                var opts = new ResumeWorkflowOptions(
                    CheckpointOrVhdxPath: p.CheckpointOrVhdxPath,
                    RestoreDriveLetter: p.RestoreDriveLetter,
                    StagingDirectory: p.StagingDirectory,
                    PreserveCheckpointOnCancel: p.PreserveCheckpointOnCancel,
                    PauseToken: pauseToken);
                var progress = CreateMigrationProgressForwarder(pipe, writeLock, request.RequestId);

                var res = await Task.Run(() => _orchestrator.ResumeShrink(opts, progress, ct), ct).ConfigureAwait(false);
                var terminal = res.InPlaceResult?.Stage2CompactionCancelled == true
                    ? WorkerTerminalState.PartialCommit
                    : WorkerTerminalState.Completed;
                return (IpcFrameCodec.SerializePayloadToElement(res), terminal);
            }

            case IpcCommand.RecoverScan:
            {
                var p = IpcFrameCodec.DeserializePayload<IpcRecoverScanPayload>(request.Payload);
                var scan = await Task.Run(() => _recoveryService.Scan(p.Path, p.Recursive), ct).ConfigureAwait(false);
                return (IpcFrameCodec.SerializePayloadToElement(scan), WorkerTerminalState.Completed);
            }

            case IpcCommand.RecoverApply:
            {
                var p = IpcFrameCodec.DeserializePayload<IpcRecoverApplyPayload>(request.Payload);
                // SR-21: Strictly require an explicit identity-bound RecoveryApprovalManifest (no wide-scope rescan fallback!).
                if (p.ApprovedManifest is null || p.ApprovedManifest.ApprovedItems is not { Count: > 0 } approvedItems)
                {
                    throw new ArgumentException(
                        "RECOVERY_MANIFEST_REQUIRED: RecoverApply requires an explicit identity-bound RecoveryApprovalManifest with non-empty ApprovedItems.");
                }

                if (approvedItems.Any(i => string.IsNullOrWhiteSpace(i.Path) || string.IsNullOrWhiteSpace(i.ArtifactFileIdentity)))
                {
                    throw new ArgumentException(
                        "RECOVERY_MANIFEST_REQUIRED: Every item in RecoveryApprovalManifest.ApprovedItems must specify both Path and ArtifactFileIdentity.");
                }

                var action = await Task.Run(
                    () => _recoveryService.ApplyApprovedManifest(p.ApprovedManifest, deleteSwapJournalAfterRollback: p.DeleteJournal, ct),
                    ct).ConfigureAwait(false);

                return (IpcFrameCodec.SerializePayloadToElement(action), WorkerTerminalState.Completed);
            }

            default:
                throw new ArgumentException($"Unsupported IPC command: {request.Command}");
        }
    }

    private static IProgress<MigrationProgress> CreateMigrationProgressForwarder(
        Stream pipe,
        SemaphoreSlim writeLock,
        string requestId) =>
        new InlineSyncProgress<MigrationProgress>(mp =>
        {
            var isInPlacePhase = mp.Phase is MigrationPhase.PreCheck
                or MigrationPhase.CreatingUndoJournal
                or MigrationPhase.RelocatingContainers
                or MigrationPhase.RebuildingMetadata
                or MigrationPhase.ShrinkingGptAndVhdx
                or MigrationPhase.VerifyingMount
                or MigrationPhase.CompactingHostVhdx;

            var prog = new IpcProgressPayload(
                Phase: mp.Phase.ToString(),
                PercentComplete: mp.PercentComplete,
                FilesProcessed: mp.FilesProcessed,
                TotalFiles: mp.TotalFiles,
                HardLinksCreated: mp.HardLinksCreated,
                ReparsePointsCreated: mp.ReparsePointsCreated,
                BytesCopied: mp.BytesCopied,
                TotalBytes: mp.TotalBytes,
                CurrentPath: isInPlacePhase ? string.Empty : mp.CurrentRelativePath,
                Message: isInPlacePhase ? mp.CurrentRelativePath : null);

            try
            {
                EmitProgressAsync(pipe, writeLock, requestId, prog, CancellationToken.None)
                    .GetAwaiter().GetResult();
            }
            catch
            {
                // Never abort migration due to transient progress write failure.
            }
        });

    private static ShrinkWorkflowOptions ToShrinkOptions(IpcShrinkPayload p, CancellationToken pauseToken = default) => new(
        VhdxPath: p.VhdxPath,
        TargetVirtualSizeBytes: p.TargetVirtualSizeBytes,
        Strategy: p.Strategy,
        AllowRebuildFallbackForNtfs: p.AllowRebuildFallbackForNtfs,
        VerifyContentHashes: p.VerifyContentHashes,
        KeepBackup: p.KeepBackup,
        RestoreDriveLetter: p.RestoreDriveLetter,
        DowngradeDevDriveToStandardReFs: p.DowngradeDevDriveToStandardReFs,
        AllowOnlineSource: p.AllowOnlineSource,
        StagingDirectory: p.StagingDirectory,
        ReclaimExcessMetadataPools: p.ReclaimExcessMetadataPools,
        ReclaimFreeLowRegionVhdxBlocks: p.ReclaimFreeLowRegionVhdxBlocks,
        PreserveCheckpointOnCancel: p.PreserveCheckpointOnCancel,
        PauseToken: pauseToken,
        ForceDismount: p.ForceDismount,
        ProbeActiveVolumeLock: p.ProbeActiveVolumeLock);

    private static Task EmitProgressAsync(
        Stream pipe,
        SemaphoreSlim writeLock,
        string requestId,
        IpcProgressPayload progress,
        CancellationToken ct) =>
        IpcFrameCodec.WriteFrameAsync(
            pipe,
            new IpcEventFrame(Type: "progress", RequestId: requestId, Progress: progress),
            writeLock,
            ct);

    private static Task EmitLogAsync(
        Stream pipe,
        SemaphoreSlim writeLock,
        string? requestId,
        string level,
        string message,
        CancellationToken ct) =>
        IpcFrameCodec.WriteFrameAsync(
            pipe,
            new IpcEventFrame(
                Type: "log",
                RequestId: requestId,
                Log: new IpcLogPayload(level, message, DateTimeOffset.UtcNow)),
            writeLock,
            ct);

    private static Task SendErrorAsync(
        Stream pipe,
        SemaphoreSlim writeLock,
        string requestId,
        int exitCode,
        string errorCode,
        string message,
        PrivilegeHardeningReport hardening,
        IReadOnlyList<OccupyingProcessInfo>? occupyingProcesses = null,
        JsonElement? result = null,
        WorkerTerminalState terminalState = WorkerTerminalState.RecoveryRequired) =>
        IpcFrameCodec.WriteFrameAsync(
            pipe,
            new IpcEventFrame(
                Type: "error",
                RequestId: requestId,
                ExitCode: exitCode,
                ErrorCode: errorCode,
                ErrorMessage: message,
                OccupyingProcesses: occupyingProcesses,
                Result: result,
                PrivilegeHardening: hardening,
                TerminalState: terminalState),
            writeLock,
            CancellationToken.None);

    private sealed class InlineSyncProgress<T>(Action<T> handler) : IProgress<T>
    {
        public void Report(T value) => handler(value);
    }
}
