using System.Collections.Concurrent;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ShrinkDevDrive.Core.Discovery;
using ShrinkDevDrive.Core.InPlace;
using ShrinkDevDrive.Core.InPlace.ReFs;
using ShrinkDevDrive.Core.Ipc;
using ShrinkDevDrive.Core.Migration;
using ShrinkDevDrive.Core.Native;
using ShrinkDevDrive.Core.Utilities;
using ShrinkDevDrive.Core.VirtualDisk;
using ShrinkDevDrive.Core.Volume;
using ShrinkDevDrive.Core.Workflows;

namespace ShrinkDevDrive.App.Bridge;

/// <summary>
/// Pure managed message router bridging WebView2 JSON messages to in-process non-elevated Core services
/// and short-lived Named Pipe elevated workers. Enforces per-target exclusive operation leases (SR-24),
/// immutable confirmation snapshot verification (SR-20), TryAdd duplicate-RequestId rejection, safe single-owner
/// CTS disposal, and explicit worker terminal-state propagation (SR-18).
/// </summary>
public sealed class AppBridgeDispatcher : IDisposable
{
    private static readonly HashSet<string> AllowedRevealExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".vhdx",
        ".vhd",
        ".json",
        ".shrink-undo"
    };

    private static readonly HashSet<string> MutatingActions = new(StringComparer.OrdinalIgnoreCase)
    {
        "compact",
        "shrink",
        "resume",
        "detach",
        "terminateprocess",
        "recoverapply",
        "rollback",
        "restoreisolationanchor"
    };

    private sealed class ActiveOperationTokens : IDisposable
    {
        private readonly object _sync = new();
        private readonly CancellationTokenSource _cancelCts = new();
        private readonly CancellationTokenSource _pauseCts = new();
        private readonly TaskCompletionSource _completionTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private bool _disposed;

        public string Action { get; }
        public CancellationToken CancelToken => _cancelCts.Token;
        public CancellationToken PauseToken => _pauseCts.Token;
        public Task CompletionTask => _completionTcs.Task;
        public WorkerTerminalState? LastObservedTerminalState { get; set; }
        public bool WorkerExitConfirmed { get; set; } = true;

        public ActiveOperationTokens(string action)
        {
            Action = action;
        }

        public bool TryCancel()
        {
            lock (_sync)
            {
                if (_disposed) return false;
                _cancelCts.Cancel();
                return true;
            }
        }

        public bool TryPause()
        {
            lock (_sync)
            {
                if (_disposed) return false;
                _pauseCts.Cancel();
                return true;
            }
        }

        public void MarkCompleted() => _completionTcs.TrySetResult();

        public void Dispose()
        {
            lock (_sync)
            {
                if (_disposed) return;
                _disposed = true;
                _cancelCts.Dispose();
                _pauseCts.Dispose();
            }
            _completionTcs.TrySetResult();
        }
    }

    private sealed class InProcessTargetAdmission : IDisposable
    {
        private readonly AppBridgeDispatcher _owner;
        private int _state; // 0 = active, 1 = released, 2 = retained-unknown

        public IReadOnlyList<string> Keys { get; }
        public bool IsRetained => Volatile.Read(ref _state) == 2;

        public InProcessTargetAdmission(AppBridgeDispatcher owner, IReadOnlyList<string> keys)
        {
            _owner = owner;
            Keys = keys;
        }

        public void RetainOnUnknownTerminalState()
        {
            Interlocked.CompareExchange(ref _state, 2, 0);
        }

        public void Dispose()
        {
            if (Interlocked.CompareExchange(ref _state, 1, 0) != 0)
            {
                return;
            }
            _owner.ReleaseInProcessAdmissionKeys(Keys);
        }
    }

    private readonly Action<string> _postMessageJson;
    private readonly IAppNativeServices _nativeServices;
    private readonly string _workerExecutablePath;
    private readonly IShrinkOrchestrator _orchestrator;
    private readonly IVirtualDiskService _vhdxService;
    private readonly IVolumeService _volumeService;
    private readonly IRecoveryService _recoveryService;
    private readonly IVhdxDiscoveryService _discoveryService;
    private readonly WorkerIpcClient _workerClient;
    private readonly Func<PrivilegeActivationResult> _privilegeProvider;
    private readonly string? _tokenDirectory;
    private readonly Func<IpcCommand, object?, bool, CancellationToken, CancellationToken, Task<WorkerExecutionOutcome>>? _workerExecutorOverride;
    private readonly object _admissionSync = new();
    private readonly HashSet<string> _inProcessAdmittedKeys = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, ActiveOperationTokens> _activeOperations = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, CrossProcessTargetLease.CrossProcessTargetLeaseHandle> _retainedUnknownLeases = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, InProcessTargetAdmission> _retainedUnknownAdmissions = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, byte> _recordedPersistentUnknownKeys = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, ExecutionConfirmationSnapshot> _issuedSnapshots = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, long> _latestGenerationByScope = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _consumedSnapshotIds = new(StringComparer.Ordinal);
    private long _planGeneration;
    private int _shuttingDown;

    public AppBridgeDispatcher(
        Action<string> postMessageJson,
        IAppNativeServices nativeServices,
        string? workerExecutablePath = null,
        IShrinkOrchestrator? orchestrator = null,
        IVirtualDiskService? vhdxService = null,
        IVolumeService? volumeService = null,
        IRecoveryService? recoveryService = null,
        IVhdxDiscoveryService? discoveryService = null,
        WorkerIpcClient? workerClient = null,
        Func<PrivilegeActivationResult>? privilegeProvider = null,
        string? tokenDirectory = null)
        : this(
            postMessageJson,
            nativeServices,
            workerExecutablePath,
            orchestrator,
            vhdxService,
            volumeService,
            recoveryService,
            discoveryService,
            workerClient,
            privilegeProvider,
            tokenDirectory,
            workerExecutorOverride: null)
    {
    }

    internal AppBridgeDispatcher(
        Action<string> postMessageJson,
        IAppNativeServices nativeServices,
        string? workerExecutablePath,
        IShrinkOrchestrator? orchestrator,
        IVirtualDiskService? vhdxService,
        IVolumeService? volumeService,
        IRecoveryService? recoveryService,
        IVhdxDiscoveryService? discoveryService,
        WorkerIpcClient? workerClient,
        Func<PrivilegeActivationResult>? privilegeProvider,
        string? tokenDirectory,
        Func<IpcCommand, object?, bool, CancellationToken, CancellationToken, Task<WorkerExecutionOutcome>>? workerExecutorOverride)
    {
        _postMessageJson = postMessageJson ?? throw new ArgumentNullException(nameof(postMessageJson));
        _nativeServices = nativeServices ?? throw new ArgumentNullException(nameof(nativeServices));
        _workerExecutablePath = string.IsNullOrWhiteSpace(workerExecutablePath)
            ? Path.Combine(AppContext.BaseDirectory, "shrinkdevdrive.exe")
            : Path.GetFullPath(workerExecutablePath);
        _vhdxService = vhdxService ?? new VirtualDiskService();
        _volumeService = volumeService ?? new VolumeService();
        _orchestrator = orchestrator ?? new ShrinkOrchestrator(vhdx: _vhdxService, volume: _volumeService);
        _recoveryService = recoveryService ?? new RecoveryService(vhdx: _vhdxService);
        _discoveryService = discoveryService ?? new VhdxDiscoveryService(vhdx: _vhdxService, volume: _volumeService);
        _workerClient = workerClient ?? new WorkerIpcClient();
        _privilegeProvider = privilegeProvider ?? PrivilegeManager.TryEnableMigrationPrivileges;
        _tokenDirectory = tokenDirectory;
        _workerExecutorOverride = workerExecutorOverride;
    }

    public bool HasActiveOperations => !_activeOperations.IsEmpty;

    public bool HasActiveMutatingOperations => _activeOperations.Values.Any(v => MutatingActions.Contains(v.Action));

    public bool IsShuttingDown => Volatile.Read(ref _shuttingDown) != 0;

    public bool HasUnsettledOrRunningWorkers =>
        !_retainedUnknownLeases.IsEmpty
        || !_retainedUnknownAdmissions.IsEmpty
        || !_recordedPersistentUnknownKeys.IsEmpty;

    public IReadOnlyList<string> GetRetainedUnknownLeaseKeys() =>
        _retainedUnknownLeases.Values.SelectMany(l => l.LockedKeys)
            .Concat(_retainedUnknownAdmissions.Values.SelectMany(a => a.Keys))
            .Concat(_recordedPersistentUnknownKeys.Keys)
            .Distinct(StringComparer.Ordinal)
            .OrderBy(k => k, StringComparer.Ordinal)
            .ToList();

    internal void ReleaseRetainedLeasesForTestCleanup()
    {
        foreach (var kv in _retainedUnknownLeases)
        {
            kv.Value.ForceRelease();
        }
        _retainedUnknownLeases.Clear();
        foreach (var kv in _retainedUnknownAdmissions)
        {
            ReleaseInProcessAdmissionKeys(kv.Value.Keys);
        }
        _retainedUnknownAdmissions.Clear();
        if (!_recordedPersistentUnknownKeys.IsEmpty)
        {
            CrossProcessTargetLease.ClearPersistentUnknownState(_recordedPersistentUnknownKeys.Keys);
            _recordedPersistentUnknownKeys.Clear();
        }
    }

    private bool TryReserveInProcessAdmission(IReadOnlyList<string> keys, out InProcessTargetAdmission? admission, out string? conflictingKey)
    {
        if (keys.Count == 0)
        {
            admission = new InProcessTargetAdmission(this, Array.Empty<string>());
            conflictingKey = null;
            return true;
        }

        lock (_admissionSync)
        {
            foreach (var k in keys)
            {
                if (_inProcessAdmittedKeys.Contains(k))
                {
                    admission = null;
                    conflictingKey = k;
                    return false;
                }
            }

            foreach (var k in keys)
            {
                _inProcessAdmittedKeys.Add(k);
            }
        }

        admission = new InProcessTargetAdmission(this, keys);
        conflictingKey = null;
        return true;
    }

    private void ReleaseInProcessAdmissionKeys(IReadOnlyList<string> keys)
    {
        if (keys.Count == 0) return;
        lock (_admissionSync)
        {
            foreach (var k in keys)
            {
                _inProcessAdmittedKeys.Remove(k);
            }
        }
    }

    private static bool WillMutatingActionRunInProcess(BridgeRequest request)
    {
        if (!request.Action.Equals("terminateprocess", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }
        try
        {
            var p = IpcFrameCodec.DeserializePayload<BridgeTerminateProcessPayload>(request.Payload);
            return !p.UseElevatedWorker;
        }
        catch
        {
            return true;
        }
    }

    /// <summary>
    /// Opens the shutdown admission gate (SR-24): immediately rejects any newly arriving or queued mutating
    /// bridge requests so no write can start while the host window is closing.
    /// </summary>
    public void BeginShutdown() => Interlocked.Exchange(ref _shuttingDown, 1);

    public static bool ShouldElevateInspect(bool attachReadOnly) => attachReadOnly;

    public static bool ShouldElevateInspectLocks(bool useElevatedWorker) => useElevatedWorker;

    public static bool ShouldElevateDetach() => true;

    public static bool ShouldElevateCompact(bool reTrimBeforeCompact, bool isCurrentlyAttached) =>
        reTrimBeforeCompact || isCurrentlyAttached;

    public static bool ShouldElevateShrink(
        ShrinkStrategy requestedStrategy,
        bool isCurrentlyAttached,
        ReFsOfflineProbeSummary? reFsProbe)
    {
        if (isCurrentlyAttached)
        {
            return true;
        }

        if (requestedStrategy == ShrinkStrategy.ReFsInPlace)
        {
            return false;
        }

        if (requestedStrategy == ShrinkStrategy.Auto && reFsProbe is { IsReFs: true, SupportsInPlaceShrink: true })
        {
            return false;
        }

        return true;
    }

    public static bool ShouldElevateResume(
        bool targetIsCurrentlyAttached,
        bool checkpointWasAlreadyAttached,
        bool restoreDriveLetter) =>
        targetIsCurrentlyAttached || (checkpointWasAlreadyAttached && restoreDriveLetter);

    public static string ValidateRevealPath(string rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            throw new ArgumentException("Target path cannot be empty.");
        }

        var full = Path.GetFullPath(rawPath.Trim());
        if (Directory.Exists(full))
        {
            return full;
        }

        if (!File.Exists(full))
        {
            throw new FileNotFoundException($"Path does not exist: '{full}'.", full);
        }

        var ext = Path.GetExtension(full);
        if (!AllowedRevealExtensions.Contains(ext))
        {
            throw new UnauthorizedAccessException(
                $"Refusing to reveal unsupported file type '{ext}'. Only VHDX, journal JSON files, and directories are allowed.");
        }

        return full;
    }

    public void EmitHostEvent(string eventName, object? data)
    {
        PostMessage(new BridgeOutboundMessage(
            Type: "hostEvent",
            EventName: eventName,
            Data: IpcFrameCodec.SerializePayloadToElement(data)));
    }

    public bool CancelOperation(string targetRequestId) =>
        _activeOperations.TryGetValue(targetRequestId, out var tokens) && tokens.TryCancel();

    public bool PauseOperation(string targetRequestId) =>
        _activeOperations.TryGetValue(targetRequestId, out var tokens) && tokens.TryPause();

    public void CancelAllOperations()
    {
        foreach (var kv in _activeOperations)
        {
            kv.Value.TryCancel();
        }
    }

    /// <summary>
    /// Waits up to <paramref name="timeout"/> for all currently tracked operations to reach a settled terminal state (SR-18).
    /// Returns true ONLY when all active operations settled AND no unknown/still-running worker leases remain.
    /// </summary>
    public async Task<bool> WaitForActiveOperationsAsync(TimeSpan timeout)
    {
        var result = await WaitForActiveOperationsWithStatusAsync(timeout).ConfigureAwait(false);
        return result.AllSettled && !result.AnyUnknownOrStillRunning;
    }

    public async Task<ShutdownWaitResult> WaitForActiveOperationsWithStatusAsync(TimeSpan timeout)
    {
        var snapshot = _activeOperations.ToArray();
        var tasks = snapshot.Select(kv => kv.Value.CompletionTask).ToArray();
        var allSettled = true;
        if (tasks.Length > 0)
        {
            var all = Task.WhenAll(tasks);
            var finished = await Task.WhenAny(all, Task.Delay(timeout)).ConfigureAwait(false);
            allSettled = finished == all;
        }

        var unsettled = _activeOperations.Values.Select(v => v.Action).ToList();
        var anyUnknown = !allSettled
            || HasUnsettledOrRunningWorkers
            || snapshot.Any(kv =>
                !kv.Value.WorkerExitConfirmed
                || kv.Value.LastObservedTerminalState is WorkerTerminalState.Unknown or WorkerTerminalState.WorkerStillRunning);

        return new ShutdownWaitResult(allSettled && unsettled.Count == 0, anyUnknown, unsettled);
    }

    public async Task HandleRawMessageAsync(string rawJson)
    {
        BridgeRequest? request;
        try
        {
            request = JsonSerializer.Deserialize<BridgeRequest>(rawJson, IpcFrameCodec.JsonOptions);
        }
        catch (Exception ex)
        {
            PostError(null, 2, "INVALID_JSON", $"Malformed bridge message: {ex.Message}");
            return;
        }

        if (request is null || string.IsNullOrWhiteSpace(request.RequestId) || string.IsNullOrWhiteSpace(request.Action))
        {
            PostError(request?.RequestId, 2, "INVALID_REQUEST", "Bridge request requires non-empty requestId and action.");
            return;
        }

        // SR-24: Control messages (cancel/pause) execute inside a guarded try/catch boundary!
        if (request.Action.Equals("cancel", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                var cancelPayload = IpcFrameCodec.DeserializePayload<BridgeCancelPayload>(request.Payload);
                var cancelled = CancelOperation(cancelPayload.TargetRequestId);
                PostSuccess(request.RequestId, new { targetRequestId = cancelPayload.TargetRequestId, cancelled });
            }
            catch (Exception ex)
            {
                PostError(request.RequestId, 2, "INVALID_INPUT", $"Invalid cancel control request: {ex.Message}");
            }
            return;
        }

        if (request.Action.Equals("pause", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                var pausePayload = IpcFrameCodec.DeserializePayload<BridgePausePayload>(request.Payload);
                var paused = PauseOperation(pausePayload.TargetRequestId);
                PostSuccess(request.RequestId, new { targetRequestId = pausePayload.TargetRequestId, paused });
            }
            catch (Exception ex)
            {
                PostError(request.RequestId, 2, "INVALID_INPUT", $"Invalid pause control request: {ex.Message}");
            }
            return;
        }

        var isMutating = MutatingActions.Contains(request.Action);

        // SR-24: Reject newly arriving or queued mutating requests once shutdown gate is closed!
        if (isMutating && IsShuttingDown)
        {
            PostError(
                request.RequestId,
                5,
                "APP_SHUTTING_DOWN",
                $"Refusing mutating action '{request.Action}': application shutdown is in progress.",
                terminalState: WorkerTerminalState.Rejected);
            return;
        }

        // SR-24: Reject duplicate RequestId via TryAdd (never overwrite an active CTS!)
        var tokens = new ActiveOperationTokens(request.Action);
        if (!_activeOperations.TryAdd(request.RequestId, tokens))
        {
            tokens.Dispose();
            PostError(request.RequestId, 2, "DUPLICATE_REQUEST_ID", $"A request with ID '{request.RequestId}' is already in progress.");
            return;
        }

        CrossProcessTargetLease.CrossProcessTargetLeaseHandle? leaseHandle = null;
        InProcessTargetAdmission? admissionHandle = null;
        IReadOnlyList<string> leaseKeys = Array.Empty<string>();
        try
        {
            // Double-check shutdown gate AFTER registration to close any race with BeginShutdown()!
            if (isMutating && IsShuttingDown)
            {
                PostError(
                    request.RequestId,
                    5,
                    "APP_SHUTTING_DOWN",
                    $"Refusing mutating action '{request.Action}': application shutdown is in progress.",
                    terminalState: WorkerTerminalState.Rejected);
                return;
            }

            // SR-24: Actual writer process owns the real cross-session OS file lock!
            // - For in-process mutating execution (non-elevated terminateProcess), host acquires the real OS lock file directly.
            // - For worker-delegated mutating actions, host performs in-process admission queuing + non-blocking contention check,
            //   and hands off to the Worker process so the Worker ITSELF acquires and holds the real cross-session OS lock file!
            if (isMutating)
            {
                leaseKeys = ResolveLeaseKeysForRequest(request);
                if (leaseKeys.Count > 0)
                {
                    if (!TryReserveInProcessAdmission(leaseKeys, out admissionHandle, out var inProcConflict))
                    {
                        PostError(
                            request.RequestId,
                            4,
                            "TARGET_OPERATION_IN_PROGRESS",
                            $"Target disk/artifact ({inProcConflict}) already has an active or unsettled mutating operation in this ShrinkDevDrive host. Wait for it to finish or inspect Recovery before starting '{request.Action}'.",
                            terminalState: WorkerTerminalState.Rejected);
                        return;
                    }

                    if (CrossProcessTargetLease.HasPersistentUnknownState(leaseKeys, out var unknownBlockedKey, out var unknownRecord))
                    {
                        PostError(
                            request.RequestId,
                            4,
                            "TARGET_OPERATION_IN_PROGRESS",
                            $"UNKNOWN_STATE_BARRIER: Target disk/artifact ({unknownBlockedKey}) is locked by a persistent cross-process Unknown-state barrier recorded at {unknownRecord?.RecordedUtc:O} (state={unknownRecord?.TerminalState}, workerPid={unknownRecord?.WorkerProcessId?.ToString() ?? "unknown"}, reason={unknownRecord?.Reason}). Verify Recovery and explicitly clear the barrier before starting '{request.Action}'.",
                            terminalState: WorkerTerminalState.Rejected);
                        return;
                    }

                    if (WillMutatingActionRunInProcess(request))
                    {
                        if (!CrossProcessTargetLease.TryAcquire(leaseKeys, out leaseHandle, out var conflictingKey))
                        {
                            PostError(
                                request.RequestId,
                                4,
                                "TARGET_OPERATION_IN_PROGRESS",
                                $"Target disk/artifact ({conflictingKey}) already has an active mutating operation in another ShrinkDevDrive process. Wait for it to finish before starting '{request.Action}'.",
                                terminalState: WorkerTerminalState.Rejected);
                            return;
                        }
                    }
                    else if (CrossProcessTargetLease.IsAnyKeyCurrentlyContended(leaseKeys))
                    {
                        PostError(
                            request.RequestId,
                            4,
                            "TARGET_OPERATION_IN_PROGRESS",
                            $"Target disk/artifact ({leaseKeys[0]}) already has an active mutating operation in another ShrinkDevDrive process. Wait for it to finish before starting '{request.Action}'.",
                            terminalState: WorkerTerminalState.Rejected);
                        return;
                    }
                }
            }

            using var executionLeaseScope = leaseHandle is { LockedKeys.Count: > 0 }
                ? CrossProcessTargetLease.EnterExecutionScope(leaseHandle.LockedKeys)
                : null;

            await DispatchActionAsync(request, tokens, leaseHandle, admissionHandle, leaseKeys, tokens.CancelToken, tokens.PauseToken).ConfigureAwait(false);
        }
        catch (Stage2CompactionFailedException ex)
        {
            tokens.LastObservedTerminalState = WorkerTerminalState.PartialCommit;
            var summary = new IpcStage2FailureSummary(
                CheckpointPath: ex.CheckpointPath,
                VhdxPath: ex.VhdxPath,
                Stage1AlreadyCommitted: ex.Stage1AlreadyCommitted,
                CommittedStage2Batches: ex.CommittedStage2Batches,
                Message: ex.Message);
            PostError(request.RequestId, 1, ex.ErrorCode, ex.Message, data: IpcFrameCodec.SerializePayloadToElement(summary), terminalState: WorkerTerminalState.PartialCommit);
        }
        catch (ShrinkPausedException ex)
        {
            tokens.LastObservedTerminalState = WorkerTerminalState.Paused;
            var summary = new IpcPausedSummary(
                CheckpointPath: ex.CheckpointPath,
                VhdxPath: ex.Checkpoint.VhdxPath,
                Phase: ex.Checkpoint.Phase,
                CompletedContainers: ex.Checkpoint.CompletedContainerCount,
                TotalContainers: ex.Checkpoint.RelocationPlan.Count,
                Stage2CompletedBlocks: ex.Checkpoint.Stage2CompletedBlocksMoved,
                Stage2TotalBlocks: ex.Checkpoint.Stage2TotalBlocksToMove,
                Message: ex.Message);
            PostError(request.RequestId, 6, ex.ErrorCode, ex.Message, data: IpcFrameCodec.SerializePayloadToElement(summary), terminalState: WorkerTerminalState.Paused);
        }
        catch (ResumeFingerprintMismatchException ex)
        {
            tokens.LastObservedTerminalState = WorkerTerminalState.Rejected;
            PostError(request.RequestId, 2, ex.ErrorCode, ex.Message, terminalState: WorkerTerminalState.Rejected);
        }
        catch (ResumeRequiresRollbackException ex)
        {
            tokens.LastObservedTerminalState = WorkerTerminalState.RecoveryRequired;
            PostError(request.RequestId, 2, ex.ErrorCode, ex.Message, terminalState: WorkerTerminalState.RecoveryRequired);
        }
        catch (ElevationRequiredException ex)
        {
            tokens.LastObservedTerminalState = WorkerTerminalState.Rejected;
            PostError(request.RequestId, 3, "ELEVATION_REQUIRED", ex.Message, terminalState: WorkerTerminalState.Rejected);
        }
        catch (VolumeInUseException ex)
        {
            tokens.LastObservedTerminalState = WorkerTerminalState.Rejected;
            PostError(request.RequestId, 4, "VOLUME_IN_USE", ex.Message, ex.OccupyingProcesses, terminalState: WorkerTerminalState.Rejected);
        }
        catch (OperationCanceledException ex)
        {
            // R2-09: NEVER fabricate RolledBack for local cancellation!
            var hasStructured = TerminalStateMetadata.TryGet(ex, out var structuredState, out var structuredCode);
            var cancelState = hasStructured
                ? structuredState
                : isMutating
                    ? WorkerTerminalState.RecoveryRequired
                    : WorkerTerminalState.Rejected;
            tokens.LastObservedTerminalState = cancelState;
            var errCode = hasStructured && !string.IsNullOrWhiteSpace(structuredCode) ? structuredCode : "CANCELLED";
            PostError(request.RequestId, 5, errCode, string.IsNullOrWhiteSpace(ex.Message) ? "Operation cancelled." : ex.Message, terminalState: cancelState);
        }
        catch (Exception ex) when (TryExtractStructuredRejectionErrorCode(ex, out var rejectionCode))
        {
            tokens.LastObservedTerminalState = WorkerTerminalState.Rejected;
            PostError(request.RequestId, 2, rejectionCode, ex.Message, terminalState: WorkerTerminalState.Rejected);
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException or FileNotFoundException or UnauthorizedAccessException)
        {
            tokens.LastObservedTerminalState = WorkerTerminalState.Rejected;
            PostError(request.RequestId, 2, "INVALID_INPUT", ex.Message, terminalState: WorkerTerminalState.Rejected);
        }
        catch (Exception ex)
        {
            var hasStructured = TerminalStateMetadata.TryGet(ex, out var structuredState, out var structuredCode);
            var errState = hasStructured
                ? structuredState
                : isMutating
                    ? WorkerTerminalState.RecoveryRequired
                    : WorkerTerminalState.Rejected;
            tokens.LastObservedTerminalState = errState;
            if (errState is WorkerTerminalState.Unknown or WorkerTerminalState.WorkerStillRunning)
            {
                tokens.WorkerExitConfirmed = false;
                RetainUnknownWriterState(
                    request.RequestId,
                    leaseHandle,
                    admissionHandle,
                    leaseKeys,
                    action: request.Action,
                    terminalState: errState,
                    reason: ex.Message);
            }
            var errCode = hasStructured && !string.IsNullOrWhiteSpace(structuredCode) ? structuredCode : "EXECUTION_FAILED";
            PostError(request.RequestId, 1, errCode, ex.Message, terminalState: errState);
        }
        finally
        {
            if (leaseHandle is not null)
            {
                if (leaseHandle.IsRetained)
                {
                    _retainedUnknownLeases[request.RequestId] = leaseHandle;
                }
                else
                {
                    leaseHandle.Dispose();
                }
            }
            if (admissionHandle is not null)
            {
                if (admissionHandle.IsRetained)
                {
                    _retainedUnknownAdmissions[request.RequestId] = admissionHandle;
                }
                else
                {
                    admissionHandle.Dispose();
                }
            }
            _activeOperations.TryRemove(new KeyValuePair<string, ActiveOperationTokens>(request.RequestId, tokens));
            tokens.MarkCompleted();
            tokens.Dispose();
        }
    }

    private void RetainUnknownWriterState(
        string requestId,
        CrossProcessTargetLease.CrossProcessTargetLeaseHandle? leaseHandle,
        InProcessTargetAdmission? admissionHandle,
        IReadOnlyList<string> leaseKeys,
        string? action = null,
        WorkerTerminalState terminalState = WorkerTerminalState.Unknown,
        string? reason = null,
        int? workerProcessId = null)
    {
        admissionHandle?.RetainOnUnknownTerminalState();
        if (admissionHandle is not null)
        {
            _retainedUnknownAdmissions[requestId] = admissionHandle;
        }

        if (leaseHandle is not null)
        {
            leaseHandle.RetainOnUnknownTerminalState();
            _retainedUnknownLeases[requestId] = leaseHandle;
        }
        else if (leaseKeys.Count > 0 && CrossProcessTargetLease.TryAcquire(leaseKeys, out var fallbackLease, out _) && fallbackLease is not null)
        {
            // If the worker already exited in an Unknown state without holding the OS lock, acquire & retain the lock too.
            fallbackLease.RetainOnUnknownTerminalState();
            _retainedUnknownLeases[requestId] = fallbackLease;
        }

        // R4-02 & SR-24: ALWAYS persist and flush the ACL-protected .unknown-state.json cross-process barrier
        // immediately — even when a late-exiting worker currently still holds the exclusive OS .lock file
        // (causing TryAcquire above to return false). Once written, NO third-party App/CLI/Worker can cut in
        // even after the late-exiting worker releases its OS lock, until explicitly verified and cleared!
        if (leaseKeys.Count > 0)
        {
            CrossProcessTargetLease.RecordPersistentUnknownState(
                leaseKeys,
                reason: string.IsNullOrWhiteSpace(reason)
                    ? $"Mutating action '{action ?? "unknown"}' ended in {terminalState}; manual recovery verification required before releasing lock."
                    : reason,
                terminalState: terminalState.ToString(),
                requestId: requestId,
                action: action,
                workerProcessId: workerProcessId);
            foreach (var key in leaseKeys)
            {
                _recordedPersistentUnknownKeys[key] = 1;
            }
        }
    }

    private static bool TryExtractStructuredRejectionErrorCode(Exception ex, out string code)
    {
        var msg = ex.Message ?? string.Empty;
        foreach (var prefix in new[]
        {
            "CONFIRMATION_SNAPSHOT_REQUIRED",
            "CONFIRMATION_SNAPSHOT_REPLAY",
            "CONFIRMATION_SNAPSHOT_DRIFT",
            "RECOVERY_MANIFEST_REQUIRED",
            "TARGET_FILE_IDENTITY_UNAVAILABLE"
        })
        {
            if (msg.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                code = prefix;
                return true;
            }
        }

        code = string.Empty;
        return false;
    }

    private static IReadOnlyList<string> ResolveLeaseKeysForRequest(BridgeRequest request)
    {
        if (request.Payload is null)
        {
            return Array.Empty<string>();
        }

        var action = request.Action.Trim().ToLowerInvariant();
        if (action is "recoverapply" or "rollback" or "restoreisolationanchor")
        {
            var p = IpcFrameCodec.DeserializePayload<BridgeRecoverApplyPayload>(request.Payload);
            return CrossProcessTargetLease.ExpandLeaseKeys(p.Path, p.ApprovedManifest);
        }

        if (action is "resume")
        {
            var p = IpcFrameCodec.DeserializePayload<BridgeResumePayload>(request.Payload);
            var resolvedCp = ShrinkResumeCheckpoint.TryFindForVhdx(p.CheckpointOrVhdxPath, p.StagingDirectory)
                ?? p.CheckpointOrVhdxPath;
            return CrossProcessTargetLease.ExpandLeaseKeys(resolvedCp);
        }

        var el = request.Payload.Value;
        string? rawTarget = null;
        foreach (var prop in new[] { "vhdxPath", "checkpointOrVhdxPath", "targetVhdxOrVolumePath", "vhdxOrVolumePath", "path" })
        {
            if (el.TryGetProperty(prop, out var val) && val.ValueKind == JsonValueKind.String)
            {
                rawTarget = val.GetString();
                if (!string.IsNullOrWhiteSpace(rawTarget)) break;
            }
        }

        if (string.IsNullOrWhiteSpace(rawTarget))
        {
            return Array.Empty<string>();
        }

        return CrossProcessTargetLease.ExpandLeaseKeys(rawTarget);
    }

    internal static string ComputeCanonicalTargetKey(string rawPath, bool allowDirectoryOrVolumeFallback = false) =>
        CrossProcessTargetLease.ResolveStrictTargetIdentityKey(
            rawPath,
            allowDirectoryOrVolumeFallback: allowDirectoryOrVolumeFallback,
            allowMissingPendingPathContract: false);

    private static string BuildSnapshotScopeKey(string action, string targetIdentity, string? subScope = null) =>
        string.IsNullOrWhiteSpace(subScope)
            ? $"{action.ToUpperInvariant()}|{targetIdentity}"
            : $"{action.ToUpperInvariant()}|{targetIdentity}|{subScope.ToUpperInvariant()}";

    private ExecutionConfirmationSnapshot IssueConfirmationSnapshot(
        string action,
        string targetPath,
        string paramsFingerprint,
        bool forceDismount,
        bool allowDirectoryOrVolumeFallback = false,
        bool canForceDismount = true,
        string? subScope = null,
        IReadOnlyList<RecoveryApprovedItem>? approvedRecoveryItems = null,
        IReadOnlyList<string>? boundVolumeGuidPaths = null)
    {
        var full = targetPath.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase)
            ? targetPath.Trim()
            : Path.GetFullPath(targetPath);
        var identity = ComputeCanonicalTargetKey(full, allowDirectoryOrVolumeFallback);
        return IssueConfirmationSnapshotWithResolvedIdentity(
            action,
            full,
            identity,
            paramsFingerprint,
            forceDismount,
            canForceDismount,
            subScope,
            approvedRecoveryItems,
            boundVolumeGuidPaths);
    }

    private ExecutionConfirmationSnapshot IssueConfirmationSnapshotWithResolvedIdentity(
        string action,
        string targetPath,
        string targetIdentity,
        string paramsFingerprint,
        bool forceDismount,
        bool canForceDismount = true,
        string? subScope = null,
        IReadOnlyList<RecoveryApprovedItem>? approvedRecoveryItems = null,
        IReadOnlyList<string>? boundVolumeGuidPaths = null)
    {
        var full = targetPath.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase)
            ? targetPath.Trim()
            : Path.GetFullPath(targetPath);
        var generation = Interlocked.Increment(ref _planGeneration);
        var scopeKey = BuildSnapshotScopeKey(action, targetIdentity, subScope);
        _latestGenerationByScope[scopeKey] = generation;

        var snapshot = new ExecutionConfirmationSnapshot(
            SnapshotId: Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant(),
            Action: action,
            TargetPath: full,
            TargetFileIdentity: targetIdentity,
            ParametersFingerprint: paramsFingerprint,
            ForceDismount: forceDismount,
            CreatedUtc: DateTimeOffset.UtcNow,
            PlanGeneration: generation,
            CanForceDismount: canForceDismount,
            ApprovedRecoveryItems: approvedRecoveryItems,
            BoundVolumeGuidPaths: boundVolumeGuidPaths);

        if (_issuedSnapshots.Count > 128)
        {
            var oldest = _issuedSnapshots.OrderBy(kv => kv.Value.CreatedUtc).Take(32).Select(kv => kv.Key).ToList();
            foreach (var k in oldest) _issuedSnapshots.TryRemove(k, out _);
        }
        _issuedSnapshots[snapshot.SnapshotId] = snapshot;
        return snapshot;
    }

    private ExecutionConfirmationSnapshot ConsumeAndValidateConfirmationSnapshotOrThrow(
        string? snapshotId,
        string action,
        string targetPath,
        string paramsFingerprint,
        bool forceDismount,
        bool allowDirectoryOrVolumeFallback = false,
        string? subScope = null)
    {
        // SR-20 & SR-28: NEVER permit mutating operations without an explicit host-issued one-time snapshot!
        if (string.IsNullOrWhiteSpace(snapshotId))
        {
            throw new UnauthorizedAccessException(
                $"CONFIRMATION_SNAPSHOT_REQUIRED: Mutating action '{action}' requires a host-issued one-time ConfirmationSnapshotId from preview/Dry-Run.");
        }

        // One-time atomic consumption: TryRemove guarantees each snapshot can be attempted AT MOST ONCE!
        if (!_issuedSnapshots.TryRemove(snapshotId, out var snap))
        {
            if (_consumedSnapshotIds.ContainsKey(snapshotId))
            {
                throw new UnauthorizedAccessException(
                    $"CONFIRMATION_SNAPSHOT_REPLAY: Confirmation snapshot '{snapshotId}' was already consumed and cannot be replayed. Re-run preview/Dry-Run to obtain a fresh approval snapshot.");
            }

            throw new InvalidOperationException(
                $"CONFIRMATION_SNAPSHOT_DRIFT: Confirmation snapshot '{snapshotId}' is missing or expired. Re-run preview/Dry-Run before executing.");
        }

        if (_consumedSnapshotIds.Count > 512)
        {
            var oldestConsumed = _consumedSnapshotIds.OrderBy(kv => kv.Value).Take(128).Select(kv => kv.Key).ToList();
            foreach (var k in oldestConsumed) _consumedSnapshotIds.TryRemove(k, out _);
        }
        _consumedSnapshotIds[snapshotId] = DateTimeOffset.UtcNow;

        var full = targetPath.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase)
            ? targetPath.Trim()
            : Path.GetFullPath(targetPath);
        var currentIdentity = ComputeCanonicalTargetKey(full, allowDirectoryOrVolumeFallback);
        var scopeKey = BuildSnapshotScopeKey(action, currentIdentity, subScope);

        if (!_latestGenerationByScope.TryGetValue(scopeKey, out var latestGen) || snap.PlanGeneration != latestGen)
        {
            throw new InvalidOperationException(
                $"CONFIRMATION_SNAPSHOT_DRIFT: Confirmation snapshot '{snapshotId}' (generation {snap.PlanGeneration}) has been superseded by a newer plan generation ({latestGen}). Re-confirm the latest preview.");
        }

        if (!string.Equals(snap.Action, action, StringComparison.OrdinalIgnoreCase)
            || !string.Equals(snap.TargetPath, full, StringComparison.OrdinalIgnoreCase)
            || !string.Equals(snap.TargetFileIdentity, currentIdentity, StringComparison.OrdinalIgnoreCase)
            || !string.Equals(snap.ParametersFingerprint, paramsFingerprint, StringComparison.Ordinal)
            || snap.ForceDismount != forceDismount)
        {
            throw new InvalidOperationException(
                $"CONFIRMATION_SNAPSHOT_DRIFT: Execution parameters or target file identity changed since confirmation snapshot '{snapshotId}'. Re-run preview/Dry-Run and re-confirm.");
        }

        return snap;
    }

    private static string HashShrinkParameters(BridgeShrinkPayload p, string targetFileIdentity, ulong resolvedBytes)
    {
        var canonical = string.Join('|',
            "shrink",
            Path.GetFullPath(p.VhdxPath).ToUpperInvariant(),
            targetFileIdentity,
            resolvedBytes,
            p.Strategy,
            p.AllowRebuildFallbackForNtfs,
            p.VerifyContentHashes,
            p.KeepBackup,
            p.RestoreDriveLetter,
            p.DowngradeDevDriveToStandardReFs,
            p.AllowOnlineSource,
            p.StagingDirectory?.Trim() ?? string.Empty,
            p.ReclaimExcessMetadataPools,
            p.ReclaimFreeLowRegionVhdxBlocks,
            p.PreserveCheckpointOnCancel,
            p.ForceDismount,
            p.ProbeActiveVolumeLock);
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(canonical))).ToLowerInvariant();
    }

    private static string HashCompactParameters(BridgeCompactPayload p, string targetFileIdentity)
    {
        var canonical = string.Join('|',
            "compact",
            Path.GetFullPath(p.VhdxPath).ToUpperInvariant(),
            targetFileIdentity,
            p.ReTrimBeforeCompact,
            p.ZeroScan,
            p.ForceDismount,
            p.ProbeActiveVolumeLock);
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(canonical))).ToLowerInvariant();
    }

    private static string NormalizeOptionalDirectory(string? dir) =>
        string.IsNullOrWhiteSpace(dir)
            ? string.Empty
            : Path.GetFullPath(dir.Trim()).TrimEnd('\\').ToUpperInvariant();

    private static string NormalizeTerminateTargets(IReadOnlyList<TerminateProcessTarget>? targets)
    {
        if (targets is not { Count: > 0 })
        {
            return string.Empty;
        }

        return string.Join(',',
            targets
                .OrderBy(t => t.ProcessId)
                .ThenBy(t => t.CreationTimeFileTime)
                .ThenBy(t => t.ExpectedProcessName ?? string.Empty, StringComparer.OrdinalIgnoreCase)
                .Select(t => $"{t.ProcessId}:{t.CreationTimeFileTime}:{(t.ExpectedProcessName ?? string.Empty).Trim().ToUpperInvariant()}"));
    }

    private static string HashDetachParameters(
        string vhdxPath,
        string targetFileIdentity,
        bool forceDismount,
        bool canForceDismount,
        string? stagingDirectory,
        bool terminateUserProcesses,
        IReadOnlyList<TerminateProcessTarget>? terminateTargets)
    {
        var canonical = string.Join('|',
            "detach",
            Path.GetFullPath(vhdxPath).ToUpperInvariant(),
            targetFileIdentity,
            forceDismount,
            canForceDismount,
            NormalizeOptionalDirectory(stagingDirectory),
            terminateUserProcesses,
            NormalizeTerminateTargets(terminateTargets));
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(canonical))).ToLowerInvariant();
    }

    private static string HashTerminateProcessParameters(
        string targetPath,
        string targetFileIdentity,
        int processId,
        string creationTimeFileTimeText,
        string? expectedProcessName,
        string? stagingDirectory)
    {
        var canonical = string.Join('|',
            "terminateProcess",
            targetPath.Trim().ToUpperInvariant(),
            targetFileIdentity,
            processId,
            creationTimeFileTimeText.Trim(),
            expectedProcessName?.Trim().ToUpperInvariant() ?? string.Empty,
            NormalizeOptionalDirectory(stagingDirectory));
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(canonical))).ToLowerInvariant();
    }

    private static string HashResumeParameters(
        string checkpointPath,
        string checkpointIdentity,
        string targetVhdxPath,
        string targetIdentity,
        string? transactionId,
        bool restoreDriveLetter,
        string? stagingDirectory,
        bool preserveCheckpointOnCancel)
    {
        var canonical = string.Join('|',
            "resume",
            Path.GetFullPath(checkpointPath).ToUpperInvariant(),
            checkpointIdentity,
            Path.GetFullPath(targetVhdxPath).ToUpperInvariant(),
            targetIdentity,
            transactionId ?? string.Empty,
            restoreDriveLetter,
            NormalizeOptionalDirectory(stagingDirectory),
            preserveCheckpointOnCancel);
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(canonical))).ToLowerInvariant();
    }

    private static string HashRecoveryScanScope(string scannedPath, string scopeIdentity, RecoveryScanScope scope)
    {
        var canonical = string.Join('|',
            "recoverApply",
            Path.GetFullPath(scannedPath).ToUpperInvariant(),
            scopeIdentity,
            scope);
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(canonical))).ToLowerInvariant();
    }

    private (
        ExecutionConfirmationSnapshot? ForceDetachSnapshot,
        ExecutionConfirmationSnapshot? GentleDetachSnapshot,
        Dictionary<string, ExecutionConfirmationSnapshot> TerminateSnapshots) IssueLockActionSnapshots(
        string requestedTarget,
        VhdxLockInspectionReport report,
        string? stagingDirectory)
    {
        ExecutionConfirmationSnapshot? forceDetachSnapshot = null;
        ExecutionConfirmationSnapshot? gentleDetachSnapshot = null;
        var terminateSnapshots = new Dictionary<string, ExecutionConfirmationSnapshot>(StringComparer.Ordinal);

        var allBoundVolumeGuids = report.Volumes
            .Select(v => v.VolumeGuidPath)
            .Where(g => !string.IsNullOrWhiteSpace(g))
            .Select(g => g!)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var detachTargetPath = !string.IsNullOrWhiteSpace(report.VhdxPath) ? report.VhdxPath : requestedTarget;
        if (!string.IsNullOrWhiteSpace(detachTargetPath) && File.Exists(detachTargetPath))
        {
            var detachTargetId = ComputeCanonicalTargetKey(detachTargetPath, allowDirectoryOrVolumeFallback: false);
            // SR-20: Issue distinct one-time detach snapshots binding ALL effective parameters
            // (ForceDismount, CanForceDismount, StagingDirectory, TerminateUserProcesses, TerminateTargets)!
            gentleDetachSnapshot = IssueConfirmationSnapshot(
                action: "detach",
                targetPath: detachTargetPath,
                paramsFingerprint: HashDetachParameters(
                    detachTargetPath,
                    detachTargetId,
                    forceDismount: false,
                    canForceDismount: report.CanForceDismount,
                    stagingDirectory: stagingDirectory,
                    terminateUserProcesses: false,
                    terminateTargets: null),
                forceDismount: false,
                allowDirectoryOrVolumeFallback: false,
                canForceDismount: report.CanForceDismount,
                subScope: "gentle",
                boundVolumeGuidPaths: allBoundVolumeGuids.Count > 0 ? allBoundVolumeGuids : null);

            if (report.CanForceDismount)
            {
                forceDetachSnapshot = IssueConfirmationSnapshot(
                    action: "detach",
                    targetPath: detachTargetPath,
                    paramsFingerprint: HashDetachParameters(
                        detachTargetPath,
                        detachTargetId,
                        forceDismount: true,
                        canForceDismount: true,
                        stagingDirectory: stagingDirectory,
                        terminateUserProcesses: false,
                        terminateTargets: null),
                    forceDismount: true,
                    allowDirectoryOrVolumeFallback: false,
                    canForceDismount: true,
                    subScope: "force",
                    boundVolumeGuidPaths: allBoundVolumeGuids.Count > 0 ? allBoundVolumeGuids : null);
            }
        }

        var termTargetPath = !string.IsNullOrWhiteSpace(report.VhdxPath) && File.Exists(report.VhdxPath)
            ? report.VhdxPath
            : requestedTarget;
        if (!string.IsNullOrWhiteSpace(termTargetPath))
        {
            var termTargetId = ComputeCanonicalTargetKey(termTargetPath, allowDirectoryOrVolumeFallback: true);
            foreach (var proc in report.OccupyingProcesses)
            {
                if (proc.CreationTimeFileTime is not > 0)
                {
                    continue;
                }
                var ftText = IpcFrameCodec.FormatFileTimeText(proc.CreationTimeFileTime.Value);
                var procKey = $"{proc.ProcessId}:{ftText}";
                var fp = HashTerminateProcessParameters(termTargetPath, termTargetId, proc.ProcessId, ftText, proc.ProcessName, stagingDirectory);
                var procBoundVols = report.Volumes
                    .Where(v => !string.IsNullOrWhiteSpace(v.VolumeGuidPath)
                        && v.OccupyingProcesses.Any(op => op.ProcessId == proc.ProcessId))
                    .Select(v => v.VolumeGuidPath!)
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();
                var effectiveProcVols = procBoundVols.Count > 0 ? procBoundVols : allBoundVolumeGuids;
                terminateSnapshots[procKey] = IssueConfirmationSnapshot(
                    action: "terminateProcess",
                    targetPath: termTargetPath,
                    paramsFingerprint: fp,
                    forceDismount: false,
                    allowDirectoryOrVolumeFallback: true,
                    subScope: procKey,
                    boundVolumeGuidPaths: effectiveProcVols.Count > 0 ? effectiveProcVols : null);
            }
        }

        return (forceDetachSnapshot, gentleDetachSnapshot, terminateSnapshots);
    }

    private object BuildLockReportEnvelope(string requestedTarget, VhdxLockInspectionReport report, string? stagingDirectory = null)
    {
        var (forceDetachSnap, gentleDetachSnap, termSnaps) = IssueLockActionSnapshots(requestedTarget, report, stagingDirectory);
        return new
        {
            inputPath = report.InputPath,
            vhdxPath = report.VhdxPath,
            isAttached = report.IsAttached,
            physicalDrivePath = report.PhysicalDrivePath,
            isAdministrator = report.IsAdministrator,
            hasElevatedHandleScanPrivilege = report.HasElevatedHandleScanPrivilege,
            volumes = report.Volumes,
            occupyingProcesses = report.OccupyingProcesses,
            reasons = report.Reasons,
            uninspectableProcessCount = report.UninspectableProcessCount,
            uninspectableProcesses = report.UninspectableProcesses,
            requiresElevationForFullHandleScan = report.RequiresElevationForFullHandleScan,
            anyVolumeInUse = report.AnyVolumeInUse,
            canForceDismount = report.CanForceDismount,
            forceDismountSafetyBlockers = report.ForceDismountSafetyBlockers,
            anyScanIncomplete = report.AnyScanIncomplete,
            scanIncompleteReasons = report.ScanIncompleteReasons,
            detachConfirmationSnapshot = forceDetachSnap,
            forceDetachConfirmationSnapshot = forceDetachSnap,
            gentleDetachConfirmationSnapshot = gentleDetachSnap,
            terminateConfirmationSnapshots = termSnaps
        };
    }

    private object BuildRecoveryScanEnvelope(
        RecoveryScanResult scan,
        bool restoreDriveLetter = true,
        string? stagingDirectory = null,
        bool preserveCheckpointOnCancel = false)
    {
        var allItems = new List<RecoveryApprovedItem>();
        var fullManifest = RecoveryService.BuildApprovalManifest(scan, rollback: true, cleanupStaging: true);
        if (fullManifest.ApprovedItems is not null)
        {
            allItems.AddRange(fullManifest.ApprovedItems);
        }

        // Also include undo journals referenced by rollbackable checkpoints in case they were not duplicated in UndoJournals
        foreach (var cp in scan.ResumeCheckpointsOrEmpty.Where(c => c.CanRollback && !string.IsNullOrWhiteSpace(c.UndoJournalPath)))
        {
            var fullUndo = Path.GetFullPath(cp.UndoJournalPath!);
            if (File.Exists(fullUndo) && !allItems.Any(i =>
                i.ApprovedAction == RecoveryApprovedAction.RollbackUndoJournal
                && string.Equals(Path.GetFullPath(i.Path), fullUndo, StringComparison.OrdinalIgnoreCase)))
            {
                var uScan = _recoveryService.Scan(fullUndo).UndoJournalsOrEmpty.FirstOrDefault();
                if (uScan is { NeedsRollback: true, NeedsManualReview: false })
                {
                    allItems.Add(new RecoveryApprovedItem(
                        Path: uScan.JournalPath,
                        ApprovedAction: RecoveryApprovedAction.RollbackUndoJournal,
                        ArtifactFileIdentity: uScan.ArtifactFileIdentity ?? RecoveryService.TryGetFileIdentityString(uScan.JournalPath),
                        TransactionId: uScan.TransactionId,
                        TargetPath: uScan.TargetVhdxPath,
                        TargetFileIdentity: uScan.TargetFileIdentity));
                }
            }
        }

        // Also include all cleanable stale undo journals, stale checkpoints, and pending committed swap cleanups
        var cleanupOnlyManifest = RecoveryService.BuildApprovalManifest(scan, rollback: false, cleanupStaging: true);
        if (cleanupOnlyManifest.ApprovedItems is not null)
        {
            foreach (var item in cleanupOnlyManifest.ApprovedItems)
            {
                if (!allItems.Any(existing =>
                    existing.ApprovedAction == item.ApprovedAction
                    && string.Equals(Path.GetFullPath(existing.Path), Path.GetFullPath(item.Path), StringComparison.OrdinalIgnoreCase)))
                {
                    allItems.Add(item);
                }
            }
        }

        string scopeId;
        if (File.Exists(scan.ScannedPath) || Directory.Exists(scan.ScannedPath))
        {
            scopeId = ComputeCanonicalTargetKey(scan.ScannedPath, allowDirectoryOrVolumeFallback: true);
        }
        else
        {
            // R2-02: When scanning by original VHDX path while the VHDX is currently isolated under
            // .shrink-inprogress-* (or moved to BackupPath during swap), bind scopeId to the live
            // artifact/target FileIdentity rather than failing FileNotFoundException!
            var liveIsolatedTarget = scan.ResumeCheckpointsOrEmpty
                .Select(c => c.IsolatedWorkingVhdxPath)
                .FirstOrDefault(p => !string.IsNullOrWhiteSpace(p) && File.Exists(p));
            var recordedTargetId = scan.ResumeCheckpointsOrEmpty.Select(c => c.TargetFileIdentity)
                .Concat(scan.UndoJournalsOrEmpty.Select(u => u.TargetFileIdentity))
                .Concat(scan.Journals.Select(j => j.TargetFileIdentity))
                .FirstOrDefault(id => !string.IsNullOrWhiteSpace(id));

            if (!string.IsNullOrWhiteSpace(liveIsolatedTarget))
            {
                scopeId = ComputeCanonicalTargetKey(liveIsolatedTarget, allowDirectoryOrVolumeFallback: false);
            }
            else if (!string.IsNullOrWhiteSpace(recordedTargetId))
            {
                scopeId = recordedTargetId.Trim().ToUpperInvariant();
            }
            else
            {
                scopeId = CrossProcessTargetLease.ResolveStrictTargetIdentityKey(
                    scan.ScannedPath,
                    allowDirectoryOrVolumeFallback: true,
                    allowMissingPendingPathContract: true);
            }
        }

        var recoverySnapshot = IssueConfirmationSnapshotWithResolvedIdentity(
            action: "recoverApply",
            targetPath: scan.ScannedPath,
            targetIdentity: scopeId,
            paramsFingerprint: HashRecoveryScanScope(scan.ScannedPath, scopeId, scan.Scope),
            forceDismount: false,
            approvedRecoveryItems: allItems);

        var resumeSnapshots = new Dictionary<string, ExecutionConfirmationSnapshot>(StringComparer.OrdinalIgnoreCase);
        foreach (var cp in scan.ResumeCheckpointsOrEmpty.Where(c => c.CanResume && File.Exists(c.CheckpointPath)))
        {
            var cpIdentity = ComputeCanonicalTargetKey(cp.CheckpointPath, allowDirectoryOrVolumeFallback: false);
            var effectiveVhdx = !string.IsNullOrWhiteSpace(cp.IsolatedWorkingVhdxPath) && File.Exists(cp.IsolatedWorkingVhdxPath)
                ? cp.IsolatedWorkingVhdxPath
                : cp.VhdxPath;
            if (!File.Exists(effectiveVhdx))
            {
                continue;
            }
            var vhdxIdentity = ComputeCanonicalTargetKey(effectiveVhdx, allowDirectoryOrVolumeFallback: false);
            // SR-20: Bind ALL forwarded resume parameters into the one-time snapshot fingerprint!
            var fp = HashResumeParameters(
                cp.CheckpointPath,
                cpIdentity,
                effectiveVhdx,
                vhdxIdentity,
                cp.TransactionId,
                restoreDriveLetter,
                stagingDirectory,
                preserveCheckpointOnCancel);
            resumeSnapshots[cp.CheckpointPath] = IssueConfirmationSnapshot(
                action: "resume",
                targetPath: cp.CheckpointPath,
                paramsFingerprint: fp,
                forceDismount: false,
                allowDirectoryOrVolumeFallback: false,
                subScope: cpIdentity);
        }

        return new
        {
            scannedPath = scan.ScannedPath,
            journals = scan.Journals,
            orphanStagingFiles = scan.OrphanStagingFiles,
            backupFiles = scan.BackupFiles,
            undoJournals = scan.UndoJournalsOrEmpty,
            resumeCheckpoints = scan.ResumeCheckpointsOrEmpty,
            scope = scan.Scope,
            recoveryConfirmationSnapshot = recoverySnapshot,
            resumeConfirmationSnapshots = resumeSnapshots
        };
    }

    /// <summary>
    /// SR-27: Enforces the exact same side-effect admission boundary as <see cref="WorkerIpcHandler"/>
    /// on App local non-elevated branches — any active volume lock probe (<c>ProbeActiveVolumeLock=true</c>)
    /// or read-only VHDX attach (<c>AttachReadOnly=true</c>) MUST execute via the privilege-hardened elevated
    /// Worker and is hard-refused on direct local pass-through!
    /// </summary>
    internal static void EnsureNoSideEffectLocalPassThrough(
        string action,
        bool attachReadOnly = false,
        bool probeActiveVolumeLock = false)
    {
        if (attachReadOnly)
        {
            throw new ElevationRequiredException(
                $"SIDE_EFFECT_PROBE_REQUIRES_HARDENED_WORKER: Local non-elevated '{action}' refuses AttachReadOnly=true because attaching a virtual disk has side effects; route through the privilege-hardened elevated Worker (SR-27).");
        }

        if (probeActiveVolumeLock)
        {
            throw new ElevationRequiredException(
                $"SIDE_EFFECT_PROBE_REQUIRES_HARDENED_WORKER: Local non-elevated '{action}' refuses ProbeActiveVolumeLock=true because FSCTL_LOCK_VOLUME has side effects; set UseElevatedWorker=true to execute through the privilege-hardened elevated Worker (SR-27).");
        }
    }

    private async Task DispatchActionAsync(
        BridgeRequest request,
        ActiveOperationTokens opTokens,
        CrossProcessTargetLease.CrossProcessTargetLeaseHandle? leaseHandle,
        InProcessTargetAdmission? admissionHandle,
        IReadOnlyList<string> leaseKeys,
        CancellationToken ct,
        CancellationToken pauseToken)
    {
        switch (request.Action.Trim().ToLowerInvariant())
        {
            case "env":
            {
                var data = await Task.Run(() =>
                {
                    var privs = _privilegeProvider();
                    var devDrive = _volumeService.QueryDevDriveStatus();
                    var autoAttach = _volumeService.GetAutoAttachVirtualDisks();
                    var tokenPrivs = PrivilegeManager.GetTokenPrivileges();
                    return new
                    {
                        osVersion = Environment.OSVersion.ToString(),
                        dotNetRuntime = Environment.Version.ToString(),
                        isAdministrator = privs.IsAdministrator,
                        privileges = privs,
                        tokenPrivileges = tokenPrivs,
                        devDriveStatus = devDrive,
                        autoAttachVirtualDisks = autoAttach,
                        workerExecutableExists = File.Exists(_workerExecutablePath),
                        systemTheme = _nativeServices.GetSystemTheme()
                    };
                }, ct).ConfigureAwait(false);
                PostSuccess(request.RequestId, data);
                return;
            }

            case "discover":
            {
                var report = await Task.Run(() => _discoveryService.Discover(ct), ct).ConfigureAwait(false);
                PostSuccess(request.RequestId, report);
                return;
            }

            case "inspect":
            {
                var p = IpcFrameCodec.DeserializePayload<BridgeInspectPayload>(request.Payload);
                if (ShouldElevateInspect(p.AttachReadOnly))
                {
                    var outcome = await ExecuteViaWorkerAsync(
                        request.RequestId,
                        IpcCommand.Inspect,
                        new IpcInspectPayload(p.VhdxPath, AttachReadOnly: true),
                        elevated: true,
                        ct).ConfigureAwait(false);
                    ForwardWorkerOutcome(request.RequestId, outcome, opTokens, leaseHandle, admissionHandle, leaseKeys, result =>
                    {
                        var report = result?.Deserialize<VhdxInspectionReport>(IpcFrameCodec.JsonOptions);
                        return BuildInspectEnvelope(report!);
                    });
                    return;
                }

                // SR-27: Never allow AttachReadOnly=true to pass through locally!
                EnsureNoSideEffectLocalPassThrough("inspect", attachReadOnly: p.AttachReadOnly);
                var localReport = await Task.Run(() => _orchestrator.Inspect(p.VhdxPath, attachReadOnlyIfDetached: false), ct).ConfigureAwait(false);
                PostSuccess(request.RequestId, BuildInspectEnvelope(localReport), WorkerTerminalState.Completed);
                return;
            }

            case "inspectlocks":
            {
                var p = IpcFrameCodec.DeserializePayload<BridgeInspectLocksPayload>(request.Payload);
                if (ShouldElevateInspectLocks(p.UseElevatedWorker))
                {
                    var outcome = await ExecuteViaWorkerAsync(
                        request.RequestId,
                        IpcCommand.InspectLocks,
                        new IpcInspectLocksPayload(p.VhdxOrVolumePath, p.StagingDirectory, p.ProbeActiveVolumeLock),
                        elevated: true,
                        ct).ConfigureAwait(false);
                    ForwardWorkerOutcome(request.RequestId, outcome, opTokens, leaseHandle, admissionHandle, leaseKeys, result =>
                    {
                        var rpt = result?.Deserialize<VhdxLockInspectionReport>(IpcFrameCodec.JsonOptions);
                        return rpt is not null ? BuildLockReportEnvelope(p.VhdxOrVolumePath, rpt, p.StagingDirectory) : (object?)result;
                    });
                    return;
                }

                // SR-27: Refuse side-effecting ProbeActiveVolumeLock=true on local non-elevated branch!
                EnsureNoSideEffectLocalPassThrough("inspectLocks", probeActiveVolumeLock: p.ProbeActiveVolumeLock);
                var lockReport = await Task.Run(() => _orchestrator.InspectLocks(p.VhdxOrVolumePath, p.StagingDirectory, probeActiveVolumeLock: false), ct).ConfigureAwait(false);
                PostSuccess(request.RequestId, BuildLockReportEnvelope(p.VhdxOrVolumePath, lockReport, p.StagingDirectory), WorkerTerminalState.Completed);
                return;
            }

            case "plandetach":
            {
                var p = IpcFrameCodec.DeserializePayload<BridgeDetachPayload>(request.Payload);
                var report = await Task.Run(() => _orchestrator.InspectLocks(p.VhdxPath, p.StagingDirectory, probeActiveVolumeLock: false), ct).ConfigureAwait(false);
                if (p.ForceDismount && !report.CanForceDismount)
                {
                    throw new InvalidOperationException(
                        $"CONFIRMATION_SNAPSHOT_DRIFT: Force dismount is blocked by safety guardrails ({string.Join("; ", report.ForceDismountSafetyBlockers)}).");
                }
                var targetId = ComputeCanonicalTargetKey(p.VhdxPath, allowDirectoryOrVolumeFallback: false);
                var fp = HashDetachParameters(
                    p.VhdxPath,
                    targetId,
                    p.ForceDismount,
                    report.CanForceDismount,
                    p.StagingDirectory,
                    p.TerminateUserProcesses,
                    p.ProcessTargetsToTerminate);
                var snap = IssueConfirmationSnapshot(
                    action: "detach",
                    targetPath: p.VhdxPath,
                    paramsFingerprint: fp,
                    forceDismount: p.ForceDismount,
                    allowDirectoryOrVolumeFallback: false,
                    canForceDismount: report.CanForceDismount,
                    subScope: p.ForceDismount ? "force" : "gentle");
                PostSuccess(request.RequestId, new
                {
                    lockReport = BuildLockReportEnvelope(p.VhdxPath, report, p.StagingDirectory),
                    confirmationSnapshot = snap
                }, WorkerTerminalState.Completed);
                return;
            }

            case "detach":
            {
                var p = IpcFrameCodec.DeserializePayload<BridgeDetachPayload>(request.Payload);
                var targetId = ComputeCanonicalTargetKey(p.VhdxPath, allowDirectoryOrVolumeFallback: false);
                var subScope = p.ForceDismount ? "force" : "gentle";

                // SR-20: Peek only to retrieve recorded CanForceDismount capability for gentle detach;
                // ForceDismount, StagingDirectory, TerminateUserProcesses, and ProcessTargetsToTerminate
                // MUST ALL strictly match the one-time host confirmation snapshot!
                var expectedCanForce = p.ForceDismount
                    ? true
                    : (_issuedSnapshots.TryGetValue(p.ConfirmationSnapshotId ?? string.Empty, out var peek)
                        ? peek.CanForceDismount
                        : true);

                var detachFp = HashDetachParameters(
                    p.VhdxPath,
                    targetId,
                    p.ForceDismount,
                    expectedCanForce,
                    p.StagingDirectory,
                    p.TerminateUserProcesses,
                    p.ProcessTargetsToTerminate);

                var snap = ConsumeAndValidateConfirmationSnapshotOrThrow(
                    p.ConfirmationSnapshotId,
                    "detach",
                    p.VhdxPath,
                    detachFp,
                    forceDismount: p.ForceDismount,
                    allowDirectoryOrVolumeFallback: false,
                    subScope: subScope);

                if (p.ForceDismount && !snap.CanForceDismount)
                {
                    throw new InvalidOperationException(
                        "CONFIRMATION_SNAPSHOT_DRIFT: Force dismount was blocked by safety guardrails in the approved lock inspection snapshot.");
                }

                var reqSid = ProcessSafetyGuard.TryGetCurrentUserOwnerSid();
                var reqSession = ProcessSafetyGuard.TryGetCurrentProcessSessionId();
                var stampedTargets = p.ProcessTargetsToTerminate is { Count: > 0 }
                    ? p.ProcessTargetsToTerminate
                        .Select(t => t with
                        {
                            RequestorOwnerSid = string.IsNullOrWhiteSpace(t.RequestorOwnerSid) ? reqSid : t.RequestorOwnerSid,
                            RequestorSessionId = t.RequestorSessionId ?? reqSession,
                            BoundVolumeGuidPaths = t.BoundVolumeGuidPaths is { Count: > 0 } ? t.BoundVolumeGuidPaths : snap.BoundVolumeGuidPaths
                        })
                        .ToList()
                    : p.ProcessTargetsToTerminate;

                var outcome = await ExecuteViaWorkerAsync(
                    request.RequestId,
                    IpcCommand.Detach,
                    new IpcDetachPayload(p.VhdxPath, p.ForceDismount, p.TerminateUserProcesses, stampedTargets, p.StagingDirectory, snap.BoundVolumeGuidPaths),
                    elevated: ShouldElevateDetach(),
                    ct).ConfigureAwait(false);
                ForwardWorkerOutcome(request.RequestId, outcome, opTokens, leaseHandle, admissionHandle, leaseKeys);
                return;
            }

            case "terminateprocess":
            {
                var p = IpcFrameCodec.DeserializePayload<BridgeTerminateProcessPayload>(request.Payload);
                if (string.IsNullOrWhiteSpace(p.TargetVhdxOrVolumePath)
                    || !IpcFrameCodec.TryParseFileTimeText(p.CreationTimeFileTime, out var parsedFileTime))
                {
                    throw new ArgumentException("Verified process termination requires non-empty targetVhdxOrVolumePath and a valid unsigned decimal 64-bit creationTimeFileTime string.");
                }

                var canonicalFt = IpcFrameCodec.FormatFileTimeText(parsedFileTime);
                var targetId = ComputeCanonicalTargetKey(p.TargetVhdxOrVolumePath, allowDirectoryOrVolumeFallback: true);
                var procKey = $"{p.ProcessId}:{canonicalFt}";
                var fp = HashTerminateProcessParameters(p.TargetVhdxOrVolumePath, targetId, p.ProcessId, canonicalFt, p.ExpectedProcessName, p.StagingDirectory);
                var termSnap = ConsumeAndValidateConfirmationSnapshotOrThrow(
                    p.ConfirmationSnapshotId,
                    "terminateProcess",
                    p.TargetVhdxOrVolumePath,
                    fp,
                    forceDismount: false,
                    allowDirectoryOrVolumeFallback: true,
                    subScope: procKey);

                var reqSid = ProcessSafetyGuard.TryGetCurrentUserOwnerSid();
                var reqSession = ProcessSafetyGuard.TryGetCurrentProcessSessionId();

                if (p.UseElevatedWorker)
                {
                    var outcome = await ExecuteViaWorkerAsync(
                        request.RequestId,
                        IpcCommand.TerminateProcess,
                        new IpcTerminateProcessPayload(
                            p.TargetVhdxOrVolumePath,
                            p.ProcessId,
                            canonicalFt,
                            p.ExpectedProcessName,
                            p.StagingDirectory,
                            RequestorOwnerSid: reqSid,
                            RequestorSessionId: reqSession,
                            BoundVolumeGuidPaths: termSnap.BoundVolumeGuidPaths),
                        elevated: true,
                        ct).ConfigureAwait(false);
                    ForwardWorkerOutcome(request.RequestId, outcome, opTokens, leaseHandle, admissionHandle, leaseKeys);
                    return;
                }

                var target = new TerminateProcessTarget(
                    p.ProcessId,
                    parsedFileTime,
                    p.ExpectedProcessName,
                    RequestorOwnerSid: reqSid,
                    RequestorSessionId: reqSession,
                    BoundVolumeGuidPaths: termSnap.BoundVolumeGuidPaths);
                var termOutcome = await Task.Run(() => _orchestrator.TerminateOccupyingProcess(p.TargetVhdxOrVolumePath, target, p.StagingDirectory, ct), ct).ConfigureAwait(false);
                PostSuccess(request.RequestId, termOutcome, WorkerTerminalState.Completed);
                return;
            }

            case "plancompact":
            {
                var p = IpcFrameCodec.DeserializePayload<BridgeCompactPayload>(request.Payload);
                var targetId = ComputeCanonicalTargetKey(p.VhdxPath, allowDirectoryOrVolumeFallback: false);
                var snapshot = IssueConfirmationSnapshot("compact", p.VhdxPath, HashCompactParameters(p, targetId), p.ForceDismount);
                if (p.UseElevatedWorker)
                {
                    var outcome = await ExecuteViaWorkerAsync(
                        request.RequestId,
                        IpcCommand.PlanCompact,
                        new IpcCompactPayload(p.VhdxPath, p.ReTrimBeforeCompact, p.ZeroScan, p.ForceDismount, p.ProbeActiveVolumeLock),
                        elevated: true,
                        ct).ConfigureAwait(false);
                    ForwardWorkerOutcome(request.RequestId, outcome, opTokens, leaseHandle, admissionHandle, leaseKeys, result =>
                    {
                        var planObj = result?.Deserialize<CompactPlan>(IpcFrameCodec.JsonOptions);
                        var lockEnv = planObj?.LockReport is not null ? BuildLockReportEnvelope(p.VhdxPath, planObj.LockReport, stagingDirectory: null) : null;
                        return new { plan = planObj, confirmationSnapshot = snapshot, vhdxPath = planObj?.VhdxPath, inspection = planObj?.Inspection, reTrimPlanned = planObj?.ReTrimPlanned, zeroScanPlanned = planObj?.ZeroScanPlanned, requiresElevation = planObj?.RequiresElevation, occupyingProcesses = planObj?.OccupyingProcesses, blockers = planObj?.Blockers, warnings = planObj?.Warnings, steps = planObj?.Steps, forceDismountEnabled = planObj?.ForceDismountEnabled, lockReport = lockEnv ?? (object?)planObj?.LockReport, canProceed = planObj?.CanProceed };
                    });
                    return;
                }

                // SR-27: Refuse side-effecting ProbeActiveVolumeLock=true on local non-elevated planCompact branch!
                EnsureNoSideEffectLocalPassThrough("planCompact", probeActiveVolumeLock: p.ProbeActiveVolumeLock);
                var plan = await Task.Run(() => _orchestrator.PlanCompact(
                    new CompactWorkflowOptions(p.VhdxPath, p.ReTrimBeforeCompact, p.ZeroScan, p.ForceDismount, ProbeActiveVolumeLock: false), ct), ct).ConfigureAwait(false);
                var localLockEnv = plan.LockReport is not null ? BuildLockReportEnvelope(p.VhdxPath, plan.LockReport, stagingDirectory: null) : null;
                PostSuccess(request.RequestId, new
                {
                    plan,
                    confirmationSnapshot = snapshot,
                    vhdxPath = plan.VhdxPath,
                    inspection = plan.Inspection,
                    reTrimPlanned = plan.ReTrimPlanned,
                    zeroScanPlanned = plan.ZeroScanPlanned,
                    requiresElevation = plan.RequiresElevation,
                    occupyingProcesses = plan.OccupyingProcesses,
                    blockers = plan.Blockers,
                    warnings = plan.Warnings,
                    steps = plan.Steps,
                    forceDismountEnabled = plan.ForceDismountEnabled,
                    lockReport = localLockEnv ?? (object?)plan.LockReport,
                    canProceed = plan.CanProceed
                }, WorkerTerminalState.Completed);
                return;
            }

            case "planshrink":
            {
                var p = IpcFrameCodec.DeserializePayload<BridgeShrinkPayload>(request.Payload);
                var parsed = ResolveTargetSize(p);
                var targetId = ComputeCanonicalTargetKey(p.VhdxPath, allowDirectoryOrVolumeFallback: false);
                var snapshot = IssueConfirmationSnapshot("shrink", p.VhdxPath, HashShrinkParameters(p, targetId, parsed.Bytes), p.ForceDismount);

                if (p.UseElevatedWorker)
                {
                    var ipcPayload = new IpcShrinkPayload(
                        VhdxPath: p.VhdxPath,
                        TargetVirtualSizeBytes: parsed.Bytes,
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
                        ForceDismount: p.ForceDismount,
                        ProbeActiveVolumeLock: p.ProbeActiveVolumeLock);

                    var outcome = await ExecuteViaWorkerAsync(
                        request.RequestId,
                        IpcCommand.PlanShrink,
                        ipcPayload,
                        elevated: true,
                        ct).ConfigureAwait(false);

                    ForwardWorkerOutcome(request.RequestId, outcome, opTokens, leaseHandle, admissionHandle, leaseKeys, result =>
                    {
                        var planObj = result?.Deserialize<ShrinkPlan>(IpcFrameCodec.JsonOptions);
                        var lockEnv = planObj?.LockReport is not null ? BuildLockReportEnvelope(p.VhdxPath, planObj.LockReport, p.StagingDirectory) : null;
                        return new
                        {
                            requestedSize = parsed,
                            plan = result,
                            confirmationSnapshot = snapshot,
                            lockReportWithSnapshots = lockEnv
                        };
                    });
                    return;
                }

                // SR-27: Refuse side-effecting ProbeActiveVolumeLock=true on local non-elevated planShrink branch!
                EnsureNoSideEffectLocalPassThrough("planShrink", probeActiveVolumeLock: p.ProbeActiveVolumeLock);
                var opts = new ShrinkWorkflowOptions(
                    VhdxPath: p.VhdxPath,
                    TargetVirtualSizeBytes: parsed.Bytes,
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
                    ForceDismount: p.ForceDismount,
                    ProbeActiveVolumeLock: false);

                var localPlan = await Task.Run(() => _orchestrator.PlanShrink(opts, ct), ct).ConfigureAwait(false);
                var localLockEnv = localPlan.LockReport is not null ? BuildLockReportEnvelope(p.VhdxPath, localPlan.LockReport, p.StagingDirectory) : null;
                PostSuccess(request.RequestId, new
                {
                    requestedSize = parsed,
                    plan = localPlan,
                    confirmationSnapshot = snapshot,
                    lockReportWithSnapshots = localLockEnv
                }, WorkerTerminalState.Completed);
                return;
            }

            case "compact":
            {
                var p = IpcFrameCodec.DeserializePayload<BridgeCompactPayload>(request.Payload);
                var targetId = ComputeCanonicalTargetKey(p.VhdxPath, allowDirectoryOrVolumeFallback: false);
                _ = ConsumeAndValidateConfirmationSnapshotOrThrow(
                    p.ConfirmationSnapshotId,
                    "compact",
                    p.VhdxPath,
                    HashCompactParameters(p, targetId),
                    p.ForceDismount);
                var inspect = await Task.Run(() => _orchestrator.Inspect(p.VhdxPath, attachReadOnlyIfDetached: false), ct).ConfigureAwait(false);
                var needElevation = p.UseElevatedWorker || ShouldElevateCompact(p.ReTrimBeforeCompact, inspect.WasAlreadyAttached);

                var outcome = await ExecuteViaWorkerAsync(
                    request.RequestId,
                    IpcCommand.Compact,
                    new IpcCompactPayload(p.VhdxPath, p.ReTrimBeforeCompact, p.ZeroScan, p.ForceDismount, p.ProbeActiveVolumeLock),
                    elevated: needElevation,
                    ct).ConfigureAwait(false);

                ForwardWorkerOutcome(request.RequestId, outcome, opTokens, leaseHandle, admissionHandle, leaseKeys);
                return;
            }

            case "shrink":
            {
                var p = IpcFrameCodec.DeserializePayload<BridgeShrinkPayload>(request.Payload);
                var parsed = ResolveTargetSize(p);
                var targetId = ComputeCanonicalTargetKey(p.VhdxPath, allowDirectoryOrVolumeFallback: false);
                _ = ConsumeAndValidateConfirmationSnapshotOrThrow(
                    p.ConfirmationSnapshotId,
                    "shrink",
                    p.VhdxPath,
                    HashShrinkParameters(p, targetId, parsed.Bytes),
                    p.ForceDismount);
                var inspect = await Task.Run(() => _orchestrator.Inspect(p.VhdxPath, attachReadOnlyIfDetached: false), ct).ConfigureAwait(false);
                var needElevation = p.UseElevatedWorker || ShouldElevateShrink(p.Strategy, inspect.WasAlreadyAttached, inspect.ReFsInPlaceSummary);

                var ipcPayload = new IpcShrinkPayload(
                    VhdxPath: p.VhdxPath,
                    TargetVirtualSizeBytes: parsed.Bytes,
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
                    ForceDismount: p.ForceDismount,
                    ProbeActiveVolumeLock: p.ProbeActiveVolumeLock);

                var outcome = await ExecuteViaWorkerAsync(
                    request.RequestId,
                    IpcCommand.Shrink,
                    ipcPayload,
                    elevated: needElevation,
                    ct,
                    pauseToken).ConfigureAwait(false);

                ForwardWorkerOutcome(request.RequestId, outcome, opTokens, leaseHandle, admissionHandle, leaseKeys);
                return;
            }

            case "planresume":
            {
                var p = IpcFrameCodec.DeserializePayload<BridgeResumePayload>(request.Payload);
                var cpPath = ShrinkResumeCheckpoint.TryFindForVhdx(p.CheckpointOrVhdxPath, p.StagingDirectory)
                    ?? throw new FileNotFoundException(
                        $"No resumable checkpoint (.shrink-resume.json) found for '{p.CheckpointOrVhdxPath}'.",
                        p.CheckpointOrVhdxPath);
                var cp = ShrinkResumeCheckpoint.Load(cpPath);
                var effectivePath = cp.EffectiveVhdxPath;
                var cpIdentity = ComputeCanonicalTargetKey(cpPath, allowDirectoryOrVolumeFallback: false);
                var targetVhdxId = ComputeCanonicalTargetKey(effectivePath, allowDirectoryOrVolumeFallback: false);
                var txId = cp.TransactionId != Guid.Empty ? cp.TransactionId.ToString("D") : null;
                var resumeFp = HashResumeParameters(
                    cpPath,
                    cpIdentity,
                    effectivePath,
                    targetVhdxId,
                    txId,
                    p.RestoreDriveLetter,
                    p.StagingDirectory,
                    p.PreserveCheckpointOnCancel);
                var snap = IssueConfirmationSnapshot(
                    action: "resume",
                    targetPath: cpPath,
                    paramsFingerprint: resumeFp,
                    forceDismount: false,
                    allowDirectoryOrVolumeFallback: false,
                    subScope: cpIdentity);
                PostSuccess(request.RequestId, new
                {
                    checkpointPath = cpPath,
                    targetVhdxPath = effectivePath,
                    confirmationSnapshot = snap
                }, WorkerTerminalState.Completed);
                return;
            }

            case "resume":
            {
                var p = IpcFrameCodec.DeserializePayload<BridgeResumePayload>(request.Payload);
                var cpPath = ShrinkResumeCheckpoint.TryFindForVhdx(p.CheckpointOrVhdxPath, p.StagingDirectory)
                    ?? throw new FileNotFoundException(
                        $"No resumable checkpoint (.shrink-resume.json) found for '{p.CheckpointOrVhdxPath}'.",
                        p.CheckpointOrVhdxPath);
                var cp = ShrinkResumeCheckpoint.Load(cpPath);
                var effectivePath = cp.EffectiveVhdxPath;
                var cpIdentity = ComputeCanonicalTargetKey(cpPath, allowDirectoryOrVolumeFallback: false);
                var targetVhdxId = ComputeCanonicalTargetKey(effectivePath, allowDirectoryOrVolumeFallback: false);
                var txId = cp.TransactionId != Guid.Empty ? cp.TransactionId.ToString("D") : null;
                var resumeFp = HashResumeParameters(
                    cpPath,
                    cpIdentity,
                    effectivePath,
                    targetVhdxId,
                    txId,
                    p.RestoreDriveLetter,
                    p.StagingDirectory,
                    p.PreserveCheckpointOnCancel);
                _ = ConsumeAndValidateConfirmationSnapshotOrThrow(
                    p.ConfirmationSnapshotId,
                    "resume",
                    cpPath,
                    resumeFp,
                    forceDismount: false,
                    allowDirectoryOrVolumeFallback: false,
                    subScope: cpIdentity);

                var isAttached = File.Exists(effectivePath) && !string.IsNullOrEmpty(_vhdxService.TryGetPhysicalPath(effectivePath));
                var needElevation = p.UseElevatedWorker || ShouldElevateResume(isAttached, cp.WasAlreadyAttached, p.RestoreDriveLetter);

                var ipcPayload = new IpcResumePayload(
                    CheckpointOrVhdxPath: cpPath,
                    RestoreDriveLetter: p.RestoreDriveLetter,
                    StagingDirectory: p.StagingDirectory,
                    PreserveCheckpointOnCancel: p.PreserveCheckpointOnCancel);

                var outcome = await ExecuteViaWorkerAsync(
                    request.RequestId,
                    IpcCommand.Resume,
                    ipcPayload,
                    elevated: needElevation,
                    ct,
                    pauseToken).ConfigureAwait(false);

                ForwardWorkerOutcome(request.RequestId, outcome, opTokens, leaseHandle, admissionHandle, leaseKeys);
                return;
            }

            case "recoverscan":
            {
                var p = IpcFrameCodec.DeserializePayload<BridgeRecoverScanPayload>(request.Payload);
                var scan = await Task.Run(() => _recoveryService.Scan(p.Path, p.Recursive), ct).ConfigureAwait(false);
                PostSuccess(
                    request.RequestId,
                    BuildRecoveryScanEnvelope(scan, p.RestoreDriveLetter, p.StagingDirectory, p.PreserveCheckpointOnCancel),
                    WorkerTerminalState.Completed);
                return;
            }

            case "recoverapply":
            case "rollback":
            case "restoreisolationanchor":
            {
                var p = IpcFrameCodec.DeserializePayload<BridgeRecoverApplyPayload>(request.Payload);
                var isAnchorOnlyAction = request.Action.Equals("restoreisolationanchor", StringComparison.OrdinalIgnoreCase);

                // SR-21: Strictly require an explicit identity-bound RecoveryApprovalManifest (no wide-scope rescan fallback!)
                if (p.ApprovedManifest is null || p.ApprovedManifest.ApprovedItems is not { Count: > 0 } approvedItems)
                {
                    throw new ArgumentException(
                        "RECOVERY_MANIFEST_REQUIRED: recoverApply/restoreIsolationAnchor requires an explicit identity-bound RecoveryApprovalManifest with non-empty ApprovedItems.");
                }

                if (approvedItems.Any(i => string.IsNullOrWhiteSpace(i.Path) || string.IsNullOrWhiteSpace(i.ArtifactFileIdentity)))
                {
                    throw new ArgumentException(
                        "RECOVERY_MANIFEST_REQUIRED: Every item in approvedManifest.approvedItems must include both path and artifactFileIdentity.");
                }

                if (isAnchorOnlyAction && approvedItems.Any(i => i.ApprovedAction != RecoveryApprovedAction.RestoreIsolatedCheckpoint))
                {
                    throw new ArgumentException(
                        "CONFIRMATION_SNAPSHOT_DRIFT: restoreIsolationAnchor accepts ONLY RestoreIsolatedCheckpoint approved items.");
                }

                // SR-20: Consume host-issued one-time recovery confirmation snapshot and verify approvedItems is an exact subset!
                if (string.IsNullOrWhiteSpace(p.ConfirmationSnapshotId))
                {
                    throw new UnauthorizedAccessException(
                        "CONFIRMATION_SNAPSHOT_REQUIRED: recoverApply/restoreIsolationAnchor requires a host-issued one-time ConfirmationSnapshotId from recoverScan.");
                }

                var snap = ConsumeRecoverySnapshotAndVerifySubsetOrThrow(p.ConfirmationSnapshotId, approvedItems);

                // Check elevation strictly against the verified user-approved items (never widen scope!)
                var anyAttached = await Task.Run(() =>
                {
                    foreach (var item in approvedItems)
                    {
                        var full = Path.GetFullPath(item.Path);
                        if (!File.Exists(full)) continue;
                        if (item.ApprovedAction == RecoveryApprovedAction.CleanupStagingFile)
                        {
                            if (!string.IsNullOrEmpty(_vhdxService.TryGetPhysicalPath(full))) return true;
                        }
                        else if (item.ApprovedAction == RecoveryApprovedAction.RollbackUndoJournal)
                        {
                            var uItem = _recoveryService.Scan(full).UndoJournalsOrEmpty.FirstOrDefault();
                            if (uItem is { TargetIsAttached: true }) return true;
                        }
                        else if (item.ApprovedAction == RecoveryApprovedAction.RollbackSwapJournal)
                        {
                            var jItem = _recoveryService.Scan(full).Journals.FirstOrDefault();
                            if (jItem is { OriginalExists: true } && !string.IsNullOrEmpty(_vhdxService.TryGetPhysicalPath(jItem.Journal.OriginalPath))) return true;
                        }
                        else if (item.ApprovedAction == RecoveryApprovedAction.RestoreIsolatedCheckpoint)
                        {
                            var cpItem = _recoveryService.Scan(full).ResumeCheckpointsOrEmpty.FirstOrDefault();
                            if (cpItem is { TargetIsAttached: true }) return true;
                        }
                    }
                    return false;
                }, ct).ConfigureAwait(false);

                var outcome = await ExecuteViaWorkerAsync(
                    request.RequestId,
                    IpcCommand.RecoverApply,
                    new IpcRecoverApplyPayload(snap.TargetPath, p.Recursive, p.Rollback, p.CleanupStaging, p.DeleteJournal, p.ApprovedManifest),
                    elevated: p.Elevated || anyAttached,
                    ct).ConfigureAwait(false);

                ForwardWorkerOutcome(request.RequestId, outcome, opTokens, leaseHandle, admissionHandle, leaseKeys);
                return;
            }

            case "pickvhdxfile":
            {
                var p = request.Payload is not null
                    ? IpcFrameCodec.DeserializePayload<BridgePickPayload>(request.Payload)
                    : new BridgePickPayload();
                var selected = await _nativeServices.PickVhdxFileAsync(p.InitialDirectory).ConfigureAwait(false);
                PostSuccess(request.RequestId, new { path = selected });
                return;
            }

            case "pickdirectory":
            {
                var p = request.Payload is not null
                    ? IpcFrameCodec.DeserializePayload<BridgePickPayload>(request.Payload)
                    : new BridgePickPayload();
                var selected = await _nativeServices.PickDirectoryAsync(p.InitialDirectory).ConfigureAwait(false);
                PostSuccess(request.RequestId, new { path = selected });
                return;
            }

            case "revealinexplorer":
            {
                var p = IpcFrameCodec.DeserializePayload<BridgeRevealPayload>(request.Payload);
                var safePath = ValidateRevealPath(p.Path);
                _nativeServices.RevealInExplorer(safePath);
                PostSuccess(request.RequestId, new { revealed = safePath });
                return;
            }

            case "gettheme":
            {
                PostSuccess(request.RequestId, new { theme = _nativeServices.GetSystemTheme() });
                return;
            }

            case "settitlebartheme":
            {
                var p = IpcFrameCodec.DeserializePayload<BridgeThemePayload>(request.Payload);
                var normalized = p.Theme.Equals("dark", StringComparison.OrdinalIgnoreCase) ? "dark" : "light";
                _nativeServices.ApplyTitleBarTheme(normalized);
                PostSuccess(request.RequestId, new { theme = normalized });
                return;
            }

            default:
                PostError(request.RequestId, 2, "UNKNOWN_ACTION", $"Unsupported bridge action '{request.Action}'.");
                return;
        }
    }

    private ExecutionConfirmationSnapshot ConsumeRecoverySnapshotAndVerifySubsetOrThrow(
        string snapshotId,
        IReadOnlyList<RecoveryApprovedItem> requestedItems)
    {
        if (!_issuedSnapshots.TryRemove(snapshotId, out var snap))
        {
            if (_consumedSnapshotIds.ContainsKey(snapshotId))
            {
                throw new UnauthorizedAccessException(
                    $"CONFIRMATION_SNAPSHOT_REPLAY: Recovery confirmation snapshot '{snapshotId}' was already consumed and cannot be replayed. Re-run recoverScan first.");
            }

            throw new InvalidOperationException(
                $"CONFIRMATION_SNAPSHOT_DRIFT: Recovery confirmation snapshot '{snapshotId}' is missing or expired. Re-run recoverScan before executing.");
        }

        _consumedSnapshotIds[snapshotId] = DateTimeOffset.UtcNow;

        if (!string.Equals(snap.Action, "recoverApply", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                $"CONFIRMATION_SNAPSHOT_DRIFT: Snapshot '{snapshotId}' belongs to action '{snap.Action}', not 'recoverApply'.");
        }

        var scopeKey = BuildSnapshotScopeKey("recoverApply", snap.TargetFileIdentity);
        if (!_latestGenerationByScope.TryGetValue(scopeKey, out var latestGen) || snap.PlanGeneration != latestGen)
        {
            throw new InvalidOperationException(
                $"CONFIRMATION_SNAPSHOT_DRIFT: Recovery snapshot '{snapshotId}' (generation {snap.PlanGeneration}) was superseded by newer scan generation {latestGen}.");
        }

        var allowed = snap.ApprovedRecoveryItems ?? Array.Empty<RecoveryApprovedItem>();
        foreach (var req in requestedItems)
        {
            var reqPath = Path.GetFullPath(req.Path);
            var matched = allowed.Any(a =>
                a.ApprovedAction == req.ApprovedAction
                && string.Equals(Path.GetFullPath(a.Path), reqPath, StringComparison.OrdinalIgnoreCase)
                && string.Equals(a.ArtifactFileIdentity, req.ArtifactFileIdentity, StringComparison.OrdinalIgnoreCase)
                && string.Equals(a.TransactionId ?? string.Empty, req.TransactionId ?? string.Empty, StringComparison.OrdinalIgnoreCase)
                && string.Equals(
                    string.IsNullOrWhiteSpace(a.TargetPath) ? string.Empty : Path.GetFullPath(a.TargetPath),
                    string.IsNullOrWhiteSpace(req.TargetPath) ? string.Empty : Path.GetFullPath(req.TargetPath),
                    StringComparison.OrdinalIgnoreCase)
                && string.Equals(a.TargetFileIdentity ?? string.Empty, req.TargetFileIdentity ?? string.Empty, StringComparison.OrdinalIgnoreCase));

            if (!matched)
            {
                throw new InvalidOperationException(
                    $"CONFIRMATION_SNAPSHOT_DRIFT: Requested recovery item '{reqPath}' ({req.ApprovedAction}, identity={req.ArtifactFileIdentity}) is not present with matching identity in approved scan snapshot '{snapshotId}'.");
            }
        }

        return snap;
    }

    private Task<WorkerExecutionOutcome> ExecuteViaWorkerAsync(
        string requestId,
        IpcCommand command,
        object? payload,
        bool elevated,
        CancellationToken ct,
        CancellationToken pauseToken = default)
    {
        if (_workerExecutorOverride is not null)
        {
            return _workerExecutorOverride(command, payload, elevated, ct, pauseToken);
        }

        // SR-24: Host NEVER passes HostLeaseAcquired=true to let Worker run lock-free;
        // Worker itself always acquires and owns the real cross-session OS lock file!
        var launchOptions = new WorkerLaunchOptions(
            WorkerExecutablePath: _workerExecutablePath,
            Elevated: elevated,
            TokenDirectory: _tokenDirectory,
            HostLeaseAcquired: false);

        return _workerClient.ExecuteAsync(
            command,
            payload,
            launchOptions,
            onProgress: prog => PostMessage(new BridgeOutboundMessage("progress", RequestId: requestId, Progress: prog)),
            onLog: log => PostMessage(new BridgeOutboundMessage("log", RequestId: requestId, Log: log)),
            cancellationToken: ct,
            pauseToken: pauseToken);
    }

    private void ForwardWorkerOutcome(
        string requestId,
        WorkerExecutionOutcome outcome,
        ActiveOperationTokens opTokens,
        CrossProcessTargetLease.CrossProcessTargetLeaseHandle? leaseHandle,
        InProcessTargetAdmission? admissionHandle,
        IReadOnlyList<string> leaseKeys,
        Func<JsonElement?, object?>? transformResult = null)
    {
        opTokens.LastObservedTerminalState = outcome.TerminalState;
        opTokens.WorkerExitConfirmed = outcome.WorkerProcessExited;

        // SR-18 & SR-24 & R4-02: Retain in-process admission, OS lease (if available), AND persistent
        // cross-process .unknown-state.json barrier whenever worker terminal state is Unknown or WorkerStillRunning!
        if (!outcome.WorkerProcessExited
            || outcome.TerminalState is WorkerTerminalState.Unknown or WorkerTerminalState.WorkerStillRunning)
        {
            RetainUnknownWriterState(
                requestId,
                leaseHandle,
                admissionHandle,
                leaseKeys,
                action: opTokens.Action,
                terminalState: outcome.TerminalState,
                reason: outcome.ErrorMessage,
                workerProcessId: outcome.WorkerProcessId);
        }

        if (outcome.Success)
        {
            var data = transformResult is not null ? transformResult(outcome.Result) : outcome.Result;
            PostSuccess(requestId, data, outcome.TerminalState);
            return;
        }

        PostError(
            requestId,
            outcome.ExitCode,
            outcome.ErrorCode ?? "EXECUTION_FAILED",
            outcome.ErrorMessage ?? "Worker operation failed.",
            outcome.OccupyingProcesses,
            outcome.Result,
            outcome.TerminalState);
    }

    private static ParsedByteSize ResolveTargetSize(BridgeShrinkPayload payload)
    {
        if (!string.IsNullOrWhiteSpace(payload.TargetSizeInput))
        {
            return ByteSizeParser.Parse(payload.TargetSizeInput);
        }

        if (payload.TargetVirtualSizeBytes is > 0)
        {
            return new ParsedByteSize(
                payload.TargetVirtualSizeBytes.Value,
                payload.TargetVirtualSizeBytes.Value.ToString(),
                "B",
                IsDecimalUnit: false);
        }

        throw new ArgumentException("Either targetSizeInput or targetVirtualSizeBytes must be provided.");
    }

    private static object BuildInspectEnvelope(VhdxInspectionReport report)
    {
        var vol = report.Volumes.FirstOrDefault();
        ulong? minSafe = null;
        string basis;
        if (vol is null)
        {
            if (report.ReFsInPlaceSummary is { IsReFs: true, SupportsInPlaceShrink: true } probe)
            {
                const ulong containerBytes = 64UL * 1024 * 1024;
                minSafe = (ulong)(probe.ActiveDataContainers + probe.RedoLogBands + 12) * containerBytes + 64UL * 1024 * 1024;
                basis = $"ReFS {probe.Version} 离线只读原地估算（{probe.ActiveDataContainers} 个活跃数据容器 + {probe.RedoLogBands} 个 Redo Log 容器）";
            }
            else
            {
                basis = "未挂载卷；可点击「提权深度探测」只读挂载查看卷占用与安全收缩下限。";
            }
        }
        else if (report.ReFsInPlaceSummary is { IsReFs: true, SupportsInPlaceShrink: true } reFsProbe)
        {
            var isDevDrive = vol.DevDrive?.IsDevDrive == true;
            const ulong containerBytes = 64UL * 1024 * 1024;
            minSafe = (ulong)(reFsProbe.ActiveDataContainers + reFsProbe.RedoLogBands + 12) * containerBytes + 64UL * 1024 * 1024;
            if (isDevDrive && minSafe < IVolumeService.DevDriveMinimumBytes)
            {
                minSafe = IVolumeService.DevDriveMinimumBytes;
            }
            basis = isDevDrive
                ? $"ReFS {reFsProbe.Version} 原地缩容（Dev Drive 50 GiB 下限 / {reFsProbe.ActiveDataContainers} 个活跃容器）"
                : $"ReFS {reFsProbe.Version} 原地缩容（{reFsProbe.ActiveDataContainers} 个活跃容器 + {reFsProbe.RedoLogBands} 个 Redo Log 容器）";
        }
        else
        {
            var isDevDrive = vol.DevDrive?.IsDevDrive == true;
            minSafe = ShrinkOrchestrator.EstimateRebuildMinimumSafeBytes(vol.UsedBytes, isDevDrive);
            basis = isDevDrive
                ? "Dev Drive 50 GiB 最小限制 / 已用空间 + 10% + 256 MiB 元数据余量"
                : $"{vol.FileSystem} 重建安全下限（已用空间 + 10% + 256 MiB 元数据余量）";
        }

        return new
        {
            report,
            estimatedMinimumSafeVirtualSizeBytes = minSafe,
            minimumSafeBasis = basis
        };
    }

    private void PostSuccess(string requestId, object? data, WorkerTerminalState? terminalState = null) =>
        PostMessage(new BridgeOutboundMessage(
            Type: "response",
            RequestId: requestId,
            Ok: true,
            ExitCode: 0,
            Data: data is JsonElement je ? je : IpcFrameCodec.SerializePayloadToElement(data),
            TerminalState: terminalState));

    private void PostError(
        string? requestId,
        int exitCode,
        string errorCode,
        string message,
        IReadOnlyList<OccupyingProcessInfo>? occupyingProcesses = null,
        JsonElement? data = null,
        WorkerTerminalState? terminalState = null) =>
        PostMessage(new BridgeOutboundMessage(
            Type: "response",
            RequestId: requestId,
            Ok: false,
            Data: data,
            ExitCode: exitCode,
            ErrorCode: errorCode,
            ErrorMessage: message,
            OccupyingProcesses: occupyingProcesses,
            TerminalState: terminalState));

    private void PostMessage(BridgeOutboundMessage message)
    {
        var json = JsonSerializer.Serialize(message, IpcFrameCodec.JsonOptions);
        _postMessageJson(json);
    }

    public void Dispose()
    {
        BeginShutdown();
        CancelAllOperations();
        foreach (var kv in _activeOperations)
        {
            kv.Value.Dispose();
        }
        _activeOperations.Clear();

        // SR-18 & SR-24: NEVER release retained Unknown / WorkerStillRunning leases or admissions during teardown!
        // Keeping these locks active guarantees no concurrent writer can slip onto an unsettled target while
        // the host is shutting down or after an unconfirmed worker exit.
    }
}
