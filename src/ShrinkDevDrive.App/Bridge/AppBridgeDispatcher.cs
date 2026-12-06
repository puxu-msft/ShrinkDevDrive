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
        "rollback"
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
    private readonly ConcurrentDictionary<string, ActiveOperationTokens> _activeOperations = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, CrossProcessTargetLease.CrossProcessTargetLeaseHandle> _retainedUnknownLeases = new(StringComparer.Ordinal);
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
    }

    public bool HasActiveOperations => !_activeOperations.IsEmpty;

    public bool HasActiveMutatingOperations => _activeOperations.Values.Any(v => MutatingActions.Contains(v.Action));

    public bool IsShuttingDown => Volatile.Read(ref _shuttingDown) != 0;

    public bool HasUnsettledOrRunningWorkers => !_retainedUnknownLeases.IsEmpty;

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

            // SR-24: Acquire cross-process named-mutex target lease (keyed by OS FileIdentity + linked sidecar targets)
            // for ALL mutating actions across App, Worker, and CLI!
            if (isMutating)
            {
                var leaseKeys = ResolveLeaseKeysForRequest(request);
                if (leaseKeys.Count > 0)
                {
                    if (!CrossProcessTargetLease.TryAcquire(leaseKeys, out leaseHandle, out var conflictingKey))
                    {
                        PostError(
                            request.RequestId,
                            4,
                            "TARGET_OPERATION_IN_PROGRESS",
                            $"Target disk/artifact ({conflictingKey}) already has an active mutating operation in this or another ShrinkDevDrive process. Wait for it to finish before starting '{request.Action}'.",
                            terminalState: WorkerTerminalState.Rejected);
                        return;
                    }
                }
            }

            using var executionLeaseScope = leaseHandle is { LockedKeys.Count: > 0 }
                ? CrossProcessTargetLease.EnterExecutionScope(leaseHandle.LockedKeys)
                : null;

            await DispatchActionAsync(request, tokens, leaseHandle, tokens.CancelToken, tokens.PauseToken).ConfigureAwait(false);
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
            _activeOperations.TryRemove(new KeyValuePair<string, ActiveOperationTokens>(request.RequestId, tokens));
            tokens.MarkCompleted();
            tokens.Dispose();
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
        if (action is "recoverapply" or "rollback")
        {
            var p = IpcFrameCodec.DeserializePayload<BridgeRecoverApplyPayload>(request.Payload);
            return CrossProcessTargetLease.ExpandLeaseKeys(p.Path, p.ApprovedManifest);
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
        IReadOnlyList<RecoveryApprovedItem>? approvedRecoveryItems = null)
    {
        var full = targetPath.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase)
            ? targetPath.Trim()
            : Path.GetFullPath(targetPath);
        var identity = ComputeCanonicalTargetKey(full, allowDirectoryOrVolumeFallback);
        var generation = Interlocked.Increment(ref _planGeneration);
        var scopeKey = BuildSnapshotScopeKey(action, identity, subScope);
        _latestGenerationByScope[scopeKey] = generation;

        var snapshot = new ExecutionConfirmationSnapshot(
            SnapshotId: Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant(),
            Action: action,
            TargetPath: full,
            TargetFileIdentity: identity,
            ParametersFingerprint: paramsFingerprint,
            ForceDismount: forceDismount,
            CreatedUtc: DateTimeOffset.UtcNow,
            PlanGeneration: generation,
            CanForceDismount: canForceDismount,
            ApprovedRecoveryItems: approvedRecoveryItems);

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

    private static string HashDetachParameters(string vhdxPath, string targetFileIdentity, bool canForceDismount)
    {
        var canonical = string.Join('|',
            "detach",
            Path.GetFullPath(vhdxPath).ToUpperInvariant(),
            targetFileIdentity,
            canForceDismount);
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(canonical))).ToLowerInvariant();
    }

    private static string HashTerminateProcessParameters(
        string targetPath,
        string targetFileIdentity,
        int processId,
        string creationTimeFileTimeText,
        string? expectedProcessName)
    {
        var canonical = string.Join('|',
            "terminateProcess",
            targetPath.Trim().ToUpperInvariant(),
            targetFileIdentity,
            processId,
            creationTimeFileTimeText.Trim(),
            expectedProcessName?.Trim().ToUpperInvariant() ?? string.Empty);
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(canonical))).ToLowerInvariant();
    }

    private static string HashResumeParameters(
        string checkpointPath,
        string checkpointIdentity,
        string targetVhdxPath,
        string targetIdentity,
        string? transactionId)
    {
        var canonical = string.Join('|',
            "resume",
            Path.GetFullPath(checkpointPath).ToUpperInvariant(),
            checkpointIdentity,
            Path.GetFullPath(targetVhdxPath).ToUpperInvariant(),
            targetIdentity,
            transactionId ?? string.Empty);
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

    private (ExecutionConfirmationSnapshot? DetachSnapshot, Dictionary<string, ExecutionConfirmationSnapshot> TerminateSnapshots) IssueLockActionSnapshots(
        string requestedTarget,
        VhdxLockInspectionReport report)
    {
        ExecutionConfirmationSnapshot? detachSnapshot = null;
        var terminateSnapshots = new Dictionary<string, ExecutionConfirmationSnapshot>(StringComparer.Ordinal);

        var detachTargetPath = !string.IsNullOrWhiteSpace(report.VhdxPath) ? report.VhdxPath : requestedTarget;
        if (!string.IsNullOrWhiteSpace(detachTargetPath) && File.Exists(detachTargetPath))
        {
            var detachTargetId = ComputeCanonicalTargetKey(detachTargetPath, allowDirectoryOrVolumeFallback: false);
            detachSnapshot = IssueConfirmationSnapshot(
                action: "detach",
                targetPath: detachTargetPath,
                paramsFingerprint: HashDetachParameters(detachTargetPath, detachTargetId, report.CanForceDismount),
                forceDismount: false,
                allowDirectoryOrVolumeFallback: false,
                canForceDismount: report.CanForceDismount);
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
                var fp = HashTerminateProcessParameters(termTargetPath, termTargetId, proc.ProcessId, ftText, proc.ProcessName);
                terminateSnapshots[procKey] = IssueConfirmationSnapshot(
                    action: "terminateProcess",
                    targetPath: termTargetPath,
                    paramsFingerprint: fp,
                    forceDismount: false,
                    allowDirectoryOrVolumeFallback: true,
                    subScope: procKey);
            }
        }

        return (detachSnapshot, terminateSnapshots);
    }

    private object BuildLockReportEnvelope(string requestedTarget, VhdxLockInspectionReport report)
    {
        var (detachSnap, termSnaps) = IssueLockActionSnapshots(requestedTarget, report);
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
            detachConfirmationSnapshot = detachSnap,
            terminateConfirmationSnapshots = termSnaps
        };
    }

    private object BuildRecoveryScanEnvelope(RecoveryScanResult scan)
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

        // Also include all cleanable stale undo journals and stale checkpoints when user chooses cleanup-only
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

        var scopeId = ComputeCanonicalTargetKey(scan.ScannedPath, allowDirectoryOrVolumeFallback: true);
        var recoverySnapshot = IssueConfirmationSnapshot(
            action: "recoverApply",
            targetPath: scan.ScannedPath,
            paramsFingerprint: HashRecoveryScanScope(scan.ScannedPath, scopeId, scan.Scope),
            forceDismount: false,
            allowDirectoryOrVolumeFallback: true,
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
            var fp = HashResumeParameters(cp.CheckpointPath, cpIdentity, effectiveVhdx, vhdxIdentity, cp.TransactionId);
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

    private async Task DispatchActionAsync(
        BridgeRequest request,
        ActiveOperationTokens opTokens,
        CrossProcessTargetLease.CrossProcessTargetLeaseHandle? leaseHandle,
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
                        hostLeaseAcquired: false,
                        ct).ConfigureAwait(false);
                    ForwardWorkerOutcome(request.RequestId, outcome, opTokens, leaseHandle, result =>
                    {
                        var report = result?.Deserialize<VhdxInspectionReport>(IpcFrameCodec.JsonOptions);
                        return BuildInspectEnvelope(report!);
                    });
                    return;
                }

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
                        hostLeaseAcquired: false,
                        ct).ConfigureAwait(false);
                    ForwardWorkerOutcome(request.RequestId, outcome, opTokens, leaseHandle, result =>
                    {
                        var rpt = result?.Deserialize<VhdxLockInspectionReport>(IpcFrameCodec.JsonOptions);
                        return rpt is not null ? BuildLockReportEnvelope(p.VhdxOrVolumePath, rpt) : (object?)result;
                    });
                    return;
                }

                var lockReport = await Task.Run(() => _orchestrator.InspectLocks(p.VhdxOrVolumePath, p.StagingDirectory, p.ProbeActiveVolumeLock), ct).ConfigureAwait(false);
                PostSuccess(request.RequestId, BuildLockReportEnvelope(p.VhdxOrVolumePath, lockReport), WorkerTerminalState.Completed);
                return;
            }

            case "detach":
            {
                var p = IpcFrameCodec.DeserializePayload<BridgeDetachPayload>(request.Payload);
                if (p.TerminateUserProcesses || (p.ProcessTargetsToTerminate is { Count: > 0 }))
                {
                    throw new UnauthorizedAccessException(
                        "CONFIRMATION_SNAPSHOT_DRIFT: Detach bridge action cannot bulk-terminate processes; terminate individual processes via verified terminateProcess snapshots first.");
                }
                var targetId = ComputeCanonicalTargetKey(p.VhdxPath, allowDirectoryOrVolumeFallback: false);
                // Peek issued snapshot's CanForceDismount via validation: detach snapshot hashes (path, targetId, canForceDismount).
                // Try matching against canForceDismount=true first if ForceDismount requested, otherwise allow either true or false.
                ExecutionConfirmationSnapshot snap;
                if (p.ForceDismount)
                {
                    snap = ConsumeAndValidateConfirmationSnapshotOrThrow(
                        p.ConfirmationSnapshotId,
                        "detach",
                        p.VhdxPath,
                        HashDetachParameters(p.VhdxPath, targetId, canForceDismount: true),
                        forceDismount: false,
                        allowDirectoryOrVolumeFallback: false);
                    if (!snap.CanForceDismount)
                    {
                        throw new InvalidOperationException(
                            "CONFIRMATION_SNAPSHOT_DRIFT: Force dismount was blocked by safety guardrails in the approved lock inspection snapshot.");
                    }
                }
                else
                {
                    var expectedCanForce = _issuedSnapshots.TryGetValue(p.ConfirmationSnapshotId ?? string.Empty, out var peek)
                        ? peek.CanForceDismount
                        : true;
                    _ = ConsumeAndValidateConfirmationSnapshotOrThrow(
                        p.ConfirmationSnapshotId,
                        "detach",
                        p.VhdxPath,
                        HashDetachParameters(p.VhdxPath, targetId, expectedCanForce),
                        forceDismount: false,
                        allowDirectoryOrVolumeFallback: false);
                }

                var outcome = await ExecuteViaWorkerAsync(
                    request.RequestId,
                    IpcCommand.Detach,
                    new IpcDetachPayload(p.VhdxPath, p.ForceDismount, p.TerminateUserProcesses, p.ProcessTargetsToTerminate, p.StagingDirectory),
                    elevated: ShouldElevateDetach(),
                    hostLeaseAcquired: true,
                    ct).ConfigureAwait(false);
                ForwardWorkerOutcome(request.RequestId, outcome, opTokens, leaseHandle);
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
                var fp = HashTerminateProcessParameters(p.TargetVhdxOrVolumePath, targetId, p.ProcessId, canonicalFt, p.ExpectedProcessName);
                _ = ConsumeAndValidateConfirmationSnapshotOrThrow(
                    p.ConfirmationSnapshotId,
                    "terminateProcess",
                    p.TargetVhdxOrVolumePath,
                    fp,
                    forceDismount: false,
                    allowDirectoryOrVolumeFallback: true,
                    subScope: procKey);

                if (p.UseElevatedWorker)
                {
                    var outcome = await ExecuteViaWorkerAsync(
                        request.RequestId,
                        IpcCommand.TerminateProcess,
                        new IpcTerminateProcessPayload(p.TargetVhdxOrVolumePath, p.ProcessId, canonicalFt, p.ExpectedProcessName, p.StagingDirectory),
                        elevated: true,
                        hostLeaseAcquired: true,
                        ct).ConfigureAwait(false);
                    ForwardWorkerOutcome(request.RequestId, outcome, opTokens, leaseHandle);
                    return;
                }

                var target = new TerminateProcessTarget(p.ProcessId, parsedFileTime, p.ExpectedProcessName);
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
                        hostLeaseAcquired: false,
                        ct).ConfigureAwait(false);
                    ForwardWorkerOutcome(request.RequestId, outcome, opTokens, leaseHandle, result =>
                    {
                        var planObj = result?.Deserialize<CompactPlan>(IpcFrameCodec.JsonOptions);
                        var lockEnv = planObj?.LockReport is not null ? BuildLockReportEnvelope(p.VhdxPath, planObj.LockReport) : null;
                        return new { plan = planObj, confirmationSnapshot = snapshot, vhdxPath = planObj?.VhdxPath, inspection = planObj?.Inspection, reTrimPlanned = planObj?.ReTrimPlanned, zeroScanPlanned = planObj?.ZeroScanPlanned, requiresElevation = planObj?.RequiresElevation, occupyingProcesses = planObj?.OccupyingProcesses, blockers = planObj?.Blockers, warnings = planObj?.Warnings, steps = planObj?.Steps, forceDismountEnabled = planObj?.ForceDismountEnabled, lockReport = lockEnv ?? (object?)planObj?.LockReport, canProceed = planObj?.CanProceed };
                    });
                    return;
                }

                var plan = await Task.Run(() => _orchestrator.PlanCompact(
                    new CompactWorkflowOptions(p.VhdxPath, p.ReTrimBeforeCompact, p.ZeroScan, p.ForceDismount, p.ProbeActiveVolumeLock), ct), ct).ConfigureAwait(false);
                var localLockEnv = plan.LockReport is not null ? BuildLockReportEnvelope(p.VhdxPath, plan.LockReport) : null;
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
                        hostLeaseAcquired: false,
                        ct).ConfigureAwait(false);

                    ForwardWorkerOutcome(request.RequestId, outcome, opTokens, leaseHandle, result =>
                    {
                        var planObj = result?.Deserialize<ShrinkPlan>(IpcFrameCodec.JsonOptions);
                        var lockEnv = planObj?.LockReport is not null ? BuildLockReportEnvelope(p.VhdxPath, planObj.LockReport) : null;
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
                    ProbeActiveVolumeLock: p.ProbeActiveVolumeLock);

                var localPlan = await Task.Run(() => _orchestrator.PlanShrink(opts, ct), ct).ConfigureAwait(false);
                var localLockEnv = localPlan.LockReport is not null ? BuildLockReportEnvelope(p.VhdxPath, localPlan.LockReport) : null;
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
                    hostLeaseAcquired: true,
                    ct).ConfigureAwait(false);

                ForwardWorkerOutcome(request.RequestId, outcome, opTokens, leaseHandle);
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
                    hostLeaseAcquired: true,
                    ct,
                    pauseToken).ConfigureAwait(false);

                ForwardWorkerOutcome(request.RequestId, outcome, opTokens, leaseHandle);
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
                var resumeFp = HashResumeParameters(cpPath, cpIdentity, effectivePath, targetVhdxId, txId);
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
                    hostLeaseAcquired: true,
                    ct,
                    pauseToken).ConfigureAwait(false);

                ForwardWorkerOutcome(request.RequestId, outcome, opTokens, leaseHandle);
                return;
            }

            case "recoverscan":
            {
                var p = IpcFrameCodec.DeserializePayload<BridgeRecoverScanPayload>(request.Payload);
                var scan = await Task.Run(() => _recoveryService.Scan(p.Path, p.Recursive), ct).ConfigureAwait(false);
                PostSuccess(request.RequestId, BuildRecoveryScanEnvelope(scan), WorkerTerminalState.Completed);
                return;
            }

            case "recoverapply":
            case "rollback":
            {
                var p = IpcFrameCodec.DeserializePayload<BridgeRecoverApplyPayload>(request.Payload);

                // SR-21: Strictly require an explicit identity-bound RecoveryApprovalManifest (no wide-scope rescan fallback!)
                if (p.ApprovedManifest is null || p.ApprovedManifest.ApprovedItems is not { Count: > 0 } approvedItems)
                {
                    throw new ArgumentException(
                        "RECOVERY_MANIFEST_REQUIRED: recoverApply requires an explicit identity-bound RecoveryApprovalManifest with non-empty ApprovedItems.");
                }

                if (approvedItems.Any(i => string.IsNullOrWhiteSpace(i.Path) || string.IsNullOrWhiteSpace(i.ArtifactFileIdentity)))
                {
                    throw new ArgumentException(
                        "RECOVERY_MANIFEST_REQUIRED: Every item in approvedManifest.approvedItems must include both path and artifactFileIdentity.");
                }

                // SR-20: Consume host-issued one-time recovery confirmation snapshot and verify approvedItems is an exact subset!
                if (string.IsNullOrWhiteSpace(p.ConfirmationSnapshotId))
                {
                    throw new UnauthorizedAccessException(
                        "CONFIRMATION_SNAPSHOT_REQUIRED: recoverApply requires a host-issued one-time ConfirmationSnapshotId from recoverScan.");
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
                    hostLeaseAcquired: true,
                    ct).ConfigureAwait(false);

                ForwardWorkerOutcome(request.RequestId, outcome, opTokens, leaseHandle);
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
        bool hostLeaseAcquired,
        CancellationToken ct,
        CancellationToken pauseToken = default)
    {
        var launchOptions = new WorkerLaunchOptions(
            WorkerExecutablePath: _workerExecutablePath,
            Elevated: elevated,
            TokenDirectory: _tokenDirectory,
            HostLeaseAcquired: hostLeaseAcquired);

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
        Func<JsonElement?, object?>? transformResult = null)
    {
        opTokens.LastObservedTerminalState = outcome.TerminalState;
        opTokens.WorkerExitConfirmed = outcome.WorkerProcessExited;

        // SR-18 & SR-24: Retain cross-process lease whenever worker terminal state is Unknown or WorkerStillRunning!
        if (!outcome.WorkerProcessExited
            || outcome.TerminalState is WorkerTerminalState.Unknown or WorkerTerminalState.WorkerStillRunning)
        {
            leaseHandle?.RetainOnUnknownTerminalState();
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
        foreach (var kv in _retainedUnknownLeases)
        {
            kv.Value.ForceRelease();
        }
        _retainedUnknownLeases.Clear();
    }
}
