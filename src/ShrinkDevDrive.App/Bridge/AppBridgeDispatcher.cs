using System.Collections.Concurrent;
using System.IO;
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
/// and short-lived Named Pipe elevated workers. Completely decoupled from WPF/WebView2 controls for unit & integration testing.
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
        "recoverapply"
    };

    private sealed record ActiveOperationTokens(string Action, CancellationTokenSource CancelCts, CancellationTokenSource PauseCts) : IDisposable
    {
        public void Dispose()
        {
            CancelCts.Dispose();
            PauseCts.Dispose();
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

    public bool CancelOperation(string targetRequestId)
    {
        if (_activeOperations.TryGetValue(targetRequestId, out var tokens))
        {
            tokens.CancelCts.Cancel();
            return true;
        }
        return false;
    }

    public bool PauseOperation(string targetRequestId)
    {
        if (_activeOperations.TryGetValue(targetRequestId, out var tokens))
        {
            tokens.PauseCts.Cancel();
            return true;
        }
        return false;
    }

    public void CancelAllOperations()
    {
        foreach (var kv in _activeOperations)
        {
            try { kv.Value.CancelCts.Cancel(); } catch { /* ignore */ }
        }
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

        if (request.Action.Equals("cancel", StringComparison.OrdinalIgnoreCase))
        {
            var cancelPayload = IpcFrameCodec.DeserializePayload<BridgeCancelPayload>(request.Payload);
            var cancelled = CancelOperation(cancelPayload.TargetRequestId);
            PostSuccess(request.RequestId, new { targetRequestId = cancelPayload.TargetRequestId, cancelled });
            return;
        }

        if (request.Action.Equals("pause", StringComparison.OrdinalIgnoreCase))
        {
            var pausePayload = IpcFrameCodec.DeserializePayload<BridgePausePayload>(request.Payload);
            var paused = PauseOperation(pausePayload.TargetRequestId);
            PostSuccess(request.RequestId, new { targetRequestId = pausePayload.TargetRequestId, paused });
            return;
        }

        using var tokens = new ActiveOperationTokens(request.Action, new CancellationTokenSource(), new CancellationTokenSource());
        _activeOperations[request.RequestId] = tokens;

        try
        {
            await DispatchActionAsync(request, tokens.CancelCts.Token, tokens.PauseCts.Token).ConfigureAwait(false);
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
            PostError(request.RequestId, 6, ex.ErrorCode, ex.Message, data: IpcFrameCodec.SerializePayloadToElement(summary));
        }
        catch (ResumeFingerprintMismatchException ex)
        {
            PostError(request.RequestId, 2, ex.ErrorCode, ex.Message);
        }
        catch (ResumeRequiresRollbackException ex)
        {
            PostError(request.RequestId, 2, ex.ErrorCode, ex.Message);
        }
        catch (ElevationRequiredException ex)
        {
            PostError(request.RequestId, 3, "ELEVATION_REQUIRED", ex.Message);
        }
        catch (VolumeInUseException ex)
        {
            PostError(request.RequestId, 4, "VOLUME_IN_USE", ex.Message, ex.OccupyingProcesses);
        }
        catch (OperationCanceledException ex)
        {
            PostError(request.RequestId, 5, "CANCELLED", string.IsNullOrWhiteSpace(ex.Message) ? "Operation cancelled." : ex.Message);
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException or FileNotFoundException or UnauthorizedAccessException)
        {
            PostError(request.RequestId, 2, "INVALID_INPUT", ex.Message);
        }
        catch (Exception ex)
        {
            PostError(request.RequestId, 1, "EXECUTION_FAILED", ex.Message);
        }
        finally
        {
            _activeOperations.TryRemove(request.RequestId, out _);
        }
    }

    private async Task DispatchActionAsync(BridgeRequest request, CancellationToken ct, CancellationToken pauseToken)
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
                    ForwardWorkerOutcome(request.RequestId, outcome, result =>
                    {
                        var report = result?.Deserialize<VhdxInspectionReport>(IpcFrameCodec.JsonOptions);
                        return BuildInspectEnvelope(report!);
                    });
                    return;
                }

                var localReport = await Task.Run(() => _orchestrator.Inspect(p.VhdxPath, attachReadOnlyIfDetached: false), ct).ConfigureAwait(false);
                PostSuccess(request.RequestId, BuildInspectEnvelope(localReport));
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
                        new IpcInspectLocksPayload(p.VhdxOrVolumePath, p.StagingDirectory),
                        elevated: true,
                        ct).ConfigureAwait(false);
                    ForwardWorkerOutcome(request.RequestId, outcome);
                    return;
                }

                var lockReport = await Task.Run(() => _orchestrator.InspectLocks(p.VhdxOrVolumePath, p.StagingDirectory), ct).ConfigureAwait(false);
                PostSuccess(request.RequestId, lockReport);
                return;
            }

            case "detach":
            {
                var p = IpcFrameCodec.DeserializePayload<BridgeDetachPayload>(request.Payload);
                var outcome = await ExecuteViaWorkerAsync(
                    request.RequestId,
                    IpcCommand.Detach,
                    new IpcDetachPayload(p.VhdxPath, p.ForceDismount, p.TerminateUserProcesses, p.ProcessIdsToTerminate),
                    elevated: ShouldElevateDetach(),
                    ct).ConfigureAwait(false);
                ForwardWorkerOutcome(request.RequestId, outcome);
                return;
            }

            case "terminateprocess":
            {
                var p = IpcFrameCodec.DeserializePayload<BridgeTerminateProcessPayload>(request.Payload);
                if (p.UseElevatedWorker)
                {
                    var outcome = await ExecuteViaWorkerAsync(
                        request.RequestId,
                        IpcCommand.TerminateProcess,
                        new IpcTerminateProcessPayload(p.ProcessId),
                        elevated: true,
                        ct).ConfigureAwait(false);
                    ForwardWorkerOutcome(request.RequestId, outcome);
                    return;
                }

                var termOutcome = await Task.Run(() => ProcessSafetyGuard.TryTerminateUserProcess(p.ProcessId), ct).ConfigureAwait(false);
                PostSuccess(request.RequestId, termOutcome);
                return;
            }

            case "plancompact":
            {
                var p = IpcFrameCodec.DeserializePayload<BridgeCompactPayload>(request.Payload);
                if (p.UseElevatedWorker)
                {
                    var outcome = await ExecuteViaWorkerAsync(
                        request.RequestId,
                        IpcCommand.PlanCompact,
                        new IpcCompactPayload(p.VhdxPath, p.ReTrimBeforeCompact, p.ZeroScan, p.ForceDismount),
                        elevated: true,
                        ct).ConfigureAwait(false);
                    ForwardWorkerOutcome(request.RequestId, outcome);
                    return;
                }

                var plan = await Task.Run(() => _orchestrator.PlanCompact(
                    new CompactWorkflowOptions(p.VhdxPath, p.ReTrimBeforeCompact, p.ZeroScan, p.ForceDismount), ct), ct).ConfigureAwait(false);
                PostSuccess(request.RequestId, plan);
                return;
            }

            case "planshrink":
            {
                var p = IpcFrameCodec.DeserializePayload<BridgeShrinkPayload>(request.Payload);
                var parsed = ResolveTargetSize(p);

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
                        ForceDismount: p.ForceDismount);

                    var outcome = await ExecuteViaWorkerAsync(
                        request.RequestId,
                        IpcCommand.PlanShrink,
                        ipcPayload,
                        elevated: true,
                        ct).ConfigureAwait(false);

                    ForwardWorkerOutcome(request.RequestId, outcome, result => new
                    {
                        requestedSize = parsed,
                        plan = result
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
                    ForceDismount: p.ForceDismount);

                var localPlan = await Task.Run(() => _orchestrator.PlanShrink(opts, ct), ct).ConfigureAwait(false);
                PostSuccess(request.RequestId, new { requestedSize = parsed, plan = localPlan });
                return;
            }

            case "compact":
            {
                var p = IpcFrameCodec.DeserializePayload<BridgeCompactPayload>(request.Payload);
                var inspect = await Task.Run(() => _orchestrator.Inspect(p.VhdxPath, attachReadOnlyIfDetached: false), ct).ConfigureAwait(false);
                var needElevation = p.UseElevatedWorker || ShouldElevateCompact(p.ReTrimBeforeCompact, inspect.WasAlreadyAttached);

                var outcome = await ExecuteViaWorkerAsync(
                    request.RequestId,
                    IpcCommand.Compact,
                    new IpcCompactPayload(p.VhdxPath, p.ReTrimBeforeCompact, p.ZeroScan, p.ForceDismount),
                    elevated: needElevation,
                    ct).ConfigureAwait(false);

                ForwardWorkerOutcome(request.RequestId, outcome);
                return;
            }

            case "shrink":
            {
                var p = IpcFrameCodec.DeserializePayload<BridgeShrinkPayload>(request.Payload);
                var parsed = ResolveTargetSize(p);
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
                    ForceDismount: p.ForceDismount);

                var outcome = await ExecuteViaWorkerAsync(
                    request.RequestId,
                    IpcCommand.Shrink,
                    ipcPayload,
                    elevated: needElevation,
                    ct,
                    pauseToken).ConfigureAwait(false);

                ForwardWorkerOutcome(request.RequestId, outcome);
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
                var isAttached = File.Exists(cp.VhdxPath) && !string.IsNullOrEmpty(_vhdxService.TryGetPhysicalPath(cp.VhdxPath));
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

                ForwardWorkerOutcome(request.RequestId, outcome);
                return;
            }

            case "recoverscan":
            {
                var p = IpcFrameCodec.DeserializePayload<BridgeRecoverScanPayload>(request.Payload);
                var scan = await Task.Run(() => _recoveryService.Scan(p.Path, p.Recursive), ct).ConfigureAwait(false);
                PostSuccess(request.RequestId, scan);
                return;
            }

            case "recoverapply":
            {
                var p = IpcFrameCodec.DeserializePayload<BridgeRecoverApplyPayload>(request.Payload);
                var preview = await Task.Run(() => _recoveryService.Scan(p.Path, p.Recursive), ct).ConfigureAwait(false);
                var anyAttached = preview.OrphanStagingFiles.Any(s => s.IsAttached)
                    || preview.UndoJournalsOrEmpty.Any(u => u.NeedsRollback && u.TargetIsAttached)
                    || preview.Journals.Any(j => j.NeedsRollback
                        && j.OriginalExists
                        && !string.IsNullOrEmpty(_vhdxService.TryGetPhysicalPath(j.Journal.OriginalPath)));

                var outcome = await ExecuteViaWorkerAsync(
                    request.RequestId,
                    IpcCommand.RecoverApply,
                    new IpcRecoverApplyPayload(p.Path, p.Recursive, p.Rollback, p.CleanupStaging, p.DeleteJournal),
                    elevated: p.Elevated || anyAttached,
                    ct).ConfigureAwait(false);

                ForwardWorkerOutcome(request.RequestId, outcome);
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

    private Task<WorkerExecutionOutcome> ExecuteViaWorkerAsync(
        string requestId,
        IpcCommand command,
        object? payload,
        bool elevated,
        CancellationToken ct,
        CancellationToken pauseToken = default)
    {
        var launchOptions = new WorkerLaunchOptions(
            WorkerExecutablePath: _workerExecutablePath,
            Elevated: elevated,
            TokenDirectory: _tokenDirectory);

        return _workerClient.ExecuteAsync(
            command,
            payload,
            launchOptions,
            onProgress: prog => PostMessage(new BridgeOutboundMessage("progress", RequestId: requestId, Progress: prog)),
            onLog: log => PostMessage(new BridgeOutboundMessage("log", RequestId: requestId, Log: log)),
            cancellationToken: ct,
            pauseToken: pauseToken);
    }

    private void ForwardWorkerOutcome(string requestId, WorkerExecutionOutcome outcome, Func<JsonElement?, object?>? transformResult = null)
    {
        if (outcome.Success)
        {
            var data = transformResult is not null ? transformResult(outcome.Result) : outcome.Result;
            PostSuccess(requestId, data);
            return;
        }

        PostError(
            requestId,
            outcome.ExitCode,
            outcome.ErrorCode ?? "EXECUTION_FAILED",
            outcome.ErrorMessage ?? "Worker operation failed.",
            outcome.OccupyingProcesses,
            outcome.Result);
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

    private void PostSuccess(string requestId, object? data) =>
        PostMessage(new BridgeOutboundMessage(
            Type: "response",
            RequestId: requestId,
            Ok: true,
            ExitCode: 0,
            Data: data is JsonElement je ? je : IpcFrameCodec.SerializePayloadToElement(data)));

    private void PostError(
        string? requestId,
        int exitCode,
        string errorCode,
        string message,
        IReadOnlyList<OccupyingProcessInfo>? occupyingProcesses = null,
        JsonElement? data = null) =>
        PostMessage(new BridgeOutboundMessage(
            Type: "response",
            RequestId: requestId,
            Ok: false,
            Data: data,
            ExitCode: exitCode,
            ErrorCode: errorCode,
            ErrorMessage: message,
            OccupyingProcesses: occupyingProcesses));

    private void PostMessage(BridgeOutboundMessage message)
    {
        var json = JsonSerializer.Serialize(message, IpcFrameCodec.JsonOptions);
        _postMessageJson(json);
    }

    public void Dispose()
    {
        CancelAllOperations();
        foreach (var kv in _activeOperations)
        {
            kv.Value.Dispose();
        }
        _activeOperations.Clear();
    }
}
