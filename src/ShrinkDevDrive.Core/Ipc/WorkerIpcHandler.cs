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
    private readonly IShrinkOrchestrator _orchestrator;
    private readonly IVolumeService _volumeService;
    private readonly IRecoveryService _recoveryService;
    private readonly IVhdxDiscoveryService _discoveryService;

    public WorkerIpcHandler(
        IShrinkOrchestrator? orchestrator = null,
        IVolumeService? volumeService = null,
        IRecoveryService? recoveryService = null,
        IVhdxDiscoveryService? discoveryService = null)
    {
        _orchestrator = orchestrator ?? new ShrinkOrchestrator();
        _volumeService = volumeService ?? new VolumeService();
        _recoveryService = recoveryService ?? new RecoveryService();
        _discoveryService = discoveryService ?? new VhdxDiscoveryService(volume: _volumeService);
    }

    public async Task<int> RunAsync(
        string pipeName,
        string tokenFilePath,
        TimeSpan? connectTimeout = null,
        CancellationToken outerCancellation = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeName);
        ArgumentException.ThrowIfNullOrWhiteSpace(tokenFilePath);

        // 1. Consume and immediately destroy the one-time auth token file before doing any work.
        var authToken = PipeSecurityHelper.ConsumeTokenFile(tokenFilePath);

        var timeoutMs = (int)(connectTimeout ?? TimeSpan.FromSeconds(15)).TotalMilliseconds;
        using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        await pipe.ConnectAsync(timeoutMs, outerCancellation).ConfigureAwait(false);

        using var writeLock = new SemaphoreSlim(1, 1);

        // 2. Send auth frame first; host validates using constant-time comparison before sending commands.
        await IpcFrameCodec.WriteFrameAsync(pipe, new IpcAuthFrame("auth", authToken), writeLock, outerCancellation).ConfigureAwait(false);

        var authAck = await IpcFrameCodec.ReadFrameAsync<IpcEventFrame>(pipe, cancellationToken: outerCancellation).ConfigureAwait(false);
        if (authAck is null || !string.Equals(authAck.Type, "auth_ok", StringComparison.OrdinalIgnoreCase))
        {
            return 1;
        }

        // 3. Read the single business command frame so read-only handle inspection commands
        //    (InspectLocks / PlanShrink / PlanCompact) can temporarily enable SeDebugPrivilege
        //    for complete service/system handle scanning, while every mutating or general command
        //    permanently strips high-risk privileges via SE_PRIVILEGE_REMOVED before running.
        var request = await IpcFrameCodec.ReadFrameAsync<IpcRequestFrame>(pipe, cancellationToken: outerCancellation).ConfigureAwait(false);
        if (request is null)
        {
            _ = PrivilegeManager.HardenProcessPrivileges();
            return 0;
        }

        var isReadOnlyHandleScanCommand = request.Command is IpcCommand.InspectLocks
            or IpcCommand.PlanShrink
            or IpcCommand.PlanCompact;

        var isMutatingCommand = request.Command is IpcCommand.Detach
            or IpcCommand.TerminateProcess
            or IpcCommand.Compact
            or IpcCommand.Shrink
            or IpcCommand.Resume
            or IpcCommand.RecoverApply;

        PrivilegeHardeningReport hardeningReport;
        IDisposable? tempDebugScope = null;
        if (isReadOnlyHandleScanCommand)
        {
            if (PrivilegeManager.IsAdministrator())
            {
                tempDebugScope = PrivilegeManager.AcquireTemporaryPrivilegeScope(AdvApi32Native.SeDebugPrivilege, out _);
            }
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
            hardeningReport = PrivilegeManager.HardenProcessPrivileges();
            // SR-27: Hard-refuse mutating commands if privilege hardening failed or left any non-whitelist privilege!
            if (isMutatingCommand && !hardeningReport.IsFullyHardened)
            {
                await SendErrorAsync(
                    pipe,
                    writeLock,
                    request.RequestId,
                    1,
                    "PRIVILEGE_HARDENING_FAILED",
                    $"Refusing to execute mutating command '{request.Command}': {hardeningReport.FailureReason ?? "token privilege hardening verification failed."}",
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

        using var commandCts = CancellationTokenSource.CreateLinkedTokenSource(outerCancellation);
        using var pauseCts = new CancellationTokenSource();

        // 5. Concurrently listen for a pause or cancel frame bound to THIS EXACT RequestId (SR-26)!
        var cancelListener = Task.Run(async () =>
        {
            try
            {
                while (!commandCts.IsCancellationRequested && pipe.IsConnected)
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
            var resultPayload = await ExecuteCommandAsync(
                request,
                hardeningReport,
                pipe,
                writeLock,
                commandCts.Token,
                pauseCts.Token).ConfigureAwait(false);

            if (isReadOnlyHandleScanCommand)
            {
                tempDebugScope?.Dispose();
                tempDebugScope = null;
                hardeningReport = PrivilegeManager.HardenProcessPrivileges();
            }

            await IpcFrameCodec.WriteFrameAsync(
                pipe,
                new IpcEventFrame(
                    Type: "result",
                    RequestId: request.RequestId,
                    ExitCode: 0,
                    Result: resultPayload,
                    PrivilegeHardening: hardeningReport,
                    TerminalState: WorkerTerminalState.Committed),
                writeLock,
                CancellationToken.None).ConfigureAwait(false);

            return 0;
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
            var cancelState = ex.Message.Contains("rolled back", StringComparison.OrdinalIgnoreCase)
                || !isMutatingCommand
                ? WorkerTerminalState.RolledBack
                : WorkerTerminalState.RecoveryRequired;
            await SendErrorAsync(pipe, writeLock, request.RequestId, 5, "CANCELLED", ex.Message, hardeningReport, terminalState: cancelState).ConfigureAwait(false);
            return 5;
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException or FileNotFoundException)
        {
            await SendErrorAsync(pipe, writeLock, request.RequestId, 2, "INVALID_INPUT", ex.Message, hardeningReport, terminalState: WorkerTerminalState.Rejected).ConfigureAwait(false);
            return 2;
        }
        catch (Exception ex)
        {
            var errState = ex.Message.Contains("rolled back", StringComparison.OrdinalIgnoreCase)
                ? WorkerTerminalState.RolledBack
                : WorkerTerminalState.RecoveryRequired;
            await SendErrorAsync(pipe, writeLock, request.RequestId, 1, "EXECUTION_FAILED", ex.Message, hardeningReport, terminalState: errState).ConfigureAwait(false);
            return 1;
        }
        finally
        {
            // SR-27: Always restore/disable temporary SeDebugPrivilege in finally even on exception!
            tempDebugScope?.Dispose();
            commandCts.Cancel();
            try { await Task.WhenAny(cancelListener, Task.Delay(100)).ConfigureAwait(false); } catch { /* ignore */ }
        }
    }

    private async Task<JsonElement?> ExecuteCommandAsync(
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
                return IpcFrameCodec.SerializePayloadToElement(ping);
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
                return IpcFrameCodec.SerializePayloadToElement(env);
            }

            case IpcCommand.Discover:
            {
                var report = await Task.Run(() => _discoveryService.Discover(ct), ct).ConfigureAwait(false);
                return IpcFrameCodec.SerializePayloadToElement(report);
            }

            case IpcCommand.Inspect:
            {
                var p = IpcFrameCodec.DeserializePayload<IpcInspectPayload>(request.Payload);
                var report = await Task.Run(() => _orchestrator.Inspect(p.VhdxPath, p.AttachReadOnly), ct).ConfigureAwait(false);
                return IpcFrameCodec.SerializePayloadToElement(report);
            }

            case IpcCommand.InspectLocks:
            {
                var p = IpcFrameCodec.DeserializePayload<IpcInspectLocksPayload>(request.Payload);
                var report = await Task.Run(() => _orchestrator.InspectLocks(p.VhdxOrVolumePath, p.StagingDirectory, p.ProbeActiveVolumeLock), ct).ConfigureAwait(false);
                return IpcFrameCodec.SerializePayloadToElement(report);
            }

            case IpcCommand.Detach:
            {
                var p = IpcFrameCodec.DeserializePayload<IpcDetachPayload>(request.Payload);
                var opts = new DetachWorkflowOptions(
                    VhdxPath: p.VhdxPath,
                    ForceDismount: p.ForceDismount,
                    TerminateUserProcesses: p.TerminateUserProcesses,
                    ProcessTargetsToTerminate: p.ProcessTargetsToTerminate,
                    StagingDirectory: p.StagingDirectory);
                await EmitProgressAsync(pipe, writeLock, request.RequestId, new IpcProgressPayload(
                    "Detaching", 20, 0, 1, 0, 0, 0, 0, p.VhdxPath,
                    p.ForceDismount ? "Force-flushing, invalidating open handles, and detaching VHDX..." : "Gently flushing and detaching VHDX..."), ct).ConfigureAwait(false);
                var res = await Task.Run(() => _orchestrator.DetachVhdx(opts, ct), ct).ConfigureAwait(false);
                await EmitProgressAsync(pipe, writeLock, request.RequestId, new IpcProgressPayload(
                    "Completed", 100, 1, 1, 0, 0, 0, 0, p.VhdxPath, "VHDX detached."), ct).ConfigureAwait(false);
                return IpcFrameCodec.SerializePayloadToElement(res);
            }

            case IpcCommand.TerminateProcess:
            {
                var p = IpcFrameCodec.DeserializePayload<IpcTerminateProcessPayload>(request.Payload);
                var target = new TerminateProcessTarget(p.ProcessId, p.CreationTimeFileTime, p.ExpectedProcessName);
                var outcome = await Task.Run(() => _orchestrator.TerminateOccupyingProcess(p.TargetVhdxOrVolumePath, target, p.StagingDirectory, ct), ct).ConfigureAwait(false);
                return IpcFrameCodec.SerializePayloadToElement(outcome);
            }

            case IpcCommand.PlanCompact:
            {
                var p = IpcFrameCodec.DeserializePayload<IpcCompactPayload>(request.Payload);
                var opts = new CompactWorkflowOptions(p.VhdxPath, p.ReTrimBeforeCompact, p.ZeroScan, p.ForceDismount, p.ProbeActiveVolumeLock);
                var plan = await Task.Run(() => _orchestrator.PlanCompact(opts, ct), ct).ConfigureAwait(false);
                return IpcFrameCodec.SerializePayloadToElement(plan);
            }

            case IpcCommand.PlanShrink:
            {
                var p = IpcFrameCodec.DeserializePayload<IpcShrinkPayload>(request.Payload);
                var opts = ToShrinkOptions(p);
                var plan = await Task.Run(() => _orchestrator.PlanShrink(opts, ct), ct).ConfigureAwait(false);
                return IpcFrameCodec.SerializePayloadToElement(plan);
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
                return IpcFrameCodec.SerializePayloadToElement(res);
            }

            case IpcCommand.Shrink:
            {
                var p = IpcFrameCodec.DeserializePayload<IpcShrinkPayload>(request.Payload);
                var opts = ToShrinkOptions(p, pauseToken);
                var progress = CreateMigrationProgressForwarder(pipe, writeLock, request.RequestId);

                var res = await Task.Run(() => _orchestrator.Shrink(opts, progress, ct), ct).ConfigureAwait(false);
                return IpcFrameCodec.SerializePayloadToElement(res);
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
                return IpcFrameCodec.SerializePayloadToElement(res);
            }

            case IpcCommand.RecoverScan:
            {
                var p = IpcFrameCodec.DeserializePayload<IpcRecoverScanPayload>(request.Payload);
                var scan = await Task.Run(() => _recoveryService.Scan(p.Path, p.Recursive), ct).ConfigureAwait(false);
                return IpcFrameCodec.SerializePayloadToElement(scan);
            }

            case IpcCommand.RecoverApply:
            {
                var p = IpcFrameCodec.DeserializePayload<IpcRecoverApplyPayload>(request.Payload);
                var action = await Task.Run(() =>
                {
                    // SR-21: When an approved manifest is supplied, execute STRICTLY the user-approved items
                    // without ever re-widening scope to newly appeared or sibling artifacts!
                    if (p.ApprovedManifest is not null)
                    {
                        return _recoveryService.ApplyApprovedManifest(p.ApprovedManifest, deleteSwapJournalAfterRollback: p.DeleteJournal, ct);
                    }

                    var scan = _recoveryService.Scan(p.Path, p.Recursive);
                    var rolled = new List<string>();
                    var rolledUndo = new List<string>();
                    var cleanedUndo = new List<string>();
                    var cleanedCheckpoints = new List<string>();
                    var notes = new List<string>();

                    if (p.Rollback)
                    {
                        foreach (var j in scan.Journals.Where(j => j.NeedsRollback && !j.IsCorrupted && !j.NeedsManualReview))
                        {
                            ct.ThrowIfCancellationRequested();
                            _recoveryService.RollbackJournal(j.JournalPath, deleteJournalAfterRollback: p.DeleteJournal);
                            rolled.Add(j.JournalPath);
                        }

                        foreach (var u in scan.UndoJournalsOrEmpty.Where(u => u.NeedsRollback && !u.NeedsManualReview))
                        {
                            ct.ThrowIfCancellationRequested();
                            var entries = _recoveryService.RollbackUndoJournal(u.JournalPath, deleteJournalAfterRollback: true);
                            rolledUndo.Add(u.JournalPath);
                            notes.Add($"Rolled back in-place undo journal '{u.JournalPath}' ({entries} pre-image frame(s) replayed).");
                        }
                    }

                    var cleaned = new List<string>();
                    if (p.CleanupStaging)
                    {
                        var refreshed = p.Rollback ? _recoveryService.Scan(p.Path, p.Recursive) : scan;
                        var protectedPaths = refreshed.Journals
                            .Where(j => j.NeedsRollback || j.NeedsManualReview || j.IsCorrupted)
                            .SelectMany(j => new[] { j.Journal.NewPath, j.Journal.BackupPath })
                            .Where(s => !string.IsNullOrWhiteSpace(s))
                            .Select(Path.GetFullPath)
                            .ToHashSet(StringComparer.OrdinalIgnoreCase);

                        var protectedUndoPaths = refreshed.ResumeCheckpointsOrEmpty
                            .Where(cp => (cp.CanResume || cp.CanRollback || cp.NeedsManualReview) && !string.IsNullOrWhiteSpace(cp.UndoJournalPath))
                            .Select(cp => Path.GetFullPath(cp.UndoJournalPath!))
                            .ToHashSet(StringComparer.OrdinalIgnoreCase);

                        var targets = refreshed.OrphanStagingFiles
                            .Where(s => !protectedPaths.Contains(Path.GetFullPath(s.Path)))
                            .Select(s => s.Path)
                            .ToList();

                        if (targets.Count > 0)
                        {
                            var cleanup = _recoveryService.CleanupOrphanStagingFiles(targets, protectedPaths);
                            cleaned.AddRange(cleanup.CleanedStagingFiles);
                            notes.AddRange(cleanup.Notes);
                        }

                        foreach (var u in refreshed.UndoJournalsOrEmpty.Where(u => !u.NeedsRollback && !u.NeedsManualReview))
                        {
                            if (protectedUndoPaths.Contains(Path.GetFullPath(u.JournalPath)))
                            {
                                notes.Add($"Preserved undo journal '{u.JournalPath}' referenced by an active resume checkpoint.");
                                continue;
                            }
                            if (_recoveryService.CleanupUndoJournal(u.JournalPath))
                            {
                                cleanedUndo.Add(u.JournalPath);
                                notes.Add($"Deleted stale undo journal '{u.JournalPath}'.");
                            }
                        }

                        foreach (var cp in refreshed.ResumeCheckpointsOrEmpty.Where(c => !c.CanResume && !c.CanRollback && !c.NeedsManualReview))
                        {
                            if (_recoveryService.CleanupResumeCheckpoint(cp.CheckpointPath))
                            {
                                cleanedCheckpoints.Add(cp.CheckpointPath);
                                notes.Add($"Deleted stale resume checkpoint '{cp.CheckpointPath}'.");
                            }
                        }
                    }

                    return new RecoveryActionResult(rolled, cleaned, notes, rolledUndo, cleanedUndo, cleanedCheckpoints);
                }, ct).ConfigureAwait(false);

                return IpcFrameCodec.SerializePayloadToElement(action);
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
