using System.CommandLine;
using System.Text.Json;
using ShrinkDevDrive.Core.Discovery;
using ShrinkDevDrive.Core.InPlace;
using ShrinkDevDrive.Core.Ipc;
using ShrinkDevDrive.Core.Migration;
using ShrinkDevDrive.Core.Native;
using ShrinkDevDrive.Core.Utilities;
using ShrinkDevDrive.Core.Volume;
using ShrinkDevDrive.Core.Workflows;

namespace ShrinkDevDrive.Cli;

public sealed class CliApplication
{
    private readonly IShrinkOrchestrator _orchestrator;
    private readonly IVolumeService _volumeService;
    private readonly IRecoveryService _recoveryService;
    private readonly IVhdxDiscoveryService _discoveryService;
    private readonly Func<PrivilegeActivationResult> _privilegeProvider;
    private readonly Action _hardenElevatedPrivileges;
    private readonly TextWriter _stdout;
    private readonly TextWriter _stderr;
    private readonly Func<string, bool> _confirmPrompt;
    private readonly CliOutputFormatter _formatter;

    public CliApplication(
        IShrinkOrchestrator? orchestrator = null,
        IVolumeService? volumeService = null,
        IRecoveryService? recoveryService = null,
        IVhdxDiscoveryService? discoveryService = null,
        Func<PrivilegeActivationResult>? privilegeProvider = null,
        Action? hardenElevatedPrivileges = null,
        TextWriter? stdout = null,
        TextWriter? stderr = null,
        Func<string, bool>? confirmPrompt = null,
        bool? isInteractiveTerminal = null)
    {
        _orchestrator = orchestrator ?? new ShrinkOrchestrator();
        _volumeService = volumeService ?? new VolumeService();
        _recoveryService = recoveryService ?? new RecoveryService();
        _discoveryService = discoveryService ?? new VhdxDiscoveryService(volume: _volumeService);
        _privilegeProvider = privilegeProvider ?? PrivilegeManager.TryEnableMigrationPrivileges;
        _hardenElevatedPrivileges = hardenElevatedPrivileges ?? DefaultHardenElevatedPrivileges;
        _stdout = stdout ?? Console.Out;
        _stderr = stderr ?? Console.Error;
        var interactive = isInteractiveTerminal ?? (!Console.IsOutputRedirected && !Console.IsInputRedirected);
        _confirmPrompt = confirmPrompt ?? (prompt => DefaultConfirmPrompt(prompt, interactive, _stdout, _stderr));
        _formatter = new CliOutputFormatter(_stdout, _stderr, interactive);
    }

    private static void DefaultHardenElevatedPrivileges()
    {
        // SR-27: Unconditionally refuse mutating commands if any prior temporary privilege scope failed to restore!
        PrivilegeManager.ThrowIfUnrestoredTemporaryPrivilege();
        if (PrivilegeManager.IsAdministrator())
        {
            // SR-27: Hard-reject mutating commands if token privilege hardening fails or leaves non-whitelist privileges!
            _ = PrivilegeManager.HardenProcessPrivilegesOrThrow();
        }
    }

    public static CliApplication CreateDefault() => new();

    public Task<int> InvokeAsync(string[] args, CancellationToken cancellationToken = default)
    {
        // SR-16: Hidden isolated kernel handle-scan helper mode (reads JSON request from stdin, writes JSON result to stdout).
        if (args.Length > 0 && string.Equals(args[0], IsolatedHandleScannerClient.InternalCliFlag, StringComparison.Ordinal))
        {
            return Task.FromResult(RunInternalHandleScanHelper(cancellationToken));
        }

        var root = BuildRootCommand();
        var parseResult = root.Parse(args);
        if (parseResult.Errors.Count > 0)
        {
            var jsonRequested = args.Any(a => a.Equals("--json", StringComparison.OrdinalIgnoreCase));
            var message = string.Join("; ", parseResult.Errors.Select(e => e.Message));
            _formatter.WriteError(ExitCodes.InvalidArgumentsOrPrecheckBlocked, "PARSE_ERROR", message, jsonRequested);
            return Task.FromResult(ExitCodes.InvalidArgumentsOrPrecheckBlocked);
        }

        var config = new InvocationConfiguration
        {
            Output = _stdout,
            Error = _stderr,
            EnableDefaultExceptionHandler = false
        };

        return parseResult.InvokeAsync(config, cancellationToken);
    }

    public RootCommand BuildRootCommand()
    {
        var root = new RootCommand("ShrinkDevDrive — Compact and shrink VHDX, ReFS, Dev Drive, and NTFS virtual disks without Hyper-V.");

        var jsonOption = new Option<bool>("--json")
        {
            Description = "Emit machine-readable JSON output to stdout.",
            Recursive = true
        };
        root.Add(jsonOption);

        root.Add(BuildEnvCommand(jsonOption));
        root.Add(BuildDiscoverCommand(jsonOption));
        root.Add(BuildInspectCommand(jsonOption));
        root.Add(BuildLocksCommand(jsonOption));
        root.Add(BuildDetachCommand(jsonOption));
        root.Add(BuildCompactCommand(jsonOption));
        root.Add(BuildShrinkCommand(jsonOption));
        root.Add(BuildRecoverCommand(jsonOption));
        root.Add(BuildWorkerCommand());

        return root;
    }

    private Command BuildEnvCommand(Option<bool> jsonOption)
    {
        var cmd = new Command("env", "Check OS version, Administrator privileges, tokens, Dev Drive support, and AutoAttach VHDXs.");
        cmd.SetAction((parseResult, _) =>
        {
            var json = parseResult.GetValue(jsonOption);
            return ExecuteGuarded(json, () =>
            {
                var privs = _privilegeProvider();
                var devDrive = _volumeService.QueryDevDriveStatus();
                var autoAttach = _volumeService.GetAutoAttachVirtualDisks();
                var tokenPrivileges = PrivilegeManager.GetTokenPrivileges();
                var payload = new EnvCheckPayload(
                    OsVersion: Environment.OSVersion.ToString(),
                    DotNetRuntime: Environment.Version.ToString(),
                    IsAdministrator: privs.IsAdministrator,
                    Privileges: privs,
                    DevDriveStatus: devDrive,
                    AutoAttachVirtualDisks: autoAttach,
                    TokenPrivileges: tokenPrivileges);

                _formatter.WriteEnvCheck(payload, json);
                return ExitCodes.Success;
            });
        });
        return cmd;
    }

    private Command BuildDiscoverCommand(Option<bool> jsonOption)
    {
        var cmd = new Command("discover", "Discover local VHDX files and mounted Dev Drives without requiring Administrator privileges.");
        cmd.SetAction((parseResult, ct) =>
        {
            var json = parseResult.GetValue(jsonOption);
            return ExecuteGuarded(json, () =>
            {
                var report = _discoveryService.Discover(ct);
                _formatter.WriteDiscovery(report, json);
                return ExitCodes.Success;
            });
        });
        return cmd;
    }

    private Command BuildWorkerCommand()
    {
        var pipeOpt = new Option<string>("--pipe") { Description = "Host Named Pipe identifier.", Required = true };
        var tokenFileOpt = new Option<string>("--token-file") { Description = "Path to one-time ACL-protected auth token file.", Required = true };
        var sessionNonceOpt = new Option<string?>("--session-nonce") { Description = "Optional per-launch session nonce binding the worker handshake to this host spawn (SR-26)." };

        var cmd = new Command("worker", "Internal short-lived Named Pipe IPC worker endpoint.")
        {
            Hidden = true
        };
        cmd.Add(pipeOpt);
        cmd.Add(tokenFileOpt);
        cmd.Add(sessionNonceOpt);

        cmd.SetAction(async (parseResult, ct) =>
        {
            var pipeName = parseResult.GetValue(pipeOpt)!;
            var tokenFile = parseResult.GetValue(tokenFileOpt)!;
            var sessionNonce = parseResult.GetValue(sessionNonceOpt);

            try
            {
                var handler = new WorkerIpcHandler(_orchestrator, _volumeService, _recoveryService, _discoveryService);
                return await handler.RunAsync(pipeName, tokenFile, sessionNonce: sessionNonce, outerCancellation: ct).ConfigureAwait(false);
            }
            catch (UnauthorizedAccessException ex)
            {
                _stderr.WriteLine($"[WORKER AUTH ERROR] {ex.Message}");
                return ExitCodes.ExecutionFailed;
            }
            catch (OperationCanceledException)
            {
                return ExitCodes.CancelledByUser;
            }
            catch (Exception ex)
            {
                _stderr.WriteLine($"[WORKER ERROR] {ex.Message}");
                return ExitCodes.ExecutionFailed;
            }
        });

        return cmd;
    }

    private Command BuildInspectCommand(Option<bool> jsonOption)
    {
        var vhdxArg = new Argument<string>("vhdx") { Description = "Path to the target .vhdx file." };
        var attachRoOpt = new Option<bool>("--attach-ro")
        {
            Description = "Temporarily attach a detached VHDX read-only (requires Administrator) to inspect partitions and volumes."
        };

        var cmd = new Command("inspect", "Inspect VHDX metadata, partition layout, volume usage, Dev Drive status, and safe minimum shrink size.");
        cmd.Add(vhdxArg);
        cmd.Add(attachRoOpt);

        cmd.SetAction((parseResult, _) =>
        {
            var vhdxPath = parseResult.GetValue(vhdxArg)!;
            var attachRo = parseResult.GetValue(attachRoOpt);
            var json = parseResult.GetValue(jsonOption);

            return ExecuteGuarded(json, () =>
            {
                if (attachRo)
                {
                    _hardenElevatedPrivileges();
                }
                var report = _orchestrator.Inspect(vhdxPath, attachReadOnlyIfDetached: attachRo);
                var (minSafe, basis) = EstimateMinimumSafeForInspect(report);
                _formatter.WriteInspection(new InspectPayload(report, minSafe, basis), json);
                return ExitCodes.Success;
            });
        });

        return cmd;
    }

    private Command BuildLocksCommand(Option<bool> jsonOption)
    {
        var targetArg = new Argument<string>("target")
        {
            Description = "Path to a .vhdx file or a mounted volume / drive letter (e.g. E:\\ or D:\\DD.vhdx)."
        };

        var probeLockOpt = new Option<bool>("--probe-lock")
        {
            Description = "Actively test FSCTL_LOCK_VOLUME (flushes volume buffers and momentarily acquires an exclusive lock; disabled by default so read-only locks stays strictly passive)."
        };

        var cmd = new Command("locks", "Inspect exact processes, open file/directory/CWD handles, Windows services, and system reasons occupying a VHDX or volume (strictly passive read-only by default).");
        cmd.Add(targetArg);
        cmd.Add(probeLockOpt);

        cmd.SetAction((parseResult, ct) =>
        {
            _ = ct;
            var target = parseResult.GetValue(targetArg)!;
            var probeLock = parseResult.GetValue(probeLockOpt);
            var json = parseResult.GetValue(jsonOption);

            return ExecuteGuarded(json, () =>
            {
                // SR-27: Never carry temporary SeDebugPrivilege into active FSCTL_LOCK_VOLUME probing!
                if (probeLock)
                {
                    _hardenElevatedPrivileges();
                }
                using var debugScope = !probeLock && PrivilegeManager.IsAdministrator()
                    ? PrivilegeManager.AcquireTemporaryPrivilegeScope(AdvApi32Native.SeDebugPrivilege, out _)
                    : null;

                var report = _orchestrator.InspectLocks(target, stagingDirectory: null, probeActiveVolumeLock: probeLock);
                _formatter.WriteLockInspection(report, json);
                return ExitCodes.Success;
            });
        });

        return cmd;
    }

    private Command BuildDetachCommand(Option<bool> jsonOption)
    {
        var vhdxArg = new Argument<string>("vhdx") { Description = "Path to the target .vhdx file." };
        var forceOpt = new Option<bool>("--force", "-f")
        {
            Description = "Force flush, invalidate open handles via FSCTL_DISMOUNT_VOLUME + IOCTL_VOLUME_OFFLINE, and detach the VHDX without killing host processes."
        };
        var killUserOpt = new Option<bool>("--kill-user-processes")
        {
            Description = "Attempt to close/terminate non-critical user-mode occupying processes before detaching (strictly refuses system/service/self processes)."
        };
        var yesOpt = new Option<bool>("--yes", "-y") { Description = "Skip interactive confirmation prompt." };

        var cmd = new Command("detach", "Safely or forcefully dismount volumes and detach a mounted VHDX (enabling non-elevated offline ReFS in-place shrink).");
        cmd.Add(vhdxArg);
        cmd.Add(forceOpt);
        cmd.Add(killUserOpt);
        cmd.Add(yesOpt);

        cmd.SetAction((parseResult, ct) =>
        {
            var vhdxPath = parseResult.GetValue(vhdxArg)!;
            var force = parseResult.GetValue(forceOpt);
            var killUsers = parseResult.GetValue(killUserOpt);
            var yes = parseResult.GetValue(yesOpt);
            var json = parseResult.GetValue(jsonOption);

            return ExecuteGuarded(json, () =>
            {
                VhdxLockInspectionReport preLock;
                var willProbeActiveLock = !force;
                if (willProbeActiveLock)
                {
                    _hardenElevatedPrivileges();
                }
                using (!willProbeActiveLock && PrivilegeManager.IsAdministrator()
                    ? PrivilegeManager.AcquireTemporaryPrivilegeScope(AdvApi32Native.SeDebugPrivilege, out _)
                    : null)
                {
                    preLock = _orchestrator.InspectLocks(vhdxPath, stagingDirectory: null, probeActiveVolumeLock: willProbeActiveLock);
                }
                if (!preLock.IsAttached)
                {
                    var already = new DetachWorkflowResult(
                        VhdxPath: preLock.VhdxPath ?? Path.GetFullPath(vhdxPath),
                        WasAttached: false,
                        Detached: true,
                        ForceDismountUsed: false,
                        DismountedVolumes: Array.Empty<string>(),
                        DisconnectedProcesses: Array.Empty<OccupyingProcessInfo>(),
                        TerminatedProcesses: Array.Empty<TerminatedProcessOutcome>(),
                        Notes: ["VHDX is already detached."]);
                    _formatter.WriteDetachResult(already, json);
                    return ExitCodes.Success;
                }

                if (!preLock.IsAdministrator)
                {
                    _formatter.WriteError(
                        ExitCodes.ElevationRequired,
                        "ELEVATION_REQUIRED",
                        "Detaching a mounted VHDX requires Administrator privileges.",
                        json,
                        preLock.OccupyingProcesses);
                    return ExitCodes.ElevationRequired;
                }

                if (force && !preLock.CanForceDismount)
                {
                    _formatter.WriteError(
                        ExitCodes.InvalidArgumentsOrPrecheckBlocked,
                        "FORCE_DISMOUNT_UNSAFE",
                        $"Refusing to force-dismount '{vhdxPath}': {string.Join("; ", preLock.ForceDismountSafetyBlockers)}",
                        json,
                        preLock.OccupyingProcesses);
                    return ExitCodes.InvalidArgumentsOrPrecheckBlocked;
                }

                if (!force && !killUsers && preLock.AnyVolumeInUse)
                {
                    if (!json)
                    {
                        _formatter.WriteLockInspection(preLock, json: false);
                    }
                    _formatter.WriteError(
                        ExitCodes.VolumeLocked,
                        "VOLUME_IN_USE",
                        $"Cannot gently detach '{vhdxPath}' while {preLock.OccupyingProcesses.Count} process(es) or open handles hold the volume. Close those processes or re-run with '--force'.",
                        json,
                        preLock.OccupyingProcesses);
                    return ExitCodes.VolumeLocked;
                }

                // SR-15: Freeze preview-bound volumes and (ProcessId, CreationTimeFileTime) targets BEFORE confirmation
                // so execution never dynamically expands the termination set beyond what was inspected & approved!
                var boundVolumeGuids = preLock.Volumes
                    .Select(v => v.VolumeGuidPath)
                    .Where(g => !string.IsNullOrWhiteSpace(g))
                    .Select(g => g!)
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();
                var requestorOwnerSid = ProcessSafetyGuard.TryGetCurrentUserOwnerSid();
                var requestorSessionId = ProcessSafetyGuard.TryGetCurrentProcessSessionId();
                var frozenKillTargets = killUsers
                    ? preLock.OccupyingProcesses
                        .Where(p => !p.IsSystemOrCritical && p.CreationTimeFileTime is > 0)
                        .Select(p => new TerminateProcessTarget(
                            p.ProcessId,
                            p.CreationTimeFileTime!.Value,
                            p.ProcessName,
                            RequestorOwnerSid: requestorOwnerSid,
                            RequestorSessionId: requestorSessionId,
                            BoundVolumeGuidPaths: boundVolumeGuids))
                        .ToList()
                    : new List<TerminateProcessTarget>();

                if (!yes)
                {
                    if (!json)
                    {
                        _formatter.WriteLockInspection(preLock, json: false);
                    }
                    var killSuffix = frozenKillTargets.Count > 0
                        ? $" (will terminate {frozenKillTargets.Count} previewed user process(es): {string.Join(", ", frozenKillTargets.Take(5).Select(t => $"{t.ExpectedProcessName}:{t.ProcessId}"))})"
                        : string.Empty;
                    var prompt = force
                        ? $"Force-flush, invalidate open handles ({preLock.OccupyingProcesses.Count} known process(es)){killSuffix}, and detach '{vhdxPath}'? [y/N]: "
                        : $"Flush{killSuffix} and detach '{vhdxPath}'? [y/N]: ";
                    if (!_confirmPrompt(prompt))
                    {
                        _formatter.WriteError(ExitCodes.CancelledByUser, "CANCELLED", "Detach cancelled by user (pass --yes for non-interactive execution).", json);
                        return ExitCodes.CancelledByUser;
                    }
                }

                return ExecuteWithTargetLease(json, CrossProcessTargetLease.ExpandLeaseKeys(vhdxPath), () =>
                {
                    _hardenElevatedPrivileges();
                    var detachProgress = _formatter.CreateMigrationProgressReporter(json);
                    var result = _orchestrator.DetachVhdx(new DetachWorkflowOptions(
                        VhdxPath: vhdxPath,
                        ForceDismount: force,
                        TerminateUserProcesses: frozenKillTargets.Count > 0,
                        ProcessTargetsToTerminate: frozenKillTargets,
                        BoundVolumeGuidPaths: boundVolumeGuids), detachProgress, ct);
                    _formatter.WriteDetachResult(result, json);
                    return ExitCodes.Success;
                });
            });
        });

        return cmd;
    }

    private Command BuildCompactCommand(Option<bool> jsonOption)
    {
        var vhdxArg = new Argument<string>("vhdx") { Description = "Path to the target .vhdx file." };
        var noRetrimOpt = new Option<bool>("--no-retrim") { Description = "Skip ReTrim (TRIM/UNMAP) before CompactVirtualDisk." };
        var noZeroScanOpt = new Option<bool>("--no-zero-scan") { Description = "Pass COMPACT_VIRTUAL_DISK_FLAG_NO_ZERO_SCAN (faster trim-only compaction)." };
        var forceDismountOpt = new Option<bool>("--force-dismount") { Description = "Flush buffers, invalidate open volume handles (FSCTL_DISMOUNT_VOLUME + IOCTL_VOLUME_OFFLINE), and detach if the volume is in use." };
        var probeLockOpt = new Option<bool>("--probe-lock") { Description = "Actively test FSCTL_LOCK_VOLUME during planning (flushes buffers and momentarily locks the volume)." };
        var dryRunOpt = new Option<bool>("--dry-run") { Description = "Preview the compact plan without modifying the VHDX." };
        var yesOpt = new Option<bool>("--yes", "-y") { Description = "Skip interactive confirmation prompt." };

        var cmd = new Command("compact", "ReTrim volume(s) and compact a dynamic VHDX using virtdisk.dll without Hyper-V.");
        cmd.Add(vhdxArg);
        cmd.Add(noRetrimOpt);
        cmd.Add(noZeroScanOpt);
        cmd.Add(forceDismountOpt);
        cmd.Add(probeLockOpt);
        cmd.Add(dryRunOpt);
        cmd.Add(yesOpt);

        cmd.SetAction((parseResult, ct) =>
        {
            var vhdxPath = parseResult.GetValue(vhdxArg)!;
            var reTrim = !parseResult.GetValue(noRetrimOpt);
            var zeroScan = !parseResult.GetValue(noZeroScanOpt);
            var forceDismount = parseResult.GetValue(forceDismountOpt);
            var probeLock = parseResult.GetValue(probeLockOpt);
            var dryRun = parseResult.GetValue(dryRunOpt);
            var yes = parseResult.GetValue(yesOpt);
            var json = parseResult.GetValue(jsonOption);

            return ExecuteGuarded(json, () =>
            {
                var options = new CompactWorkflowOptions(
                    vhdxPath,
                    ReTrimBeforeCompact: reTrim,
                    ZeroScan: zeroScan,
                    ForceDismount: forceDismount,
                    ProbeActiveVolumeLock: probeLock);
                CompactPlan plan;
                if (probeLock)
                {
                    _hardenElevatedPrivileges();
                }
                using (!probeLock && PrivilegeManager.IsAdministrator()
                    ? PrivilegeManager.AcquireTemporaryPrivilegeScope(AdvApi32Native.SeDebugPrivilege, out _)
                    : null)
                {
                    plan = _orchestrator.PlanCompact(options, ct);
                }

                if (dryRun)
                {
                    _formatter.WriteCompactPlan(plan, dryRun: true, json);
                    return ResolvePlanExitCode(plan.Blockers);
                }

                if (!plan.CanProceed)
                {
                    _formatter.WriteCompactPlan(plan, dryRun: false, json);
                    return ResolvePlanExitCode(plan.Blockers);
                }

                if (!yes)
                {
                    if (!json)
                    {
                        _formatter.WriteCompactPlan(plan, dryRun: false, json: false);
                    }
                    if (!_confirmPrompt($"Proceed with compacting '{plan.VhdxPath}'? [y/N]: "))
                    {
                        _formatter.WriteError(ExitCodes.CancelledByUser, "CANCELLED", "Operation cancelled by user (pass --yes for non-interactive execution).", json);
                        return ExitCodes.CancelledByUser;
                    }
                }

                return ExecuteWithTargetLease(json, CrossProcessTargetLease.ExpandLeaseKeys(vhdxPath), () =>
                {
                    _hardenElevatedPrivileges();
                    var result = _orchestrator.Compact(options, ct);
                    _formatter.WriteCompactResult(result, json);
                    return ExitCodes.Success;
                });
            });
        });

        return cmd;
    }

    private Command BuildShrinkCommand(Option<bool> jsonOption)
    {
        var vhdxArg = new Argument<string>("vhdx") { Description = "Path to the target .vhdx file (or .shrink-resume.json checkpoint when --resume is set)." };
        var sizeOpt = new Option<string?>("--size", "-s")
        {
            Description = "Target virtual size (e.g. 50G, 50GiB, 50GB, 512M, 1.5T, 107374182400). Required unless --resume is specified. K/M/G/T & *iB are binary (1024); KB/MB/GB/TB are decimal (1000)."
        };
        var resumeOpt = new Option<bool>("--resume")
        {
            Description = "Resume an interrupted or paused offline ReFS 3.14 in-place shrink from its .shrink-resume.json checkpoint (runs without UAC when detached and no remount restoration is required)."
        };
        var pauseOnCancelOpt = new Option<bool>("--pause-on-cancel")
        {
            Description = "On Ctrl+C / cancellation during Stage 1A or Stage 2, flush and preserve the .shrink-resume.json checkpoint at the current container/batch boundary instead of rolling back."
        };
        var strategyOpt = new Option<string>("--strategy")
        {
            Description = "Shrink strategy: auto (default, prefers ReFsInPlace / NativeNtfsInPlace), refs-inplace, ntfs-inplace, inplace (auto by FS), or rebuild.",
            DefaultValueFactory = _ => "auto"
        };
        var noReclaimPoolsOpt = new Option<bool>("--no-reclaim-metadata-pools")
        {
            Description = "Do not reclaim excess empty ContainerAlloc/SmallAlloc metadata reserve pools during ReFS in-place shrink (default reclaims them)."
        };
        var noReclaimLowBlocksOpt = new Option<bool>("--no-reclaim-low-blocks")
        {
            Description = "Do not unmap provably-free low-region VHDX BAT blocks (< target size) during ReFS in-place shrink (default unmaps them for deeper host space recovery)."
        };
        var stagingDirOpt = new Option<string?>("--staging-dir")
        {
            Description = "Optional directory for staging VHDX (RebuildAndMigrate) or temporary .shrink-undo/.shrink-resume.json files (ReFsInPlace)."
        };
        var downgradeDevDriveOpt = new Option<bool>("--downgrade-devdrive")
        {
            Description = "Rebuild a Dev Drive as a standard ReFS volume to allow shrinking below the Windows 50 GiB minimum (requires --strategy rebuild)."
        };
        var noHashVerifyOpt = new Option<bool>("--no-hash-verify")
        {
            Description = "Skip SHA-256 content hashing during post-migration verification (RebuildAndMigrate only)."
        };
        var deleteBackupOpt = new Option<bool>("--delete-backup")
        {
            Description = "Delete the original VHDX backup after post-swap validation succeeds (RebuildAndMigrate only)."
        };
        var allowOnlineSourceOpt = new Option<bool>("--allow-online-source")
        {
            Description = "Skip read-only quiesce remount for a live RW mounted source (RebuildAndMigrate only; risk of inconsistent copy)."
        };
        var forceDismountOpt = new Option<bool>("--force-dismount")
        {
            Description = "If the mounted volume has open handles, flush buffers and force-dismount (FSCTL_DISMOUNT_VOLUME + IOCTL_VOLUME_OFFLINE) before detaching and shrinking."
        };
        var probeLockOpt = new Option<bool>("--probe-lock")
        {
            Description = "Actively test FSCTL_LOCK_VOLUME during planning (flushes buffers and momentarily locks the volume; disabled by default for strictly passive dry-runs)."
        };
        var noRestoreMountsOpt = new Option<bool>("--no-restore-mounts")
        {
            Description = "Do not automatically restore original drive letters and mount points after shrink."
        };
        var dryRunOpt = new Option<bool>("--dry-run")
        {
            Description = "Analyze the VHDX and emit the full ShrinkPlan without modifying any files or disks."
        };
        var yesOpt = new Option<bool>("--yes", "-y")
        {
            Description = "Skip interactive confirmation prompt."
        };

        var cmd = new Command("shrink", "Shrink a VHDX virtual disk (in-place ReFS 3.14 / NTFS shrink by default, or high-fidelity rebuild+migrate fallback).");
        cmd.Add(vhdxArg);
        cmd.Add(sizeOpt);
        cmd.Add(resumeOpt);
        cmd.Add(pauseOnCancelOpt);
        cmd.Add(strategyOpt);
        cmd.Add(noReclaimPoolsOpt);
        cmd.Add(noReclaimLowBlocksOpt);
        cmd.Add(stagingDirOpt);
        cmd.Add(downgradeDevDriveOpt);
        cmd.Add(noHashVerifyOpt);
        cmd.Add(deleteBackupOpt);
        cmd.Add(allowOnlineSourceOpt);
        cmd.Add(forceDismountOpt);
        cmd.Add(probeLockOpt);
        cmd.Add(noRestoreMountsOpt);
        cmd.Add(dryRunOpt);
        cmd.Add(yesOpt);
        cmd.Validators.Add(result =>
        {
            if (!result.GetValue(resumeOpt) && string.IsNullOrWhiteSpace(result.GetValue(sizeOpt)))
            {
                result.AddError("Option '--size' is required unless '--resume' is specified.");
            }
        });

        cmd.SetAction((parseResult, ct) =>
        {
            var vhdxPath = parseResult.GetValue(vhdxArg)!;
            var rawSize = parseResult.GetValue(sizeOpt);
            var resume = parseResult.GetValue(resumeOpt);
            var pauseOnCancel = parseResult.GetValue(pauseOnCancelOpt);
            var strategyText = parseResult.GetValue(strategyOpt) ?? "auto";
            var reclaimPools = !parseResult.GetValue(noReclaimPoolsOpt);
            var reclaimLowBlocks = !parseResult.GetValue(noReclaimLowBlocksOpt);
            var stagingDir = parseResult.GetValue(stagingDirOpt);
            var downgradeDevDrive = parseResult.GetValue(downgradeDevDriveOpt);
            var noHashVerify = parseResult.GetValue(noHashVerifyOpt);
            var deleteBackup = parseResult.GetValue(deleteBackupOpt);
            var allowOnline = parseResult.GetValue(allowOnlineSourceOpt);
            var forceDismount = parseResult.GetValue(forceDismountOpt);
            var probeLock = parseResult.GetValue(probeLockOpt);
            var restoreMounts = !parseResult.GetValue(noRestoreMountsOpt);
            var dryRun = parseResult.GetValue(dryRunOpt);
            var yes = parseResult.GetValue(yesOpt);
            var json = parseResult.GetValue(jsonOption);

            return ExecuteGuarded(json, () =>
            {
                if (resume)
                {
                    var cpPath = ShrinkResumeCheckpoint.TryFindForVhdx(vhdxPath, stagingDir);
                    if (cpPath is null)
                    {
                        _formatter.WriteError(
                            ExitCodes.InvalidArgumentsOrPrecheckBlocked,
                            "CHECKPOINT_NOT_FOUND",
                            $"No resumable checkpoint (.shrink-resume.json) found for '{vhdxPath}'.",
                            json);
                        return ExitCodes.InvalidArgumentsOrPrecheckBlocked;
                    }

                    var scan = _recoveryService.Scan(cpPath, recursive: false);
                    var discovered = scan.ResumeCheckpointsOrEmpty.FirstOrDefault();
                    if (dryRun)
                    {
                        _formatter.WriteRecoveryScan(scan, json);
                        return discovered is { CanResume: true }
                            ? ExitCodes.Success
                            : ExitCodes.InvalidArgumentsOrPrecheckBlocked;
                    }

                    if (!yes)
                    {
                        if (!json)
                        {
                            _formatter.WriteRecoveryScan(scan, json: false);
                        }
                        var phaseLabel = discovered?.Phase.ToString() ?? "Unknown";
                        if (!_confirmPrompt($"Resume in-place ReFS shrink from checkpoint '{cpPath}' ({phaseLabel})? [y/N]: "))
                        {
                            _formatter.WriteError(ExitCodes.CancelledByUser, "CANCELLED", "Operation cancelled by user (pass --yes for non-interactive execution).", json);
                            return ExitCodes.CancelledByUser;
                        }
                    }

                    return ExecuteWithTargetLease(json, CrossProcessTargetLease.ExpandLeaseKeys(cpPath), () =>
                    {
                        _hardenElevatedPrivileges();
                        var resumeProgress = _formatter.CreateMigrationProgressReporter(json);
                        var resumeResult = _orchestrator.ResumeShrink(
                            new ResumeWorkflowOptions(
                                CheckpointOrVhdxPath: cpPath,
                                RestoreDriveLetter: restoreMounts,
                                StagingDirectory: stagingDir,
                                PreserveCheckpointOnCancel: pauseOnCancel),
                            resumeProgress,
                            ct);
                        _formatter.WriteShrinkResult(resumeResult, json);
                        return ExitCodes.Success;
                    });
                }

                if (string.IsNullOrWhiteSpace(rawSize))
                {
                    _formatter.WriteError(ExitCodes.InvalidArgumentsOrPrecheckBlocked, "INVALID_SIZE", "Option '--size' is required unless '--resume' is specified.", json);
                    return ExitCodes.InvalidArgumentsOrPrecheckBlocked;
                }

                if (!ByteSizeParser.TryParse(rawSize, out var parsedSize, out var sizeError) || parsedSize is null)
                {
                    _formatter.WriteError(ExitCodes.InvalidArgumentsOrPrecheckBlocked, "INVALID_SIZE", sizeError ?? "Invalid size.", json);
                    return ExitCodes.InvalidArgumentsOrPrecheckBlocked;
                }

                if (!TryParseStrategy(strategyText, vhdxPath, out var strategy))
                {
                    _formatter.WriteError(ExitCodes.InvalidArgumentsOrPrecheckBlocked, "INVALID_STRATEGY",
                        $"Unsupported --strategy '{strategyText}'. Allowed values: auto, refs-inplace, ntfs-inplace, inplace, rebuild.", json);
                    return ExitCodes.InvalidArgumentsOrPrecheckBlocked;
                }

                var options = new ShrinkWorkflowOptions(
                    VhdxPath: vhdxPath,
                    TargetVirtualSizeBytes: parsedSize.Bytes,
                    Strategy: strategy,
                    VerifyContentHashes: !noHashVerify,
                    KeepBackup: !deleteBackup,
                    RestoreDriveLetter: restoreMounts,
                    DowngradeDevDriveToStandardReFs: downgradeDevDrive,
                    AllowOnlineSource: allowOnline,
                    StagingDirectory: stagingDir,
                    ReclaimExcessMetadataPools: reclaimPools,
                    ReclaimFreeLowRegionVhdxBlocks: reclaimLowBlocks,
                    PreserveCheckpointOnCancel: pauseOnCancel,
                    ForceDismount: forceDismount,
                    ProbeActiveVolumeLock: probeLock);

                ShrinkPlan plan;
                if (probeLock)
                {
                    _hardenElevatedPrivileges();
                }
                using (!probeLock && PrivilegeManager.IsAdministrator()
                    ? PrivilegeManager.AcquireTemporaryPrivilegeScope(AdvApi32Native.SeDebugPrivilege, out _)
                    : null)
                {
                    plan = _orchestrator.PlanShrink(options, ct);
                }

                if (dryRun)
                {
                    _formatter.WriteShrinkPlan(plan, parsedSize, dryRun: true, json);
                    return ResolvePlanExitCode(plan.Blockers);
                }

                if (!plan.CanProceed)
                {
                    _formatter.WriteShrinkPlan(plan, parsedSize, dryRun: false, json);
                    return ResolvePlanExitCode(plan.Blockers);
                }

                if (!yes)
                {
                    if (!json)
                    {
                        _formatter.WriteShrinkPlan(plan, parsedSize, dryRun: false, json: false);
                    }
                    if (!_confirmPrompt($"Proceed with shrinking '{plan.VhdxPath}' to {parsedSize.FormatBinary()} via {plan.SelectedStrategy}? [y/N]: "))
                    {
                        _formatter.WriteError(ExitCodes.CancelledByUser, "CANCELLED", "Operation cancelled by user (pass --yes for non-interactive execution).", json);
                        return ExitCodes.CancelledByUser;
                    }
                }

                return ExecuteWithTargetLease(json, CrossProcessTargetLease.ExpandLeaseKeys(vhdxPath), () =>
                {
                    _hardenElevatedPrivileges();
                    var progress = _formatter.CreateMigrationProgressReporter(json);
                    var result = _orchestrator.Shrink(options, progress, ct);
                    _formatter.WriteShrinkResult(result, json);
                    return ExitCodes.Success;
                });
            });
        });

        return cmd;
    }

    private Command BuildRecoverCommand(Option<bool> jsonOption)
    {
        var pathArg = new Argument<string>("path") { Description = "Path to a VHDX file, .shrink-resume.json, .shrink-undo, .shrink-journal.json, or directory to scan." };
        var recursiveOpt = new Option<bool>("--recursive", "-r") { Description = "Scan subdirectories recursively." };
        var listOpt = new Option<bool>("--list") { Description = "List pending checkpoints, undo journals, swap journals, orphan staging VHDXs, and backups (read-only)." };
        var resumeOpt = new Option<bool>("--resume") { Description = "Resume discovered resumable .shrink-resume.json checkpoint(s) seamlessly." };
        var noRestoreMountsOpt = new Option<bool>("--no-restore-mounts") { Description = "When used with --resume, finish offline without restoring original drive letters/mount points." };
        var applyOpt = new Option<bool>("--apply") { Description = "Apply full safe recovery (equivalent to --rollback --cleanup-staging)." };
        var rollbackOpt = new Option<bool>("--rollback") { Description = "Abandon resume checkpoint(s) and roll back incomplete swap/undo journals to restore original VHDX byte-for-byte." };
        var cleanupStagingOpt = new Option<bool>("--cleanup-staging") { Description = "Detach (if needed) and delete orphan .shrink-staging-*.vhdx files and stale non-actionable journals/checkpoints." };
        var deleteJournalOpt = new Option<bool>("--delete-journal") { Description = "Remove swap journal file after successful rollback." };
        var dryRunOpt = new Option<bool>("--dry-run") { Description = "Preview recovery actions without modifying files." };
        var yesOpt = new Option<bool>("--yes", "-y") { Description = "Skip interactive confirmation prompt." };

        var cmd = new Command("recover", "Scan, resume paused in-place shrinks, roll back incomplete swap/undo journals, and clean up orphan staging VHDX files.");
        cmd.Add(pathArg);
        cmd.Add(recursiveOpt);
        cmd.Add(listOpt);
        cmd.Add(resumeOpt);
        cmd.Add(noRestoreMountsOpt);
        cmd.Add(applyOpt);
        cmd.Add(rollbackOpt);
        cmd.Add(cleanupStagingOpt);
        cmd.Add(deleteJournalOpt);
        cmd.Add(dryRunOpt);
        cmd.Add(yesOpt);

        cmd.SetAction((parseResult, ct) =>
        {
            var path = parseResult.GetValue(pathArg)!;
            var recursive = parseResult.GetValue(recursiveOpt);
            var listOnly = parseResult.GetValue(listOpt);
            var doResume = parseResult.GetValue(resumeOpt);
            var restoreMounts = !parseResult.GetValue(noRestoreMountsOpt);
            var applyAll = parseResult.GetValue(applyOpt);
            var doRollback = applyAll || parseResult.GetValue(rollbackOpt);
            var doCleanup = applyAll || parseResult.GetValue(cleanupStagingOpt);
            var deleteJournal = parseResult.GetValue(deleteJournalOpt);
            var dryRun = parseResult.GetValue(dryRunOpt);
            var yes = parseResult.GetValue(yesOpt);
            var json = parseResult.GetValue(jsonOption);

            return ExecuteGuarded(json, () =>
            {
                var scan = _recoveryService.Scan(path, recursive);

                if (doResume && (doRollback || doCleanup))
                {
                    _formatter.WriteError(
                        ExitCodes.InvalidArgumentsOrPrecheckBlocked,
                        "CONFLICTING_OPTIONS",
                        "Cannot combine '--resume' with '--rollback', '--cleanup-staging', or '--apply'. Choose either resume or rollback/cleanup.",
                        json);
                    return ExitCodes.InvalidArgumentsOrPrecheckBlocked;
                }

                // Default to listing when no mutating action flag is passed (or when --list / --dry-run is passed).
                if (listOnly || dryRun || (!doResume && !doRollback && !doCleanup))
                {
                    _formatter.WriteRecoveryScan(scan, json);
                    return ExitCodes.Success;
                }

                if (doResume)
                {
                    var allCheckpoints = scan.ResumeCheckpointsOrEmpty;
                    if (allCheckpoints.Count == 0)
                    {
                        _formatter.WriteError(
                            ExitCodes.InvalidArgumentsOrPrecheckBlocked,
                            "CHECKPOINT_NOT_FOUND",
                            $"No .shrink-resume.json checkpoint found under '{path}'.",
                            json);
                        return ExitCodes.InvalidArgumentsOrPrecheckBlocked;
                    }

                    var resumable = allCheckpoints.Where(c => c.CanResume).ToList();
                    if (resumable.Count == 0)
                    {
                        var firstDiag = allCheckpoints[0];
                        var code = !firstDiag.FingerprintMatches
                            ? ResumeFingerprintMismatchException.DefaultErrorCode
                            : firstDiag.Phase == ShrinkResumePhase.Stage1CommittingMetadata
                                ? ResumeRequiresRollbackException.DefaultErrorCode
                                : "CHECKPOINT_NOT_RESUMABLE";
                        _formatter.WriteError(
                            ExitCodes.InvalidArgumentsOrPrecheckBlocked,
                            code,
                            $"{firstDiag.DiagnosticMessage} {firstDiag.RecommendedAction}",
                            json);
                        return ExitCodes.InvalidArgumentsOrPrecheckBlocked;
                    }

                    if (resumable.Count > 1)
                    {
                        _formatter.WriteError(
                            ExitCodes.InvalidArgumentsOrPrecheckBlocked,
                            "MULTIPLE_CHECKPOINTS",
                            $"Found {resumable.Count} resumable checkpoints under '{path}'. Specify a single .vhdx or .shrink-resume.json path.",
                            json);
                        return ExitCodes.InvalidArgumentsOrPrecheckBlocked;
                    }

                    var targetCp = resumable[0];
                    if (!yes)
                    {
                        if (!json)
                        {
                            _formatter.WriteRecoveryScan(scan, json: false);
                        }
                        if (!_confirmPrompt($"Resume '{targetCp.VhdxPath}' from checkpoint ({targetCp.Phase}, {targetCp.CompletedSteps}/{targetCp.TotalSteps})? [y/N]: "))
                        {
                            _formatter.WriteError(ExitCodes.CancelledByUser, "CANCELLED", "Resume cancelled by user (pass --yes for non-interactive execution).", json);
                            return ExitCodes.CancelledByUser;
                        }
                    }

                    return ExecuteWithTargetLease(json, CrossProcessTargetLease.ExpandLeaseKeys(targetCp.CheckpointPath), () =>
                    {
                        _hardenElevatedPrivileges();
                        var resumeProgress = _formatter.CreateMigrationProgressReporter(json);
                        var result = _orchestrator.ResumeShrink(
                            new ResumeWorkflowOptions(
                                CheckpointOrVhdxPath: targetCp.CheckpointPath,
                                RestoreDriveLetter: restoreMounts),
                            resumeProgress,
                            ct);
                        _formatter.WriteShrinkResult(result, json);
                        return ExitCodes.Success;
                    });
                }

                var journalsToRollback = doRollback
                    ? scan.Journals.Where(j => j.NeedsRollback && !j.IsCorrupted && !j.NeedsManualReview).ToList()
                    : new List<DiscoveredJournal>();
                var undoJournalsToRollback = doRollback
                    ? scan.UndoJournalsOrEmpty.Where(u => u.NeedsRollback && !u.NeedsManualReview).ToList()
                    : new List<DiscoveredUndoJournal>();
                var protectedUndoPaths = scan.ResumeCheckpointsOrEmpty
                    .Where(cp => !doRollback && (cp.CanResume || cp.CanRollback) && !string.IsNullOrWhiteSpace(cp.UndoJournalPath))
                    .Select(cp => Path.GetFullPath(cp.UndoJournalPath!))
                    .ToHashSet(StringComparer.OrdinalIgnoreCase);
                var staleUndoToClean = doCleanup
                    ? scan.UndoJournalsOrEmpty.Where(u => !u.NeedsRollback && !u.NeedsManualReview && !protectedUndoPaths.Contains(Path.GetFullPath(u.JournalPath))).ToList()
                    : new List<DiscoveredUndoJournal>();
                var staleCheckpointsToClean = doCleanup
                    ? scan.ResumeCheckpointsOrEmpty.Where(cp => !cp.CanResume && !cp.CanRollback && !cp.NeedsManualReview).ToList()
                    : new List<DiscoveredResumeCheckpoint>();
                var initialStagingToClean = doCleanup
                    ? scan.OrphanStagingFiles.Where(s => !s.NeedsManualReview && s.ProvenanceVerified && (!s.ReferencedByActiveJournal || doRollback)).ToList()
                    : new List<OrphanStagingFile>();
                var committedSwapCleanups = doCleanup
                    ? scan.Journals.Where(j => j.NeedsCommittedCleanupRetry && !j.IsCorrupted && !j.NeedsManualReview).ToList()
                    : new List<DiscoveredJournal>();

                var isolatedAnchorsToRestore = doRollback
                    ? scan.ResumeCheckpointsOrEmpty
                        .Where(cp => cp.Phase == ShrinkResumePhase.Stage1IsolatingTarget && cp.CanRollback && !cp.NeedsManualReview)
                        .ToList()
                    : new List<DiscoveredResumeCheckpoint>();

                if (journalsToRollback.Count == 0
                    && undoJournalsToRollback.Count == 0
                    && isolatedAnchorsToRestore.Count == 0
                    && staleUndoToClean.Count == 0
                    && staleCheckpointsToClean.Count == 0
                    && initialStagingToClean.Count == 0
                    && committedSwapCleanups.Count == 0)
                {
                    _formatter.WriteRecoveryAction(
                        new RecoveryActionResult(Array.Empty<string>(), Array.Empty<string>(), ["Nothing to roll back or clean up."], Array.Empty<string>(), Array.Empty<string>(), Array.Empty<string>()),
                        scan,
                        json);
                    return ExitCodes.Success;
                }

                if (!yes)
                {
                    if (!json)
                    {
                        _formatter.WriteRecoveryScan(scan, json: false);
                    }
                    var stagingPromptHint = doCleanup
                        ? $"{initialStagingToClean.Count} existing (plus any restored during rollback)"
                        : "0";
                    if (!_confirmPrompt($"Proceed with rolling back {journalsToRollback.Count} swap journal(s), {undoJournalsToRollback.Count} undo journal(s), and deleting {stagingPromptHint} orphan staging file(s) + {staleUndoToClean.Count} stale undo file(s) + {staleCheckpointsToClean.Count} stale checkpoint(s) + {committedSwapCleanups.Count} committed cleanup journal(s)? [y/N]: "))
                    {
                        _formatter.WriteError(ExitCodes.CancelledByUser, "CANCELLED", "Recovery cancelled by user (pass --yes for non-interactive execution).", json);
                        return ExitCodes.CancelledByUser;
                    }
                }

                var initialManifest = RecoveryService.BuildApprovalManifest(scan, rollback: doRollback, cleanupStaging: doCleanup);
                var leaseKeys = CrossProcessTargetLease.ExpandLeaseKeys(path, initialManifest);

                return ExecuteWithTargetLease(json, leaseKeys, () =>
                {
                    _hardenElevatedPrivileges();
                    var rolledBack = new List<string>();
                    var rolledBackUndo = new List<string>();
                    var cleaned = new List<string>();
                    var cleanedUndo = new List<string>();
                    var cleanedCheckpoints = new List<string>();
                    var cleanedCommittedSwaps = new List<string>();
                    var notes = new List<string>();
                    RecoveryActionResult? rbRes = null;

                    // Phase 1: Execute identity-bound rollback items from the previewed manifest (SR-21)
                    if (doRollback)
                    {
                        var rollbackManifest = RecoveryService.BuildApprovalManifest(scan, rollback: true, cleanupStaging: false);
                        if (rollbackManifest.HasIdentityBoundItems)
                        {
                            rbRes = _recoveryService.ApplyApprovedManifest(rollbackManifest, deleteSwapJournalAfterRollback: deleteJournal, ct);
                            rolledBack.AddRange(rbRes.RolledBackJournals);
                            if (rbRes.RolledBackUndoJournals is not null) rolledBackUndo.AddRange(rbRes.RolledBackUndoJournals);
                            if (rbRes.CleanedResumeCheckpoints is not null) cleanedCheckpoints.AddRange(rbRes.CleanedResumeCheckpoints);
                            notes.AddRange(rbRes.Notes);
                        }
                    }

                    // Phase 2: Execute identity-bound cleanup STRICTLY from pre-approved items + verified restored
                    //          outputs of ACTUALLY SUCCEEDED swap rollbacks in rbRes (NEVER preview journalsToRollback
                    //          and NEVER auto-adopting arbitrary live NewPath identities, SR-21 & R2-07)!
                    if (doCleanup)
                    {
                        var cleanupItems = new List<RecoveryApprovedItem>();
                        if (initialManifest.ApprovedItems is not null)
                        {
                            cleanupItems.AddRange(initialManifest.ApprovedItems.Where(i =>
                                i.ApprovedAction is RecoveryApprovedAction.CleanupStagingFile
                                    or RecoveryApprovedAction.CleanupStaleUndoJournal
                                    or RecoveryApprovedAction.CleanupResumeCheckpoint
                                    or RecoveryApprovedAction.CleanupCommittedSwapJournal));
                        }

                        if (rbRes is not null && rbRes.RolledBackJournals.Count > 0)
                        {
                            if (rbRes.RestoredStagingItems is { Count: > 0 })
                            {
                                foreach (var restored in rbRes.RestoredStagingItems)
                                {
                                    if (string.IsNullOrWhiteSpace(restored.Path) || string.IsNullOrWhiteSpace(restored.ArtifactFileIdentity))
                                    {
                                        continue;
                                    }
                                    var restoredFull = Path.GetFullPath(restored.Path);
                                    if (!cleanupItems.Any(i =>
                                        i.ApprovedAction == RecoveryApprovedAction.CleanupStagingFile
                                        && string.Equals(Path.GetFullPath(i.Path), restoredFull, StringComparison.OrdinalIgnoreCase)))
                                    {
                                        cleanupItems.Add(restored);
                                    }
                                }
                            }
                            else
                            {
                                // Fallback for custom/stub IRecoveryService implementations: strictly restrict to
                                // journals that ACTUALLY succeeded in rbRes.RolledBackJournals AND carry a journal-recorded
                                // replacement FileIdentity matching the file currently at NewPath (NEVER adopt unknown live IDs!).
                                var succeededSet = rbRes.RolledBackJournals
                                    .Select(Path.GetFullPath)
                                    .ToHashSet(StringComparer.OrdinalIgnoreCase);

                                foreach (var j in journalsToRollback)
                                {
                                    if (!succeededSet.Contains(Path.GetFullPath(j.JournalPath)))
                                    {
                                        continue;
                                    }
                                    if (string.IsNullOrWhiteSpace(j.Journal.NewPath) || !File.Exists(j.Journal.NewPath))
                                    {
                                        continue;
                                    }

                                    var restoredNewFull = Path.GetFullPath(j.Journal.NewPath);
                                    var liveNewId = FileIdentityHelper.TryGetFromPath(restoredNewFull);
                                    var matchesRecordedNew = liveNewId.IsValid
                                        && ((j.Journal.NewFileIdentity.IsValid && j.Journal.NewFileIdentity.Matches(liveNewId))
                                            || (j.Journal.SwappedNewFileIdentity.IsValid && j.Journal.SwappedNewFileIdentity.Matches(liveNewId))
                                            || (j.Journal.RestoredNewFileIdentity.IsValid && j.Journal.RestoredNewFileIdentity.Matches(liveNewId)));
                                    if (!matchesRecordedNew)
                                    {
                                        notes.Add($"SR-21: Skipped post-rollback staging cleanup for '{restoredNewFull}' because its file identity does not match any journal-recorded replacement identity.");
                                        continue;
                                    }

                                    var verifiedIdStr = RecoveryService.FormatFileIdentity(liveNewId);
                                    if (!string.IsNullOrEmpty(verifiedIdStr)
                                        && !cleanupItems.Any(i =>
                                            i.ApprovedAction == RecoveryApprovedAction.CleanupStagingFile
                                            && string.Equals(Path.GetFullPath(i.Path), restoredNewFull, StringComparison.OrdinalIgnoreCase)))
                                    {
                                        cleanupItems.Add(new RecoveryApprovedItem(
                                            Path: restoredNewFull,
                                            ApprovedAction: RecoveryApprovedAction.CleanupStagingFile,
                                            ArtifactFileIdentity: verifiedIdStr,
                                            TransactionId: j.TransactionId,
                                            TargetPath: j.Journal.OriginalPath,
                                            TargetFileIdentity: j.TargetFileIdentity));
                                    }
                                }
                            }
                        }

                        if (cleanupItems.Count > 0)
                        {
                            var cleanupManifest = new RecoveryApprovalManifest(ApprovedItems: cleanupItems);
                            var cleanupRes = _recoveryService.ApplyApprovedManifest(cleanupManifest, deleteSwapJournalAfterRollback: deleteJournal, ct);
                            cleaned.AddRange(cleanupRes.CleanedStagingFiles);
                            if (cleanupRes.CleanedUndoJournals is not null) cleanedUndo.AddRange(cleanupRes.CleanedUndoJournals);
                            if (cleanupRes.CleanedResumeCheckpoints is not null) cleanedCheckpoints.AddRange(cleanupRes.CleanedResumeCheckpoints);
                            if (cleanupRes.CleanedCommittedSwapJournals is not null) cleanedCommittedSwaps.AddRange(cleanupRes.CleanedCommittedSwapJournals);
                            notes.AddRange(cleanupRes.Notes);
                        }
                    }

                    _formatter.WriteRecoveryAction(
                        new RecoveryActionResult(
                            rolledBack,
                            cleaned,
                            notes,
                            rolledBackUndo,
                            cleanedUndo,
                            cleanedCheckpoints,
                            CleanedCommittedSwapJournals: cleanedCommittedSwaps),
                        scan,
                        json);
                    return ExitCodes.Success;
                });
            });
        });

        return cmd;
    }

    private int RunInternalHandleScanHelper(CancellationToken cancellationToken)
    {
        try
        {
            var jsonOpts = new JsonSerializerOptions
            {
                PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
                PropertyNameCaseInsensitive = true
            };
            var rawIn = Console.In.ReadToEnd();
            if (string.IsNullOrWhiteSpace(rawIn))
            {
                return 2;
            }
            var request = JsonSerializer.Deserialize<IsolatedHandleScanRequest>(rawIn, jsonOpts);
            if (request is null)
            {
                return 2;
            }

            var result = VolumeLockInspector.ExecuteIsolatedHandleScan(request, cancellationToken);
            _stdout.Write(JsonSerializer.Serialize(result, jsonOpts));
            _stdout.Flush();
            return 0;
        }
        catch (Exception ex)
        {
            _stderr.WriteLine(ex.Message);
            return 1;
        }
    }

    private int ExecuteWithTargetLease(bool json, IReadOnlyList<string> leaseKeys, Func<int> body)
    {
        if (!CrossProcessTargetLease.TryAcquire(leaseKeys, out var lease, out var conflictingKey))
        {
            _formatter.WriteError(
                ExitCodes.VolumeLocked,
                "TARGET_OPERATION_IN_PROGRESS",
                $"Another ShrinkDevDrive process already holds an exclusive operation lease on target '{conflictingKey}'. Wait for it to finish before retrying.",
                json);
            return ExitCodes.VolumeLocked;
        }

        using (lease)
        using (CrossProcessTargetLease.EnterExecutionScope(lease!.LockedKeys))
        {
            return body();
        }
    }

    private Task<int> ExecuteGuarded(bool json, Func<int> body)
    {
        try
        {
            return Task.FromResult(body());
        }
        catch (Stage2CompactionFailedException ex)
        {
            _formatter.WriteError(ExitCodes.ExecutionFailed, ex.ErrorCode, ex.Message, json);
            return Task.FromResult(ExitCodes.ExecutionFailed);
        }
        catch (ShrinkPausedException ex)
        {
            _formatter.WritePaused(ex, json);
            return Task.FromResult(ExitCodes.PausedWithCheckpoint);
        }
        catch (ResumeFingerprintMismatchException ex)
        {
            _formatter.WriteError(ExitCodes.InvalidArgumentsOrPrecheckBlocked, ex.ErrorCode, ex.Message, json);
            return Task.FromResult(ExitCodes.InvalidArgumentsOrPrecheckBlocked);
        }
        catch (ResumeRequiresRollbackException ex)
        {
            _formatter.WriteError(ExitCodes.InvalidArgumentsOrPrecheckBlocked, ex.ErrorCode, ex.Message, json);
            return Task.FromResult(ExitCodes.InvalidArgumentsOrPrecheckBlocked);
        }
        catch (ElevationRequiredException ex)
        {
            _formatter.WriteError(ExitCodes.ElevationRequired, "ELEVATION_REQUIRED", ex.Message, json);
            return Task.FromResult(ExitCodes.ElevationRequired);
        }
        catch (VolumeInUseException ex)
        {
            _formatter.WriteError(ExitCodes.VolumeLocked, "VOLUME_IN_USE", ex.Message, json, ex.OccupyingProcesses);
            return Task.FromResult(ExitCodes.VolumeLocked);
        }
        catch (OperationCanceledException)
        {
            _formatter.WriteError(ExitCodes.CancelledByUser, "CANCELLED", "Operation cancelled.", json);
            return Task.FromResult(ExitCodes.CancelledByUser);
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException or FileNotFoundException)
        {
            _formatter.WriteError(ExitCodes.InvalidArgumentsOrPrecheckBlocked, "INVALID_INPUT", ex.Message, json);
            return Task.FromResult(ExitCodes.InvalidArgumentsOrPrecheckBlocked);
        }
        catch (Exception ex)
        {
            _formatter.WriteError(ExitCodes.ExecutionFailed, "EXECUTION_FAILED", ex.Message, json);
            return Task.FromResult(ExitCodes.ExecutionFailed);
        }
    }

    private static int ResolvePlanExitCode(IReadOnlyList<PlanBlocker> blockers)
    {
        if (blockers.Count == 0) return ExitCodes.Success;
        if (blockers.Any(b => b.Code == "ELEVATION_REQUIRED")) return ExitCodes.ElevationRequired;
        if (blockers.Any(b => b.Code == "VOLUME_IN_USE")) return ExitCodes.VolumeLocked;
        return ExitCodes.InvalidArgumentsOrPrecheckBlocked;
    }

    private bool TryParseStrategy(string text, string vhdxPath, out ShrinkStrategy strategy)
    {
        switch (text.Trim().ToLowerInvariant())
        {
            case "auto":
                strategy = ShrinkStrategy.Auto;
                return true;
            case "refs-inplace" or "refs":
                strategy = ShrinkStrategy.ReFsInPlace;
                return true;
            case "ntfs-inplace" or "ntfs" or "native":
                strategy = ShrinkStrategy.NativeNtfsInPlace;
                return true;
            case "inplace":
                strategy = ResolveGenericInPlaceStrategy(vhdxPath);
                return true;
            case "rebuild" or "migrate":
                strategy = ShrinkStrategy.RebuildAndMigrate;
                return true;
            default:
                strategy = ShrinkStrategy.Auto;
                return false;
        }
    }

    private ShrinkStrategy ResolveGenericInPlaceStrategy(string vhdxPath)
    {
        try
        {
            var report = _orchestrator.Inspect(vhdxPath, attachReadOnlyIfDetached: false);
            var vol = report.Volumes.FirstOrDefault();
            if (vol is not null && vol.FileSystem.Equals("NTFS", StringComparison.OrdinalIgnoreCase))
            {
                return ShrinkStrategy.NativeNtfsInPlace;
            }
            if (report.ReFsInPlaceSummary?.IsReFs == true
                || (vol is not null && vol.FileSystem.Equals("ReFS", StringComparison.OrdinalIgnoreCase)))
            {
                return ShrinkStrategy.ReFsInPlace;
            }
        }
        catch
        {
            // Fall through to ReFsInPlace / NativeNtfsInPlace pre-check validation
        }
        return ShrinkStrategy.NativeNtfsInPlace;
    }

    private static (ulong? MinSafe, string? Basis) EstimateMinimumSafeForInspect(VhdxInspectionReport report)
    {
        var vol = report.Volumes.FirstOrDefault();
        if (vol is null)
        {
            if (report.ReFsInPlaceSummary is { IsReFs: true, SupportsInPlaceShrink: true } probe)
            {
                const ulong containerBytes = 64UL * 1024 * 1024;
                var minSafeOffline = (ulong)(probe.ActiveDataContainers + probe.RedoLogBands + 12) * containerBytes + 64UL * 1024 * 1024;
                return (minSafeOffline, $"ReFS {probe.Version} offline in-place estimate ({probe.ActiveDataContainers} active data containers + {probe.RedoLogBands} Redo Log bands)");
            }
            return (null, "Attach VHDX (or pass --attach-ro as Administrator) to inspect volume usage and estimate safe shrink minimum.");
        }

        var isDevDrive = vol.DevDrive?.IsDevDrive == true;
        if (report.ReFsInPlaceSummary is { IsReFs: true, SupportsInPlaceShrink: true } reFsProbe)
        {
            const ulong containerBytes = 64UL * 1024 * 1024;
            var minSafeInPlace = (ulong)(reFsProbe.ActiveDataContainers + reFsProbe.RedoLogBands + 12) * containerBytes + 64UL * 1024 * 1024;
            if (isDevDrive && minSafeInPlace < IVolumeService.DevDriveMinimumBytes)
            {
                minSafeInPlace = IVolumeService.DevDriveMinimumBytes;
            }
            var inPlaceBasis = isDevDrive
                ? $"ReFS {reFsProbe.Version} in-place (Dev Drive 50 GiB floor / {reFsProbe.ActiveDataContainers} active containers; pass --strategy rebuild --downgrade-devdrive for <50 GiB)"
                : $"ReFS {reFsProbe.Version} in-place ({reFsProbe.ActiveDataContainers} active containers + {reFsProbe.RedoLogBands} Redo Log bands)";
            return (minSafeInPlace, inPlaceBasis);
        }

        var minSafe = ShrinkOrchestrator.EstimateRebuildMinimumSafeBytes(vol.UsedBytes, isDevDrive);
        var basis = isDevDrive
            ? "Dev Drive 50 GiB minimum / used + 10% + 256 MiB (pass --downgrade-devdrive for standard ReFS)"
            : $"{vol.FileSystem} rebuild estimate (used + 10% + 256 MiB)";
        return (minSafe, basis);
    }

    private static bool DefaultConfirmPrompt(string prompt, bool isInteractive, TextWriter stdout, TextWriter stderr)
    {
        if (!isInteractive)
        {
            stderr.WriteLine("Non-interactive terminal detected; pass --yes (-y) to confirm mutating operations.");
            return false;
        }

        stdout.Write(prompt);
        stdout.Flush();
        var answer = Console.ReadLine()?.Trim();
        return string.Equals(answer, "y", StringComparison.OrdinalIgnoreCase)
            || string.Equals(answer, "yes", StringComparison.OrdinalIgnoreCase);
    }
}
