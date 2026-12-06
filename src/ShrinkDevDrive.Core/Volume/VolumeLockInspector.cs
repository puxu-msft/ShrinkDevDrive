using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using ShrinkDevDrive.Core.Discovery;
using ShrinkDevDrive.Core.Migration;
using ShrinkDevDrive.Core.Native;

namespace ShrinkDevDrive.Core.Volume;

public enum VolumeLockProbeStatus
{
    Free,
    InUse,
    RequiresElevation,
    Unknown
}

public enum VolumeHandleKind
{
    OpenFile,
    OpenDirectory,
    VolumeHandle,
    CurrentWorkingDirectory,
    Executable,
    LoadedModule
}

public enum VolumeOccupancyReasonSeverity
{
    Info,
    Warning,
    Blocker
}

public sealed record VolumeOccupancyReason(
    string Code,
    string Title,
    string Message,
    VolumeOccupancyReasonSeverity Severity = VolumeOccupancyReasonSeverity.Warning,
    IReadOnlyList<string>? RelatedPaths = null);

public sealed record UninspectableProcessInfo(
    int ProcessId,
    string ProcessName,
    string Reason,
    int FileHandleCount = 0,
    IReadOnlyList<string>? ServiceNames = null);

public sealed record OccupyingProcessInfo(
    int ProcessId,
    string ProcessName,
    string? DisplayName,
    string? ExecutablePath,
    string DetectionSource,
    string? CommandLine = null,
    int? SessionId = null,
    bool IsSystemOrCritical = false,
    int HandleCount = 0,
    IReadOnlyList<string>? OccupiedPaths = null,
    int TotalMatchedHandles = 0,
    IReadOnlyList<VolumeHandleKind>? HandleKinds = null,
    IReadOnlyList<string>? ServiceNames = null,
    long? CreationTimeFileTime = null,
    string? OwnerSid = null);

public sealed record VolumeOccupancyReport(
    string TargetPath,
    VolumeLockProbeStatus LockProbeStatus,
    IReadOnlyList<OccupyingProcessInfo> OccupyingProcesses,
    string? DiagnosticMessage,
    string? VolumeGuidPath = null,
    string? NtDevicePath = null,
    IReadOnlyList<string>? MountPaths = null,
    IReadOnlyList<VolumeOccupancyReason>? Reasons = null,
    int UninspectableProcessCount = 0,
    IReadOnlyList<UninspectableProcessInfo>? UninspectableProcesses = null,
    bool RequiresElevationForFullHandleScan = false,
    bool CanForceDismount = true,
    IReadOnlyList<string>? ForceDismountSafetyBlockers = null,
    bool IsScanIncomplete = false,
    string? ScanIncompleteReason = null)
{
    public bool IsInUse => LockProbeStatus == VolumeLockProbeStatus.InUse || OccupyingProcesses.Count > 0;
}

public sealed record CheckedProbeResult<T>(
    bool Succeeded,
    IReadOnlyList<T> Items,
    string? ErrorMessage = null);

public sealed record UnderlyingVolumeResolution(
    bool Succeeded,
    string? VolumeGuidPath,
    string? ResolvedTargetPath,
    string? ErrorMessage = null);

public sealed class VolumeInUseException : InvalidOperationException
{
    public IReadOnlyList<OccupyingProcessInfo> OccupyingProcesses { get; }

    public IReadOnlyList<VolumeOccupancyReport> VolumeReports { get; }

    public VolumeInUseException(
        string message,
        IReadOnlyList<OccupyingProcessInfo> occupyingProcesses,
        Exception? innerException = null,
        IReadOnlyList<VolumeOccupancyReport>? volumeReports = null)
        : base(message, innerException)
    {
        OccupyingProcesses = occupyingProcesses;
        VolumeReports = volumeReports ?? Array.Empty<VolumeOccupancyReport>();
    }
}

public interface IVolumeLockInspector
{
    VolumeOccupancyReport InspectVolumeOccupancy(VolumeInfo volume);

    VolumeOccupancyReport InspectVolumeOccupancy(VolumeInfo volume, string? stagingDirectory) =>
        InspectVolumeOccupancy(volume);

    VolumeOccupancyReport InspectVolumeOccupancy(
        VolumeInfo volume,
        string? stagingDirectory,
        bool probeActiveVolumeLock,
        CancellationToken cancellationToken = default) =>
        InspectVolumeOccupancy(volume, stagingDirectory);

    IReadOnlyList<OccupyingProcessInfo> GetFileLockingProcesses(IReadOnlyList<string> filePaths);
}

/// <summary>
/// Kernel-level volume handle &amp; occupancy diagnostic engine.
/// Combines NtQuerySystemInformation(SystemExtendedHandleInformation = 64) with strict return-length
/// bounds checking (SR-29), isolated helper process + atomic-ownership bounded queries (SR-16),
/// WOW64-aware PEB CurrentDirectory/CommandLine inspection, loaded module scanning, Restart Manager
/// fallback, Windows SCM service attribution, passive read-only defaults (SR-27), and handle-penetrating
/// fail-closed force-dismount safety guardrails (SR-17).
/// </summary>
public sealed class VolumeLockInspector : IVolumeLockInspector
{
    private const int MaxRepresentativePathsPerProcess = 20;
    private const int MaxUninspectableProcessDetails = 50;
    private const int ObjectNameQueryTimeoutMs = 50;
    private const int TotalScanTimeBudgetMs = 8000;
    private const int MaxAbandonedQueryWorkers = 4;

    private readonly Func<IReadOnlyList<MountedVirtualDiskRecord>>? _mountedVirtualDisksProvider;
    private readonly Func<IReadOnlyList<string>>? _activePagefilePathsProvider;
    private readonly Func<IReadOnlyDictionary<int, IReadOnlyList<string>>>? _activeServicesProvider;
    private readonly Func<bool> _isAdministratorProvider;
    private readonly bool _useIsolatedHelperProcess;

    public VolumeLockInspector(
        Func<IReadOnlyList<MountedVirtualDiskRecord>>? mountedVirtualDisksProvider = null,
        Func<IReadOnlyList<string>>? activePagefilePathsProvider = null,
        Func<IReadOnlyDictionary<int, IReadOnlyList<string>>>? activeServicesProvider = null,
        Func<bool>? isAdministratorProvider = null,
        bool useIsolatedHelperProcess = true)
    {
        _mountedVirtualDisksProvider = mountedVirtualDisksProvider;
        _activePagefilePathsProvider = activePagefilePathsProvider;
        _activeServicesProvider = activeServicesProvider;
        _isAdministratorProvider = isAdministratorProvider ?? PrivilegeManager.IsAdministrator;
        _useIsolatedHelperProcess = useIsolatedHelperProcess;
    }

    public VolumeOccupancyReport InspectVolumeOccupancy(VolumeInfo volume) =>
        InspectVolumeOccupancy(volume, stagingDirectory: null, probeActiveVolumeLock: false, CancellationToken.None);

    public VolumeOccupancyReport InspectVolumeOccupancy(VolumeInfo volume, string? stagingDirectory) =>
        InspectVolumeOccupancy(volume, stagingDirectory, probeActiveVolumeLock: false, CancellationToken.None);

    public VolumeOccupancyReport InspectVolumeOccupancy(
        VolumeInfo volume,
        string? stagingDirectory,
        bool probeActiveVolumeLock,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(volume);

        var isAdmin = _isAdministratorProvider();
        var target = volume.PrimaryDriveLetter
            ?? volume.MountPaths.FirstOrDefault()
            ?? volume.VolumeGuidPath;
        var displayRoot = EnsureTrailingBackslash(target);
        var ntDevicePath = TryResolveNtDevicePath(volume);
        var protectedAncestors = ProcessSafetyGuard.GetCurrentProcessAndAncestors();

        var normalizedMountPrefixes = volume.MountPaths
            .Where(m => !string.IsNullOrWhiteSpace(m))
            .Select(EnsureTrailingBackslash)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        // Execute independent read-only probes concurrently (SCM, isolated kernel handle scanner,
        // native loaded-module scanner, Restart Manager sampling, pagefiles, and WMI COM nested VHDX check),
        // then merge deterministically on the calling thread while preserving all SR-16/17/27/29 invariants.
        var serviceMapTask = Task.Run(() =>
            _activeServicesProvider is not null
                ? new ServiceProcessMapResult(true, _activeServicesProvider())
                : ProcessSafetyGuard.QueryActiveServiceProcessMapChecked());

        Task<IsolatedHandleScanResult?>? isolatedScanTask = !string.IsNullOrEmpty(ntDevicePath) && _useIsolatedHelperProcess
            ? Task.Run(() => IsolatedHandleScannerClient.TryRunInIsolatedHelper(
                new IsolatedHandleScanRequest(
                    NtDevicePath: ntDevicePath,
                    DisplayRoot: displayRoot,
                    MountPaths: volume.MountPaths,
                    PerHandleTimeoutMs: ObjectNameQueryTimeoutMs,
                    TotalBudgetMs: TotalScanTimeBudgetMs,
                    MaxAbandonedWorkers: MaxAbandonedQueryWorkers),
                cancellationToken: cancellationToken))
            : null;

        Task<IReadOnlyList<ModuleProcessHit>>? moduleScanTask = normalizedMountPrefixes.Count > 0
            ? Task.Run(() => CollectModuleHitsUnderMounts(normalizedMountPrefixes))
            : null;

        Task<IReadOnlyList<OccupyingProcessInfo>>? restartManagerTask = volume.MountPaths.Count > 0
            ? Task.Run<IReadOnlyList<OccupyingProcessInfo>>(() =>
            {
                var sampleFiles = CollectSampleFilesForRestartManager(volume.MountPaths[0], maxFiles: 64);
                return sampleFiles.Count > 0
                    ? GetFileLockingProcesses(sampleFiles)
                    : Array.Empty<OccupyingProcessInfo>();
            })
            : null;

        var pagefileTask = Task.Run(() =>
        {
            var probe = _activePagefilePathsProvider is not null
                ? new CheckedProbeResult<string>(true, _activePagefilePathsProvider())
                : QueryActivePagefilePathsChecked();
            var rootLocked = ProbeRootActivePagefiles(volume.MountPaths, volume.VolumeGuidPath);
            return (Probe: probe, RootLocked: rootLocked);
        });

        var nestedVhdxTask = Task.Run(() => FindNestedMountedVhdxPathsChecked(volume, _mountedVirtualDisksProvider));

        var pendingTasks = new List<Task>(6) { serviceMapTask, pagefileTask, nestedVhdxTask };
        if (isolatedScanTask is not null) pendingTasks.Add(isolatedScanTask);
        if (moduleScanTask is not null) pendingTasks.Add(moduleScanTask);
        if (restartManagerTask is not null) pendingTasks.Add(restartManagerTask);
        Task.WhenAll(pendingTasks).GetAwaiter().GetResult();

        var serviceMapRes = serviceMapTask.Result;
        var activeServices = serviceMapRes.ServicesByPid;

        var accumulators = new Dictionary<int, ProcessOccupancyAccumulator>();
        var uninspectableAll = new List<UninspectableProcessInfo>();
        var reasons = new List<VolumeOccupancyReason>();
        var incompleteReasons = new List<string>();

        if (!serviceMapRes.Succeeded)
        {
            incompleteReasons.Add($"SCM service attribution failed: {serviceMapRes.ErrorMessage}");
        }

        // 1. Kernel-wide handle table scan (isolated helper process preferred for zero-leak isolation, SR-16)
        int? transientHelperPid = null;
        if (!string.IsNullOrEmpty(ntDevicePath))
        {
            var isolatedResult = isolatedScanTask?.Result;
            if (isolatedResult is not null)
            {
                transientHelperPid = isolatedResult.HelperProcessId;
                MergeIsolatedScanResult(isolatedResult, activeServices, protectedAncestors, accumulators, uninspectableAll);
                if (isolatedResult.IsIncomplete && !string.IsNullOrWhiteSpace(isolatedResult.IncompleteReason))
                {
                    incompleteReasons.Add(isolatedResult.IncompleteReason);
                }
            }
            else
            {
                var (inProcIncomplete, inProcReason) = ScanKernelHandleTableInProcess(
                    ntDevicePath: ntDevicePath,
                    displayRoot: displayRoot,
                    mountPaths: volume.MountPaths,
                    activeServices: activeServices,
                    protectedAncestors: protectedAncestors,
                    accumulators: accumulators,
                    uninspectableOutput: uninspectableAll,
                    perHandleTimeoutMs: ObjectNameQueryTimeoutMs,
                    totalBudgetMs: TotalScanTimeBudgetMs,
                    maxAbandonedWorkers: MaxAbandonedQueryWorkers,
                    cancellationToken: cancellationToken);
                if (inProcIncomplete && !string.IsNullOrWhiteSpace(inProcReason))
                {
                    incompleteReasons.Add(inProcReason);
                }
            }
        }
        else
        {
            incompleteReasons.Add("Unable to resolve NT device path for target volume; kernel handle scan skipped.");
        }

        // 2. Merge running processes for executables and loaded DLLs/modules on this volume
        if (moduleScanTask is not null)
        {
            foreach (var hit in moduleScanTask.Result)
            {
                if (transientHelperPid.HasValue && hit.ProcessId == transientHelperPid.Value)
                {
                    continue;
                }

                var acc = GetOrCreateAccumulator(
                    accumulators,
                    hit.ProcessId,
                    hit.ProcessName,
                    hit.DisplayName,
                    hit.ExecutablePath,
                    activeServices,
                    protectedAncestors);
                acc.AddSource(hit.Source);
                acc.AddMatchedPath(hit.MatchedPath, hit.Kind, incrementCount: true);
            }
        }

        // 3. Merge Restart Manager complement for top-level files
        if (restartManagerTask is not null)
        {
            foreach (var proc in restartManagerTask.Result)
            {
                if (transientHelperPid.HasValue && proc.ProcessId == transientHelperPid.Value)
                {
                    continue;
                }

                var acc = GetOrCreateAccumulator(
                    accumulators,
                    proc.ProcessId,
                    proc.ProcessName,
                    proc.DisplayName,
                    proc.ExecutablePath,
                    activeServices,
                    protectedAncestors,
                    proc.CreationTimeFileTime,
                    proc.OwnerSid);
                acc.AddSource("RestartManager");
                acc.AddHandleKind(VolumeHandleKind.OpenFile);
                if (acc.TotalMatchedHandles == 0)
                {
                    acc.IncrementMatchedHandle();
                }
            }
        }

        // 4. Passive vs explicit active FSCTL_LOCK_VOLUME probe (SR-27):
        //    Default read-only inspection is strictly passive (never flushes or transiently locks the volume!).
        VolumeLockProbeStatus probeStatus;
        string? diagnostic;
        if (probeActiveVolumeLock)
        {
            (probeStatus, diagnostic) = ProbeVolumeLock(
                volume.VolumeGuidPath,
                isAdmin,
                retryOnTransientDenial: accumulators.Count == 0);
        }
        else
        {
            if (accumulators.Count > 0)
            {
                probeStatus = VolumeLockProbeStatus.InUse;
                diagnostic = null;
            }
            else if (!isAdmin && uninspectableAll.Count > 0)
            {
                probeStatus = VolumeLockProbeStatus.RequiresElevation;
                diagnostic = "Passive read-only scan found no user-accessible handles, while elevated/system processes could not be inspected without Administrator privileges (active FSCTL_LOCK_VOLUME probe skipped in passive mode).";
            }
            else if (incompleteReasons.Count > 0 || uninspectableAll.Count > 0)
            {
                probeStatus = VolumeLockProbeStatus.Unknown;
                diagnostic = "Passive read-only scan completed with uninspectable or incomplete handle coverage (active FSCTL_LOCK_VOLUME probe skipped in passive mode; pass --probe-lock to actively test volume lock).";
            }
            else
            {
                probeStatus = VolumeLockProbeStatus.Free;
                diagnostic = "Passive read-only scan detected no occupying handles (active FSCTL_LOCK_VOLUME probe not run).";
            }
        }

        // 5. Evaluate system-level occupancy reasons & handle-penetrating fail-closed safety guardrails (SR-17).
        var (pagefileProbe, rootLockedPagefiles) = pagefileTask.Result;
        var activePagefiles = pagefileProbe.Items.ToList();
        if (rootLockedPagefiles.Count > 0)
        {
            activePagefiles = activePagefiles
                .Concat(rootLockedPagefiles)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
        }

        var nestedVhdxProbe = nestedVhdxTask.Result;

        var (canForceDismount, safetyBlockers, safetyReasons) = EvaluateForceDismountSafety(
            volumeGuidPath: volume.VolumeGuidPath,
            mountPaths: volume.MountPaths,
            ntDevicePath: ntDevicePath,
            systemRootPath: Environment.SystemDirectory,
            currentProcessPath: Environment.ProcessPath ?? AppContext.BaseDirectory,
            stagingDirectory: stagingDirectory,
            activePagefilePaths: activePagefiles,
            nestedMountedVhdxPaths: nestedVhdxProbe.Items,
            resolvePathVolumeGuid: TryGetVolumeGuidForPath,
            activePagefilesProbeFailed: !pagefileProbe.Succeeded,
            nestedVhdxProbeFailed: !nestedVhdxProbe.Succeeded,
            targetVolumeIdentityUnknown: string.IsNullOrWhiteSpace(NormalizeVolumeGuid(volume.VolumeGuidPath)) && string.IsNullOrWhiteSpace(ntDevicePath));

        reasons.AddRange(safetyReasons);

        var isScanIncomplete = incompleteReasons.Count > 0;
        var scanIncompleteReason = isScanIncomplete ? string.Join("; ", incompleteReasons) : null;
        if (isScanIncomplete)
        {
            reasons.Add(new VolumeOccupancyReason(
                Code: "HANDLE_SCAN_INCOMPLETE",
                Title: "句柄扫描未完全覆盖（已按预算/边界安全终止）",
                Message: scanIncompleteReason!,
                Severity: VolumeOccupancyReasonSeverity.Warning));
        }

        var occupyingList = accumulators.Values
            .Select(a => a.Build())
            .OrderByDescending(p => p.TotalMatchedHandles)
            .ThenBy(p => p.ProcessId)
            .ToList();

        // Add service attribution notice if any occupying process hosts Windows services.
        var serviceOccupiers = occupyingList.Where(p => p.ServiceNames is { Count: > 0 }).ToList();
        if (serviceOccupiers.Count > 0)
        {
            var svcSummary = string.Join("; ", serviceOccupiers.Select(p =>
                $"{p.ProcessName} (PID {p.ProcessId}: {string.Join(", ", p.ServiceNames!)})"));
            reasons.Add(new VolumeOccupancyReason(
                Code: "WINDOWS_SERVICE_OCCUPANCY",
                Title: "Windows 服务正在占用该卷",
                Message: $"检测到以下 Windows 服务进程持有该卷句柄：{svcSummary}。可先停止相关服务，或使用强制卸载切断句柄。",
                Severity: VolumeOccupancyReasonSeverity.Warning));
        }

        var uninspectableCount = uninspectableAll.Count;
        var requiresElevationForFullScan = !isAdmin && uninspectableCount > 0;

        if (uninspectableCount > 0)
        {
            if (!isAdmin && (probeStatus is VolumeLockProbeStatus.InUse or VolumeLockProbeStatus.RequiresElevation || occupyingList.Count == 0))
            {
                reasons.Add(new VolumeOccupancyReason(
                    Code: "UNINSPECTABLE_ELEVATED_PROCESSES",
                    Title: "部分系统/提权进程未能在非管理员权限下检查",
                    Message: $"存在 {uninspectableCount} 个系统、服务或提权进程未能在非管理员权限下检查句柄（包括服务/内核句柄），请提权查看完整句柄列表或使用强制卸载。",
                    Severity: VolumeOccupancyReasonSeverity.Warning));
            }
            else if (isAdmin && probeStatus == VolumeLockProbeStatus.InUse && occupyingList.Count == 0)
            {
                reasons.Add(new VolumeOccupancyReason(
                    Code: "PROTECTED_OR_KERNEL_HANDLES",
                    Title: "可能存在受保护系统进程或内核过滤驱动句柄",
                    Message: $"已提权扫描全部可访问进程句柄，但仍有 {uninspectableCount} 个受保护系统/内核进程（如 System / Defender PPL）无法复制句柄，卷可能被内核或过滤驱动占用；如确认安全可使用强制卸载切断句柄。",
                    Severity: VolumeOccupancyReasonSeverity.Warning));
            }
        }

        // Order uninspectable details so known volume-locking suspects appear first.
        var uninspectableDetails = uninspectableAll
            .OrderByDescending(u => IsKnownLockSuspect(u.ProcessName, u.ServiceNames))
            .ThenByDescending(u => u.FileHandleCount)
            .ThenBy(u => u.ProcessId)
            .Take(MaxUninspectableProcessDetails)
            .ToList();

        var enrichedDiagnostic = BuildDiagnosticSummary(
            target,
            probeStatus,
            diagnostic,
            occupyingList,
            uninspectableCount,
            isAdmin);

        return new VolumeOccupancyReport(
            TargetPath: target,
            LockProbeStatus: probeStatus,
            OccupyingProcesses: occupyingList,
            DiagnosticMessage: enrichedDiagnostic,
            VolumeGuidPath: volume.VolumeGuidPath,
            NtDevicePath: ntDevicePath,
            MountPaths: volume.MountPaths,
            Reasons: reasons,
            UninspectableProcessCount: uninspectableCount,
            UninspectableProcesses: uninspectableDetails,
            RequiresElevationForFullHandleScan: requiresElevationForFullScan,
            CanForceDismount: canForceDismount,
            ForceDismountSafetyBlockers: safetyBlockers,
            IsScanIncomplete: isScanIncomplete,
            ScanIncompleteReason: scanIncompleteReason);
    }

    /// <summary>
    /// Entry point executed inside the short-lived isolated helper process (<c>shrinkdevdrive.exe --internal-handle-scan</c>).
    /// </summary>
    public static IsolatedHandleScanResult ExecuteIsolatedHandleScan(
        IsolatedHandleScanRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var protectedAncestors = ProcessSafetyGuard.GetCurrentProcessAndAncestors();
        var scmTask = Task.Run(ProcessSafetyGuard.QueryActiveServiceProcessMap);
        var emptyServices = new Dictionary<int, IReadOnlyList<string>>();
        var accumulators = new Dictionary<int, ProcessOccupancyAccumulator>();
        var uninspectable = new List<UninspectableProcessInfo>();

        var (isIncomplete, reason) = ScanKernelHandleTableInProcess(
            ntDevicePath: request.NtDevicePath,
            displayRoot: request.DisplayRoot,
            mountPaths: request.MountPaths,
            activeServices: emptyServices,
            protectedAncestors: protectedAncestors,
            accumulators: accumulators,
            uninspectableOutput: uninspectable,
            perHandleTimeoutMs: request.PerHandleTimeoutMs,
            totalBudgetMs: request.TotalBudgetMs,
            maxAbandonedWorkers: request.MaxAbandonedWorkers,
            cancellationToken: cancellationToken,
            excludedProcessId: Environment.ProcessId);

        var activeServices = scmTask.GetAwaiter().GetResult();
        if (activeServices.Count > 0 && uninspectable.Count > 0)
        {
            for (var i = 0; i < uninspectable.Count; i++)
            {
                var u = uninspectable[i];
                if ((u.ServiceNames is null || u.ServiceNames.Count == 0)
                    && activeServices.TryGetValue(u.ProcessId, out var svcs))
                {
                    uninspectable[i] = u with { ServiceNames = svcs };
                }
            }
        }

        var matched = accumulators.Values.Select(a => a.ToIsolatedDto()).ToList();
        return new IsolatedHandleScanResult(matched, uninspectable, isIncomplete, reason);
    }

    private static void MergeIsolatedScanResult(
        IsolatedHandleScanResult isolatedResult,
        IReadOnlyDictionary<int, IReadOnlyList<string>> activeServices,
        IReadOnlySet<int> protectedAncestors,
        Dictionary<int, ProcessOccupancyAccumulator> accumulators,
        List<UninspectableProcessInfo> uninspectableOutput)
    {
        foreach (var mp in isolatedResult.MatchedProcesses)
        {
            var acc = GetOrCreateAccumulator(
                accumulators,
                mp.ProcessId,
                mp.ProcessName,
                mp.DisplayName,
                mp.ExecutablePath,
                activeServices,
                protectedAncestors,
                mp.CreationTimeFileTime,
                mp.OwnerSid);
            acc.SetCommandLineIfMissing(mp.CommandLine);
            foreach (var src in mp.Sources)
            {
                acc.AddSource(src);
            }
            foreach (var entry in mp.MatchedPaths)
            {
                acc.AddMatchedPath(entry.Path, entry.Kind, entry.IncrementCount);
            }
        }

        foreach (var u in isolatedResult.UninspectableProcesses)
        {
            if ((u.ServiceNames is null || u.ServiceNames.Count == 0)
                && activeServices.TryGetValue(u.ProcessId, out var svcs))
            {
                uninspectableOutput.Add(u with { ServiceNames = svcs });
            }
            else
            {
                uninspectableOutput.Add(u);
            }
        }
    }

    public IReadOnlyList<OccupyingProcessInfo> GetFileLockingProcesses(IReadOnlyList<string> filePaths)
    {
        if (filePaths.Count == 0)
        {
            return Array.Empty<OccupyingProcessInfo>();
        }

        var results = new List<OccupyingProcessInfo>();
        var sessionKey = new char[RstrtmgrNative.CchRmSessionKey + 1];
        var startErr = RstrtmgrNative.RmStartSession(out var sessionHandle, 0, sessionKey);
        if (startErr != Win32ExceptionHelper.ErrorSuccess)
        {
            return results;
        }

        try
        {
            var pathsArray = filePaths.ToArray();
            var regErr = RstrtmgrNative.RmRegisterResources(
                sessionHandle,
                (uint)pathsArray.Length,
                pathsArray,
                0,
                nint.Zero,
                0,
                null);

            if (regErr != Win32ExceptionHelper.ErrorSuccess)
            {
                return results;
            }

            uint procCount = 0;
            var listErr = RstrtmgrNative.RmGetList(sessionHandle, out var needed, ref procCount, null, out _);
            if (listErr == Win32ExceptionHelper.ErrorMoreData && needed > 0)
            {
                var infos = new RstrtmgrNative.RmProcessInfo[needed];
                procCount = needed;
                listErr = RstrtmgrNative.RmGetList(sessionHandle, out _, ref procCount, infos, out _);
                if (listErr == Win32ExceptionHelper.ErrorSuccess)
                {
                    var protectedAncestors = ProcessSafetyGuard.GetCurrentProcessAndAncestors();
                    for (var i = 0; i < procCount; i++)
                    {
                        var info = infos[i];
                        var pid = info.Process.DwProcessId;
                        var (procName, exePath) = TryGetProcessDetails(pid);
                        var resolvedName = procName ?? info.StrAppName ?? $"PID {pid}";
                        results.Add(new OccupyingProcessInfo(
                            ProcessId: pid,
                            ProcessName: resolvedName,
                            DisplayName: string.IsNullOrWhiteSpace(info.StrAppName) ? null : info.StrAppName,
                            ExecutablePath: exePath,
                            DetectionSource: "RestartManager",
                            IsSystemOrCritical: ProcessSafetyGuard.IsSystemOrCriticalProcess(pid, resolvedName, null, protectedAncestors),
                            HandleCount: 1,
                            TotalMatchedHandles: 1,
                            HandleKinds: [VolumeHandleKind.OpenFile],
                            CreationTimeFileTime: ProcessSafetyGuard.TryGetProcessCreationTimeFileTime(pid)));
                    }
                }
            }
        }
        finally
        {
            _ = RstrtmgrNative.RmEndSession(sessionHandle);
        }

        return results;
    }

    /// <summary>
    /// Resolves the NT kernel device path (e.g. \Device\HarddiskVolume5) for a VolumeInfo via QueryDosDeviceW.
    /// </summary>
    public static string? TryResolveNtDevicePath(VolumeInfo volume)
    {
        ArgumentNullException.ThrowIfNull(volume);

        // 1. Try \\?\Volume{GUID}\ first (works even for volumes without drive letters).
        if (!string.IsNullOrWhiteSpace(volume.VolumeGuidPath))
        {
            var volToken = ExtractDosDeviceName(volume.VolumeGuidPath);
            if (!string.IsNullOrEmpty(volToken))
            {
                var resolved = QueryDosDeviceSingle(volToken);
                if (!string.IsNullOrEmpty(resolved))
                {
                    return resolved.TrimEnd('\\');
                }
            }
        }

        // 2. Fallback to drive letter (e.g. "E:").
        if (!string.IsNullOrWhiteSpace(volume.PrimaryDriveLetter))
        {
            var driveToken = volume.PrimaryDriveLetter.TrimEnd('\\');
            var resolved = QueryDosDeviceSingle(driveToken);
            if (!string.IsNullOrEmpty(resolved))
            {
                return resolved.TrimEnd('\\');
            }
        }

        return null;
    }

    /// <summary>
    /// Pure helper that matches an NT kernel object name against a target volume's NT device prefix
    /// (enforcing strict path-segment boundaries so \Device\HarddiskVolume5 never matches \Device\HarddiskVolume50)
    /// and translates it into a human-readable Win32 path.
    /// </summary>
    public static bool TryMatchAndTranslateNtPath(
        string? ntObjectPath,
        string? ntDevicePath,
        string displayRoot,
        out string translatedPath,
        out bool isRawVolumeHandle)
    {
        translatedPath = string.Empty;
        isRawVolumeHandle = false;

        if (string.IsNullOrWhiteSpace(ntObjectPath) || string.IsNullOrWhiteSpace(ntDevicePath))
        {
            return false;
        }

        var normalizedDevice = ntDevicePath.TrimEnd('\\');
        if (normalizedDevice.Length == 0)
        {
            return false;
        }

        var normalizedRoot = EnsureTrailingBackslash(displayRoot);

        // Exact volume device handle: \Device\HarddiskVolume5
        if (ntObjectPath.Equals(normalizedDevice, StringComparison.OrdinalIgnoreCase))
        {
            translatedPath = normalizedRoot;
            isRawVolumeHandle = true;
            return true;
        }

        // Must be followed immediately by '\' to avoid prefix collisions (HarddiskVolume5 vs HarddiskVolume50).
        if (ntObjectPath.Length > normalizedDevice.Length
            && ntObjectPath[normalizedDevice.Length] == '\\'
            && ntObjectPath.StartsWith(normalizedDevice, StringComparison.OrdinalIgnoreCase))
        {
            var relative = ntObjectPath[(normalizedDevice.Length + 1)..];
            translatedPath = relative.Length == 0 ? normalizedRoot : normalizedRoot + relative;
            isRawVolumeHandle = false;
            return true;
        }

        return false;
    }

    /// <summary>
    /// Pure safety-guardrail evaluation deciding whether force-dismounting the target volume is safe (SR-17).
    /// When <paramref name="resolvePathVolumeGuid"/> is provided (always in production), the kernel-resolved
    /// underlying volume GUID is authoritative over text mount prefixes — penetrating symlinks, junctions,
    /// and NTFS/ReFS directory mount points accurately (preventing both missed junctions and false-positive
    /// host matches for child volumes mounted under a folder).
    /// Any safety probe failure (pagefiles, nested VHDX, volume enumeration, or unknown target volume identity)
    /// causes fail-closed refusal (<c>CanForceDismount = false</c>).
    /// </summary>
    public static (bool CanForceDismount, IReadOnlyList<string> SafetyBlockers, IReadOnlyList<VolumeOccupancyReason> SafetyReasons)
        EvaluateForceDismountSafety(
            string? volumeGuidPath,
            IReadOnlyList<string> mountPaths,
            string? ntDevicePath,
            string? systemRootPath,
            string? currentProcessPath,
            string? stagingDirectory,
            IReadOnlyList<string>? activePagefilePaths,
            IReadOnlyList<string>? nestedMountedVhdxPaths,
            Func<string, string?>? resolvePathVolumeGuid = null,
            bool activePagefilesProbeFailed = false,
            bool nestedVhdxProbeFailed = false,
            bool volumeEnumerationFailed = false,
            bool targetVolumeIdentityUnknown = false)
    {
        var blockers = new List<string>();
        var reasons = new List<VolumeOccupancyReason>();
        var normalizedGuid = NormalizeVolumeGuid(volumeGuidPath);
        var normalizedMounts = mountPaths
            .Where(m => !string.IsNullOrWhiteSpace(m))
            .Select(EnsureTrailingBackslash)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        // Fail-closed checks for incomplete safety probes or missing target identity (SR-17)
        if (targetVolumeIdentityUnknown)
        {
            const string msg = "无法确定目标卷的底层卷标识（Volume GUID / NT 设备路径缺失），按安全原则（fail-closed）拒绝强制卸载。";
            blockers.Add(msg);
            reasons.Add(new VolumeOccupancyReason("SAFETY_TARGET_IDENTITY_UNKNOWN", "目标卷标识未知", msg, VolumeOccupancyReasonSeverity.Blocker));
        }

        if (volumeEnumerationFailed)
        {
            const string msg = "枚举虚拟磁盘关联卷失败，无法确认全部受保护依赖，按安全原则（fail-closed）拒绝强制卸载。";
            blockers.Add(msg);
            reasons.Add(new VolumeOccupancyReason("SAFETY_VOLUME_ENUM_FAILED", "卷枚举失败", msg, VolumeOccupancyReasonSeverity.Blocker));
        }

        if (activePagefilesProbeFailed)
        {
            const string msg = "无法可靠探测系统活动页面文件配置，按安全原则（fail-closed）拒绝强制卸载。";
            blockers.Add(msg);
            reasons.Add(new VolumeOccupancyReason("SAFETY_PAGEFILE_PROBE_FAILED", "活动页面文件探测失败", msg, VolumeOccupancyReasonSeverity.Blocker));
        }

        if (nestedVhdxProbeFailed)
        {
            const string msg = "无法可靠探测系统已挂载的嵌套虚拟磁盘列表，按安全原则（fail-closed）拒绝强制卸载。";
            blockers.Add(msg);
            reasons.Add(new VolumeOccupancyReason("SAFETY_NESTED_VHDX_PROBE_FAILED", "嵌套 VHDX 探测失败", msg, VolumeOccupancyReasonSeverity.Blocker));
        }

        (bool OnTarget, bool Unresolved) EvaluatePathAgainstTarget(string? candidatePath)
        {
            if (string.IsNullOrWhiteSpace(candidatePath)) return (false, false);

            var cleaned = ReparsePointHelper.StripNtPrefix(candidatePath.Trim());
            if (!string.IsNullOrEmpty(ntDevicePath)
                && (cleaned.Equals(ntDevicePath, StringComparison.OrdinalIgnoreCase)
                    || cleaned.StartsWith(ntDevicePath.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase)))
            {
                return (true, false);
            }

            // SR-17: When a volume-GUID resolver is supplied and target has a normalized Volume GUID,
            // the handle-resolved underlying Volume GUID is AUTHORITATIVE over mount-path text prefixes!
            // This penetrates symlinks/junctions AND avoids falsely matching a child volume mounted under a directory on target.
            if (normalizedGuid is not null && resolvePathVolumeGuid is not null)
            {
                var candidateGuid = NormalizeVolumeGuid(resolvePathVolumeGuid(cleaned));
                if (candidateGuid is not null)
                {
                    return (candidateGuid.Equals(normalizedGuid, StringComparison.OrdinalIgnoreCase), false);
                }

                // Could not resolve underlying volume GUID: check if textual prefix matches as a conservative fallback,
                // and flag Unresolved so critical paths (system/tool/staging) can fail closed!
                var textHit = normalizedMounts.Any(mp =>
                    cleaned.Equals(mp.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)
                    || cleaned.StartsWith(mp, StringComparison.OrdinalIgnoreCase));
                return (textHit, true);
            }

            foreach (var mp in normalizedMounts)
            {
                if (cleaned.Equals(mp.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)
                    || cleaned.StartsWith(mp, StringComparison.OrdinalIgnoreCase))
                {
                    return (true, false);
                }
            }

            return (false, false);
        }

        bool PathIsOnTargetVolume(string? candidatePath) => EvaluatePathAgainstTarget(candidatePath).OnTarget;

        // 1. System / Boot volume check
        var sysDriveRoot = !string.IsNullOrWhiteSpace(systemRootPath)
            ? Path.GetPathRoot(systemRootPath)
            : null;
        var sysEval = EvaluatePathAgainstTarget(systemRootPath);
        if (sysEval.OnTarget
            || PathIsOnTargetVolume(sysDriveRoot)
            || (resolvePathVolumeGuid is null && normalizedMounts.Any(m => m.Equals(@"C:\", StringComparison.OrdinalIgnoreCase)
                && (string.IsNullOrEmpty(sysDriveRoot) || sysDriveRoot.Equals(@"C:\", StringComparison.OrdinalIgnoreCase)))))
        {
            const string msg = "目标卷是 Windows 系统/启动卷，严禁执行强制卸载。";
            blockers.Add(msg);
            reasons.Add(new VolumeOccupancyReason(
                Code: "SYSTEM_OR_BOOT_VOLUME",
                Title: "受保护的 Windows 系统/启动卷",
                Message: msg,
                Severity: VolumeOccupancyReasonSeverity.Blocker,
                RelatedPaths: string.IsNullOrWhiteSpace(systemRootPath) ? null : [systemRootPath]));
        }
        else if (sysEval.Unresolved && !string.IsNullOrWhiteSpace(systemRootPath) && normalizedGuid is not null && resolvePathVolumeGuid is not null)
        {
            var msg = $"无法解析 Windows 系统目录 '{systemRootPath}' 的底层卷 GUID，按安全原则（fail-closed）拒绝强制卸载。";
            blockers.Add(msg);
            reasons.Add(new VolumeOccupancyReason("SAFETY_SYSTEM_PATH_UNRESOLVED", "系统目录底层卷解析失败", msg, VolumeOccupancyReasonSeverity.Blocker, [systemRootPath]));
        }

        // 2. Current process / tool executable volume check
        var procEval = EvaluatePathAgainstTarget(currentProcessPath);
        if (procEval.OnTarget)
        {
            var msg = $"当前运行中的工具进程位于目标卷上（{currentProcessPath}），严禁对该卷执行强制卸载。";
            blockers.Add(msg);
            reasons.Add(new VolumeOccupancyReason(
                Code: "CURRENT_PROCESS_VOLUME",
                Title: "当前工具进程位于目标卷上",
                Message: msg,
                Severity: VolumeOccupancyReasonSeverity.Blocker,
                RelatedPaths: string.IsNullOrWhiteSpace(currentProcessPath) ? null : [currentProcessPath]));
        }
        else if (procEval.Unresolved && !string.IsNullOrWhiteSpace(currentProcessPath) && normalizedGuid is not null && resolvePathVolumeGuid is not null)
        {
            var msg = $"无法解析当前工具路径 '{currentProcessPath}' 的底层卷 GUID，按安全原则（fail-closed）拒绝强制卸载。";
            blockers.Add(msg);
            reasons.Add(new VolumeOccupancyReason("SAFETY_TOOL_PATH_UNRESOLVED", "工具路径底层卷解析失败", msg, VolumeOccupancyReasonSeverity.Blocker, [currentProcessPath]));
        }

        // 3. Staging directory volume check (penetrates junctions/symlinks & nearest existing parent!)
        if (!string.IsNullOrWhiteSpace(stagingDirectory))
        {
            var stagingEval = EvaluatePathAgainstTarget(stagingDirectory);
            if (stagingEval.OnTarget)
            {
                var msg = $"暂存/日志目录位于目标卷上（{stagingDirectory}），严禁在强制卸载时把暂存卷一并卸载。";
                blockers.Add(msg);
                reasons.Add(new VolumeOccupancyReason(
                    Code: "STAGING_DIRECTORY_VOLUME",
                    Title: "暂存/撤销日志目录位于目标卷上",
                    Message: msg,
                    Severity: VolumeOccupancyReasonSeverity.Blocker,
                    RelatedPaths: [stagingDirectory]));
            }
            else if (stagingEval.Unresolved && normalizedGuid is not null && resolvePathVolumeGuid is not null)
            {
                var msg = $"无法解析暂存/日志目录 '{stagingDirectory}' 的底层卷 GUID，按安全原则（fail-closed）拒绝强制卸载。";
                blockers.Add(msg);
                reasons.Add(new VolumeOccupancyReason("SAFETY_STAGING_PATH_UNRESOLVED", "暂存目录底层卷解析失败", msg, VolumeOccupancyReasonSeverity.Blocker, [stagingDirectory]));
            }
        }

        // 4. Active pagefile / swapfile check
        var matchingPagefiles = (activePagefilePaths ?? Array.Empty<string>())
            .Where(PathIsOnTargetVolume)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (matchingPagefiles.Count > 0)
        {
            var msg = $"目标卷包含活动 Windows 页面/交换文件（{string.Join(", ", matchingPagefiles)}），系统内核正在锁定该卷，严禁强制卸载。";
            blockers.Add(msg);
            reasons.Add(new VolumeOccupancyReason(
                Code: "ACTIVE_PAGEFILE",
                Title: "存在活动页面文件 (pagefile.sys / swapfile.sys)",
                Message: msg,
                Severity: VolumeOccupancyReasonSeverity.Blocker,
                RelatedPaths: matchingPagefiles));
        }

        // 5. Nested mounted VHDX check
        var matchingNestedVhdx = (nestedMountedVhdxPaths ?? Array.Empty<string>())
            .Where(PathIsOnTargetVolume)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (matchingNestedVhdx.Count > 0)
        {
            var msg = $"目标卷上宿主着其他已挂载的嵌套 VHDX（{string.Join(", ", matchingNestedVhdx)}），请先卸载嵌套虚拟磁盘后再卸载此卷。";
            blockers.Add(msg);
            reasons.Add(new VolumeOccupancyReason(
                Code: "NESTED_VHDX_HOSTED",
                Title: "存在已挂载的嵌套虚拟磁盘 (VHDX)",
                Message: msg,
                Severity: VolumeOccupancyReasonSeverity.Blocker,
                RelatedPaths: matchingNestedVhdx));
        }

        return (blockers.Count == 0, blockers, reasons);
    }

    private static (bool IsIncomplete, string? IncompleteReason) ScanKernelHandleTableInProcess(
        string ntDevicePath,
        string displayRoot,
        IReadOnlyList<string> mountPaths,
        IReadOnlyDictionary<int, IReadOnlyList<string>> activeServices,
        IReadOnlySet<int> protectedAncestors,
        Dictionary<int, ProcessOccupancyAccumulator> accumulators,
        List<UninspectableProcessInfo> uninspectableOutput,
        int perHandleTimeoutMs,
        int totalBudgetMs,
        int maxAbandonedWorkers,
        CancellationToken cancellationToken,
        int? excludedProcessId = null)
    {
        using var probeFileHandle = Kernel32Native.CreateFileW(
            "NUL",
            Kernel32Native.GenericRead,
            Kernel32Native.FileShareAll,
            nint.Zero,
            Kernel32Native.OpenExisting,
            0,
            nint.Zero);

        var currentPid = Environment.ProcessId;
        var probeHandleVal = !probeFileHandle.IsInvalid ? (nuint)probeFileHandle.DangerousGetHandle() : (nuint)0;

        // Build one fast process-name map (TH32CS_SNAPPROCESS) and one desktop window-title map (EnumWindows)
        // concurrently with NtQuerySystemInformation(64), avoiding O(N) Process.GetProcessById snapshots!
        var processNamesTask = Task.Run(BuildProcessNameMap);
        var windowTitlesTask = Task.Run(BuildWindowTitleMap);

        nint snapshotBuffer = nint.Zero;
        try
        {
            snapshotBuffer = QueryExtendedHandleSnapshotValidated(out var handleCount, out var snapshotIncompleteReason);
            if (snapshotBuffer == nint.Zero || handleCount == 0)
            {
                return (true, snapshotIncompleteReason ?? "NtQuerySystemInformation(SystemExtendedHandleInformation) returned no handles.");
            }

            var headerSize = nint.Size * 2;
            var entrySize = Marshal.SizeOf<NtDllNative.SystemHandleTableEntryInfoEx>();

            var fileObjectTypeIndex = DiscoverFileObjectTypeIndex(
                snapshotBuffer,
                headerSize,
                entrySize,
                handleCount,
                currentPid,
                probeHandleVal,
                probeFileHandle);

            if (fileObjectTypeIndex is null)
            {
                return (true, "Unable to dynamically resolve File ObjectTypeIndex from handle snapshot.");
            }

            var handlesByPid = GroupFileHandlesByPid(
                snapshotBuffer,
                headerSize,
                entrySize,
                handleCount,
                fileObjectTypeIndex.Value,
                currentPid,
                probeHandleVal,
                excludedProcessId);

            var processNameMap = processNamesTask.GetAwaiter().GetResult();
            var windowTitleMap = windowTitlesTask.GetAwaiter().GetResult();

            var normalizedMounts = mountPaths
                .Where(m => !string.IsNullOrWhiteSpace(m))
                .Select(EnsureTrailingBackslash)
                .ToList();

            var currentProcessPseudoHandle = Kernel32Native.GetCurrentProcess();
            var incompleteReasons = new List<string>();
            if (!string.IsNullOrWhiteSpace(snapshotIncompleteReason))
            {
                incompleteReasons.Add(snapshotIncompleteReason);
            }

            // Share a single atomic wall-clock + abandoned-worker cap across bounded parallel partitions (SR-16).
            var sharedBudget = new SharedHandleQueryBudget(totalBudgetMs, maxAbandonedWorkers, cancellationToken);
            var maxDop = Math.Clamp(Environment.ProcessorCount, 2, 8);
            var mergeLock = new object();

            Parallel.ForEach(
                handlesByPid,
                new ParallelOptions { MaxDegreeOfParallelism = maxDop },
                () => new BoundedAtomicObjectNameQuerier(
                    perHandleTimeoutMs: perHandleTimeoutMs,
                    totalBudgetMs: totalBudgetMs,
                    maxAbandonedWorkers: maxAbandonedWorkers,
                    cancellationToken: cancellationToken,
                    targetNtDevicePrefix: ntDevicePath,
                    sharedBudget: sharedBudget),
                (kv, loopState, localQuerier) =>
                {
                    if (sharedBudget.IsExhausted)
                    {
                        loopState.Stop();
                        return localQuerier;
                    }

                    var (pid, handleValues) = kv;

                    if (pid <= 4)
                    {
                        activeServices.TryGetValue(pid, out var sysSvcs);
                        lock (mergeLock)
                        {
                            uninspectableOutput.Add(new UninspectableProcessInfo(
                                ProcessId: pid,
                                ProcessName: pid == 4 ? "System" : "Idle",
                                Reason: "Windows 内核系统进程，用户态无法直接复制内核句柄",
                                FileHandleCount: handleValues.Count,
                                ServiceNames: sysSvcs));
                        }
                        return localQuerier;
                    }

                    var hasVmRead = true;
                    var procHandle = Kernel32Native.OpenProcess(
                        Kernel32Native.ProcessDupHandle | Kernel32Native.ProcessQueryLimitedInformation | Kernel32Native.ProcessVmRead,
                        false,
                        (uint)pid);

                    if (procHandle == nint.Zero)
                    {
                        hasVmRead = false;
                        procHandle = Kernel32Native.OpenProcess(
                            Kernel32Native.ProcessDupHandle | Kernel32Native.ProcessQueryLimitedInformation,
                            false,
                            (uint)pid);
                    }

                    if (procHandle == nint.Zero)
                    {
                        var openErr = Marshal.GetLastWin32Error();
                        if (openErr == 87)
                        {
                            return localQuerier;
                        }

                        processNameMap.TryGetValue(pid, out var fallbackName);
                        if (fallbackName is null && openErr != Win32ExceptionHelper.ErrorAccessDenied)
                        {
                            return localQuerier;
                        }

                        activeServices.TryGetValue(pid, out var svcs);
                        var reason = openErr == Win32ExceptionHelper.ErrorAccessDenied
                            ? "访问被拒绝（提权/受保护进程或系统服务，需管理员权限或属于 PPL 保护进程）"
                            : $"OpenProcess 失败 (Win32 error {openErr})";

                        lock (mergeLock)
                        {
                            uninspectableOutput.Add(new UninspectableProcessInfo(
                                ProcessId: pid,
                                ProcessName: fallbackName ?? $"PID {pid}",
                                Reason: reason,
                                FileHandleCount: handleValues.Count,
                                ServiceNames: svcs));
                        }
                        return localQuerier;
                    }

                    try
                    {
                        var pebInfo = hasVmRead ? TryReadProcessPebInfo(procHandle) : default;
                        long? procCreationTime = null;
                        string? procOwnerSid = null;
                        string? exePath = null;
                        string? procName = null;
                        string? displayName = null;
                        var metaLoaded = false;

                        void EnsureProcessMetaLoaded()
                        {
                            if (metaLoaded) return;
                            metaLoaded = true;
                            procCreationTime = ProcessSafetyGuard.TryGetProcessCreationTimeFileTime(procHandle);
                            procOwnerSid = ProcessSafetyGuard.TryGetProcessOwnerSid(procHandle);
                            exePath = TryQueryProcessImagePath(procHandle);
                            if (!string.IsNullOrEmpty(exePath))
                            {
                                procName = Path.GetFileNameWithoutExtension(exePath);
                            }
                            if (string.IsNullOrEmpty(procName) && processNameMap.TryGetValue(pid, out var snapName) && !string.IsNullOrEmpty(snapName))
                            {
                                procName = snapName;
                            }
                            if (string.IsNullOrEmpty(procName))
                            {
                                procName = $"PID {pid}";
                            }
                            windowTitleMap.TryGetValue(pid, out displayName);
                        }

                        if (!string.IsNullOrWhiteSpace(pebInfo.CurrentDirectory)
                            && PathStartsWithAnyMount(pebInfo.CurrentDirectory, normalizedMounts))
                        {
                            EnsureProcessMetaLoaded();
                            lock (mergeLock)
                            {
                                var acc = GetOrCreateAccumulator(
                                    accumulators,
                                    pid,
                                    procName!,
                                    displayName: displayName,
                                    exePath,
                                    activeServices,
                                    protectedAncestors,
                                    procCreationTime,
                                    procOwnerSid);
                                acc.SetCommandLineIfMissing(pebInfo.CommandLine);
                                acc.AddSource("PebCwd");
                                acc.AddMatchedPath(pebInfo.CurrentDirectory.TrimEnd('\\'), VolumeHandleKind.CurrentWorkingDirectory, incrementCount: false);
                            }
                        }

                        foreach (var rawHandle in handleValues)
                        {
                            if (sharedBudget.IsExhausted)
                            {
                                loopState.Stop();
                                break;
                            }

                            var dupStatus = NtDllNative.NtDuplicateObject(
                                procHandle,
                                unchecked((nint)rawHandle),
                                currentProcessPseudoHandle,
                                out var dupHandle,
                                0,
                                0,
                                NtDllNative.DuplicateSameAccess);

                            if (dupStatus != NtDllNative.StatusSuccess || dupHandle == nint.Zero)
                            {
                                dupStatus = NtDllNative.NtDuplicateObject(
                                    procHandle,
                                    unchecked((nint)rawHandle),
                                    currentProcessPseudoHandle,
                                    out dupHandle,
                                    0,
                                    0,
                                    0);
                            }

                            if (dupStatus != NtDllNative.StatusSuccess || dupHandle == nint.Zero)
                            {
                                continue;
                            }

                            var keepHandleOpenForAbandonedWorker = false;
                            try
                            {
                                var query = localQuerier.TryQuery(dupHandle);
                                if (query.TimedOut)
                                {
                                    // Single atomic ownership: abandoned worker now owns dupHandle and will close it on exit.
                                    keepHandleOpenForAbandonedWorker = true;
                                    continue;
                                }

                                if (query.BudgetExhausted && !query.Success)
                                {
                                    loopState.Stop();
                                    break;
                                }

                                if (!query.Success || string.IsNullOrEmpty(query.ObjectName))
                                {
                                    continue;
                                }

                                if (!TryMatchAndTranslateNtPath(
                                        query.ObjectName,
                                        ntDevicePath,
                                        displayRoot,
                                        out var translatedPath,
                                        out var isRawVolumeHandle))
                                {
                                    continue;
                                }

                                EnsureProcessMetaLoaded();
                                var kind = ClassifyHandleKind(
                                    rawHandle,
                                    translatedPath,
                                    isRawVolumeHandle,
                                    query.IsDirectory,
                                    pebInfo);

                                lock (mergeLock)
                                {
                                    var acc = GetOrCreateAccumulator(
                                        accumulators,
                                        pid,
                                        procName!,
                                        displayName: displayName,
                                        exePath,
                                        activeServices,
                                        protectedAncestors,
                                        procCreationTime,
                                        procOwnerSid);
                                    acc.SetCommandLineIfMissing(pebInfo.CommandLine);
                                    acc.AddSource("KernelHandleTable");
                                    acc.AddMatchedPath(translatedPath, kind, incrementCount: true);
                                }
                            }
                            finally
                            {
                                if (!keepHandleOpenForAbandonedWorker)
                                {
                                    Kernel32Native.CloseHandle(dupHandle);
                                }
                            }
                        }
                    }
                    finally
                    {
                        Kernel32Native.CloseHandle(procHandle);
                    }

                    return localQuerier;
                },
                localQuerier => localQuerier.Dispose());

            if (sharedBudget.IsExhausted)
            {
                var r = sharedBudget.ExhaustedReason;
                if (!string.IsNullOrWhiteSpace(r) && !incompleteReasons.Contains(r, StringComparer.Ordinal))
                {
                    incompleteReasons.Add(r);
                }
            }

            return (incompleteReasons.Count > 0, incompleteReasons.Count > 0 ? string.Join("; ", incompleteReasons) : null);
        }
        finally
        {
            if (snapshotBuffer != nint.Zero)
            {
                Marshal.FreeHGlobal(snapshotBuffer);
            }
        }
    }

    private static unsafe Dictionary<int, List<nuint>> GroupFileHandlesByPid(
        nint snapshotBuffer,
        int headerSize,
        int entrySize,
        ulong handleCount,
        ushort targetTypeIndex,
        int currentPid,
        nuint probeHandleVal,
        int? excludedProcessId)
    {
        var handlesByPid = new Dictionary<int, List<nuint>>(512);
        var basePtr = (byte*)snapshotBuffer + headerSize;

        for (ulong i = 0; i < handleCount; i++)
        {
            var entry = *(NtDllNative.SystemHandleTableEntryInfoEx*)(basePtr + (long)i * entrySize);
            if (entry.ObjectTypeIndex != targetTypeIndex)
            {
                continue;
            }

            var pidRaw = entry.UniqueProcessId;
            if (pidRaw == 0 || pidRaw > int.MaxValue)
            {
                continue;
            }

            var pid = (int)pidRaw;
            if (pid == currentPid && entry.HandleValue == probeHandleVal)
            {
                continue;
            }
            if (excludedProcessId.HasValue && (pid == currentPid || pid == excludedProcessId.Value))
            {
                continue;
            }

            if (!handlesByPid.TryGetValue(pid, out var list))
            {
                list = new List<nuint>(16);
                handlesByPid[pid] = list;
            }
            list.Add(entry.HandleValue);
        }

        return handlesByPid;
    }

    private static VolumeHandleKind ClassifyHandleKind(
        nuint rawHandleValue,
        string translatedPath,
        bool isRawVolumeHandle,
        bool? isDirectoryFromGuardedWorker,
        PebProcessInfo pebInfo)
    {
        if (isRawVolumeHandle)
        {
            return VolumeHandleKind.VolumeHandle;
        }

        if (pebInfo.CurrentDirectoryHandle != 0 && rawHandleValue == pebInfo.CurrentDirectoryHandle)
        {
            return VolumeHandleKind.CurrentWorkingDirectory;
        }

        if (!string.IsNullOrWhiteSpace(pebInfo.CurrentDirectory)
            && string.Equals(
                translatedPath.TrimEnd('\\'),
                pebInfo.CurrentDirectory.TrimEnd('\\'),
                StringComparison.OrdinalIgnoreCase))
        {
            return VolumeHandleKind.CurrentWorkingDirectory;
        }

        // SR-16: Use the directory flag obtained INSIDE the timeout-guarded worker rather than issuing
        // an unguarded synchronous GetFileInformationByHandleEx / GetFileAttributesW call on the scan thread!
        if (isDirectoryFromGuardedWorker.HasValue)
        {
            return isDirectoryFromGuardedWorker.Value ? VolumeHandleKind.OpenDirectory : VolumeHandleKind.OpenFile;
        }

        return VolumeHandleKind.OpenFile;
    }

    /// <summary>
    /// Validates NtQuerySystemInformation(SystemExtendedHandleInformation) returned buffer bounds
    /// strictly before computing any entry pointer offset (SR-29).
    /// </summary>
    internal static bool TryValidateHandleSnapshotBounds(
        uint allocatedBufferSize,
        uint returnLength,
        int headerSize,
        int entrySize,
        ulong reportedHandleCount,
        out ulong safeHandleCount,
        out string? errorMessage)
    {
        safeHandleCount = 0;
        errorMessage = null;

        if (headerSize <= 0 || entrySize <= 0)
        {
            errorMessage = $"Invalid handle snapshot structure sizes (header={headerSize}, entry={entrySize}).";
            return false;
        }

        // Note: on STATUS_SUCCESS, Windows may leave returnLength == 0 on some calls or populate actual bytes written.
        var effectiveBytes = returnLength > 0 ? Math.Min(allocatedBufferSize, returnLength) : allocatedBufferSize;
        if (effectiveBytes < (uint)headerSize)
        {
            errorMessage = $"Handle snapshot buffer too small for header ({effectiveBytes} < {headerSize}).";
            return false;
        }

        var availableEntryBytes = (ulong)(effectiveBytes - (uint)headerSize);
        var maxEntriesFitting = availableEntryBytes / (ulong)entrySize;

        try
        {
            var requiredBytes = checked((ulong)headerSize + checked(reportedHandleCount * (ulong)entrySize));
            if (requiredBytes > effectiveBytes || reportedHandleCount > maxEntriesFitting || requiredBytes > int.MaxValue)
            {
                safeHandleCount = maxEntriesFitting;
                errorMessage = $"Handle snapshot reported {reportedHandleCount:N0} entries requiring {requiredBytes:N0} B, exceeding valid buffer length {effectiveBytes:N0} B (clamped to {maxEntriesFitting:N0}).";
                return false;
            }
        }
        catch (OverflowException)
        {
            safeHandleCount = maxEntriesFitting;
            errorMessage = $"Handle snapshot entry byte calculation overflowed for reported count {reportedHandleCount:N0}.";
            return false;
        }

        safeHandleCount = reportedHandleCount;
        return true;
    }

    private static nint QueryExtendedHandleSnapshotValidated(out ulong handleCount, out string? incompleteReason)
    {
        handleCount = 0;
        incompleteReason = null;
        uint bufferSize = 8 * 1024 * 1024;
        const uint maxBufferSize = 128 * 1024 * 1024;
        var headerSize = nint.Size * 2;
        var entrySize = Marshal.SizeOf<NtDllNative.SystemHandleTableEntryInfoEx>();

        while (bufferSize <= maxBufferSize)
        {
            var buffer = Marshal.AllocHGlobal((int)bufferSize);
            var status = NtDllNative.NtQuerySystemInformation(
                NtDllNative.SystemExtendedHandleInformation,
                buffer,
                bufferSize,
                out var returnLength);

            if (status == NtDllNative.StatusSuccess)
            {
                var reportedCount = unchecked((ulong)Marshal.ReadIntPtr(buffer, 0));
                if (!TryValidateHandleSnapshotBounds(bufferSize, returnLength, headerSize, entrySize, reportedCount, out handleCount, out var boundsErr))
                {
                    incompleteReason = boundsErr;
                }
                return buffer;
            }

            Marshal.FreeHGlobal(buffer);

            if (status == NtDllNative.StatusInfoLengthMismatch
                || status == NtDllNative.StatusBufferTooSmall
                || status == NtDllNative.StatusBufferOverflow)
            {
                var nextSize = Math.Max(bufferSize * 2, returnLength + (1024 * 1024));
                if (nextSize <= bufferSize || nextSize > maxBufferSize)
                {
                    incompleteReason = $"System handle table exceeded max snapshot buffer cap ({maxBufferSize:N0} B).";
                    break;
                }
                bufferSize = nextSize;
                continue;
            }

            incompleteReason = $"NtQuerySystemInformation(64) failed with NTSTATUS 0x{status:X8}.";
            return nint.Zero;
        }

        return nint.Zero;
    }

    private static unsafe ushort? DiscoverFileObjectTypeIndex(
        nint snapshotBuffer,
        int headerSize,
        int entrySize,
        ulong handleCount,
        int currentPid,
        nuint probeHandleVal,
        SafeFileHandle probeFileHandle)
    {
        var basePtr = (byte*)snapshotBuffer + headerSize;

        // Confirm the probe handle's type name is genuinely "File" via NtQueryObject(ObjectTypeInformation).
        if (!probeFileHandle.IsInvalid && probeHandleVal != 0)
        {
            var probeTypeName = QueryObjectTypeName(probeFileHandle.DangerousGetHandle());
            if (string.Equals(probeTypeName, "File", StringComparison.OrdinalIgnoreCase))
            {
                for (ulong i = 0; i < handleCount; i++)
                {
                    var entry = *(NtDllNative.SystemHandleTableEntryInfoEx*)(basePtr + (long)i * entrySize);
                    if (entry.UniqueProcessId == (nuint)currentPid && entry.HandleValue == probeHandleVal)
                    {
                        return entry.ObjectTypeIndex;
                    }
                }
            }
        }

        // Fallback: inspect unique ObjectTypeIndex values belonging to our own process.
        var checkedTypes = new HashSet<ushort>();
        for (ulong i = 0; i < handleCount; i++)
        {
            var entry = *(NtDllNative.SystemHandleTableEntryInfoEx*)(basePtr + (long)i * entrySize);
            if (entry.UniqueProcessId != (nuint)currentPid)
            {
                continue;
            }

            if (!checkedTypes.Add(entry.ObjectTypeIndex))
            {
                continue;
            }

            var typeName = QueryObjectTypeName(unchecked((nint)entry.HandleValue));
            if (string.Equals(typeName, "File", StringComparison.OrdinalIgnoreCase))
            {
                return entry.ObjectTypeIndex;
            }
        }

        return null;
    }

    private static string? QueryObjectTypeName(nint handle)
    {
        const uint bufSize = 1024;
        var buffer = Marshal.AllocHGlobal((int)bufSize);
        try
        {
            var status = NtDllNative.NtQueryObject(handle, NtDllNative.ObjectTypeInformation, buffer, bufSize, out _);
            if (status != NtDllNative.StatusSuccess)
            {
                return null;
            }

            var ustr = Marshal.PtrToStructure<NtDllNative.UnicodeString>(buffer);
            if (ustr.Length == 0 || ustr.Buffer == nint.Zero)
            {
                return null;
            }

            return Marshal.PtrToStringUni(ustr.Buffer, ustr.Length / 2);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private readonly record struct PebProcessInfo(
        string? CurrentDirectory,
        nuint CurrentDirectoryHandle,
        string? CommandLine,
        bool IsCrossBitness = false);

    private static PebProcessInfo TryReadProcessPebInfo(nint processHandle)
    {
        if (!Environment.Is64BitProcess)
        {
            return default;
        }

        try
        {
            // SR-29: Detect target process bitness via IsWow64Process2 BEFORE reading fixed x64 PEB offsets!
            // Never read x64 offsets out of a 32-bit WOW64 (or mismatched architecture) process!
            if (!Kernel32Native.IsWow64Process2(processHandle, out var processMachine, out var nativeMachine))
            {
                return new PebProcessInfo(null, 0, null, IsCrossBitness: true);
            }
            if (nativeMachine != Kernel32Native.ImageFileMachineAmd64
                || processMachine != Kernel32Native.ImageFileMachineUnknown)
            {
                return new PebProcessInfo(null, 0, null, IsCrossBitness: true);
            }

            var status = NtDllNative.NtQueryInformationProcess(
                processHandle,
                NtDllNative.ProcessBasicInformationClass,
                out var pbi,
                (uint)Marshal.SizeOf<NtDllNative.ProcessBasicInformation>(),
                out _);

            if (status != NtDllNative.StatusSuccess || pbi.PebBaseAddress == nint.Zero)
            {
                return default;
            }

            // PEB.ProcessParameters is at offset 0x20 on native x64 Windows.
            var ptrBuf = new byte[8];
            if (!Kernel32Native.ReadProcessMemory(processHandle, nint.Add(pbi.PebBaseAddress, 0x20), ptrBuf, 8, out var read) || read < 8)
            {
                return default;
            }

            var processParamsPtr = (nint)BitConverter.ToInt64(ptrBuf, 0);
            if (!IsValidX64UserPointer(processParamsPtr))
            {
                return default;
            }

            var paramsBuf = new byte[0x88];
            if (!Kernel32Native.ReadProcessMemory(processHandle, processParamsPtr, paramsBuf, (nuint)paramsBuf.Length, out read) || read < 0x80)
            {
                return default;
            }

            var cwd = ReadRemoteUnicodeString(processHandle, paramsBuf, offset: 0x38);
            var cwdHandle = (nuint)BitConverter.ToUInt64(paramsBuf, 0x48);
            var cmdLine = ReadRemoteUnicodeString(processHandle, paramsBuf, offset: 0x70);

            return new PebProcessInfo(cwd, cwdHandle, cmdLine, IsCrossBitness: false);
        }
        catch
        {
            return default;
        }
    }

    internal static bool IsValidRemoteUnicodeStringHeader(ushort lengthBytes, ushort maxLengthBytes, nint remoteBufPtr) =>
        lengthBytes > 0
        && (lengthBytes & 1) == 0
        && lengthBytes <= maxLengthBytes
        && lengthBytes <= 32768
        && IsValidX64UserPointer(remoteBufPtr);

    private static bool IsValidX64UserPointer(nint ptr)
    {
        var addr = unchecked((ulong)ptr);
        return addr >= 0x10000UL && addr < 0x0000_8000_0000_0000UL;
    }

    private static string? ReadRemoteUnicodeString(nint processHandle, byte[] structBytes, int offset)
    {
        if (offset < 0 || offset + 16 > structBytes.Length)
        {
            return null;
        }
        var lengthBytes = BitConverter.ToUInt16(structBytes, offset);
        var maxLengthBytes = BitConverter.ToUInt16(structBytes, offset + 2);
        var remoteBufPtr = (nint)BitConverter.ToInt64(structBytes, offset + 8);
        if (!IsValidRemoteUnicodeStringHeader(lengthBytes, maxLengthBytes, remoteBufPtr))
        {
            return null;
        }

        var strBytes = new byte[lengthBytes];
        if (!Kernel32Native.ReadProcessMemory(processHandle, remoteBufPtr, strBytes, lengthBytes, out var read) || read < lengthBytes)
        {
            return null;
        }

        return System.Text.Encoding.Unicode.GetString(strBytes).TrimEnd('\0');
    }

    private static (VolumeLockProbeStatus Status, string? Diagnostic) ProbeVolumeLock(
        string volumeGuidPath,
        bool isAdmin,
        bool retryOnTransientDenial = false)
    {
        ReadOnlySpan<int> backoffMs = retryOnTransientDenial
            ? [200, 400, 600, 800]
            : [];

        var devicePath = volumeGuidPath.TrimEnd('\\');
        if (devicePath.Length == 2 && devicePath[1] == ':')
        {
            devicePath = @"\\.\" + devicePath;
        }

        for (var attempt = 0; attempt <= backoffMs.Length; attempt++)
        {
            using var handle = Kernel32Native.CreateFileW(
                devicePath,
                Kernel32Native.GenericRead | Kernel32Native.GenericWrite,
                Kernel32Native.FileShareRead | Kernel32Native.FileShareWrite,
                nint.Zero,
                Kernel32Native.OpenExisting,
                0,
                nint.Zero);

            if (handle.IsInvalid)
            {
                var openErr = Marshal.GetLastWin32Error();
                if (openErr == Win32ExceptionHelper.ErrorAccessDenied && !isAdmin)
                {
                    return (VolumeLockProbeStatus.RequiresElevation, "Volume lock probe (FSCTL_LOCK_VOLUME) requires Administrator privileges.");
                }
                return (VolumeLockProbeStatus.Unknown, $"Could not open volume handle for lock probe (Win32 error {openErr}).");
            }

            if (Kernel32Native.DeviceIoControl(
                    handle,
                    Kernel32Native.FsctlLockVolume,
                    nint.Zero,
                    0,
                    nint.Zero,
                    0,
                    out _,
                    nint.Zero))
            {
                _ = Kernel32Native.DeviceIoControl(
                    handle,
                    Kernel32Native.FsctlUnlockVolume,
                    nint.Zero,
                    0,
                    nint.Zero,
                    0,
                    out _,
                    nint.Zero);
                return (VolumeLockProbeStatus.Free, null);
            }

            var lockErr = Marshal.GetLastWin32Error();
            if (lockErr != Win32ExceptionHelper.ErrorAccessDenied)
            {
                return (VolumeLockProbeStatus.Unknown, $"FSCTL_LOCK_VOLUME returned Win32 error {lockErr}.");
            }

            if (attempt < backoffMs.Length)
            {
                Thread.Sleep(backoffMs[attempt]);
            }
        }

        return (VolumeLockProbeStatus.InUse, "Volume currently has open file or directory handles held by one or more processes (FSCTL_LOCK_VOLUME denied).");
    }

    private readonly record struct ModuleProcessHit(
        int ProcessId,
        string ProcessName,
        string? DisplayName,
        string? ExecutablePath,
        string MatchedPath,
        VolumeHandleKind Kind,
        string Source);

    private sealed class ModuleScanThreadScratch
    {
        public nint[] ModuleHandles = new nint[512];
        public readonly char[] PathBuffer = new char[1024];
    }

    private static IReadOnlyList<ModuleProcessHit> CollectModuleHitsUnderMounts(
        IReadOnlyList<string> normalizedMountPrefixes)
    {
        var pids = EnumerateAllProcessIdsNative();
        if (pids.Count == 0)
        {
            return Array.Empty<ModuleProcessHit>();
        }

        var windowTitles = BuildWindowTitleMap();
        var hits = new ConcurrentBag<ModuleProcessHit>();
        var currentPid = Environment.ProcessId;
        var maxDop = Math.Clamp(Environment.ProcessorCount, 2, 16);

        Parallel.ForEach(
            pids,
            new ParallelOptions { MaxDegreeOfParallelism = maxDop },
            () => new ModuleScanThreadScratch(),
            (pid, _, scratch) =>
            {
                if (pid <= 4 || pid == currentPid)
                {
                    return scratch;
                }

                var hasVmRead = true;
                var procHandle = Kernel32Native.OpenProcess(
                    Kernel32Native.ProcessQueryInformation | Kernel32Native.ProcessVmRead,
                    false,
                    (uint)pid);
                if (procHandle == nint.Zero)
                {
                    hasVmRead = false;
                    procHandle = Kernel32Native.OpenProcess(
                        Kernel32Native.ProcessQueryLimitedInformation,
                        false,
                        (uint)pid);
                }

                if (procHandle == nint.Zero)
                {
                    return scratch;
                }

                try
                {
                    var exeLen = (uint)scratch.PathBuffer.Length;
                    string? exePath = null;
                    string? procName = null;
                    if (Kernel32Native.QueryFullProcessImageNameW(procHandle, 0, scratch.PathBuffer, ref exeLen) && exeLen > 0)
                    {
                        var exeSpan = scratch.PathBuffer.AsSpan(0, (int)exeLen);
                        if (PathSpanStartsWithAnyMount(exeSpan, normalizedMountPrefixes))
                        {
                            exePath = new string(exeSpan);
                            procName = Path.GetFileNameWithoutExtension(exePath);
                            windowTitles.TryGetValue(pid, out var title);
                            hits.Add(new ModuleProcessHit(
                                pid,
                                string.IsNullOrEmpty(procName) ? $"PID {pid}" : procName,
                                title,
                                exePath,
                                exePath,
                                VolumeHandleKind.Executable,
                                "ProcessExecutable"));
                        }
                    }

                    if (!hasVmRead)
                    {
                        return scratch;
                    }

                    const uint listModulesAll = 0x03;
                    if (!FastScanNative.K32EnumProcessModulesEx(
                            procHandle,
                            scratch.ModuleHandles,
                            (uint)(scratch.ModuleHandles.Length * nint.Size),
                            out var neededBytes,
                            listModulesAll))
                    {
                        return scratch;
                    }

                    var moduleCount = (int)(neededBytes / (uint)nint.Size);
                    if (moduleCount > scratch.ModuleHandles.Length && moduleCount <= 16384)
                    {
                        scratch.ModuleHandles = new nint[moduleCount];
                        if (!FastScanNative.K32EnumProcessModulesEx(
                                procHandle,
                                scratch.ModuleHandles,
                                (uint)(scratch.ModuleHandles.Length * nint.Size),
                                out neededBytes,
                                listModulesAll))
                        {
                            return scratch;
                        }
                        moduleCount = Math.Min(scratch.ModuleHandles.Length, (int)(neededBytes / (uint)nint.Size));
                    }
                    else if (moduleCount > scratch.ModuleHandles.Length)
                    {
                        moduleCount = scratch.ModuleHandles.Length;
                    }

                    for (var i = 0; i < moduleCount; i++)
                    {
                        var modLen = FastScanNative.K32GetModuleFileNameExW(
                            procHandle,
                            scratch.ModuleHandles[i],
                            scratch.PathBuffer,
                            (uint)scratch.PathBuffer.Length);
                        if (modLen == 0)
                        {
                            continue;
                        }

                        var modSpan = scratch.PathBuffer.AsSpan(0, (int)modLen);
                        if (!PathSpanStartsWithAnyMount(modSpan, normalizedMountPrefixes))
                        {
                            continue;
                        }

                        // Skip matching the main executable a second time as a LoadedModule.
                        if (exePath is null && exeLen > 0)
                        {
                            exePath = TryQueryProcessImagePath(procHandle);
                        }
                        if (exePath is not null && modSpan.Equals(exePath.AsSpan(), StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }

                        var modPath = new string(modSpan);
                        procName ??= !string.IsNullOrEmpty(exePath) ? Path.GetFileNameWithoutExtension(exePath) : $"PID {pid}";
                        windowTitles.TryGetValue(pid, out var title);
                        hits.Add(new ModuleProcessHit(
                            pid,
                            string.IsNullOrEmpty(procName) ? $"PID {pid}" : procName,
                            title,
                            exePath,
                            modPath,
                            VolumeHandleKind.LoadedModule,
                            "LoadedModule"));
                        break;
                    }
                }
                finally
                {
                    Kernel32Native.CloseHandle(procHandle);
                }

                return scratch;
            },
            _ => { });

        return hits.ToList();
    }

    internal static CheckedProbeResult<string> QueryActivePagefilePathsChecked()
    {
        var results = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(
                @"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management",
                writable: false);
            if (key is null)
            {
                return new CheckedProbeResult<string>(false, Array.Empty<string>(), "Registry key Memory Management not accessible.");
            }

            foreach (var valueName in new[] { "ExistingPageFiles", "PagingFiles" })
            {
                if (key.GetValue(valueName) is not string[] entries) continue;
                foreach (var entry in entries)
                {
                    if (string.IsNullOrWhiteSpace(entry)) continue;
                    var pathPart = entry.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
                    if (string.IsNullOrWhiteSpace(pathPart)) continue;
                    if (pathPart.StartsWith("?:", StringComparison.Ordinal)) continue;
                    results.Add(ReparsePointHelper.StripNtPrefix(pathPart));
                }
            }
            return new CheckedProbeResult<string>(true, results.ToList());
        }
        catch (Exception ex)
        {
            return new CheckedProbeResult<string>(false, Array.Empty<string>(), ex.Message);
        }
    }

    private static IReadOnlyList<string> ProbeRootActivePagefiles(IReadOnlyList<string> mountPaths, string volumeGuidPath)
    {
        var root = mountPaths.FirstOrDefault() ?? volumeGuidPath;
        if (string.IsNullOrWhiteSpace(root)) return Array.Empty<string>();

        var normalizedRoot = EnsureTrailingBackslash(root);
        var found = new List<string>();

        foreach (var fileName in new[] { "pagefile.sys", "swapfile.sys" })
        {
            var fullPath = normalizedRoot + fileName;
            var attrs = Kernel32Native.GetFileAttributesW(fullPath);
            if (attrs == uint.MaxValue) continue;

            using var testHandle = Kernel32Native.CreateFileW(
                fullPath,
                Kernel32Native.GenericRead,
                0,
                nint.Zero,
                Kernel32Native.OpenExisting,
                0,
                nint.Zero);

            if (testHandle.IsInvalid && Marshal.GetLastWin32Error() == 32)
            {
                found.Add(fullPath);
            }
        }

        return found;
    }

    internal static CheckedProbeResult<string> FindNestedMountedVhdxPathsChecked(
        VolumeInfo? volume,
        Func<IReadOnlyList<MountedVirtualDiskRecord>>? provider)
    {
        try
        {
            IReadOnlyList<MountedVirtualDiskRecord> mountedDisks;
            if (provider is not null)
            {
                mountedDisks = provider();
            }
            else
            {
                try
                {
                    mountedDisks = QueryMountedFileBackedVirtualDisksNative();
                }
                catch
                {
                    // Fallback to Storage CIM PowerShell query if COM WMI is unavailable on this host.
                    mountedDisks = VhdxDiscoveryService.QueryMountedFileBackedVirtualDisks(CancellationToken.None);
                }
            }

            var paths = mountedDisks
                .Where(d => !d.IsOffline && !string.IsNullOrWhiteSpace(d.LocationPath))
                .Select(d => d.LocationPath)
                .ToList();
            return new CheckedProbeResult<string>(true, paths);
        }
        catch (Exception ex)
        {
            return new CheckedProbeResult<string>(false, Array.Empty<string>(), ex.Message);
        }
    }

    private static IReadOnlyList<MountedVirtualDiskRecord> QueryMountedFileBackedVirtualDisksNative()
    {
        if (Thread.CurrentThread.GetApartmentState() == ApartmentState.STA)
        {
            return Task.Run(QueryMountedFileBackedVirtualDisksViaWmiCom).GetAwaiter().GetResult();
        }
        return QueryMountedFileBackedVirtualDisksViaWmiCom();
    }

    private static IReadOnlyList<MountedVirtualDiskRecord> QueryMountedFileBackedVirtualDisksViaWmiCom()
    {
        var results = new List<MountedVirtualDiskRecord>();
        var locator = (FastScanNative.IWbemLocator)new FastScanNative.WbemLocatorCom();
        try
        {
            var hr = locator.ConnectServer(
                @"root\Microsoft\Windows\Storage",
                null,
                null,
                null,
                0,
                null,
                null,
                out var services);
            Marshal.ThrowExceptionForHR(hr);

            try
            {
                FastScanNative.SetWmiProxyBlanket(services, typeof(FastScanNative.IWbemServices));

                // WBEM_FLAG_FORWARD_ONLY (0x20) | WBEM_FLAG_RETURN_IMMEDIATELY (0x10)
                hr = services.ExecQuery(
                    "WQL",
                    "SELECT Number, Location, FriendlyName, IsOffline, Size FROM MSFT_Disk WHERE BusType = 15",
                    0x30,
                    null,
                    out var enumerator);
                Marshal.ThrowExceptionForHR(hr);

                try
                {
                    FastScanNative.SetWmiProxyBlanket(enumerator, typeof(FastScanNative.IEnumWbemClassObject));

                    var objects = new FastScanNative.IWbemClassObject[1];
                    const int wbemNoError = 0;
                    const int wbemFalse = 1;
                    const int nextTimeoutMs = 5000;

                    while (true)
                    {
                        hr = enumerator.Next(nextTimeoutMs, 1, objects, out var returned);
                        if (hr != wbemNoError && hr != wbemFalse)
                        {
                            Marshal.ThrowExceptionForHR(hr);
                        }
                        if (returned == 0)
                        {
                            break;
                        }

                        var obj = objects[0];
                        try
                        {
                            _ = obj.Get("Location", 0, out var locObj, out _, out _);
                            var location = locObj as string;
                            if (string.IsNullOrWhiteSpace(location))
                            {
                                continue;
                            }

                            _ = obj.Get("Number", 0, out var numObj, out _, out _);
                            _ = obj.Get("FriendlyName", 0, out var nameObj, out _, out _);
                            _ = obj.Get("Size", 0, out var sizeObj, out _, out _);
                            _ = obj.Get("IsOffline", 0, out var offlineObj, out _, out _);

                            var number = numObj is not null and not DBNull ? Convert.ToUInt32(numObj) : 0u;
                            var friendlyName = nameObj as string ?? string.Empty;
                            var size = sizeObj is not null and not DBNull ? Convert.ToUInt64(sizeObj) : 0UL;
                            var isOffline = offlineObj is bool b && b;

                            results.Add(new MountedVirtualDiskRecord(
                                DiskNumber: number,
                                LocationPath: location.Trim(),
                                FriendlyName: friendlyName,
                                SizeBytes: size,
                                IsOffline: isOffline));
                        }
                        finally
                        {
                            Marshal.ReleaseComObject(obj);
                        }

                        if (hr == wbemFalse)
                        {
                            break;
                        }
                    }
                }
                finally
                {
                    Marshal.ReleaseComObject(enumerator);
                }
            }
            finally
            {
                Marshal.ReleaseComObject(services);
            }
        }
        finally
        {
            Marshal.ReleaseComObject(locator);
        }

        return results;
    }

    private static List<string> CollectSampleFilesForRestartManager(string rootPath, int maxFiles)
    {
        var files = new List<string>(maxFiles);
        try
        {
            var queue = new Queue<(string Dir, int Depth)>();
            queue.Enqueue((rootPath, 0));

            while (queue.Count > 0 && files.Count < maxFiles)
            {
                var (dir, depth) = queue.Dequeue();
                IEnumerable<string> entries;
                try { entries = Directory.EnumerateFileSystemEntries(dir); }
                catch { continue; }

                foreach (var entry in entries)
                {
                    if (files.Count >= maxFiles) break;
                    var attrs = Kernel32Native.GetFileAttributesW(entry);
                    if (attrs == uint.MaxValue) continue;
                    var isDir = (attrs & Kernel32Native.FileAttributeDirectory) != 0;
                    var isReparse = (attrs & Kernel32Native.FileAttributeReparsePoint) != 0;

                    if (isDir && !isReparse)
                    {
                        if (depth < 2)
                        {
                            var name = Path.GetFileName(entry.TrimEnd('\\'));
                            if (!name.Equals("System Volume Information", StringComparison.OrdinalIgnoreCase)
                                && !name.Equals("$RECYCLE.BIN", StringComparison.OrdinalIgnoreCase))
                            {
                                queue.Enqueue((entry, depth + 1));
                            }
                        }
                    }
                    else if (!isDir)
                    {
                        files.Add(entry);
                    }
                }
            }
        }
        catch
        {
            // Best-effort sampling.
        }

        return files;
    }

    private static ProcessOccupancyAccumulator GetOrCreateAccumulator(
        Dictionary<int, ProcessOccupancyAccumulator> accumulators,
        int pid,
        string processName,
        string? displayName,
        string? executablePath,
        IReadOnlyDictionary<int, IReadOnlyList<string>> activeServices,
        IReadOnlySet<int> protectedAncestors,
        long? creationTimeFileTime = null,
        string? ownerSid = null)
    {
        if (!accumulators.TryGetValue(pid, out var acc))
        {
            activeServices.TryGetValue(pid, out var services);
            var sessionId = Kernel32Native.ProcessIdToSessionId((uint)pid, out var sid) ? (int?)sid : null;
            var isCritical = ProcessSafetyGuard.IsSystemOrCriticalProcess(pid, processName, services, protectedAncestors);
            creationTimeFileTime ??= ProcessSafetyGuard.TryGetProcessCreationTimeFileTime(pid);

            acc = new ProcessOccupancyAccumulator(
                pid,
                processName,
                displayName,
                executablePath,
                sessionId,
                isCritical,
                services,
                creationTimeFileTime,
                ownerSid);
            accumulators[pid] = acc;
        }
        else
        {
            acc.MergeMetadata(displayName, executablePath, creationTimeFileTime, ownerSid);
        }

        return acc;
    }

    private static string? BuildDiagnosticSummary(
        string target,
        VolumeLockProbeStatus probeStatus,
        string? rawProbeDiagnostic,
        IReadOnlyList<OccupyingProcessInfo> occupyingProcesses,
        int uninspectableCount,
        bool isAdmin)
    {
        if (occupyingProcesses.Count > 0)
        {
            var totalHandles = occupyingProcesses.Sum(p => Math.Max(1, p.TotalMatchedHandles));
            var uninspectableSuffix = !isAdmin && uninspectableCount > 0
                ? $" (另有 {uninspectableCount} 个系统/提权进程需管理员权限扫描)"
                : string.Empty;
            return $"Volume '{target}' is occupied by {occupyingProcesses.Count} process(es) holding {totalHandles} matched handle(s){uninspectableSuffix}.";
        }

        if (probeStatus == VolumeLockProbeStatus.InUse && uninspectableCount > 0)
        {
            return isAdmin
                ? $"FSCTL_LOCK_VOLUME denied on '{target}'; no user-inspectable handles matched, and {uninspectableCount} protected/kernel process(es) could not be duplicated."
                : $"FSCTL_LOCK_VOLUME denied on '{target}'; {uninspectableCount} elevated/system process(es) could not be inspected without Administrator privileges.";
        }

        if (probeStatus == VolumeLockProbeStatus.RequiresElevation && uninspectableCount > 0)
        {
            return $"FSCTL_LOCK_VOLUME probe requires Administrator privileges; user-mode handle scan found 0 user processes, while {uninspectableCount} system/elevated process(es) require elevation to inspect.";
        }

        return rawProbeDiagnostic;
    }

    private static bool IsKnownLockSuspect(string processName, IReadOnlyList<string>? services)
    {
        if (services is { Count: > 0 }) return true;
        return processName.Equals("System", StringComparison.OrdinalIgnoreCase)
            || processName.Equals("SearchIndexer", StringComparison.OrdinalIgnoreCase)
            || processName.Equals("MsMpEng", StringComparison.OrdinalIgnoreCase)
            || processName.Equals("svchost", StringComparison.OrdinalIgnoreCase)
            || processName.Equals("explorer", StringComparison.OrdinalIgnoreCase);
    }

    private static bool PathStartsWithAnyMount(string path, IReadOnlyList<string> normalizedMountPrefixes)
    {
        var trimmed = path.AsSpan().Trim();
        return PathSpanStartsWithAnyMount(trimmed, normalizedMountPrefixes);
    }

    private static bool PathSpanStartsWithAnyMount(ReadOnlySpan<char> trimmedPath, IReadOnlyList<string> normalizedMountPrefixes)
    {
        foreach (var prefix in normalizedMountPrefixes)
        {
            var prefixSpan = prefix.AsSpan();
            if (trimmedPath.StartsWith(prefixSpan, StringComparison.OrdinalIgnoreCase)
                || trimmedPath.Equals(prefixSpan.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }

    private static List<int> EnumerateAllProcessIdsNative()
    {
        var capacity = 2048;
        while (capacity <= 65536)
        {
            var pids = new uint[capacity];
            var byteLen = (uint)(pids.Length * sizeof(uint));
            if (!FastScanNative.K32EnumProcesses(pids, byteLen, out var bytesReturned))
            {
                break;
            }

            if (bytesReturned < byteLen)
            {
                var count = (int)(bytesReturned / sizeof(uint));
                var result = new List<int>(count);
                for (var i = 0; i < count; i++)
                {
                    result.Add((int)pids[i]);
                }
                return result;
            }

            capacity *= 2;
        }

        var fallback = new List<int>();
        foreach (var proc in Process.GetProcesses())
        {
            using (proc)
            {
                fallback.Add(proc.Id);
            }
        }
        return fallback;
    }

    private static Dictionary<int, string> BuildProcessNameMap()
    {
        var map = new Dictionary<int, string>(512);
        const uint th32csSnapProcess = 0x00000002;
        var snap = FastScanNative.CreateToolhelp32Snapshot(th32csSnapProcess, 0);
        if (snap == new nint(-1) || snap == nint.Zero)
        {
            return map;
        }

        try
        {
            var entry = new FastScanNative.ProcessEntry32W
            {
                DwSize = (uint)Marshal.SizeOf<FastScanNative.ProcessEntry32W>()
            };
            if (FastScanNative.Process32FirstW(snap, ref entry))
            {
                do
                {
                    var name = entry.SzExeFile ?? string.Empty;
                    if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                    {
                        name = name[..^4];
                    }
                    if (name.Length > 0)
                    {
                        map[(int)entry.Th32ProcessId] = name;
                    }
                }
                while (FastScanNative.Process32NextW(snap, ref entry));
            }
        }
        finally
        {
            Kernel32Native.CloseHandle(snap);
        }

        return map;
    }

    private static Dictionary<int, string> BuildWindowTitleMap()
    {
        var map = new Dictionary<int, string>(64);
        var buf = new char[512];
        const uint gwOwner = 4;

        try
        {
            FastScanNative.EnumWindows((hwnd, lParam) =>
            {
                if (!FastScanNative.IsWindowVisible(hwnd))
                {
                    return true;
                }
                if (FastScanNative.GetWindow(hwnd, gwOwner) != nint.Zero)
                {
                    return true;
                }
                var textLen = FastScanNative.GetWindowTextLengthW(hwnd);
                if (textLen <= 0)
                {
                    return true;
                }
                _ = FastScanNative.GetWindowThreadProcessId(hwnd, out var pid);
                if (pid == 0 || map.ContainsKey((int)pid))
                {
                    return true;
                }
                var copied = FastScanNative.GetWindowTextW(hwnd, buf, buf.Length);
                if (copied > 0)
                {
                    var title = new string(buf, 0, copied).Trim();
                    if (title.Length > 0)
                    {
                        map[(int)pid] = title;
                    }
                }
                return true;
            }, nint.Zero);
        }
        catch
        {
            // Non-interactive desktop sessions may disallow EnumWindows; best-effort display titles only.
        }

        return map;
    }

    private static string? ExtractDosDeviceName(string volumeGuidPath)
    {
        var trimmed = volumeGuidPath.Trim().TrimEnd('\\');
        if (trimmed.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            return trimmed[4..];
        }
        if (trimmed.StartsWith(@"\\.\", StringComparison.Ordinal))
        {
            return trimmed[4..];
        }
        return trimmed.Length == 2 && trimmed[1] == ':' ? trimmed : null;
    }

    private static string? QueryDosDeviceSingle(string dosDeviceName)
    {
        var buf = new char[1024];
        var len = Kernel32Native.QueryDosDeviceW(dosDeviceName, buf, (uint)buf.Length);
        if (len == 0)
        {
            return null;
        }

        var nullIdx = Array.IndexOf(buf, '\0');
        return nullIdx > 0 ? new string(buf, 0, nullIdx) : null;
    }

    /// <summary>
    /// Resolves the true underlying Windows Volume GUID (e.g. \\?\Volume{GUID}\) for any path by opening
    /// a handle to the path (or its nearest existing ancestor directory when uncreated) WITHOUT
    /// FILE_FLAG_OPEN_REPARSE_POINT and calling GetFinalPathNameByHandleW(..., VOLUME_NAME_GUID),
    /// penetrating symlinks, junctions, SUBST drives, and NTFS/ReFS directory mount points (SR-17).
    /// </summary>
    public static UnderlyingVolumeResolution ResolveUnderlyingVolumeForPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return new UnderlyingVolumeResolution(false, null, null, "Path is empty.");
        }

        try
        {
            var trimmed = ReparsePointHelper.StripNtPrefix(path.Trim());
            if (trimmed.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase))
            {
                var endBrace = trimmed.IndexOf('}');
                if (endBrace > 0)
                {
                    var volGuid = EnsureTrailingBackslash(trimmed[..(endBrace + 1)]);
                    return new UnderlyingVolumeResolution(true, volGuid, trimmed);
                }
            }

            var fullPath = Path.GetFullPath(trimmed);

            // Walk upward to the nearest existing file or ancestor directory (supports uncreated staging dirs!)
            var existingProbe = fullPath;
            while (!string.IsNullOrEmpty(existingProbe)
                   && !File.Exists(existingProbe)
                   && !Directory.Exists(existingProbe))
            {
                var parent = Path.GetDirectoryName(existingProbe.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
                if (string.IsNullOrEmpty(parent) || string.Equals(parent, existingProbe, StringComparison.OrdinalIgnoreCase))
                {
                    break;
                }
                existingProbe = parent;
            }

            // 1. Authoritative handle-based resolution via GetFinalPathNameByHandleW(VOLUME_NAME_GUID)
            if (File.Exists(existingProbe) || Directory.Exists(existingProbe))
            {
                using var handle = Kernel32Native.CreateFileW(
                    LongPathHelper.ToExtendedPath(existingProbe),
                    0, // Metadata-only access: works on directories, junctions, and locked system files (e.g. pagefile.sys)
                    Kernel32Native.FileShareAll,
                    nint.Zero,
                    Kernel32Native.OpenExisting,
                    Kernel32Native.FileFlagBackupSemantics, // Intentionally omit FileFlagOpenReparsePoint -> follow reparse points!
                    nint.Zero);

                if (!handle.IsInvalid)
                {
                    var guidPathBuf = new char[1024];
                    var chars = Kernel32Native.GetFinalPathNameByHandleW(
                        handle.DangerousGetHandle(),
                        guidPathBuf,
                        (uint)guidPathBuf.Length,
                        Kernel32Native.VolumeNameGuid);
                    if (chars > 0 && chars < guidPathBuf.Length)
                    {
                        var finalGuidPath = new string(guidPathBuf, 0, (int)chars);
                        var braceIdx = finalGuidPath.IndexOf('}');
                        if (finalGuidPath.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase) && braceIdx > 0)
                        {
                            var volGuid = EnsureTrailingBackslash(finalGuidPath[..(braceIdx + 1)]);
                            return new UnderlyingVolumeResolution(true, volGuid, finalGuidPath);
                        }
                    }
                }
            }

            // 2. Kernel mount-point-aware fallback: GetVolumePathNameW + GetVolumeNameForVolumeMountPointW
            //    (unlike Path.GetPathRoot, GetVolumePathNameW penetrates NTFS/ReFS directory mount points!)
            var mountRootBuf = new char[1024];
            if (Kernel32Native.GetVolumePathNameW(existingProbe, mountRootBuf, (uint)mountRootBuf.Length))
            {
                var mountRootIdx = Array.IndexOf(mountRootBuf, '\0');
                var mountRoot = mountRootIdx > 0 ? new string(mountRootBuf, 0, mountRootIdx) : string.Empty;
                if (!string.IsNullOrWhiteSpace(mountRoot))
                {
                    var guidBuf = new char[128];
                    if (Kernel32Native.GetVolumeNameForVolumeMountPointW(EnsureTrailingBackslash(mountRoot), guidBuf, (uint)guidBuf.Length))
                    {
                        var idx = Array.IndexOf(guidBuf, '\0');
                        if (idx > 0)
                        {
                            return new UnderlyingVolumeResolution(true, EnsureTrailingBackslash(new string(guidBuf, 0, idx)), mountRoot);
                        }
                    }
                }
            }

            return new UnderlyingVolumeResolution(false, null, null, $"Could not resolve underlying volume GUID for '{path}'.");
        }
        catch (Exception ex)
        {
            return new UnderlyingVolumeResolution(false, null, null, ex.Message);
        }
    }

    internal static string? TryGetVolumeGuidForPath(string path)
    {
        var res = ResolveUnderlyingVolumeForPath(path);
        return res.Succeeded ? res.VolumeGuidPath : null;
    }

    private static string? NormalizeVolumeGuid(string? guidPath)
    {
        if (string.IsNullOrWhiteSpace(guidPath)) return null;
        var trimmed = guidPath.Trim();
        if (!trimmed.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }
        return EnsureTrailingBackslash(trimmed);
    }

    private static string EnsureTrailingBackslash(string path) =>
        path.EndsWith('\\') ? path : path + "\\";

    private static string? TryQueryProcessImagePath(nint processHandle)
    {
        var buf = new char[1024];
        var size = (uint)buf.Length;
        return Kernel32Native.QueryFullProcessImageNameW(processHandle, 0, buf, ref size) && size > 0
            ? new string(buf, 0, (int)size)
            : null;
    }

    private static (string? Name, string? ExePath) TryGetProcessDetails(int pid)
    {
        if (pid > 4)
        {
            var procHandle = Kernel32Native.OpenProcess(
                Kernel32Native.ProcessQueryLimitedInformation,
                false,
                (uint)pid);
            if (procHandle != nint.Zero)
            {
                try
                {
                    var exePath = TryQueryProcessImagePath(procHandle);
                    if (!string.IsNullOrEmpty(exePath))
                    {
                        var name = Path.GetFileNameWithoutExtension(exePath);
                        return (string.IsNullOrEmpty(name) ? null : name, exePath);
                    }
                }
                finally
                {
                    Kernel32Native.CloseHandle(procHandle);
                }
            }
        }

        try
        {
            using var proc = Process.GetProcessById(pid);
            return (proc.ProcessName, null);
        }
        catch
        {
            return (null, null);
        }
    }

    private static class FastScanNative
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct ProcessEntry32W
        {
            public uint DwSize;
            public uint CntUsage;
            public uint Th32ProcessId;
            public nuint Th32DefaultHeapId;
            public uint Th32ModuleId;
            public uint CntThreads;
            public uint Th32ParentProcessId;
            public int PcPriClassBase;
            public uint DwFlags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string SzExeFile;
        }

        public delegate bool EnumWindowsProc(nint hwnd, nint lParam);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool K32EnumProcesses([Out] uint[] lpidProcess, uint cb, out uint lpcbNeeded);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool K32EnumProcessModulesEx(
            nint hProcess,
            [Out] nint[] lphModule,
            uint cb,
            out uint lpcbNeeded,
            uint dwFilterFlag);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
        public static extern uint K32GetModuleFileNameExW(
            nint hProcess,
            nint hModule,
            [Out] char[] lpFilename,
            uint nSize);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        public static extern nint CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool Process32FirstW(nint hSnapshot, ref ProcessEntry32W lppe);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool Process32NextW(nint hSnapshot, ref ProcessEntry32W lppe);

        [DllImport("user32.dll", ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, nint lParam);

        [DllImport("user32.dll", ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool IsWindowVisible(nint hWnd);

        [DllImport("user32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        public static extern int GetWindowTextLengthW(nint hWnd);

        [DllImport("user32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        public static extern int GetWindowTextW(nint hWnd, [Out] char[] lpString, int nMaxCount);

        [DllImport("user32.dll", ExactSpelling = true)]
        public static extern uint GetWindowThreadProcessId(nint hWnd, out uint lpdwProcessId);

        [DllImport("user32.dll", ExactSpelling = true)]
        public static extern nint GetWindow(nint hWnd, uint uCmd);

        [DllImport("ole32.dll", ExactSpelling = true)]
        private static extern int CoSetProxyBlanket(
            nint pProxy,
            uint dwAuthnSvc,
            uint dwAuthzSvc,
            nint pServerPrincName,
            uint dwAuthnLevel,
            uint dwImpLevel,
            nint pAuthInfo,
            uint dwCapabilities);

        public static void SetWmiProxyBlanket(object comObject, Type interfaceType)
        {
            var interfacePtr = Marshal.GetComInterfaceForObject(comObject, interfaceType);
            try
            {
                // RPC_C_AUTHN_WINNT (10), RPC_C_AUTHZ_NONE (0), RPC_C_AUTHN_LEVEL_CALL (3), RPC_C_IMP_LEVEL_IMPERSONATE (3)
                var hr = CoSetProxyBlanket(interfacePtr, 10, 0, nint.Zero, 3, 3, nint.Zero, 0);
                Marshal.ThrowExceptionForHR(hr);
            }
            finally
            {
                Marshal.Release(interfacePtr);
            }
        }

        [ComImport]
        [Guid("4590f811-1d3a-11d0-891f-00aa004b2e24")]
        public class WbemLocatorCom
        {
        }

        [ComImport]
        [Guid("dc12a687-737f-11cf-884d-00aa004b2e24")]
        [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        public interface IWbemLocator
        {
            [PreserveSig]
            int ConnectServer(
                [MarshalAs(UnmanagedType.BStr)] string strNetworkResource,
                [MarshalAs(UnmanagedType.BStr)] string? strUser,
                [MarshalAs(UnmanagedType.BStr)] string? strPassword,
                [MarshalAs(UnmanagedType.BStr)] string? strLocale,
                int lSecurityFlags,
                [MarshalAs(UnmanagedType.BStr)] string? strAuthority,
                [MarshalAs(UnmanagedType.Interface)] object? pCtx,
                out IWbemServices ppNamespace);
        }

        [ComImport]
        [Guid("9556dc99-828c-11cf-a37e-00aa003240c7")]
        [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        public interface IWbemServices
        {
            void _VtblGap1_17();

            [PreserveSig]
            int ExecQuery(
                [MarshalAs(UnmanagedType.BStr)] string strQueryLanguage,
                [MarshalAs(UnmanagedType.BStr)] string strQuery,
                int lFlags,
                [MarshalAs(UnmanagedType.Interface)] object? pCtx,
                out IEnumWbemClassObject ppEnum);
        }

        [ComImport]
        [Guid("027947e1-d731-11ce-a357-000000000001")]
        [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        public interface IEnumWbemClassObject
        {
            void _VtblGap1_1();

            [PreserveSig]
            int Next(
                int lTimeout,
                uint uCount,
                [Out, MarshalAs(UnmanagedType.LPArray, SizeParamIndex = 1)] IWbemClassObject[] apObjects,
                out uint puReturned);
        }

        [ComImport]
        [Guid("dc12a681-737f-11cf-884d-00aa004b2e24")]
        [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        public interface IWbemClassObject
        {
            void _VtblGap1_1();

            [PreserveSig]
            int Get(
                [MarshalAs(UnmanagedType.LPWStr)] string wszName,
                int lFlags,
                out object? pVal,
                out int pType,
                out int plFlavor);
        }
    }

    private sealed class ProcessOccupancyAccumulator
    {
        private readonly int _pid;
        private readonly string _processName;
        private string? _displayName;
        private string? _executablePath;
        private string? _commandLine;
        private readonly int? _sessionId;
        private readonly bool _isSystemOrCritical;
        private readonly IReadOnlyList<string>? _serviceNames;
        private long? _creationTimeFileTime;
        private string? _ownerSid;
        private readonly HashSet<string> _sources = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<VolumeHandleKind> _kinds = [];
        private readonly Dictionary<string, VolumeHandleKind> _paths = new(StringComparer.OrdinalIgnoreCase);
        private int _matchedHandles;

        public int TotalMatchedHandles => _matchedHandles;

        public ProcessOccupancyAccumulator(
            int pid,
            string processName,
            string? displayName,
            string? executablePath,
            int? sessionId,
            bool isSystemOrCritical,
            IReadOnlyList<string>? serviceNames,
            long? creationTimeFileTime = null,
            string? ownerSid = null)
        {
            _pid = pid;
            _processName = processName;
            _displayName = displayName;
            _executablePath = executablePath;
            _sessionId = sessionId;
            _isSystemOrCritical = isSystemOrCritical;
            _serviceNames = serviceNames;
            _creationTimeFileTime = creationTimeFileTime;
            _ownerSid = ownerSid;
        }

        public void MergeMetadata(
            string? displayName,
            string? executablePath,
            long? creationTimeFileTime = null,
            string? ownerSid = null)
        {
            if (string.IsNullOrWhiteSpace(_displayName) && !string.IsNullOrWhiteSpace(displayName))
            {
                _displayName = displayName;
            }
            if (string.IsNullOrWhiteSpace(_executablePath) && !string.IsNullOrWhiteSpace(executablePath))
            {
                _executablePath = executablePath;
            }
            if (!_creationTimeFileTime.HasValue && creationTimeFileTime.HasValue)
            {
                _creationTimeFileTime = creationTimeFileTime;
            }
            if (string.IsNullOrWhiteSpace(_ownerSid) && !string.IsNullOrWhiteSpace(ownerSid))
            {
                _ownerSid = ownerSid;
            }
        }

        public void SetCommandLineIfMissing(string? commandLine)
        {
            if (string.IsNullOrWhiteSpace(_commandLine) && !string.IsNullOrWhiteSpace(commandLine))
            {
                _commandLine = commandLine;
            }
        }

        public void AddSource(string source) => _sources.Add(source);

        public void AddHandleKind(VolumeHandleKind kind) => _kinds.Add(kind);

        public void IncrementMatchedHandle() => _matchedHandles++;

        public void AddMatchedPath(string path, VolumeHandleKind kind, bool incrementCount)
        {
            _kinds.Add(kind);
            if (incrementCount)
            {
                _matchedHandles++;
            }

            if (!string.IsNullOrWhiteSpace(path))
            {
                if (_paths.TryGetValue(path, out var existing))
                {
                    if (GetKindPriority(kind) < GetKindPriority(existing))
                    {
                        _paths[path] = kind;
                    }
                }
                else
                {
                    _paths[path] = kind;
                }
            }
        }

        public IsolatedHandleMatchedProcess ToIsolatedDto() => new(
            ProcessId: _pid,
            ProcessName: _processName,
            DisplayName: _displayName,
            ExecutablePath: _executablePath,
            CommandLine: _commandLine,
            CreationTimeFileTime: _creationTimeFileTime,
            OwnerSid: _ownerSid,
            Sources: _sources.ToList(),
            MatchedPaths: _paths.Select(kv => new IsolatedMatchedPathEntry(kv.Key, kv.Value, true)).ToList());

        public OccupyingProcessInfo Build()
        {
            var orderedPaths = _paths
                .OrderBy(kv => GetKindPriority(kv.Value))
                .ThenBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase)
                .Select(kv => kv.Key)
                .Take(MaxRepresentativePathsPerProcess)
                .ToList();

            var orderedKinds = _kinds
                .OrderBy(GetKindPriority)
                .ToList();

            var effectiveHandles = Math.Max(_matchedHandles, Math.Max(orderedPaths.Count, 1));
            var displayName = _displayName;
            if (string.IsNullOrWhiteSpace(displayName) && _serviceNames is { Count: > 0 })
            {
                displayName = string.Join(", ", _serviceNames.Take(3));
            }

            return new OccupyingProcessInfo(
                ProcessId: _pid,
                ProcessName: _processName,
                DisplayName: displayName,
                ExecutablePath: _executablePath,
                DetectionSource: _sources.Count > 0 ? string.Join(",", _sources.OrderBy(s => s, StringComparer.OrdinalIgnoreCase)) : "KernelHandleTable",
                CommandLine: _commandLine,
                SessionId: _sessionId,
                IsSystemOrCritical: _isSystemOrCritical,
                HandleCount: effectiveHandles,
                OccupiedPaths: orderedPaths,
                TotalMatchedHandles: effectiveHandles,
                HandleKinds: orderedKinds,
                ServiceNames: _serviceNames,
                CreationTimeFileTime: _creationTimeFileTime,
                OwnerSid: _ownerSid);
        }

        private static int GetKindPriority(VolumeHandleKind kind) => kind switch
        {
            VolumeHandleKind.CurrentWorkingDirectory => 0,
            VolumeHandleKind.VolumeHandle => 1,
            VolumeHandleKind.OpenFile => 2,
            VolumeHandleKind.OpenDirectory => 3,
            VolumeHandleKind.Executable => 4,
            VolumeHandleKind.LoadedModule => 5,
            _ => 6
        };
    }
}

