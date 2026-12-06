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
    string? ScanIncompleteReason = null,
    int CrossBitnessProcessCount = 0,
    bool IsPassiveMode = true)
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
public sealed partial class VolumeLockInspector : IVolumeLockInspector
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
    private readonly Func<IsolatedHandleScanRequest, CancellationToken, IsolatedHandleScanResult?>? _isolatedScanProvider;
    private readonly Func<IReadOnlyList<string>, string, IReadOnlyList<string>>? _rootPagefileExclusiveProber;
    private readonly Func<string, bool, bool, (VolumeLockProbeStatus Status, string? Diagnostic)>? _volumeLockProber;
    private readonly Func<IReadOnlyList<string>, ModuleScanResult>? _moduleScanProvider;
    private readonly Func<IReadOnlyList<string>, IReadOnlyList<OccupyingProcessInfo>>? _restartManagerProvider;

    public VolumeLockInspector(
        Func<IReadOnlyList<MountedVirtualDiskRecord>>? mountedVirtualDisksProvider = null,
        Func<IReadOnlyList<string>>? activePagefilePathsProvider = null,
        Func<IReadOnlyDictionary<int, IReadOnlyList<string>>>? activeServicesProvider = null,
        Func<bool>? isAdministratorProvider = null,
        bool useIsolatedHelperProcess = true,
        Func<IsolatedHandleScanRequest, CancellationToken, IsolatedHandleScanResult?>? isolatedScanProvider = null,
        Func<IReadOnlyList<string>, string, IReadOnlyList<string>>? rootPagefileExclusiveProber = null,
        Func<string, bool, bool, (VolumeLockProbeStatus Status, string? Diagnostic)>? volumeLockProber = null)
        : this(
            mountedVirtualDisksProvider,
            activePagefilePathsProvider,
            activeServicesProvider,
            isAdministratorProvider,
            useIsolatedHelperProcess,
            isolatedScanProvider,
            rootPagefileExclusiveProber,
            volumeLockProber,
            moduleScanProvider: null,
            restartManagerProvider: null)
    {
    }

    internal VolumeLockInspector(
        Func<IReadOnlyList<MountedVirtualDiskRecord>>? mountedVirtualDisksProvider,
        Func<IReadOnlyList<string>>? activePagefilePathsProvider,
        Func<IReadOnlyDictionary<int, IReadOnlyList<string>>>? activeServicesProvider,
        Func<bool>? isAdministratorProvider,
        bool useIsolatedHelperProcess,
        Func<IsolatedHandleScanRequest, CancellationToken, IsolatedHandleScanResult?>? isolatedScanProvider,
        Func<IReadOnlyList<string>, string, IReadOnlyList<string>>? rootPagefileExclusiveProber,
        Func<string, bool, bool, (VolumeLockProbeStatus Status, string? Diagnostic)>? volumeLockProber,
        Func<IReadOnlyList<string>, ModuleScanResult>? moduleScanProvider,
        Func<IReadOnlyList<string>, IReadOnlyList<OccupyingProcessInfo>>? restartManagerProvider)
    {
        _mountedVirtualDisksProvider = mountedVirtualDisksProvider;
        _activePagefilePathsProvider = activePagefilePathsProvider;
        _activeServicesProvider = activeServicesProvider;
        _isAdministratorProvider = isAdministratorProvider ?? PrivilegeManager.IsAdministrator;
        _useIsolatedHelperProcess = useIsolatedHelperProcess;
        _isolatedScanProvider = isolatedScanProvider;
        _rootPagefileExclusiveProber = rootPagefileExclusiveProber;
        _volumeLockProber = volumeLockProber;
        _moduleScanProvider = moduleScanProvider;
        _restartManagerProvider = restartManagerProvider;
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

        Task<IsolatedHandleScanResult?>? isolatedScanTask = !string.IsNullOrEmpty(ntDevicePath) && (_isolatedScanProvider is not null || _useIsolatedHelperProcess)
            ? Task.Run(() =>
            {
                var req = new IsolatedHandleScanRequest(
                    NtDevicePath: ntDevicePath,
                    DisplayRoot: displayRoot,
                    MountPaths: volume.MountPaths,
                    PerHandleTimeoutMs: ObjectNameQueryTimeoutMs,
                    TotalBudgetMs: TotalScanTimeBudgetMs,
                    MaxAbandonedWorkers: MaxAbandonedQueryWorkers);
                return _isolatedScanProvider is not null
                    ? _isolatedScanProvider(req, cancellationToken)
                    : IsolatedHandleScannerClient.TryRunInIsolatedHelper(req, cancellationToken: cancellationToken);
            })
            : null;

        Task<ModuleScanResult>? moduleScanTask = normalizedMountPrefixes.Count > 0 || _moduleScanProvider is not null
            ? Task.Run(() => _moduleScanProvider is not null
                ? _moduleScanProvider(normalizedMountPrefixes)
                : CollectModuleHitsUnderMounts(normalizedMountPrefixes))
            : null;

        Task<IReadOnlyList<OccupyingProcessInfo>>? restartManagerTask = volume.MountPaths.Count > 0 || _restartManagerProvider is not null
            ? Task.Run<IReadOnlyList<OccupyingProcessInfo>>(() =>
            {
                if (_restartManagerProvider is not null)
                {
                    return _restartManagerProvider(volume.MountPaths);
                }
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
            // SR-27: In default passive diagnostic mode (probeActiveVolumeLock: false), NEVER open
            // pagefile.sys/swapfile.sys with FileShare.None! Rely solely on passive registry/system config.
            var rootLocked = probeActiveVolumeLock
                ? (_rootPagefileExclusiveProber ?? ProbeRootActivePagefiles)(volume.MountPaths, volume.VolumeGuidPath)
                : Array.Empty<string>();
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

        // 1. Kernel-wide handle table scan (strictly isolated helper process ONLY; NEVER silently fall back
        //    to unisolated in-process blocking native scans that can wedge host threads/handles — SR-16).
        int? transientHelperPid = null;
        var crossBitnessProcessCount = 0;
        if (!string.IsNullOrEmpty(ntDevicePath))
        {
            if (isolatedScanTask is null)
            {
                incompleteReasons.Add(
                    "Isolated kernel handle scan helper was disabled without an injected test scanner; refusing unisolated in-process kernel handle scan to protect the host process (SR-16).");
            }
            else
            {
                var isolatedResult = isolatedScanTask.Result;
                if (isolatedResult is not null)
                {
                    transientHelperPid = isolatedResult.HelperProcessId;
                    crossBitnessProcessCount = isolatedResult.CrossBitnessProcessCount;
                    MergeIsolatedScanResult(isolatedResult, activeServices, protectedAncestors, accumulators, uninspectableAll);
                    if (isolatedResult.HelperTerminationUnconfirmed)
                    {
                        var termMsg = !string.IsNullOrWhiteSpace(isolatedResult.IncompleteReason)
                            ? isolatedResult.IncompleteReason
                            : "Isolated kernel handle scan helper termination could not be confirmed (HelperTerminationUnconfirmed).";
                        reasons.Add(new VolumeOccupancyReason(
                            Code: "HELPER_TERMINATION_UNCONFIRMED",
                            Title: "隔离句柄扫描子进程退出未确认",
                            Message: termMsg,
                            Severity: VolumeOccupancyReasonSeverity.Warning));
                        if (!incompleteReasons.Contains(termMsg, StringComparer.Ordinal))
                        {
                            incompleteReasons.Add(termMsg);
                        }
                    }
                    if (isolatedResult.IsIncomplete)
                    {
                        var incMsg = !string.IsNullOrWhiteSpace(isolatedResult.IncompleteReason)
                            ? isolatedResult.IncompleteReason
                            : "Isolated kernel handle scan did not complete fully.";
                        if (!incompleteReasons.Contains(incMsg, StringComparer.Ordinal))
                        {
                            incompleteReasons.Add(incMsg);
                        }
                    }
                }
                else
                {
                    incompleteReasons.Add(
                        "Isolated kernel handle scan helper is unavailable; refusing unisolated in-process kernel handle scan to protect the host process from wedged IRPs (SR-16).");
                }
            }
        }
        else
        {
            incompleteReasons.Add("Unable to resolve NT device path for target volume; kernel handle scan skipped.");
        }

        // 2. Merge running processes for executables and loaded DLLs/modules on this volume (R3-08)
        if (moduleScanTask is not null)
        {
            var moduleScanResult = moduleScanTask.Result;
            foreach (var hit in moduleScanResult.Hits)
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
                acc.AddIndependentEvidence(hit.Source, hit.MatchedPath, hit.Kind, incrementCount: true);
            }

            if (moduleScanResult.IsIncomplete)
            {
                var detailSuffix = moduleScanResult.Diagnostics.Count > 0
                    ? $" Details: {string.Join("; ", moduleScanResult.Diagnostics.Take(5))}"
                    : string.Empty;
                var moduleIncompleteMsg =
                    $"Parallel loaded-module scan was incomplete (failedProcesses={moduleScanResult.FailedProcessCount}, truncatedProcesses={moduleScanResult.TruncatedProcessCount}).{detailSuffix}";
                incompleteReasons.Add(moduleIncompleteMsg);
                reasons.Add(new VolumeOccupancyReason(
                    Code: "MODULE_SCAN_INCOMPLETE",
                    Title: "进程加载模块扫描存在失败或截断",
                    Message: moduleIncompleteMsg,
                    Severity: VolumeOccupancyReasonSeverity.Warning));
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
                acc.AddIndependentEvidence("RestartManager", path: null, VolumeHandleKind.OpenFile, incrementCount: acc.TotalMatchedHandles == 0);
            }
        }

        // 4. Passive vs explicit active FSCTL_LOCK_VOLUME + exclusive pagefile probe (SR-27 & R3-04):
        //    Default read-only inspection is strictly passive (never flushes, locks the volume, or opens
        //    pagefile.sys/swapfile.sys with FileShare.None).
        VolumeLockProbeStatus probeStatus;
        string? diagnostic;
        if (probeActiveVolumeLock)
        {
            var retryTransient = accumulators.Count == 0
                || accumulators.Values.All(a => a.IsSystemOrCritical);
            (probeStatus, diagnostic) = _volumeLockProber is not null
                ? _volumeLockProber(volume.VolumeGuidPath, isAdmin, retryTransient)
                : ProbeVolumeLock(
                    volume.VolumeGuidPath,
                    isAdmin,
                    retryOnTransientDenial: retryTransient);

            // R3-04: NEVER unconditionally call accumulators.Clear() when active FSCTL_LOCK_VOLUME succeeds!
            // Only when system-transient short retry was active AND a secondary same-source kernel handle scan
            // confirms specific prior KernelHandleTable records have genuinely vanished may those vanished
            // handle entries be removed. Independent evidence (PebCwd, ProcessExecutable, LoadedModule,
            // RestartManager) and any unrefuted handle records are ALWAYS preserved!
            if (probeStatus == VolumeLockProbeStatus.Free && accumulators.Count > 0)
            {
                var hasSystemKernelCandidates = retryTransient
                    && accumulators.Values.Any(a => a.IsSystemOrCritical && a.HasKernelHandleEvidence);

                if (hasSystemKernelCandidates
                    && !string.IsNullOrEmpty(ntDevicePath)
                    && (_isolatedScanProvider is not null || _useIsolatedHelperProcess))
                {
                    var reverifyReq = new IsolatedHandleScanRequest(
                        NtDevicePath: ntDevicePath,
                        DisplayRoot: displayRoot,
                        MountPaths: volume.MountPaths,
                        PerHandleTimeoutMs: ObjectNameQueryTimeoutMs,
                        TotalBudgetMs: TotalScanTimeBudgetMs,
                        MaxAbandonedWorkers: MaxAbandonedQueryWorkers);
                    var reverifyResult = _isolatedScanProvider is not null
                        ? _isolatedScanProvider(reverifyReq, cancellationToken)
                        : IsolatedHandleScannerClient.TryRunInIsolatedHelper(reverifyReq, cancellationToken: cancellationToken);

                    if (reverifyResult is null || reverifyResult.IsIncomplete || reverifyResult.HelperTerminationUnconfirmed)
                    {
                        var reverifyErr = reverifyResult?.IncompleteReason
                            ?? "Secondary same-source kernel handle verification did not complete.";
                        if (!incompleteReasons.Contains(reverifyErr, StringComparer.Ordinal))
                        {
                            incompleteReasons.Add(reverifyErr);
                        }
                        if (reverifyResult?.HelperTerminationUnconfirmed == true)
                        {
                            reasons.Add(new VolumeOccupancyReason(
                                Code: "HELPER_TERMINATION_UNCONFIRMED",
                                Title: "二次同源句柄核验子进程退出未确认",
                                Message: reverifyErr,
                                Severity: VolumeOccupancyReasonSeverity.Warning));
                        }
                        reasons.Add(new VolumeOccupancyReason(
                            Code: "ACTIVE_LOCK_PROBE_FREE_WITH_RETAINED_EVIDENCE",
                            Title: "主动锁探针成功但保留已有占用证据",
                            Message: $"主动 FSCTL_LOCK_VOLUME 探针返回 Free，但二次同源内核句柄核验未完整完成（{reverifyErr}），因此完整保留全部已采集占用证据。",
                            Severity: VolumeOccupancyReasonSeverity.Warning));
                        diagnostic = $"Active FSCTL_LOCK_VOLUME probe succeeded (Free), but secondary same-source handle verification was incomplete ({reverifyErr}); all captured evidence was retained.";
                    }
                    else
                    {
                        var survivingKernelHandlesByPid = CollectKernelHandlePathsByPid(reverifyResult);
                        var removedHandleEntries = 0;
                        var removedPids = 0;

                        foreach (var (pid, acc) in accumulators.ToList())
                        {
                            if (!acc.IsSystemOrCritical || !acc.HasKernelHandleEvidence)
                            {
                                continue;
                            }

                            survivingKernelHandlesByPid.TryGetValue(pid, out var survivingPaths);
                            var (removedCount, hasRemainingEvidence) = acc.ReconcileVanishedKernelHandles(survivingPaths);
                            removedHandleEntries += removedCount;
                            if (!hasRemainingEvidence)
                            {
                                accumulators.Remove(pid);
                                removedPids++;
                            }
                        }

                        if (removedHandleEntries > 0 && accumulators.Count == 0)
                        {
                            var clearedMsg =
                                $"主动 FSCTL_LOCK_VOLUME 探针返回 Free，且二次同源内核句柄核验证实此前 {removedHandleEntries} 条瞬态系统句柄记录（{removedPids} 个进程）已消失，且无其他独立占用证据。";
                            reasons.Add(new VolumeOccupancyReason(
                                Code: "TRANSIENT_SYSTEM_HANDLES_CLEARED",
                                Title: "瞬态系统句柄已通过二次同源核验证实消失",
                                Message: clearedMsg,
                                Severity: VolumeOccupancyReasonSeverity.Info));
                            diagnostic = $"Active FSCTL_LOCK_VOLUME probe succeeded (Free); secondary same-source kernel handle verification confirmed {removedHandleEntries} transient system handle(s) vanished with no remaining independent evidence.";
                        }
                        else
                        {
                            var retainedSources = accumulators.Values
                                .SelectMany(a => a.GetAllSources())
                                .Distinct(StringComparer.OrdinalIgnoreCase)
                                .OrderBy(s => s, StringComparer.OrdinalIgnoreCase)
                                .ToList();
                            var retainedSummary = string.Join(", ", retainedSources);
                            var msg = removedHandleEntries > 0
                                ? $"主动 FSCTL_LOCK_VOLUME 探针返回 Free，二次同源核验移除了 {removedHandleEntries} 条已消失的瞬态系统句柄记录，但仍保留 {accumulators.Count} 个进程的独立/持续占用证据（来源：{retainedSummary}）。"
                                : $"主动 FSCTL_LOCK_VOLUME 探针返回 Free，但二次同源内核句柄核验未证实先前记录已消失，完整保留 {accumulators.Count} 个进程的占用证据（来源：{retainedSummary}）。";
                            reasons.Add(new VolumeOccupancyReason(
                                Code: "ACTIVE_LOCK_PROBE_FREE_WITH_RETAINED_EVIDENCE",
                                Title: "主动锁探针成功但保留独立或持续占用证据",
                                Message: msg,
                                Severity: VolumeOccupancyReasonSeverity.Warning));
                            diagnostic = removedHandleEntries > 0
                                ? $"Active FSCTL_LOCK_VOLUME probe succeeded (Free); secondary verification removed {removedHandleEntries} vanished transient handle(s), while preserving independent/remaining evidence from [{retainedSummary}]."
                                : $"Active FSCTL_LOCK_VOLUME probe succeeded (Free), but secondary same-source verification did not refute prior evidence; preserved evidence from [{retainedSummary}].";
                        }
                    }
                }
                else
                {
                    var retainedSources = accumulators.Values
                        .SelectMany(a => a.GetAllSources())
                        .Distinct(StringComparer.OrdinalIgnoreCase)
                        .OrderBy(s => s, StringComparer.OrdinalIgnoreCase)
                        .ToList();
                    var retainedSummary = string.Join(", ", retainedSources);
                    reasons.Add(new VolumeOccupancyReason(
                        Code: "ACTIVE_LOCK_PROBE_FREE_WITH_RETAINED_EVIDENCE",
                        Title: "主动锁探针成功但保留独立或非系统占用证据",
                        Message: $"主动 FSCTL_LOCK_VOLUME 探针返回 Free，但已采集的独立或非系统占用证据未被清除（来源：{retainedSummary}）。",
                        Severity: VolumeOccupancyReasonSeverity.Warning));
                    diagnostic = $"Active FSCTL_LOCK_VOLUME probe succeeded (Free), while independent/non-system occupancy evidence from [{retainedSummary}] was preserved.";
                }
            }
        }
        else
        {
            reasons.Add(new VolumeOccupancyReason(
                Code: "PASSIVE_DIAGNOSTIC_BOUNDARY",
                Title: "被动只读诊断模式边界",
                Message: "默认被动模式不执行 FSCTL_LOCK_VOLUME，也不对 pagefile.sys/swapfile.sys 执行 FileShare.None 独占打开探针（页面文件仅依据系统注册表配置被动检测）；如需主动锁与独占文件探针请显式开启 --probe-lock。",
                Severity: VolumeOccupancyReasonSeverity.Info));

            if (accumulators.Count > 0)
            {
                probeStatus = VolumeLockProbeStatus.InUse;
                diagnostic = null;
            }
            else if (!isAdmin && uninspectableAll.Count > 0)
            {
                probeStatus = VolumeLockProbeStatus.RequiresElevation;
                diagnostic = "Passive read-only scan found no user-accessible handles, while elevated/system processes could not be inspected without Administrator privileges (active FSCTL_LOCK_VOLUME and exclusive pagefile.sys probes skipped in passive mode).";
            }
            else if (incompleteReasons.Count > 0 || uninspectableAll.Count > 0)
            {
                probeStatus = VolumeLockProbeStatus.Unknown;
                diagnostic = "Passive read-only scan completed with uninspectable or incomplete handle coverage (active FSCTL_LOCK_VOLUME and exclusive pagefile.sys probes skipped in passive mode; pass --probe-lock for active probing).";
            }
            else
            {
                probeStatus = VolumeLockProbeStatus.Free;
                diagnostic = "Passive read-only scan detected no occupying handles (active FSCTL_LOCK_VOLUME and exclusive pagefile.sys probes skipped in passive mode).";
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

        if (crossBitnessProcessCount > 0)
        {
            reasons.Add(new VolumeOccupancyReason(
                Code: "CROSS_BITNESS_PARTIAL_ATTRIBUTION",
                Title: "跨位宽/WOW64 进程部分归因",
                Message: $"扫描期间遇到 {crossBitnessProcessCount} 个跨位宽/WOW64 进程，已跳过其 x64 PEB 工作目录与命令行读取（内核文件句柄仍已扫描），覆盖状态已如实标记为不完整（SR-29）。",
                Severity: VolumeOccupancyReasonSeverity.Warning));
        }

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
            ScanIncompleteReason: scanIncompleteReason,
            CrossBitnessProcessCount: crossBitnessProcessCount,
            IsPassiveMode: !probeActiveVolumeLock);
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
            var baseMsg = $"Volume '{target}' is occupied by {occupyingProcesses.Count} process(es) holding {totalHandles} matched handle(s){uninspectableSuffix}.";
            if (probeStatus == VolumeLockProbeStatus.Free && !string.IsNullOrWhiteSpace(rawProbeDiagnostic))
            {
                return $"{baseMsg} {rawProbeDiagnostic}";
            }
            return baseMsg;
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

    internal static bool IsKnownLockSuspect(string processName, IReadOnlyList<string>? services)
    {
        if (services is { Count: > 0 }) return true;
        return processName.Equals("System", StringComparison.OrdinalIgnoreCase)
            || processName.Equals("SearchIndexer", StringComparison.OrdinalIgnoreCase)
            || processName.Equals("MsMpEng", StringComparison.OrdinalIgnoreCase)
            || processName.Equals("svchost", StringComparison.OrdinalIgnoreCase)
            || processName.Equals("explorer", StringComparison.OrdinalIgnoreCase);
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
        private readonly HashSet<string> _kernelSources = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, VolumeHandleKind> _kernelPaths = new(StringComparer.OrdinalIgnoreCase);
        private int _kernelMatchedHandles;
        private readonly HashSet<string> _independentSources = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<VolumeHandleKind> _independentKinds = [];
        private readonly Dictionary<string, VolumeHandleKind> _independentPaths = new(StringComparer.OrdinalIgnoreCase);
        private int _independentMatchedHandles;

        public int TotalMatchedHandles => _kernelMatchedHandles + _independentMatchedHandles;
        public bool IsSystemOrCritical => _isSystemOrCritical;
        public bool HasKernelHandleEvidence => _kernelSources.Count > 0 || _kernelPaths.Count > 0 || _kernelMatchedHandles > 0;
        public bool HasIndependentEvidence =>
            _independentSources.Count > 0 || _independentPaths.Count > 0 || _independentKinds.Count > 0 || _independentMatchedHandles > 0;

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

        public void AddKernelSourceName(string source)
        {
            if (!string.IsNullOrWhiteSpace(source))
            {
                _kernelSources.Add(source);
            }
        }

        public void AddIndependentSourceName(string source)
        {
            if (!string.IsNullOrWhiteSpace(source))
            {
                _independentSources.Add(source);
            }
        }

        public void AddKernelHandleEvidence(string source, string? path, VolumeHandleKind kind, bool incrementCount)
        {
            _kernelSources.Add(string.IsNullOrWhiteSpace(source) ? "KernelHandleTable" : source);
            if (incrementCount)
            {
                _kernelMatchedHandles++;
            }

            if (!string.IsNullOrWhiteSpace(path))
            {
                AddPathWithPriority(_kernelPaths, path, kind);
            }
        }

        public void AddIndependentEvidence(string source, string? path, VolumeHandleKind kind, bool incrementCount)
        {
            if (!string.IsNullOrWhiteSpace(source))
            {
                _independentSources.Add(source);
            }
            _independentKinds.Add(kind);
            if (incrementCount)
            {
                _independentMatchedHandles++;
            }

            if (!string.IsNullOrWhiteSpace(path))
            {
                AddPathWithPriority(_independentPaths, path, kind);
            }
        }

        public IReadOnlyList<string> GetAllSources() =>
            _kernelSources
                .Concat(_independentSources)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(s => s, StringComparer.OrdinalIgnoreCase)
                .ToList();

        /// <summary>
        /// Removes ONLY kernel-handle evidence entries that are confirmed absent in a secondary same-source
        /// kernel handle scan, while preserving 100% of independent sources (PebCwd, ProcessExecutable,
        /// LoadedModule, RestartManager) untouched (R3-04).
        /// </summary>
        public (int RemovedKernelEntries, bool HasAnyRemainingEvidence) ReconcileVanishedKernelHandles(
            HashSet<string>? survivingKernelPaths)
        {
            if (!HasKernelHandleEvidence)
            {
                return (0, HasIndependentEvidence);
            }

            int removed;
            if (survivingKernelPaths is null)
            {
                removed = Math.Max(_kernelPaths.Count, Math.Max(_kernelMatchedHandles, _kernelSources.Count > 0 ? 1 : 0));
                _kernelPaths.Clear();
                _kernelSources.Clear();
                _kernelMatchedHandles = 0;
            }
            else
            {
                var toRemove = _kernelPaths.Keys
                    .Where(p => !survivingKernelPaths.Contains(p))
                    .ToList();
                removed = toRemove.Count;
                foreach (var p in toRemove)
                {
                    _kernelPaths.Remove(p);
                }

                if (_kernelPaths.Count == 0 && survivingKernelPaths.Count == 0 && _kernelMatchedHandles > 0)
                {
                    if (removed == 0)
                    {
                        removed = _kernelMatchedHandles;
                    }
                    _kernelSources.Clear();
                    _kernelMatchedHandles = 0;
                }
                else if (removed > 0)
                {
                    _kernelMatchedHandles = Math.Max(_kernelPaths.Count, _kernelMatchedHandles - removed);
                    if (_kernelPaths.Count == 0 && _kernelMatchedHandles == 0)
                    {
                        _kernelSources.Clear();
                    }
                }
            }

            return (removed, HasKernelHandleEvidence || HasIndependentEvidence);
        }

        private static void AddPathWithPriority(Dictionary<string, VolumeHandleKind> target, string path, VolumeHandleKind kind)
        {
            if (target.TryGetValue(path, out var existing))
            {
                if (GetKindPriority(kind) < GetKindPriority(existing))
                {
                    target[path] = kind;
                }
            }
            else
            {
                target[path] = kind;
            }
        }

        public IsolatedHandleMatchedProcess ToIsolatedDto()
        {
            var entries = new List<IsolatedMatchedPathEntry>(_kernelPaths.Count + _independentPaths.Count);
            var kernelSource = _kernelSources.FirstOrDefault() ?? "KernelHandleTable";
            foreach (var kv in _kernelPaths)
            {
                entries.Add(new IsolatedMatchedPathEntry(kv.Key, kv.Value, true, Source: kernelSource));
            }
            var indepSource = _independentSources.FirstOrDefault() ?? "PebCwd";
            foreach (var kv in _independentPaths)
            {
                entries.Add(new IsolatedMatchedPathEntry(kv.Key, kv.Value, false, Source: indepSource));
            }

            return new IsolatedHandleMatchedProcess(
                ProcessId: _pid,
                ProcessName: _processName,
                DisplayName: _displayName,
                ExecutablePath: _executablePath,
                CommandLine: _commandLine,
                CreationTimeFileTime: _creationTimeFileTime,
                OwnerSid: _ownerSid,
                Sources: GetAllSources(),
                MatchedPaths: entries);
        }

        public OccupyingProcessInfo Build()
        {
            var mergedPaths = new Dictionary<string, VolumeHandleKind>(StringComparer.OrdinalIgnoreCase);
            foreach (var kv in _kernelPaths)
            {
                AddPathWithPriority(mergedPaths, kv.Key, kv.Value);
            }
            foreach (var kv in _independentPaths)
            {
                AddPathWithPriority(mergedPaths, kv.Key, kv.Value);
            }

            var orderedPaths = mergedPaths
                .OrderBy(kv => GetKindPriority(kv.Value))
                .ThenBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase)
                .Select(kv => kv.Key)
                .Take(MaxRepresentativePathsPerProcess)
                .ToList();

            var mergedKinds = new HashSet<VolumeHandleKind>(_independentKinds);
            foreach (var kind in _kernelPaths.Values)
            {
                mergedKinds.Add(kind);
            }
            var orderedKinds = mergedKinds
                .OrderBy(GetKindPriority)
                .ToList();

            var allSources = GetAllSources();
            var effectiveHandles = Math.Max(TotalMatchedHandles, Math.Max(orderedPaths.Count, 1));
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
                DetectionSource: allSources.Count > 0 ? string.Join(",", allSources) : "KernelHandleTable",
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

