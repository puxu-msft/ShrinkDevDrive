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
    IReadOnlyList<string>? ServiceNames = null);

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
    IReadOnlyList<string>? ForceDismountSafetyBlockers = null)
{
    public bool IsInUse => LockProbeStatus == VolumeLockProbeStatus.InUse || OccupyingProcesses.Count > 0;
}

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

    IReadOnlyList<OccupyingProcessInfo> GetFileLockingProcesses(IReadOnlyList<string> filePaths);
}

/// <summary>
/// Kernel-level volume handle & occupancy diagnostic engine.
/// Combines NtQuerySystemInformation(SystemExtendedHandleInformation = 64), dynamic File ObjectTypeIndex
/// resolution, deadlock-guarded NtQueryObject(ObjectNameInformation), PEB CurrentDirectory/CommandLine
/// inspection, loaded module scanning, Restart Manager fallback, Windows SCM service attribution,
/// and system-level safety guardrails (nested VHDX, active pagefiles, system/boot/self-volume protection).
/// </summary>
public sealed class VolumeLockInspector : IVolumeLockInspector
{
    private const int MaxRepresentativePathsPerProcess = 20;
    private const int MaxUninspectableProcessDetails = 50;
    private const int ObjectNameQueryTimeoutMs = 50;

    private readonly Func<IReadOnlyList<MountedVirtualDiskRecord>>? _mountedVirtualDisksProvider;
    private readonly Func<IReadOnlyList<string>>? _activePagefilePathsProvider;
    private readonly Func<IReadOnlyDictionary<int, IReadOnlyList<string>>>? _activeServicesProvider;
    private readonly Func<bool> _isAdministratorProvider;

    public VolumeLockInspector(
        Func<IReadOnlyList<MountedVirtualDiskRecord>>? mountedVirtualDisksProvider = null,
        Func<IReadOnlyList<string>>? activePagefilePathsProvider = null,
        Func<IReadOnlyDictionary<int, IReadOnlyList<string>>>? activeServicesProvider = null,
        Func<bool>? isAdministratorProvider = null)
    {
        _mountedVirtualDisksProvider = mountedVirtualDisksProvider;
        _activePagefilePathsProvider = activePagefilePathsProvider;
        _activeServicesProvider = activeServicesProvider;
        _isAdministratorProvider = isAdministratorProvider ?? PrivilegeManager.IsAdministrator;
    }

    public VolumeOccupancyReport InspectVolumeOccupancy(VolumeInfo volume) =>
        InspectVolumeOccupancy(volume, stagingDirectory: null);

    public VolumeOccupancyReport InspectVolumeOccupancy(VolumeInfo volume, string? stagingDirectory)
    {
        ArgumentNullException.ThrowIfNull(volume);

        var isAdmin = _isAdministratorProvider();
        var target = volume.PrimaryDriveLetter
            ?? volume.MountPaths.FirstOrDefault()
            ?? volume.VolumeGuidPath;
        var displayRoot = EnsureTrailingBackslash(target);
        var ntDevicePath = TryResolveNtDevicePath(volume);
        var protectedAncestors = ProcessSafetyGuard.GetCurrentProcessAndAncestors();
        var activeServices = (_activeServicesProvider ?? ProcessSafetyGuard.QueryActiveServiceProcessMap)();

        var accumulators = new Dictionary<int, ProcessOccupancyAccumulator>();
        var uninspectableAll = new List<UninspectableProcessInfo>();
        var reasons = new List<VolumeOccupancyReason>();

        // 1. Kernel-wide handle table scan (NtQuerySystemInformation(64)) + PEB CWD/CommandLine inspection.
        if (!string.IsNullOrEmpty(ntDevicePath))
        {
            ScanKernelHandleTable(
                ntDevicePath: ntDevicePath,
                displayRoot: displayRoot,
                mountPaths: volume.MountPaths,
                activeServices: activeServices,
                protectedAncestors: protectedAncestors,
                accumulators: accumulators,
                uninspectableOutput: uninspectableAll);
        }

        // 2. Inspect running processes for executables, loaded DLLs/modules, and PEB CWD on this volume
        //    (image sections do not always hold a File handle in the handle table).
        var normalizedMountPrefixes = volume.MountPaths
            .Where(m => !string.IsNullOrWhiteSpace(m))
            .Select(EnsureTrailingBackslash)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (normalizedMountPrefixes.Count > 0)
        {
            CollectModuleAndCwdProcessesUnderMounts(
                normalizedMountPrefixes,
                activeServices,
                protectedAncestors,
                accumulators);
        }

        // 3. Restart Manager complement for top-level files (can sometimes catch locks from processes
        //    whose handles could not be duplicated when non-elevated).
        if (volume.MountPaths.Count > 0)
        {
            var sampleFiles = CollectSampleFilesForRestartManager(volume.MountPaths[0], maxFiles: 64);
            if (sampleFiles.Count > 0)
            {
                foreach (var proc in GetFileLockingProcesses(sampleFiles))
                {
                    var acc = GetOrCreateAccumulator(
                        accumulators,
                        proc.ProcessId,
                        proc.ProcessName,
                        proc.DisplayName,
                        proc.ExecutablePath,
                        activeServices,
                        protectedAncestors);
                    acc.AddSource("RestartManager");
                    acc.AddHandleKind(VolumeHandleKind.OpenFile);
                    if (acc.TotalMatchedHandles == 0)
                    {
                        acc.IncrementMatchedHandle();
                    }
                }
            }
        }

        // 4. Probe FSCTL_LOCK_VOLUME (retry briefly only when no occupying process was identified yet).
        var (probeStatus, diagnostic) = ProbeVolumeLock(
            volume.VolumeGuidPath,
            isAdmin,
            retryOnTransientDenial: accumulators.Count == 0);

        // 5. Evaluate system-level occupancy reasons & force-dismount safety guardrails.
        var activePagefiles = (_activePagefilePathsProvider ?? QueryActivePagefilePaths)();
        var rootLockedPagefiles = ProbeRootActivePagefiles(volume.MountPaths, volume.VolumeGuidPath);
        if (rootLockedPagefiles.Count > 0)
        {
            activePagefiles = activePagefiles
                .Concat(rootLockedPagefiles)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
        }

        var nestedVhdxPaths = FindNestedMountedVhdxPaths(volume, _mountedVirtualDisksProvider);

        var (canForceDismount, safetyBlockers, safetyReasons) = EvaluateForceDismountSafety(
            volumeGuidPath: volume.VolumeGuidPath,
            mountPaths: volume.MountPaths,
            ntDevicePath: ntDevicePath,
            systemRootPath: Environment.SystemDirectory,
            currentProcessPath: Environment.ProcessPath ?? AppContext.BaseDirectory,
            stagingDirectory: stagingDirectory,
            activePagefilePaths: activePagefiles,
            nestedMountedVhdxPaths: nestedVhdxPaths,
            resolvePathVolumeGuid: TryGetVolumeGuidForPath);

        reasons.AddRange(safetyReasons);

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
            ForceDismountSafetyBlockers: safetyBlockers);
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
                            HandleKinds: [VolumeHandleKind.OpenFile]));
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
    /// Pure safety-guardrail evaluation deciding whether force-dismounting the target volume is safe.
    /// Strictly refuses force dismount on Windows system/boot volumes, the volume hosting the current
    /// tool executable or staging directory, volumes hosting an active pagefile/swapfile, or volumes
    /// hosting another currently mounted nested VHDX.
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
            Func<string, string?>? resolvePathVolumeGuid = null)
    {
        var blockers = new List<string>();
        var reasons = new List<VolumeOccupancyReason>();
        var normalizedGuid = NormalizeVolumeGuid(volumeGuidPath);
        var normalizedMounts = mountPaths
            .Where(m => !string.IsNullOrWhiteSpace(m))
            .Select(EnsureTrailingBackslash)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        bool PathIsOnTargetVolume(string? candidatePath)
        {
            if (string.IsNullOrWhiteSpace(candidatePath)) return false;

            var cleaned = ReparsePointHelper.StripNtPrefix(candidatePath.Trim());
            if (!string.IsNullOrEmpty(ntDevicePath)
                && (cleaned.Equals(ntDevicePath, StringComparison.OrdinalIgnoreCase)
                    || cleaned.StartsWith(ntDevicePath.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }

            foreach (var mp in normalizedMounts)
            {
                if (cleaned.Equals(mp.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)
                    || cleaned.StartsWith(mp, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            if (normalizedGuid is not null && resolvePathVolumeGuid is not null)
            {
                var candidateGuid = NormalizeVolumeGuid(resolvePathVolumeGuid(cleaned));
                if (candidateGuid is not null && candidateGuid.Equals(normalizedGuid, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }

        // 1. System / Boot volume check
        var sysDriveRoot = !string.IsNullOrWhiteSpace(systemRootPath)
            ? Path.GetPathRoot(systemRootPath)
            : null;
        if (PathIsOnTargetVolume(systemRootPath)
            || PathIsOnTargetVolume(sysDriveRoot)
            || normalizedMounts.Any(m => m.Equals(@"C:\", StringComparison.OrdinalIgnoreCase)
                && (string.IsNullOrEmpty(sysDriveRoot) || sysDriveRoot.Equals(@"C:\", StringComparison.OrdinalIgnoreCase))))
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

        // 2. Current process / tool executable volume check
        if (PathIsOnTargetVolume(currentProcessPath))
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

        // 3. Staging directory volume check
        if (!string.IsNullOrWhiteSpace(stagingDirectory) && PathIsOnTargetVolume(stagingDirectory))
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

    private static void ScanKernelHandleTable(
        string ntDevicePath,
        string displayRoot,
        IReadOnlyList<string> mountPaths,
        IReadOnlyDictionary<int, IReadOnlyList<string>> activeServices,
        IReadOnlySet<int> protectedAncestors,
        Dictionary<int, ProcessOccupancyAccumulator> accumulators,
        List<UninspectableProcessInfo> uninspectableOutput)
    {
        // Open a harmless NUL handle in our own process so we can dynamically determine the exact
        // File ObjectTypeIndex on this Windows kernel build without hardcoding any magic number.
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

        nint snapshotBuffer = nint.Zero;
        try
        {
            snapshotBuffer = QueryExtendedHandleSnapshot(out var handleCount);
            if (snapshotBuffer == nint.Zero || handleCount == 0)
            {
                return;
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
                return;
            }

            var targetTypeIndex = fileObjectTypeIndex.Value;
            var handlesByPid = new Dictionary<int, List<nuint>>();

            for (ulong i = 0; i < handleCount; i++)
            {
                var entryPtr = nint.Add(snapshotBuffer, headerSize + checked((int)(i * (ulong)entrySize)));
                var entry = Marshal.PtrToStructure<NtDllNative.SystemHandleTableEntryInfoEx>(entryPtr);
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

                if (!handlesByPid.TryGetValue(pid, out var list))
                {
                    list = [];
                    handlesByPid[pid] = list;
                }
                list.Add(entry.HandleValue);
            }

            var normalizedMounts = mountPaths
                .Where(m => !string.IsNullOrWhiteSpace(m))
                .Select(EnsureTrailingBackslash)
                .ToList();

            var currentProcessPseudoHandle = Kernel32Native.GetCurrentProcess();
            using var nameQuerier = new SafeObjectNameQuerier(ObjectNameQueryTimeoutMs);

            foreach (var (pid, handleValues) in handlesByPid)
            {
                // System Idle (0) & kernel System (4) cannot be opened for handle duplication in user mode.
                if (pid <= 4)
                {
                    activeServices.TryGetValue(pid, out var sysSvcs);
                    uninspectableOutput.Add(new UninspectableProcessInfo(
                        ProcessId: pid,
                        ProcessName: pid == 4 ? "System" : "Idle",
                        Reason: "Windows 内核系统进程，用户态无法直接复制内核句柄",
                        FileHandleCount: handleValues.Count,
                        ServiceNames: sysSvcs));
                    continue;
                }

                // Prefer DUP_HANDLE | QUERY_LIMITED | VM_READ so we can inspect both handles and PEB CWD/CommandLine.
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
                    // Process may have exited between snapshot and OpenProcess (ERROR_INVALID_PARAMETER = 87).
                    if (openErr == 87)
                    {
                        continue;
                    }

                    var (fallbackName, _) = TryGetProcessDetails(pid);
                    if (fallbackName is null && openErr != Win32ExceptionHelper.ErrorAccessDenied)
                    {
                        continue;
                    }

                    activeServices.TryGetValue(pid, out var svcs);
                    var reason = openErr == Win32ExceptionHelper.ErrorAccessDenied
                        ? "访问被拒绝（提权/受保护进程或系统服务，需管理员权限或属于 PPL 保护进程）"
                        : $"OpenProcess 失败 (Win32 error {openErr})";

                    uninspectableOutput.Add(new UninspectableProcessInfo(
                        ProcessId: pid,
                        ProcessName: fallbackName ?? $"PID {pid}",
                        Reason: reason,
                        FileHandleCount: handleValues.Count,
                        ServiceNames: svcs));
                    continue;
                }

                try
                {
                    var pebInfo = hasVmRead ? TryReadProcessPebInfo(procHandle) : default;
                    string? exePath = null;
                    string? procName = null;

                    bool EnsureProcessMetaLoaded()
                    {
                        if (procName is not null) return true;
                        exePath = TryQueryProcessImagePath(procHandle);
                        if (!string.IsNullOrEmpty(exePath))
                        {
                            procName = Path.GetFileNameWithoutExtension(exePath);
                        }
                        if (string.IsNullOrEmpty(procName))
                        {
                            var (n, e) = TryGetProcessDetails(pid);
                            procName = n ?? $"PID {pid}";
                            exePath ??= e;
                        }
                        return true;
                    }

                    // Check PEB CurrentDirectory directly first (catches terminals/shells/tools whose CWD is on the volume).
                    if (!string.IsNullOrWhiteSpace(pebInfo.CurrentDirectory)
                        && PathStartsWithAnyMount(pebInfo.CurrentDirectory, normalizedMounts))
                    {
                        EnsureProcessMetaLoaded();
                        var acc = GetOrCreateAccumulator(
                            accumulators,
                            pid,
                            procName!,
                            displayName: TryGetWindowTitle(pid),
                            exePath,
                            activeServices,
                            protectedAncestors);
                        acc.SetCommandLineIfMissing(pebInfo.CommandLine);
                        acc.AddSource("PebCwd");
                        acc.AddMatchedPath(pebInfo.CurrentDirectory.TrimEnd('\\'), VolumeHandleKind.CurrentWorkingDirectory, incrementCount: false);
                    }

                    foreach (var rawHandle in handleValues)
                    {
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
                            var query = nameQuerier.TryQueryObjectName(dupHandle);
                            if (query.TimedOut)
                            {
                                // Do NOT close dupHandle while an abandoned thread still holds it.
                                keepHandleOpenForAbandonedWorker = true;
                                continue;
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
                                dupHandle,
                                rawHandle,
                                translatedPath,
                                isRawVolumeHandle,
                                pebInfo);

                            var acc = GetOrCreateAccumulator(
                                accumulators,
                                pid,
                                procName!,
                                displayName: TryGetWindowTitle(pid),
                                exePath,
                                activeServices,
                                protectedAncestors);
                            acc.SetCommandLineIfMissing(pebInfo.CommandLine);
                            acc.AddSource("KernelHandleTable");
                            acc.AddMatchedPath(translatedPath, kind, incrementCount: true);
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
            }
        }
        finally
        {
            if (snapshotBuffer != nint.Zero)
            {
                Marshal.FreeHGlobal(snapshotBuffer);
            }
        }
    }

    private static VolumeHandleKind ClassifyHandleKind(
        nint dupHandle,
        nuint rawHandleValue,
        string translatedPath,
        bool isRawVolumeHandle,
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

        using var safeDup = new SafeFileHandle(dupHandle, ownsHandle: false);
        if (Kernel32Native.GetFileInformationByHandleEx(
                safeDup,
                Kernel32Native.FileStandardInfoClass,
                out Kernel32Native.FileStandardInfoNative stdInfo,
                (uint)Marshal.SizeOf<Kernel32Native.FileStandardInfoNative>()))
        {
            return stdInfo.Directory ? VolumeHandleKind.OpenDirectory : VolumeHandleKind.OpenFile;
        }

        var attrs = Kernel32Native.GetFileAttributesW(translatedPath);
        if (attrs != uint.MaxValue && (attrs & Kernel32Native.FileAttributeDirectory) != 0)
        {
            return VolumeHandleKind.OpenDirectory;
        }

        return VolumeHandleKind.OpenFile;
    }

    private static nint QueryExtendedHandleSnapshot(out ulong handleCount)
    {
        handleCount = 0;
        uint bufferSize = 4 * 1024 * 1024;
        const uint maxBufferSize = 128 * 1024 * 1024;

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
                handleCount = (ulong)Marshal.ReadIntPtr(buffer, 0);
                return buffer;
            }

            Marshal.FreeHGlobal(buffer);

            if (status == NtDllNative.StatusInfoLengthMismatch
                || status == NtDllNative.StatusBufferTooSmall
                || status == NtDllNative.StatusBufferOverflow)
            {
                var nextSize = Math.Max(bufferSize * 2, returnLength + (1024 * 1024));
                if (nextSize <= bufferSize)
                {
                    break;
                }
                bufferSize = nextSize;
                continue;
            }

            return nint.Zero;
        }

        return nint.Zero;
    }

    private static ushort? DiscoverFileObjectTypeIndex(
        nint snapshotBuffer,
        int headerSize,
        int entrySize,
        ulong handleCount,
        int currentPid,
        nuint probeHandleVal,
        SafeFileHandle probeFileHandle)
    {
        // Confirm the probe handle's type name is genuinely "File" via NtQueryObject(ObjectTypeInformation).
        if (!probeFileHandle.IsInvalid && probeHandleVal != 0)
        {
            var probeTypeName = QueryObjectTypeName(probeFileHandle.DangerousGetHandle());
            if (string.Equals(probeTypeName, "File", StringComparison.OrdinalIgnoreCase))
            {
                for (ulong i = 0; i < handleCount; i++)
                {
                    var entryPtr = nint.Add(snapshotBuffer, headerSize + checked((int)(i * (ulong)entrySize)));
                    var entry = Marshal.PtrToStructure<NtDllNative.SystemHandleTableEntryInfoEx>(entryPtr);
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
            var entryPtr = nint.Add(snapshotBuffer, headerSize + checked((int)(i * (ulong)entrySize)));
            var entry = Marshal.PtrToStructure<NtDllNative.SystemHandleTableEntryInfoEx>(entryPtr);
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
        string? CommandLine);

    private static PebProcessInfo TryReadProcessPebInfo(nint processHandle)
    {
        if (!Environment.Is64BitProcess)
        {
            return default;
        }

        try
        {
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

            // PEB.ProcessParameters is at offset 0x20 on x64 Windows.
            var ptrBuf = new byte[8];
            if (!Kernel32Native.ReadProcessMemory(processHandle, nint.Add(pbi.PebBaseAddress, 0x20), ptrBuf, 8, out var read) || read < 8)
            {
                return default;
            }

            var processParamsPtr = (nint)BitConverter.ToInt64(ptrBuf, 0);
            if (processParamsPtr == nint.Zero)
            {
                return default;
            }

            // Read RTL_USER_PROCESS_PARAMETERS block covering CurrentDirectory (0x38..0x50) and CommandLine (0x70..0x80).
            var paramsBuf = new byte[0x88];
            if (!Kernel32Native.ReadProcessMemory(processHandle, processParamsPtr, paramsBuf, (nuint)paramsBuf.Length, out read) || read < 0x80)
            {
                return default;
            }

            var cwd = ReadRemoteUnicodeString(processHandle, paramsBuf, offset: 0x38);
            var cwdHandle = (nuint)BitConverter.ToUInt64(paramsBuf, 0x48);
            var cmdLine = ReadRemoteUnicodeString(processHandle, paramsBuf, offset: 0x70);

            return new PebProcessInfo(cwd, cwdHandle, cmdLine);
        }
        catch
        {
            return default;
        }
    }

    private static string? ReadRemoteUnicodeString(nint processHandle, byte[] structBytes, int offset)
    {
        var lengthBytes = BitConverter.ToUInt16(structBytes, offset);
        if (lengthBytes == 0 || (lengthBytes & 1) != 0 || lengthBytes > 32768)
        {
            return null;
        }

        var remoteBufPtr = (nint)BitConverter.ToInt64(structBytes, offset + 8);
        if (remoteBufPtr == nint.Zero)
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

    private static void CollectModuleAndCwdProcessesUnderMounts(
        IReadOnlyList<string> normalizedMountPrefixes,
        IReadOnlyDictionary<int, IReadOnlyList<string>> activeServices,
        IReadOnlySet<int> protectedAncestors,
        Dictionary<int, ProcessOccupancyAccumulator> accumulators)
    {
        var currentPid = Environment.ProcessId;
        foreach (var proc in Process.GetProcesses())
        {
            using (proc)
            {
                if (proc.Id == currentPid || proc.Id <= 4) continue;
                try
                {
                    var exePath = proc.MainModule?.FileName;
                    var title = string.IsNullOrWhiteSpace(proc.MainWindowTitle) ? null : proc.MainWindowTitle;

                    if (!string.IsNullOrEmpty(exePath) && PathStartsWithAnyMount(exePath, normalizedMountPrefixes))
                    {
                        var acc = GetOrCreateAccumulator(accumulators, proc.Id, proc.ProcessName, title, exePath, activeServices, protectedAncestors);
                        acc.AddSource("ProcessExecutable");
                        acc.AddMatchedPath(exePath, VolumeHandleKind.Executable, incrementCount: true);
                    }

                    foreach (ProcessModule module in proc.Modules)
                    {
                        if (!string.IsNullOrEmpty(module.FileName)
                            && !string.Equals(module.FileName, exePath, StringComparison.OrdinalIgnoreCase)
                            && PathStartsWithAnyMount(module.FileName, normalizedMountPrefixes))
                        {
                            var acc = GetOrCreateAccumulator(accumulators, proc.Id, proc.ProcessName, title, exePath, activeServices, protectedAncestors);
                            acc.AddSource("LoadedModule");
                            acc.AddMatchedPath(module.FileName, VolumeHandleKind.LoadedModule, incrementCount: true);
                            break;
                        }
                    }
                }
                catch
                {
                    // Protected/system processes cannot be inspected via Process.Modules; handled by kernel handle scan.
                }
            }
        }
    }

    private static IReadOnlyList<string> QueryActivePagefilePaths()
    {
        var results = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(
                @"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management",
                writable: false);
            if (key is null) return Array.Empty<string>();

            foreach (var valueName in new[] { "ExistingPageFiles", "PagingFiles" })
            {
                if (key.GetValue(valueName) is not string[] entries) continue;
                foreach (var entry in entries)
                {
                    if (string.IsNullOrWhiteSpace(entry)) continue;
                    var pathPart = entry.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
                    if (string.IsNullOrWhiteSpace(pathPart)) continue;
                    // Ignore dynamic "?:\pagefile.sys" placeholder in PagingFiles (ExistingPageFiles has actual live paths).
                    if (pathPart.StartsWith("?:", StringComparison.Ordinal)) continue;
                    results.Add(ReparsePointHelper.StripNtPrefix(pathPart));
                }
            }
        }
        catch
        {
            // Best-effort registry read.
        }

        return results.ToList();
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
                0, // FileShare.None — active kernel pagefile returns ERROR_SHARING_VIOLATION (32).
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

    private static IReadOnlyList<string> FindNestedMountedVhdxPaths(
        VolumeInfo volume,
        Func<IReadOnlyList<MountedVirtualDiskRecord>>? provider)
    {
        if (volume.MountPaths.Count == 0 && provider is null)
        {
            return Array.Empty<string>();
        }

        try
        {
            var mountedDisks = provider is not null
                ? provider()
                : VhdxDiscoveryService.QueryMountedFileBackedVirtualDisks(CancellationToken.None);

            return mountedDisks
                .Where(d => !d.IsOffline && !string.IsNullOrWhiteSpace(d.LocationPath))
                .Select(d => d.LocationPath)
                .ToList();
        }
        catch
        {
            return Array.Empty<string>();
        }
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
        IReadOnlySet<int> protectedAncestors)
    {
        if (!accumulators.TryGetValue(pid, out var acc))
        {
            activeServices.TryGetValue(pid, out var services);
            var sessionId = Kernel32Native.ProcessIdToSessionId((uint)pid, out var sid) ? (int?)sid : null;
            var isCritical = ProcessSafetyGuard.IsSystemOrCriticalProcess(pid, processName, services, protectedAncestors);

            acc = new ProcessOccupancyAccumulator(
                pid,
                processName,
                displayName,
                executablePath,
                sessionId,
                isCritical,
                services);
            accumulators[pid] = acc;
        }
        else
        {
            acc.MergeMetadata(displayName, executablePath);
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
        var trimmed = path.Trim();
        foreach (var prefix in normalizedMountPrefixes)
        {
            if (trimmed.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
                || trimmed.Equals(prefix.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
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

    internal static string? TryGetVolumeGuidForPath(string path)
    {
        try
        {
            var probe = path;
            if (File.Exists(probe))
            {
                probe = Path.GetDirectoryName(probe) ?? probe;
            }

            var root = Path.GetPathRoot(Path.GetFullPath(probe));
            if (string.IsNullOrWhiteSpace(root))
            {
                return null;
            }

            var buf = new char[128];
            if (!Kernel32Native.GetVolumeNameForVolumeMountPointW(EnsureTrailingBackslash(root), buf, (uint)buf.Length))
            {
                return null;
            }

            var idx = Array.IndexOf(buf, '\0');
            return idx > 0 ? new string(buf, 0, idx) : null;
        }
        catch
        {
            return null;
        }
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

    private static string? TryGetWindowTitle(int pid)
    {
        try
        {
            using var proc = Process.GetProcessById(pid);
            return string.IsNullOrWhiteSpace(proc.MainWindowTitle) ? null : proc.MainWindowTitle;
        }
        catch
        {
            return null;
        }
    }

    private static (string? Name, string? ExePath) TryGetProcessDetails(int pid)
    {
        try
        {
            using var proc = Process.GetProcessById(pid);
            string? exe = null;
            try { exe = proc.MainModule?.FileName; } catch { /* access denied for protected process */ }
            return (proc.ProcessName, exe);
        }
        catch
        {
            return (null, null);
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
            IReadOnlyList<string>? serviceNames)
        {
            _pid = pid;
            _processName = processName;
            _displayName = displayName;
            _executablePath = executablePath;
            _sessionId = sessionId;
            _isSystemOrCritical = isSystemOrCritical;
            _serviceNames = serviceNames;
        }

        public void MergeMetadata(string? displayName, string? executablePath)
        {
            if (string.IsNullOrWhiteSpace(_displayName) && !string.IsNullOrWhiteSpace(displayName))
            {
                _displayName = displayName;
            }
            if (string.IsNullOrWhiteSpace(_executablePath) && !string.IsNullOrWhiteSpace(executablePath))
            {
                _executablePath = executablePath;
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
                ServiceNames: _serviceNames);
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

    /// <summary>
    /// Dedicated background worker thread for NtQueryObject(ObjectNameInformation) with a strict per-handle
    /// timeout so a stuck filter/pipe IRP can NEVER deadlock handle enumeration.
    /// </summary>
    private sealed class SafeObjectNameQuerier : IDisposable
    {
        private readonly int _timeoutMs;
        private WorkerSlot? _worker;

        public SafeObjectNameQuerier(int timeoutMs)
        {
            _timeoutMs = timeoutMs;
            _worker = new WorkerSlot();
        }

        public (bool Success, string? ObjectName, bool TimedOut) TryQueryObjectName(nint handle)
        {
            _worker ??= new WorkerSlot();
            var result = _worker.Execute(handle, _timeoutMs);
            if (result.TimedOut)
            {
                // Abandon wedged worker thread cleanly (it is IsBackground = true and owns its own buffer).
                _worker = null;
            }
            return result;
        }

        public void Dispose()
        {
            _worker?.Dispose();
            _worker = null;
        }

        private sealed class WorkerSlot : IDisposable
        {
            private const int InitialBufferBytes = 8192;
            private readonly ManualResetEventSlim _requestReady = new(false);
            private readonly ManualResetEventSlim _responseReady = new(false);
            private readonly Thread _thread;
            private nint _currentHandle;
            private volatile bool _stop;
            private volatile bool _abandoned;
            private bool _lastSuccess;
            private string? _lastName;

            public WorkerSlot()
            {
                _thread = new Thread(Loop)
                {
                    IsBackground = true,
                    Name = "VolumeLockInspector-NtQueryObject"
                };
                _thread.Start();
            }

            public (bool Success, string? ObjectName, bool TimedOut) Execute(nint handle, int timeoutMs)
            {
                _currentHandle = handle;
                _lastSuccess = false;
                _lastName = null;
                _responseReady.Reset();
                _requestReady.Set();

                if (!_responseReady.Wait(timeoutMs))
                {
                    _abandoned = true;
                    return (false, null, true);
                }

                return (_lastSuccess, _lastName, false);
            }

            private void Loop()
            {
                var bufferSize = InitialBufferBytes;
                var buffer = Marshal.AllocHGlobal(bufferSize);
                try
                {
                    while (true)
                    {
                        _requestReady.Wait();
                        _requestReady.Reset();
                        if (_stop)
                        {
                            return;
                        }

                        var h = _currentHandle;
                        // Filter non-disk handles inside the timeout-guarded worker thread so even a
                        // synchronous named pipe that blocks NtQueryVolumeInformationFile cannot stall the scan.
                        var fileType = Kernel32Native.GetFileType(h);
                        if (_abandoned)
                        {
                            Kernel32Native.CloseHandle(h);
                            return;
                        }
                        if (fileType != Kernel32Native.FileTypeDisk)
                        {
                            _responseReady.Set();
                            continue;
                        }

                        var status = NtDllNative.NtQueryObject(
                            h,
                            NtDllNative.ObjectNameInformation,
                            buffer,
                            (uint)bufferSize,
                            out var requiredLen);

                        if (_abandoned)
                        {
                            Kernel32Native.CloseHandle(h);
                            return;
                        }

                        if ((status == NtDllNative.StatusInfoLengthMismatch
                                || status == NtDllNative.StatusBufferTooSmall
                                || status == NtDllNative.StatusBufferOverflow)
                            && requiredLen > bufferSize
                            && requiredLen <= 65536)
                        {
                            Marshal.FreeHGlobal(buffer);
                            bufferSize = (int)requiredLen + 256;
                            buffer = Marshal.AllocHGlobal(bufferSize);
                            status = NtDllNative.NtQueryObject(
                                h,
                                NtDllNative.ObjectNameInformation,
                                buffer,
                                (uint)bufferSize,
                                out _);
                        }

                        if (_abandoned)
                        {
                            Kernel32Native.CloseHandle(h);
                            return;
                        }

                        if (status == NtDllNative.StatusSuccess)
                        {
                            var ustr = Marshal.PtrToStructure<NtDllNative.UnicodeString>(buffer);
                            if (ustr.Length > 0 && ustr.Buffer != nint.Zero)
                            {
                                _lastName = Marshal.PtrToStringUni(ustr.Buffer, ustr.Length / 2);
                                _lastSuccess = !string.IsNullOrEmpty(_lastName);
                            }
                        }

                        if (!_lastSuccess)
                        {
                            var pathBuf = new char[1024];
                            var chars = Kernel32Native.GetFinalPathNameByHandleW(h, pathBuf, (uint)pathBuf.Length, Kernel32Native.VolumeNameNt);
                            if (chars > 0 && chars < pathBuf.Length)
                            {
                                _lastName = new string(pathBuf, 0, (int)chars);
                                _lastSuccess = true;
                            }
                        }

                        if (_abandoned)
                        {
                            Kernel32Native.CloseHandle(h);
                            return;
                        }

                        _responseReady.Set();
                    }
                }
                catch
                {
                    if (_abandoned)
                    {
                        try { Kernel32Native.CloseHandle(_currentHandle); } catch { /* ignore */ }
                        return;
                    }
                    _lastSuccess = false;
                    _lastName = null;
                    _responseReady.Set();
                }
                finally
                {
                    Marshal.FreeHGlobal(buffer);
                }
            }

            public void Dispose()
            {
                _stop = true;
                _requestReady.Set();
                if (_thread.Join(100))
                {
                    _requestReady.Dispose();
                    _responseReady.Dispose();
                }
            }
        }
    }
}

