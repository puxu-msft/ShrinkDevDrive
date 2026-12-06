using System.Runtime.InteropServices;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using ShrinkDevDrive.Core.Discovery;
using ShrinkDevDrive.Core.Migration;
using ShrinkDevDrive.Core.Native;

namespace ShrinkDevDrive.Core.Volume;

public sealed partial class VolumeLockInspector
{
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

        // 4. Active pagefile / swapfile check (SR-17: fail-closed if ANY pagefile path is Unresolved!)
        var matchingPagefiles = new List<string>();
        var unresolvedPagefiles = new List<string>();
        foreach (var pf in (activePagefilePaths ?? Array.Empty<string>())
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var pfEval = EvaluatePathAgainstTarget(pf);
            if (pfEval.OnTarget)
            {
                matchingPagefiles.Add(pf);
            }
            else if (pfEval.Unresolved && normalizedGuid is not null && resolvePathVolumeGuid is not null)
            {
                unresolvedPagefiles.Add(pf);
            }
        }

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

        if (unresolvedPagefiles.Count > 0)
        {
            var msg = $"无法解析活动页面文件路径（{string.Join(", ", unresolvedPagefiles)}）的底层卷 GUID，按安全原则（fail-closed）拒绝强制卸载。";
            blockers.Add(msg);
            reasons.Add(new VolumeOccupancyReason(
                Code: "SAFETY_PAGEFILE_PATH_UNRESOLVED",
                Title: "活动页面文件底层卷解析失败",
                Message: msg,
                Severity: VolumeOccupancyReasonSeverity.Blocker,
                RelatedPaths: unresolvedPagefiles));
        }

        // 5. Nested mounted VHDX check (SR-17: fail-closed if ANY nested VHDX path is Unresolved!)
        var matchingNestedVhdx = new List<string>();
        var unresolvedNestedVhdx = new List<string>();
        foreach (var vhdx in (nestedMountedVhdxPaths ?? Array.Empty<string>())
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var vhdxEval = EvaluatePathAgainstTarget(vhdx);
            if (vhdxEval.OnTarget)
            {
                matchingNestedVhdx.Add(vhdx);
            }
            else if (vhdxEval.Unresolved && normalizedGuid is not null && resolvePathVolumeGuid is not null)
            {
                unresolvedNestedVhdx.Add(vhdx);
            }
        }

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

        if (unresolvedNestedVhdx.Count > 0)
        {
            var msg = $"无法解析已挂载嵌套 VHDX 路径（{string.Join(", ", unresolvedNestedVhdx)}）的底层卷 GUID，按安全原则（fail-closed）拒绝强制卸载。";
            blockers.Add(msg);
            reasons.Add(new VolumeOccupancyReason(
                Code: "SAFETY_NESTED_VHDX_PATH_UNRESOLVED",
                Title: "嵌套 VHDX 底层卷解析失败",
                Message: msg,
                Severity: VolumeOccupancyReasonSeverity.Blocker,
                RelatedPaths: unresolvedNestedVhdx));
        }

        return (blockers.Count == 0, blockers, reasons);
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

    internal static IReadOnlyList<string> ProbeRootActivePagefiles(IReadOnlyList<string> mountPaths, string volumeGuidPath)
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
                    try
                    {
                        mountedDisks = QueryMountedFileBackedVirtualDisksNative();
                    }
                    catch
                    {
                        // Retry WMI COM once on transient Storage WMI refresh contention before falling back to CIM.
                        Thread.Sleep(150);
                        mountedDisks = QueryMountedFileBackedVirtualDisksNative();
                    }
                }
                catch (Exception wmiEx)
                {
                    // Fallback to Storage CIM PowerShell query if COM WMI is unavailable on this host,
                    // strictly distinguishing zero-hit success from non-zero exit / empty output / parse failure (SR-17).
                    var (succeeded, records, cimErr) = VhdxDiscoveryService.TryGetMountedVirtualDisksWithStatus(CancellationToken.None);
                    if (!succeeded)
                    {
                        return new CheckedProbeResult<string>(
                            false,
                            Array.Empty<string>(),
                            $"Nested VHDX probe failed via WMI COM ({wmiEx.Message}) and Storage CIM fallback ({cimErr ?? "unknown error"}).");
                    }
                    mountedDisks = records;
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
                        if (hr == 0x00040004) // WBEM_S_TIMEDOUT
                        {
                            throw new TimeoutException("WMI MSFT_Disk enumeration timed out.");
                        }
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
    /// Resolves the true underlying Windows Volume GUID (e.g. \\?\Volume{GUID}\) for any path —
    /// including deep paths starting with <c>\\?\Volume{GUID}\sub\junction\...</c> — by opening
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
            var rawTrimmed = path.Trim();
            string candidatePath;
            string? stopRoot = null;

            // Normalize \??\Volume{GUID}... -> \\?\Volume{GUID}... while keeping the full subpath!
            if (rawTrimmed.StartsWith(@"\??\Volume{", StringComparison.OrdinalIgnoreCase))
            {
                rawTrimmed = @"\\?\" + rawTrimmed[4..];
            }

            if (rawTrimmed.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase))
            {
                var endBrace = rawTrimmed.IndexOf('}');
                if (endBrace <= 10 || !Guid.TryParse(rawTrimmed[10..(endBrace + 1)], out _))
                {
                    return new UnderlyingVolumeResolution(false, null, null, $"Malformed volume GUID path: '{path}'.");
                }

                var volRoot = rawTrimmed[..(endBrace + 1)] + "\\";
                var suffix = rawTrimmed[(endBrace + 1)..].Replace('/', '\\').TrimStart('\\');

                // SR-17: ONLY return immediately for a BARE volume GUID root with NO subpath.
                // Deep paths like \\?\Volume{GUID}\sub\junction\... MUST open a handle and penetrate reparse/mount points!
                if (suffix.Length == 0)
                {
                    return new UnderlyingVolumeResolution(true, volRoot, volRoot);
                }

                var normalizedSuffix = NormalizeRelativeSegments(suffix);
                if (normalizedSuffix.Length == 0)
                {
                    return new UnderlyingVolumeResolution(true, volRoot, volRoot);
                }

                candidatePath = volRoot + normalizedSuffix;
                stopRoot = volRoot;
            }
            else
            {
                var trimmed = ReparsePointHelper.StripNtPrefix(rawTrimmed);
                candidatePath = Path.GetFullPath(trimmed);
            }

            // Walk upward to the nearest existing file or ancestor directory (supports uncreated staging dirs and
            // avoids TOCTOU failures if a concurrent non-reparse file vanishes or enters STATUS_DELETE_PENDING
            // between GetFileAttributesW and CreateFileW while keeping dangling reparse points strictly fail-closed!).
            var existingProbe = candidatePath;
            for (var depth = 0; depth < 64; depth++)
            {
                uint probeAttrs = Kernel32Native.GetFileAttributesW(LongPathHelper.ToExtendedPath(existingProbe));
                while (probeAttrs == uint.MaxValue)
                {
                    if (stopRoot is not null && string.Equals(EnsureTrailingBackslash(existingProbe), stopRoot, StringComparison.OrdinalIgnoreCase))
                    {
                        break;
                    }

                    var parent = GetParentDirectoryPreservingVolumePrefix(existingProbe, stopRoot);
                    if (string.IsNullOrEmpty(parent) || string.Equals(parent, existingProbe, StringComparison.OrdinalIgnoreCase))
                    {
                        break;
                    }

                    existingProbe = parent;
                    probeAttrs = Kernel32Native.GetFileAttributesW(LongPathHelper.ToExtendedPath(existingProbe));
                }

                if (probeAttrs == uint.MaxValue)
                {
                    break;
                }

                // 1. Authoritative handle-based resolution via GetFinalPathNameByHandleW(VOLUME_NAME_GUID)
                var extendedProbe = LongPathHelper.ToExtendedPath(existingProbe);
                using var handle = Kernel32Native.CreateFileW(
                    extendedProbe,
                    0, // Metadata-only access: works on directories, junctions, and locked system files (e.g. pagefile.sys)
                    Kernel32Native.FileShareAll,
                    nint.Zero,
                    Kernel32Native.OpenExisting,
                    Kernel32Native.FileFlagBackupSemantics, // Intentionally omit FileFlagOpenReparsePoint -> follow reparse points!
                    nint.Zero);

                if (!handle.IsInvalid)
                {
                    var finalGuidPath = TryGetFinalPathNameByHandle(handle.DangerousGetHandle(), Kernel32Native.VolumeNameGuid);
                    if (!string.IsNullOrEmpty(finalGuidPath)
                        && finalGuidPath.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase))
                    {
                        var braceIdx = finalGuidPath.IndexOf('}');
                        if (braceIdx > 10)
                        {
                            var volGuid = EnsureTrailingBackslash(finalGuidPath[..(braceIdx + 1)]);
                            return new UnderlyingVolumeResolution(true, volGuid, finalGuidPath);
                        }
                    }
                }
                else if ((probeAttrs & Kernel32Native.FileAttributeReparsePoint) != 0)
                {
                    // SR-17: Dangling or unreadable reparse point / junction — DO NOT fall back to GetVolumePathNameW
                    // or parent directory which would report the link's own host volume instead of the unresolved target!
                    var err = Marshal.GetLastWin32Error();
                    return new UnderlyingVolumeResolution(
                        false,
                        null,
                        null,
                        $"Could not follow reparse point '{existingProbe}' to resolve underlying volume (Win32 error {err}).");
                }

                // 2. Kernel mount-point-aware fallback for existing non-reparse paths:
                //    GetVolumePathNameW + GetVolumeNameForVolumeMountPointW penetrates NTFS/ReFS directory mount points.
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

                // 3. Regular non-reparse file/dir vanished or entered STATUS_DELETE_PENDING mid-probe:
                //    A non-reparse entry cannot cross volume boundaries, so stepping up to its parent directory is exact.
                if ((probeAttrs & Kernel32Native.FileAttributeReparsePoint) != 0)
                {
                    break;
                }

                if (stopRoot is not null && string.Equals(EnsureTrailingBackslash(existingProbe), stopRoot, StringComparison.OrdinalIgnoreCase))
                {
                    break;
                }

                var nextParent = GetParentDirectoryPreservingVolumePrefix(existingProbe, stopRoot);
                if (string.IsNullOrEmpty(nextParent) || string.Equals(nextParent, existingProbe, StringComparison.OrdinalIgnoreCase))
                {
                    break;
                }

                existingProbe = nextParent;
            }

            return new UnderlyingVolumeResolution(false, null, null, $"Could not resolve underlying volume GUID for '{path}'.");
        }
        catch (Exception ex)
        {
            return new UnderlyingVolumeResolution(false, null, null, ex.Message);
        }
    }

    private static string? TryGetFinalPathNameByHandle(nint handle, uint flags)
    {
        var buf = new char[1024];
        var chars = Kernel32Native.GetFinalPathNameByHandleW(handle, buf, (uint)buf.Length, flags);
        if (chars == 0)
        {
            return null;
        }
        if (chars >= buf.Length && chars <= 32768)
        {
            buf = new char[chars + 1];
            chars = Kernel32Native.GetFinalPathNameByHandleW(handle, buf, (uint)buf.Length, flags);
            if (chars == 0 || chars >= buf.Length)
            {
                return null;
            }
        }
        else if (chars >= buf.Length)
        {
            return null;
        }

        return new string(buf, 0, (int)chars);
    }

    private static string NormalizeRelativeSegments(string suffix)
    {
        var stack = new List<string>();
        foreach (var part in suffix.Split('\\', StringSplitOptions.RemoveEmptyEntries))
        {
            if (part == ".")
            {
                continue;
            }
            if (part == "..")
            {
                if (stack.Count > 0)
                {
                    stack.RemoveAt(stack.Count - 1);
                }
                continue;
            }
            stack.Add(part);
        }
        return string.Join('\\', stack);
    }

    private static string? GetParentDirectoryPreservingVolumePrefix(string path, string? volumeGuidRoot)
    {
        var trimmed = path.TrimEnd('\\', '/');
        if (volumeGuidRoot is not null)
        {
            var rootNoSlash = volumeGuidRoot.TrimEnd('\\');
            if (trimmed.Length <= rootNoSlash.Length)
            {
                return null;
            }
            var lastSep = trimmed.LastIndexOf('\\');
            if (lastSep < rootNoSlash.Length)
            {
                return volumeGuidRoot;
            }
            return lastSep == rootNoSlash.Length ? volumeGuidRoot : trimmed[..lastSep];
        }

        return Path.GetDirectoryName(trimmed);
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


    private static partial class FastScanNative
    {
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

}
