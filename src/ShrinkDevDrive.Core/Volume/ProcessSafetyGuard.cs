using System.Diagnostics;
using System.Runtime.InteropServices;
using ShrinkDevDrive.Core.Native;

namespace ShrinkDevDrive.Core.Volume;

public sealed record TerminatedProcessOutcome(
    int ProcessId,
    string ProcessName,
    bool Terminated,
    string StatusMessage);

/// <summary>
/// Enforces strict safety boundaries preventing accidental termination of Windows critical/system
/// processes, active Windows services, or the current ShrinkDevDrive process and its ancestor chain.
/// </summary>
public static class ProcessSafetyGuard
{
    public static readonly IReadOnlySet<string> CriticalProcessNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "Idle",
        "System",
        "Registry",
        "smss",
        "csrss",
        "wininit",
        "services",
        "lsass",
        "lsm",
        "lsaiso",
        "winlogon",
        "fontdrvhost",
        "dwm",
        "sihost",
        "explorer",
        "svchost",
        "Memory Compression",
        "Secure System",
        "MsMpEng",
        "NisSrv",
        "SecurityHealthService",
        "SecurityHealthSystray",
        "audiodg",
        "spoolsv",
        "WmiPrvSE",
        "SearchIndexer",
        "taskhostw",
        "RuntimeBroker",
        "ShellExperienceHost",
        "StartMenuExperienceHost",
        "ctfmon",
        "conhost",
        "vmmem",
        "vmmemWSL",
        "vmwp"
    };

    public static bool IsSystemOrCriticalProcess(
        int processId,
        string? processName,
        IReadOnlyList<string>? serviceNames = null,
        IReadOnlySet<int>? protectedAncestorPids = null,
        int? currentProcessId = null)
    {
        var selfPid = currentProcessId ?? Environment.ProcessId;
        if (processId <= 4 || processId == selfPid)
        {
            return true;
        }

        if (protectedAncestorPids is not null && protectedAncestorPids.Contains(processId))
        {
            return true;
        }

        if (serviceNames is { Count: > 0 })
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(processName))
        {
            var normalized = processName.Trim();
            if (normalized.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                normalized = normalized[..^4];
            }

            if (CriticalProcessNames.Contains(normalized))
            {
                return true;
            }
        }

        return false;
    }

    public static HashSet<int> GetCurrentProcessAndAncestors()
    {
        var protectedPids = new HashSet<int>();
        var pid = Environment.ProcessId;
        for (var depth = 0; depth < 32 && pid > 4; depth++)
        {
            if (!protectedPids.Add(pid))
            {
                break;
            }

            var parentPid = TryGetParentProcessId(pid);
            if (parentPid is null || parentPid.Value <= 4 || parentPid.Value == pid)
            {
                break;
            }

            pid = parentPid.Value;
        }

        return protectedPids;
    }

    public static int? TryGetParentProcessId(int processId)
    {
        var handle = Kernel32Native.OpenProcess(
            Kernel32Native.ProcessQueryLimitedInformation,
            false,
            (uint)processId);
        if (handle == nint.Zero)
        {
            return null;
        }

        try
        {
            var status = NtDllNative.NtQueryInformationProcess(
                handle,
                NtDllNative.ProcessBasicInformationClass,
                out var pbi,
                (uint)Marshal.SizeOf<NtDllNative.ProcessBasicInformation>(),
                out _);

            if (status != NtDllNative.StatusSuccess)
            {
                return null;
            }

            var parent = unchecked((long)pbi.InheritedFromUniqueProcessId);
            return parent is > 0 and <= int.MaxValue ? (int)parent : null;
        }
        finally
        {
            Kernel32Native.CloseHandle(handle);
        }
    }

    public static IReadOnlyDictionary<int, IReadOnlyList<string>> QueryActiveServiceProcessMap()
    {
        var result = new Dictionary<int, List<string>>();
        var scManager = AdvApi32Native.OpenSCManagerW(null, null, AdvApi32Native.ScManagerEnumerateService);
        if (scManager == nint.Zero)
        {
            return new Dictionary<int, IReadOnlyList<string>>();
        }

        try
        {
            uint resumeHandle = 0;
            _ = AdvApi32Native.EnumServicesStatusExW(
                scManager,
                AdvApi32Native.ScEnumProcessInfo,
                AdvApi32Native.ServiceWin32,
                AdvApi32Native.ServiceActive,
                nint.Zero,
                0,
                out var bytesNeeded,
                out _,
                ref resumeHandle,
                null);

            if (bytesNeeded == 0)
            {
                return new Dictionary<int, IReadOnlyList<string>>();
            }

            var bufSize = bytesNeeded + 4096;
            var buffer = Marshal.AllocHGlobal((int)bufSize);
            try
            {
                resumeHandle = 0;
                if (!AdvApi32Native.EnumServicesStatusExW(
                        scManager,
                        AdvApi32Native.ScEnumProcessInfo,
                        AdvApi32Native.ServiceWin32,
                        AdvApi32Native.ServiceActive,
                        buffer,
                        bufSize,
                        out _,
                        out var returned,
                        ref resumeHandle,
                        null))
                {
                    return new Dictionary<int, IReadOnlyList<string>>();
                }

                var entrySize = Marshal.SizeOf<AdvApi32Native.EnumServiceStatusProcess>();
                for (var i = 0; i < returned; i++)
                {
                    var entryPtr = nint.Add(buffer, i * entrySize);
                    var entry = Marshal.PtrToStructure<AdvApi32Native.EnumServiceStatusProcess>(entryPtr);
                    var pid = (int)entry.ServiceStatusProcess.DwProcessId;
                    if (pid <= 0) continue;

                    var svcName = Marshal.PtrToStringUni(entry.LpServiceName);
                    var dispName = Marshal.PtrToStringUni(entry.LpDisplayName);
                    if (string.IsNullOrWhiteSpace(svcName)) continue;

                    var label = !string.IsNullOrWhiteSpace(dispName) && !dispName.Equals(svcName, StringComparison.OrdinalIgnoreCase)
                        ? $"{svcName} ({dispName})"
                        : svcName;

                    if (!result.TryGetValue(pid, out var list))
                    {
                        list = [];
                        result[pid] = list;
                    }
                    if (!list.Contains(label, StringComparer.OrdinalIgnoreCase))
                    {
                        list.Add(label);
                    }
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        finally
        {
            AdvApi32Native.CloseServiceHandle(scManager);
        }

        return result.ToDictionary(kv => kv.Key, kv => (IReadOnlyList<string>)kv.Value);
    }

    public static TerminatedProcessOutcome TryTerminateUserProcess(
        int processId,
        IReadOnlySet<int>? protectedAncestors = null,
        IReadOnlyDictionary<int, IReadOnlyList<string>>? activeServices = null)
    {
        protectedAncestors ??= GetCurrentProcessAndAncestors();
        activeServices ??= QueryActiveServiceProcessMap();
        activeServices.TryGetValue(processId, out var services);

        if (processId <= 4)
        {
            return new TerminatedProcessOutcome(processId, "System", false,
                "Refused: PID <= 4 is a protected Windows kernel/system process.");
        }

        Process? proc = null;
        try
        {
            proc = Process.GetProcessById(processId);
            var procName = proc.ProcessName;

            if (IsSystemOrCriticalProcess(processId, procName, services, protectedAncestors))
            {
                return new TerminatedProcessOutcome(processId, procName, false,
                    $"Refused: '{procName}' (PID {processId}) is a protected system, service, or ancestor process and cannot be terminated.");
            }

            // First try graceful window close for interactive GUI processes.
            try
            {
                if (proc.MainWindowHandle != nint.Zero && proc.CloseMainWindow())
                {
                    if (proc.WaitForExit(1500))
                    {
                        return new TerminatedProcessOutcome(processId, procName, true,
                            $"Closed '{procName}' (PID {processId}) gracefully via CloseMainWindow.");
                    }
                }
            }
            catch
            {
                // Fall through to Kill.
            }

            if (!proc.HasExited)
            {
                proc.Kill(entireProcessTree: false);
                proc.WaitForExit(3000);
            }

            return new TerminatedProcessOutcome(processId, procName, proc.HasExited,
                proc.HasExited
                    ? $"Terminated user process '{procName}' (PID {processId})."
                    : $"Termination requested for '{procName}' (PID {processId}), but process did not exit within timeout.");
        }
        catch (ArgumentException)
        {
            return new TerminatedProcessOutcome(processId, $"PID {processId}", true,
                $"Process PID {processId} has already exited.");
        }
        catch (Exception ex)
        {
            var name = $"PID {processId}";
            try { if (proc is not null) name = proc.ProcessName; } catch { /* ignore */ }
            return new TerminatedProcessOutcome(processId, name, false,
                $"Failed to terminate '{name}' (PID {processId}): {ex.Message}");
        }
        finally
        {
            proc?.Dispose();
        }
    }
}
