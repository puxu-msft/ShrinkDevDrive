using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using ShrinkDevDrive.Core.Native;

namespace ShrinkDevDrive.Core.Volume;

public sealed record TerminateProcessTarget(
    int ProcessId,
    long CreationTimeFileTime,
    string? ExpectedProcessName = null,
    string? RequestorOwnerSid = null,
    int? RequestorSessionId = null,
    IReadOnlyCollection<string>? BoundVolumeGuidPaths = null);

public sealed record ServiceProcessMapResult(
    bool Succeeded,
    IReadOnlyDictionary<int, IReadOnlyList<string>> ServicesByPid,
    string? ErrorMessage = null);

public sealed record TerminatedProcessOutcome(
    int ProcessId,
    string ProcessName,
    bool Terminated,
    string StatusMessage,
    long? CreationTimeFileTime = null);

/// <summary>
/// Enforces strict safety boundaries preventing accidental termination of Windows critical/system
/// processes, active Windows services, Session 0/SYSTEM-owned processes, PID-reused instances,
/// or the current ShrinkDevDrive process and its ancestor chain (SR-15).
/// </summary>
public static class ProcessSafetyGuard
{
    private static readonly AsyncLocal<(string? OwnerSid, int? SessionId)?> AmbientRequestorIdentity = new();

    public static (string? OwnerSid, int? SessionId)? CurrentRequestorIdentity => AmbientRequestorIdentity.Value;

    public static IDisposable BeginRequestorIdentityScope(string ownerSid, int sessionId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(ownerSid);
        var prior = AmbientRequestorIdentity.Value;
        AmbientRequestorIdentity.Value = (ownerSid.Trim(), sessionId);
        return new RequestorIdentityScope(prior);
    }

    private sealed class RequestorIdentityScope((string? OwnerSid, int? SessionId)? prior) : IDisposable
    {
        private bool _disposed;
        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            AmbientRequestorIdentity.Value = prior;
        }
    }

    private static readonly HashSet<string> ProtectedSystemSids = new(StringComparer.OrdinalIgnoreCase)
    {
        "S-1-5-18", // NT AUTHORITY\SYSTEM
        "S-1-5-19", // NT AUTHORITY\LOCAL SERVICE
        "S-1-5-20"  // NT AUTHORITY\NETWORK SERVICE
    };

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

    public static bool IsProtectedServiceOrSystemSid(string? ownerSid)
    {
        if (string.IsNullOrWhiteSpace(ownerSid))
        {
            return false;
        }
        var trimmed = ownerSid.Trim();
        return ProtectedSystemSids.Contains(trimmed)
            || trimmed.StartsWith("S-1-5-80-", StringComparison.OrdinalIgnoreCase) // NT SERVICE\* (including TrustedInstaller)
            || trimmed.StartsWith("S-1-5-90-", StringComparison.OrdinalIgnoreCase); // Window Manager\DWM-*
    }

    public static long? TryGetProcessCreationTimeFileTime(nint processHandle)
    {
        if (processHandle == nint.Zero)
        {
            return null;
        }
        return Kernel32Native.GetProcessTimes(processHandle, out var creationTime, out _, out _, out _) && creationTime > 0
            ? creationTime
            : null;
    }

    public static long? TryGetProcessCreationTimeFileTime(int processId)
    {
        if (processId <= 4)
        {
            return null;
        }
        var handle = Kernel32Native.OpenProcess(Kernel32Native.ProcessQueryLimitedInformation, false, (uint)processId);
        if (handle == nint.Zero)
        {
            return null;
        }
        try
        {
            return TryGetProcessCreationTimeFileTime(handle);
        }
        finally
        {
            Kernel32Native.CloseHandle(handle);
        }
    }

    public static bool? TryIsWindowsCriticalProcess(nint processHandle)
    {
        if (processHandle == nint.Zero)
        {
            return null;
        }
        return Kernel32Native.IsProcessCritical(processHandle, out var critical) ? critical : null;
    }

    public static string? TryGetProcessOwnerSid(nint processHandle)
    {
        if (processHandle == nint.Zero)
        {
            return null;
        }
        if (!AdvApi32Native.OpenProcessToken(processHandle, AdvApi32Native.TokenQuery, out var tokenHandle) || tokenHandle == nint.Zero)
        {
            return null;
        }

        try
        {
            _ = AdvApi32Native.GetTokenInformation(tokenHandle, AdvApi32Native.TokenInformationClassUser, nint.Zero, 0, out var len);
            if (len == 0 || len > 65536)
            {
                return null;
            }
            var buf = Marshal.AllocHGlobal((int)len);
            try
            {
                if (!AdvApi32Native.GetTokenInformation(tokenHandle, AdvApi32Native.TokenInformationClassUser, buf, len, out _))
                {
                    return null;
                }
                var sidPtr = Marshal.ReadIntPtr(buf, 0);
                if (sidPtr == nint.Zero)
                {
                    return null;
                }
                if (!AdvApi32Native.ConvertSidToStringSidW(sidPtr, out var strPtr) || strPtr == nint.Zero)
                {
                    return null;
                }
                try
                {
                    return Marshal.PtrToStringUni(strPtr);
                }
                finally
                {
                    Kernel32Native.LocalFree(strPtr);
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }
        finally
        {
            Kernel32Native.CloseHandle(tokenHandle);
        }
    }

    public static int? TryGetProcessSessionId(int processId)
    {
        if (processId <= 0)
        {
            return null;
        }
        return Kernel32Native.ProcessIdToSessionId((uint)processId, out var sessionId) ? (int)sessionId : null;
    }

    public static string? TryGetCurrentUserOwnerSid()
    {
        var fromHandle = TryGetProcessOwnerSid(Kernel32Native.GetCurrentProcess());
        if (!string.IsNullOrWhiteSpace(fromHandle))
        {
            return fromHandle.Trim();
        }

        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var sid = identity.User?.Value;
            return string.IsNullOrWhiteSpace(sid) ? null : sid.Trim();
        }
        catch
        {
            return null;
        }
    }

    public static int? TryGetCurrentProcessSessionId() =>
        TryGetProcessSessionId(Environment.ProcessId);

    /// <summary>
    /// Enforces same-user owner SID and same interactive session boundaries (SR-15), failing closed
    /// whenever either target or caller ownership/session cannot be verified.
    /// </summary>
    internal static (bool Allowed, string? RefusalReason) EvaluateOwnerAndSessionBoundary(
        string processName,
        int processId,
        string? targetOwnerSid,
        int? targetSessionId,
        string? callerOwnerSid,
        int? callerSessionId)
    {
        // Session 0 hosts system services/daemons, never interactive user apps
        if (!targetSessionId.HasValue || targetSessionId.Value <= 0)
        {
            return (false,
                $"Refused: '{processName}' (PID {processId}) runs in Session {targetSessionId?.ToString() ?? "unknown"} (Session 0 system/service processes cannot be terminated).");
        }

        if (!callerSessionId.HasValue || callerSessionId.Value <= 0)
        {
            return (false,
                $"Refused (fail-closed): unable to verify requesting interactive user session (caller session={callerSessionId?.ToString() ?? "unknown"}) before terminating '{processName}' (PID {processId}).");
        }

        if (targetSessionId.Value != callerSessionId.Value)
        {
            return (false,
                $"Refused: '{processName}' (PID {processId}) runs in Session {targetSessionId.Value}, which differs from requesting user's Session {callerSessionId.Value} (cross-session termination forbidden).");
        }

        // Verify process owner SID (fail-closed on unknown SID or SYSTEM/service SIDs)
        if (string.IsNullOrWhiteSpace(targetOwnerSid))
        {
            return (false,
                $"Refused (fail-closed): unable to verify owner SID of '{processName}' (PID {processId}).");
        }

        var trimmedTargetSid = targetOwnerSid.Trim();
        if (IsProtectedServiceOrSystemSid(trimmedTargetSid))
        {
            return (false,
                $"Refused: '{processName}' (PID {processId}) is owned by protected system/service SID '{trimmedTargetSid}'.");
        }

        if (string.IsNullOrWhiteSpace(callerOwnerSid))
        {
            return (false,
                $"Refused (fail-closed): unable to determine requesting user's owner SID to verify same-user boundary for '{processName}' (PID {processId}).");
        }

        var trimmedCallerSid = callerOwnerSid.Trim();
        if (!string.Equals(trimmedTargetSid, trimmedCallerSid, StringComparison.OrdinalIgnoreCase))
        {
            return (false,
                $"Refused: '{processName}' (PID {processId}) belongs to a different user SID ('{trimmedTargetSid}') than the requesting user ('{trimmedCallerSid}').");
        }

        return (true, null);
    }

    public static IReadOnlyDictionary<int, IReadOnlyList<string>> QueryActiveServiceProcessMap() =>
        QueryActiveServiceProcessMapChecked().ServicesByPid;

    /// <summary>
    /// Queries Windows SCM for all active Win32 service PIDs, explicitly returning Succeeded=false on
    /// any SCM error so process-termination safety guards fail closed instead of assuming "no services" (SR-15).
    /// </summary>
    public static ServiceProcessMapResult QueryActiveServiceProcessMapChecked()
    {
        var result = new Dictionary<int, List<string>>();
        var scManager = AdvApi32Native.OpenSCManagerW(null, null, AdvApi32Native.ScManagerEnumerateService);
        if (scManager == nint.Zero)
        {
            var err = Marshal.GetLastWin32Error();
            return new ServiceProcessMapResult(
                Succeeded: false,
                ServicesByPid: new Dictionary<int, IReadOnlyList<string>>(),
                ErrorMessage: $"OpenSCManagerW failed with Win32 error {err}.");
        }

        try
        {
            uint resumeHandle = 0;
            var firstOk = AdvApi32Native.EnumServicesStatusExW(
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
            var firstErr = Marshal.GetLastWin32Error();
            if (!firstOk && firstErr != Win32ExceptionHelper.ErrorMoreData && bytesNeeded == 0)
            {
                return new ServiceProcessMapResult(
                    Succeeded: false,
                    ServicesByPid: new Dictionary<int, IReadOnlyList<string>>(),
                    ErrorMessage: $"EnumServicesStatusExW sizing query failed with Win32 error {firstErr}.");
            }

            if (bytesNeeded == 0)
            {
                return new ServiceProcessMapResult(true, new Dictionary<int, IReadOnlyList<string>>());
            }

            var bufSize = checked(bytesNeeded + 8192);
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
                    var secondErr = Marshal.GetLastWin32Error();
                    return new ServiceProcessMapResult(
                        Succeeded: false,
                        ServicesByPid: new Dictionary<int, IReadOnlyList<string>>(),
                        ErrorMessage: $"EnumServicesStatusExW failed with Win32 error {secondErr}.");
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

        return new ServiceProcessMapResult(
            Succeeded: true,
            ServicesByPid: result.ToDictionary(kv => kv.Key, kv => (IReadOnlyList<string>)kv.Value));
    }

    /// <summary>
    /// Verifies and terminates a user-mode process strictly bound to:
    ///   (1) a live volume occupancy confirmation on the target volume,
    ///   (2) exact (ProcessId, CreationTimeFileTime) instance identity verified on the SAME OS handle used to terminate,
    ///   (3) fail-closed SCM service attribution, Windows IsProcessCritical check, and same-user owner SID +
    ///       same interactive session boundary verification (SR-15).
    /// When <paramref name="requireExplicitCallerIdentity"/> is true, explicit requesting user Owner SID and
    /// Session ID MUST be provided via <paramref name="callerOwnerSid"/>/<paramref name="callerSessionId"/> or
    /// <see cref="TerminateProcessTarget.RequestorOwnerSid"/>/<see cref="TerminateProcessTarget.RequestorSessionId"/>;
    /// silent fallback to the executing process's SID/session is forbidden.
    /// </summary>
    public static TerminatedProcessOutcome TryTerminateVerifiedProcess(
        TerminateProcessTarget target,
        IReadOnlyDictionary<int, OccupyingProcessInfo> liveVolumeOccupiers,
        IReadOnlySet<int>? protectedAncestors = null,
        ServiceProcessMapResult? serviceMapResult = null,
        string? callerOwnerSid = null,
        int? callerSessionId = null,
        bool requireExplicitCallerIdentity = false)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(liveVolumeOccupiers);

        var pid = target.ProcessId;
        var labelName = string.IsNullOrWhiteSpace(target.ExpectedProcessName) ? $"PID {pid}" : target.ExpectedProcessName;

        if (pid <= 4)
        {
            return new TerminatedProcessOutcome(pid, "System", false,
                "Refused: PID <= 4 is a protected Windows kernel/system process.");
        }

        if (target.CreationTimeFileTime <= 0)
        {
            return new TerminatedProcessOutcome(pid, labelName, false,
                $"Refused: termination request for PID {pid} is missing a verified process creation timestamp (bare PID kill is forbidden).");
        }

        // Fail-closed if SCM service attribution could not be queried!
        serviceMapResult ??= QueryActiveServiceProcessMapChecked();
        if (!serviceMapResult.Succeeded)
        {
            return new TerminatedProcessOutcome(pid, labelName, false,
                $"Refused (fail-closed): cannot verify Windows service ownership because SCM query failed ({serviceMapResult.ErrorMessage}).");
        }

        // Require live occupancy confirmation on the target volume right now!
        if (!liveVolumeOccupiers.TryGetValue(pid, out var liveOcc))
        {
            return new TerminatedProcessOutcome(pid, labelName, false,
                $"Refused: process '{labelName}' (PID {pid}) is no longer holding handles on the target volume.");
        }

        if (liveOcc.CreationTimeFileTime.HasValue && liveOcc.CreationTimeFileTime.Value != target.CreationTimeFileTime)
        {
            return new TerminatedProcessOutcome(pid, liveOcc.ProcessName, false,
                $"Refused: PID {pid} instance mismatch (live creation time {liveOcc.CreationTimeFileTime.Value} != approved {target.CreationTimeFileTime}; PID may have been reused).");
        }

        protectedAncestors ??= GetCurrentProcessAndAncestors();
        serviceMapResult.ServicesByPid.TryGetValue(pid, out var services);

        // Open ONE handle with QUERY_LIMITED | TERMINATE | SYNCHRONIZE and verify ALL invariants on this exact handle
        // before terminating on the SAME handle so PID reuse between check and kill is impossible!
        var procHandle = Kernel32Native.OpenProcess(
            Kernel32Native.ProcessQueryLimitedInformation | Kernel32Native.ProcessTerminate | Kernel32Native.Synchronize,
            false,
            (uint)pid);

        if (procHandle == nint.Zero)
        {
            var openErr = Marshal.GetLastWin32Error();
            const int errorInvalidParameter = 87;
            if (openErr == errorInvalidParameter)
            {
                return new TerminatedProcessOutcome(pid, liveOcc.ProcessName, true,
                    $"Process '{liveOcc.ProcessName}' (PID {pid}) has already exited.");
            }
            return new TerminatedProcessOutcome(pid, liveOcc.ProcessName, false,
                $"Refused: failed to open handle for '{liveOcc.ProcessName}' (PID {pid}, Win32 error {openErr}).");
        }

        try
        {
            var actualCreation = TryGetProcessCreationTimeFileTime(procHandle);
            if (!actualCreation.HasValue)
            {
                return new TerminatedProcessOutcome(pid, liveOcc.ProcessName, false,
                    $"Refused (fail-closed): could not verify creation timestamp on open handle for PID {pid}.");
            }
            if (actualCreation.Value != target.CreationTimeFileTime)
            {
                return new TerminatedProcessOutcome(pid, liveOcc.ProcessName, false,
                    $"Refused: PID {pid} was reused by another process (handle creation time {actualCreation.Value} != approved {target.CreationTimeFileTime}).",
                    actualCreation.Value);
            }

            var procName = liveOcc.ProcessName;
            var imagePath = TryQueryProcessImagePath(procHandle);
            if (!string.IsNullOrWhiteSpace(imagePath))
            {
                procName = Path.GetFileNameWithoutExtension(imagePath);
            }

            // Verify Windows critical process flag directly on the open handle (fail-closed if query fails!)
            var isWinCritical = TryIsWindowsCriticalProcess(procHandle);
            if (!isWinCritical.HasValue)
            {
                return new TerminatedProcessOutcome(pid, procName, false,
                    $"Refused (fail-closed): unable to query IsProcessCritical for '{procName}' (PID {pid}).",
                    actualCreation.Value);
            }
            if (isWinCritical.Value)
            {
                return new TerminatedProcessOutcome(pid, procName, false,
                    $"Refused: '{procName}' (PID {pid}) is marked as a Windows critical process (IsProcessCritical=true).",
                    actualCreation.Value);
            }

            if (IsSystemOrCriticalProcess(pid, procName, services, protectedAncestors))
            {
                return new TerminatedProcessOutcome(pid, procName, false,
                    $"Refused: '{procName}' (PID {pid}) is a protected system, service, or ancestor process.",
                    actualCreation.Value);
            }

            // SR-15: Enforce explicit requestor owner SID & interactive session binding!
            // Reconcile callerOwnerSid/callerSessionId with target.RequestorOwnerSid/RequestorSessionId first;
            // if requireExplicitCallerIdentity is true, NEVER silently fall back to the executing process SID/session!
            var sessionId = TryGetProcessSessionId(pid);
            var ownerSid = TryGetProcessOwnerSid(procHandle);

            var argSid = string.IsNullOrWhiteSpace(callerOwnerSid) ? null : callerOwnerSid.Trim();
            var targetSid = string.IsNullOrWhiteSpace(target.RequestorOwnerSid) ? null : target.RequestorOwnerSid.Trim();
            if (argSid is not null && targetSid is not null
                && !string.Equals(argSid, targetSid, StringComparison.OrdinalIgnoreCase))
            {
                return new TerminatedProcessOutcome(pid, procName, false,
                    $"Refused: conflicting requesting user SIDs ('{argSid}' vs approved target '{targetSid}') for '{procName}' (PID {pid}).",
                    actualCreation.Value);
            }

            if (callerSessionId.HasValue && target.RequestorSessionId.HasValue
                && callerSessionId.Value != target.RequestorSessionId.Value)
            {
                return new TerminatedProcessOutcome(pid, procName, false,
                    $"Refused: conflicting requesting session IDs ({callerSessionId.Value} vs approved target {target.RequestorSessionId.Value}) for '{procName}' (PID {pid}).",
                    actualCreation.Value);
            }

            var explicitOwnerSid = argSid ?? targetSid;
            var explicitSessionId = callerSessionId ?? target.RequestorSessionId;

            if (requireExplicitCallerIdentity
                && (string.IsNullOrWhiteSpace(explicitOwnerSid) || !explicitSessionId.HasValue))
            {
                return new TerminatedProcessOutcome(pid, procName, false,
                    $"Refused (fail-closed): explicit requesting user Owner SID and interactive Session ID are required for verified termination of '{procName}' (PID {pid}); implicit fallback to executing process identity is disabled (SR-15).",
                    actualCreation.Value);
            }

            var effectiveCallerOwnerSid = explicitOwnerSid ?? TryGetCurrentUserOwnerSid();
            var effectiveCallerSessionId = explicitSessionId ?? TryGetCurrentProcessSessionId();

            var (boundaryOk, boundaryRefusal) = EvaluateOwnerAndSessionBoundary(
                procName,
                pid,
                ownerSid,
                sessionId,
                effectiveCallerOwnerSid,
                effectiveCallerSessionId);
            if (!boundaryOk)
            {
                return new TerminatedProcessOutcome(pid, procName, false, boundaryRefusal!, actualCreation.Value);
            }

            // Try graceful CloseMainWindow ONLY if the process is still the exact same creation-time instance
            try
            {
                using var managedProc = Process.GetProcessById(pid);
                if (TryGetProcessCreationTimeFileTime(procHandle) == target.CreationTimeFileTime
                    && managedProc.MainWindowHandle != nint.Zero
                    && managedProc.CloseMainWindow())
                {
                    if (Kernel32Native.WaitForSingleObject(procHandle, 1500) == Kernel32Native.WaitObject0)
                    {
                        return new TerminatedProcessOutcome(pid, procName, true,
                            $"Closed verified user process '{procName}' (PID {pid}) gracefully via CloseMainWindow.",
                            actualCreation.Value);
                    }
                }
            }
            catch
            {
                // Fall through to handle-bound TerminateProcess.
            }

            // Check if already exited before calling TerminateProcess
            if (Kernel32Native.WaitForSingleObject(procHandle, 0) == Kernel32Native.WaitObject0)
            {
                return new TerminatedProcessOutcome(pid, procName, true,
                    $"Verified user process '{procName}' (PID {pid}) exited.",
                    actualCreation.Value);
            }

            // Terminate directly via the ALREADY-VERIFIED OS handle (zero PID-reuse TOCTOU!)
            if (!Kernel32Native.TerminateProcess(procHandle, 1))
            {
                var termErr = Marshal.GetLastWin32Error();
                if (Kernel32Native.WaitForSingleObject(procHandle, 0) == Kernel32Native.WaitObject0)
                {
                    return new TerminatedProcessOutcome(pid, procName, true,
                        $"Verified user process '{procName}' (PID {pid}) exited.",
                        actualCreation.Value);
                }
                return new TerminatedProcessOutcome(pid, procName, false,
                    $"TerminateProcess failed for '{procName}' (PID {pid}) with Win32 error {termErr}.",
                    actualCreation.Value);
            }

            var exited = Kernel32Native.WaitForSingleObject(procHandle, 3000) == Kernel32Native.WaitObject0;
            return new TerminatedProcessOutcome(pid, procName, exited,
                exited
                    ? $"Terminated verified user process '{procName}' (PID {pid})."
                    : $"Termination requested for '{procName}' (PID {pid}), but process did not exit within timeout.",
                actualCreation.Value);
        }
        finally
        {
            Kernel32Native.CloseHandle(procHandle);
        }
    }

    private static string? TryQueryProcessImagePath(nint processHandle)
    {
        var buf = new char[1024];
        var len = (uint)buf.Length;
        return Kernel32Native.QueryFullProcessImageNameW(processHandle, 0, buf, ref len) && len > 0
            ? new string(buf, 0, (int)len)
            : null;
    }

    public static TerminatedProcessOutcome TryTerminateUserProcess(
        int processId,
        IReadOnlySet<int>? protectedAncestors = null,
        IReadOnlyDictionary<int, IReadOnlyList<string>>? activeServices = null)
    {
        var svcMap = activeServices is not null
            ? new ServiceProcessMapResult(true, activeServices)
            : QueryActiveServiceProcessMapChecked();
        var creationTime = TryGetProcessCreationTimeFileTime(processId);
        if (!creationTime.HasValue)
        {
            if (processId <= 4)
            {
                return new TerminatedProcessOutcome(processId, "System", false,
                    "Refused: PID <= 4 is a protected Windows kernel/system process.");
            }
            return new TerminatedProcessOutcome(processId, $"PID {processId}", false,
                $"Refused: unable to verify process instance for PID {processId}.");
        }

        string procName = $"PID {processId}";
        try
        {
            using var p = Process.GetProcessById(processId);
            procName = p.ProcessName;
        }
        catch
        {
        }

        var syntheticOcc = new Dictionary<int, OccupyingProcessInfo>
        {
            [processId] = new OccupyingProcessInfo(processId, procName, null, null, "DirectCall", CreationTimeFileTime: creationTime)
        };
        return TryTerminateVerifiedProcess(
            new TerminateProcessTarget(processId, creationTime.Value, procName),
            syntheticOcc,
            protectedAncestors,
            svcMap);
    }
}
