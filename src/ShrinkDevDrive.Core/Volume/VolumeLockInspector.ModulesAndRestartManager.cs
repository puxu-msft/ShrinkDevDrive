using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using ShrinkDevDrive.Core.Native;

namespace ShrinkDevDrive.Core.Volume;

public sealed partial class VolumeLockInspector
{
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

    internal readonly record struct ModuleProcessHit(
        int ProcessId,
        string ProcessName,
        string? DisplayName,
        string? ExecutablePath,
        string MatchedPath,
        VolumeHandleKind Kind,
        string Source);

    internal sealed record ModuleScanResult(
        IReadOnlyList<ModuleProcessHit> Hits,
        int FailedProcessCount,
        int TruncatedProcessCount,
        IReadOnlyList<string> Diagnostics,
        int InspectedProcessCount = 0)
    {
        public bool IsIncomplete => FailedProcessCount > 0 || TruncatedProcessCount > 0;
    }

    internal readonly record struct ModuleEnumCallResult(
        bool Succeeded,
        uint NeededBytes,
        int Win32ErrorCode,
        nint[]? Handles = null);

    private sealed class ModuleScanThreadScratch
    {
        public nint[] ModuleHandles = new nint[512];
        public readonly char[] PathBuffer = new char[1024];
    }

    private const int MaxModulesPerProcessCap = 16384;
    private const int MaxModuleScanDiagnostics = 10;

    internal static (int CountToInspect, bool Failed, bool Truncated, string? Diagnostic) EvaluateProcessModuleBuffer(
        int pid,
        int initialCapacity,
        int maxModulesCap,
        Func<int, ModuleEnumCallResult> enumModules,
        Func<bool> isProcessExited,
        out nint[]? capturedHandles)
    {
        capturedHandles = null;
        var first = enumModules(initialCapacity);
        if (!first.Succeeded)
        {
            if (isProcessExited())
            {
                return (0, Failed: false, Truncated: false, null);
            }
            return (0, Failed: true, Truncated: false, $"PID {pid}: K32EnumProcessModulesEx failed (Win32 error {first.Win32ErrorCode})");
        }

        var reportedCount = (int)(first.NeededBytes / (uint)nint.Size);
        if (reportedCount <= initialCapacity)
        {
            capturedHandles = first.Handles;
            return (reportedCount, Failed: false, Truncated: false, null);
        }

        if (reportedCount > maxModulesCap)
        {
            capturedHandles = first.Handles;
            return (
                initialCapacity,
                Failed: false,
                Truncated: true,
                $"PID {pid}: loaded-module count ({reportedCount}) exceeded cap ({maxModulesCap}); inspected {initialCapacity} module(s)");
        }

        var second = enumModules(reportedCount);
        if (!second.Succeeded)
        {
            if (isProcessExited())
            {
                return (0, Failed: false, Truncated: false, null);
            }
            return (0, Failed: true, Truncated: false, $"PID {pid}: K32EnumProcessModulesEx retry failed (Win32 error {second.Win32ErrorCode})");
        }

        var secondReportedCount = (int)(second.NeededBytes / (uint)nint.Size);
        if (secondReportedCount > reportedCount)
        {
            capturedHandles = second.Handles;
            return (
                reportedCount,
                Failed: false,
                Truncated: true,
                $"PID {pid}: loaded-module list grew past second buffer ({secondReportedCount} > {reportedCount} modules; truncated)");
        }

        capturedHandles = second.Handles;
        return (secondReportedCount, Failed: false, Truncated: false, null);
    }

    private const int Win32ErrorInvalidParameter = 87;

    /// <summary>
    /// R3-08: Evaluates per-process module scan coverage gaps (process open failure, missing PROCESS_VM_READ,
    /// or per-module K32GetModuleFileNameExW failure) so uninspectable live processes are NEVER silently
    /// counted as "zero module hits" and propagate honestly to <see cref="ModuleScanResult.IsIncomplete"/>.
    /// </summary>
    internal static (bool Uncovered, string? Diagnostic) EvaluateProcessOpenCoverageGap(
        int pid,
        bool openedHandle,
        int lastOpenWin32Error,
        bool hasVmRead,
        int vmReadWin32Error,
        bool isProcessExited,
        string? processName = null)
    {
        if (!openedHandle)
        {
            if (lastOpenWin32Error == Win32ErrorInvalidParameter)
            {
                // Process already exited before OpenProcess -> benign race.
                return (false, null);
            }

            return (true, $"PID {pid}: OpenProcess failed (Win32 error {lastOpenWin32Error}); executable and loaded-module scan skipped");
        }

        if (!hasVmRead)
        {
            if (isProcessExited)
            {
                return (false, null);
            }

            var label = string.IsNullOrWhiteSpace(processName) ? $"PID {pid}" : $"PID {pid} ({processName})";
            return (true, $"{label}: OpenProcess lacked PROCESS_VM_READ (Win32 error {vmReadWin32Error}); loaded-module scan skipped");
        }

        return (false, null);
    }

    internal static (bool Uncovered, string? Diagnostic) EvaluateModulePathReadGap(
        int pid,
        int failedModulePathCount,
        int firstFailedWin32Error,
        bool isProcessExited)
    {
        if (failedModulePathCount <= 0 || isProcessExited)
        {
            return (false, null);
        }

        return (true, $"PID {pid}: K32GetModuleFileNameExW failed for {failedModulePathCount} module(s) (first Win32 error {firstFailedWin32Error})");
    }

    private static bool IsProcessHandleExited(nint procHandle) =>
        Kernel32Native.WaitForSingleObject(procHandle, 0) == Kernel32Native.WaitObject0;

    private static ModuleScanResult CollectModuleHitsUnderMounts(
        IReadOnlyList<string> normalizedMountPrefixes)
    {
        var pids = EnumerateAllProcessIdsNative();
        if (pids.Count == 0)
        {
            return new ModuleScanResult(
                Hits: Array.Empty<ModuleProcessHit>(),
                FailedProcessCount: 1,
                TruncatedProcessCount: 0,
                Diagnostics: ["Failed to enumerate process IDs for loaded-module scan."],
                InspectedProcessCount: 0);
        }

        var windowTitles = BuildWindowTitleMap();
        var hits = new ConcurrentBag<ModuleProcessHit>();
        var diagnostics = new ConcurrentQueue<string>();
        var failedProcessCount = 0;
        var truncatedProcessCount = 0;
        var inspectedProcessCount = 0;
        var currentPid = Environment.ProcessId;
        var maxDop = Math.Clamp(Environment.ProcessorCount, 2, 16);

        void AddDiagnostic(string diag)
        {
            if (diagnostics.Count < MaxModuleScanDiagnostics)
            {
                diagnostics.Enqueue(diag);
            }
        }

        Parallel.ForEach(
            pids,
            new ParallelOptions { MaxDegreeOfParallelism = maxDop },
            () => new ModuleScanThreadScratch(),
            (pid, loopState, scratch) =>
            {
                if (pid <= 4 || pid == currentPid)
                {
                    return scratch;
                }

                var hasVmRead = true;
                var vmReadOpenErr = 0;
                var procHandle = Kernel32Native.OpenProcess(
                    Kernel32Native.ProcessQueryInformation | Kernel32Native.ProcessVmRead,
                    false,
                    (uint)pid);
                if (procHandle == nint.Zero)
                {
                    vmReadOpenErr = Marshal.GetLastWin32Error();
                    hasVmRead = false;
                    procHandle = Kernel32Native.OpenProcess(
                        Kernel32Native.ProcessQueryLimitedInformation,
                        false,
                        (uint)pid);
                }

                if (procHandle == nint.Zero)
                {
                    var limitedOpenErr = Marshal.GetLastWin32Error();
                    var (openUncovered, openDiag) = EvaluateProcessOpenCoverageGap(
                        pid,
                        openedHandle: false,
                        lastOpenWin32Error: limitedOpenErr,
                        hasVmRead: false,
                        vmReadWin32Error: vmReadOpenErr,
                        isProcessExited: false);
                    if (openUncovered)
                    {
                        Interlocked.Increment(ref failedProcessCount);
                        if (!string.IsNullOrWhiteSpace(openDiag)) AddDiagnostic(openDiag);
                    }
                    return scratch;
                }

                try
                {
                    Interlocked.Increment(ref inspectedProcessCount);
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
                        // R3-08: Missing PROCESS_VM_READ on a live process leaves loaded modules uninspected -> propagate to IsScanIncomplete!
                        var (vmUncovered, vmDiag) = EvaluateProcessOpenCoverageGap(
                            pid,
                            openedHandle: true,
                            lastOpenWin32Error: 0,
                            hasVmRead: false,
                            vmReadWin32Error: vmReadOpenErr,
                            isProcessExited: IsProcessHandleExited(procHandle),
                            processName: procName);
                        if (vmUncovered)
                        {
                            Interlocked.Increment(ref failedProcessCount);
                            if (!string.IsNullOrWhiteSpace(vmDiag)) AddDiagnostic(vmDiag);
                        }
                        return scratch;
                    }

                    const uint listModulesAll = 0x03;
                    var (moduleCount, failed, truncated, diag) = EvaluateProcessModuleBuffer(
                        pid: pid,
                        initialCapacity: scratch.ModuleHandles.Length,
                        maxModulesCap: MaxModulesPerProcessCap,
                        enumModules: requestedCap =>
                        {
                            if (scratch.ModuleHandles.Length < requestedCap)
                            {
                                scratch.ModuleHandles = new nint[requestedCap];
                            }
                            var ok = FastScanNative.K32EnumProcessModulesEx(
                                procHandle,
                                scratch.ModuleHandles,
                                (uint)(requestedCap * nint.Size),
                                out var neededBytes,
                                listModulesAll);
                            var err = ok ? 0 : Marshal.GetLastWin32Error();
                            return new ModuleEnumCallResult(ok, neededBytes, err, scratch.ModuleHandles);
                        },
                        isProcessExited: () => IsProcessHandleExited(procHandle),
                        out _);

                    if (failed)
                    {
                        Interlocked.Increment(ref failedProcessCount);
                        if (!string.IsNullOrWhiteSpace(diag)) AddDiagnostic(diag);
                        return scratch;
                    }

                    if (truncated)
                    {
                        Interlocked.Increment(ref truncatedProcessCount);
                        if (!string.IsNullOrWhiteSpace(diag)) AddDiagnostic(diag);
                    }

                    var failedModulePathReads = 0;
                    var firstModulePathError = 0;
                    for (var i = 0; i < moduleCount; i++)
                    {
                        var modLen = FastScanNative.K32GetModuleFileNameExW(
                            procHandle,
                            scratch.ModuleHandles[i],
                            scratch.PathBuffer,
                            (uint)scratch.PathBuffer.Length);
                        if (modLen == 0)
                        {
                            if (failedModulePathReads == 0)
                            {
                                firstModulePathError = Marshal.GetLastWin32Error();
                            }
                            failedModulePathReads++;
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

                    if (failedModulePathReads > 0)
                    {
                        // R3-08: Unreadable module path(s) on a live process must NOT silently count as "no module hit"!
                        var (pathUncovered, pathDiag) = EvaluateModulePathReadGap(
                            pid,
                            failedModulePathReads,
                            firstModulePathError,
                            IsProcessHandleExited(procHandle));
                        if (pathUncovered)
                        {
                            Interlocked.Increment(ref failedProcessCount);
                            if (!string.IsNullOrWhiteSpace(pathDiag)) AddDiagnostic(pathDiag);
                        }
                    }
                }
                finally
                {
                    Kernel32Native.CloseHandle(procHandle);
                }

                return scratch;
            },
            _ => { });

        return new ModuleScanResult(
            Hits: hits.ToList(),
            FailedProcessCount: Volatile.Read(ref failedProcessCount),
            TruncatedProcessCount: Volatile.Read(ref truncatedProcessCount),
            Diagnostics: diagnostics.ToList(),
            InspectedProcessCount: Volatile.Read(ref inspectedProcessCount));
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


    private static partial class FastScanNative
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

    }
}
