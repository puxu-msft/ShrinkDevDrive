using System.Diagnostics;
using System.Runtime.InteropServices;
using ShrinkDevDrive.Core.Native;

namespace ShrinkDevDrive.Core.Volume;

public enum VolumeLockProbeStatus
{
    Free,
    InUse,
    RequiresElevation,
    Unknown
}

public sealed record OccupyingProcessInfo(
    int ProcessId,
    string ProcessName,
    string? DisplayName,
    string? ExecutablePath,
    string DetectionSource);

public sealed record VolumeOccupancyReport(
    string TargetPath,
    VolumeLockProbeStatus LockProbeStatus,
    IReadOnlyList<OccupyingProcessInfo> OccupyingProcesses,
    string? DiagnosticMessage)
{
    public bool IsInUse => LockProbeStatus == VolumeLockProbeStatus.InUse || OccupyingProcesses.Count > 0;
}

public sealed class VolumeInUseException : InvalidOperationException
{
    public IReadOnlyList<OccupyingProcessInfo> OccupyingProcesses { get; }

    public VolumeInUseException(string message, IReadOnlyList<OccupyingProcessInfo> occupyingProcesses, Exception? innerException = null)
        : base(message, innerException)
    {
        OccupyingProcesses = occupyingProcesses;
    }
}

public interface IVolumeLockInspector
{
    VolumeOccupancyReport InspectVolumeOccupancy(VolumeInfo volume);

    IReadOnlyList<OccupyingProcessInfo> GetFileLockingProcesses(IReadOnlyList<string> filePaths);
}

/// <summary>
/// Detects open handles and processes occupying a volume or file using FSCTL_LOCK_VOLUME,
/// Windows Restart Manager (rstrtmgr.dll), and running process inspection.
/// </summary>
public sealed class VolumeLockInspector : IVolumeLockInspector
{
    public VolumeOccupancyReport InspectVolumeOccupancy(VolumeInfo volume)
    {
        ArgumentNullException.ThrowIfNull(volume);

        var target = volume.PrimaryDriveLetter ?? volume.VolumeGuidPath;
        var processes = new Dictionary<int, OccupyingProcessInfo>();

        // 1. Inspect processes whose executable or loaded modules reside under any mount path of this volume.
        foreach (var mountPath in volume.MountPaths)
        {
            var normalizedMount = mountPath.EndsWith('\\') ? mountPath : mountPath + "\\";
            CollectProcessesUnderPath(normalizedMount, processes);
        }

        // 2. Sample top-level files via Restart Manager to detect open file handles.
        if (volume.MountPaths.Count > 0)
        {
            var sampleFiles = CollectSampleFilesForRestartManager(volume.MountPaths[0], maxFiles: 64);
            if (sampleFiles.Count > 0)
            {
                foreach (var proc in GetFileLockingProcesses(sampleFiles))
                {
                    processes.TryAdd(proc.ProcessId, proc);
                }
            }
        }

        // 3. Probe FSCTL_LOCK_VOLUME. If no concrete user process was found, retry briefly with backoff
        // so transient OS / Windows Defender async filter handles (especially on fresh Dev Drives) can drain.
        var (probeStatus, diagnostic) = ProbeVolumeLock(
            volume.VolumeGuidPath,
            retryOnTransientDenial: processes.Count == 0);

        return new VolumeOccupancyReport(
            TargetPath: target,
            LockProbeStatus: probeStatus,
            OccupyingProcesses: processes.Values.OrderBy(p => p.ProcessId).ToList(),
            DiagnosticMessage: diagnostic);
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
                    for (var i = 0; i < procCount; i++)
                    {
                        var info = infos[i];
                        var pid = info.Process.DwProcessId;
                        var (procName, exePath) = TryGetProcessDetails(pid);
                        results.Add(new OccupyingProcessInfo(
                            ProcessId: pid,
                            ProcessName: procName ?? info.StrAppName ?? $"PID {pid}",
                            DisplayName: string.IsNullOrWhiteSpace(info.StrAppName) ? null : info.StrAppName,
                            ExecutablePath: exePath,
                            DetectionSource: "RestartManager"));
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
        bool retryOnTransientDenial = false)
    {
        ReadOnlySpan<int> backoffMs = retryOnTransientDenial
            ? [250, 500, 750, 1000, 1250, 1500]
            : [];

        var devicePath = volumeGuidPath.TrimEnd('\\');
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
                if (openErr == Win32ExceptionHelper.ErrorAccessDenied && !PrivilegeManager.IsAdministrator())
                {
                    return (VolumeLockProbeStatus.RequiresElevation, "Volume lock probe requires Administrator privileges.");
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
                // Immediately release the probe lock so we leave the volume untouched.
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

    private static void CollectProcessesUnderPath(string normalizedMountPrefix, Dictionary<int, OccupyingProcessInfo> output)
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
                    if (!string.IsNullOrEmpty(exePath)
                        && exePath.StartsWith(normalizedMountPrefix, StringComparison.OrdinalIgnoreCase))
                    {
                        output.TryAdd(proc.Id, new OccupyingProcessInfo(
                            ProcessId: proc.Id,
                            ProcessName: proc.ProcessName,
                            DisplayName: string.IsNullOrWhiteSpace(proc.MainWindowTitle) ? null : proc.MainWindowTitle,
                            ExecutablePath: exePath,
                            DetectionSource: "ProcessExecutable"));
                        continue;
                    }

                    // Check loaded DLLs / modules residing on the target volume.
                    foreach (ProcessModule module in proc.Modules)
                    {
                        if (!string.IsNullOrEmpty(module.FileName)
                            && module.FileName.StartsWith(normalizedMountPrefix, StringComparison.OrdinalIgnoreCase))
                        {
                            output.TryAdd(proc.Id, new OccupyingProcessInfo(
                                ProcessId: proc.Id,
                                ProcessName: proc.ProcessName,
                                DisplayName: string.IsNullOrWhiteSpace(proc.MainWindowTitle) ? null : proc.MainWindowTitle,
                                ExecutablePath: exePath,
                                DetectionSource: "LoadedModule"));
                            break;
                        }
                    }
                }
                catch
                {
                    // Protected/system processes cannot be inspected; ignore safely.
                }
            }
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
}
