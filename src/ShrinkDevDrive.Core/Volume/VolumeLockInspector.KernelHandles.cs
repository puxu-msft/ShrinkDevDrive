using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using ShrinkDevDrive.Core.Native;

namespace ShrinkDevDrive.Core.Volume;

public sealed partial class VolumeLockInspector
{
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

        var (isIncomplete, reason, crossBitnessCount) = ScanKernelHandleTableInProcess(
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
        return new IsolatedHandleScanResult(
            matched,
            uninspectable,
            isIncomplete,
            reason,
            CrossBitnessProcessCount: crossBitnessCount);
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

            var hasKernelSource = false;
            var hasIndependentSource = false;
            string? firstKernelSource = null;
            string? firstIndependentSource = null;
            foreach (var src in mp.Sources)
            {
                if (IsKernelHandleSource(src))
                {
                    hasKernelSource = true;
                    firstKernelSource ??= src;
                    acc.AddKernelSourceName(src);
                }
                else if (!string.IsNullOrWhiteSpace(src))
                {
                    hasIndependentSource = true;
                    firstIndependentSource ??= src;
                    acc.AddIndependentSourceName(src);
                }
            }

            foreach (var entry in mp.MatchedPaths)
            {
                if (!string.IsNullOrWhiteSpace(entry.Source))
                {
                    if (IsKernelHandleSource(entry.Source))
                    {
                        acc.AddKernelHandleEvidence(entry.Source, entry.Path, entry.Kind, entry.IncrementCount);
                    }
                    else
                    {
                        acc.AddIndependentEvidence(entry.Source, entry.Path, entry.Kind, entry.IncrementCount);
                    }
                }
                else if (hasIndependentSource && (!hasKernelSource || (entry.Kind == VolumeHandleKind.CurrentWorkingDirectory && !entry.IncrementCount)))
                {
                    acc.AddIndependentEvidence(firstIndependentSource!, entry.Path, entry.Kind, entry.IncrementCount);
                }
                else
                {
                    acc.AddKernelHandleEvidence(firstKernelSource ?? "KernelHandleTable", entry.Path, entry.Kind, entry.IncrementCount);
                }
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

    private static bool IsKernelHandleSource(string? source) =>
        !string.IsNullOrWhiteSpace(source)
        && (source.Equals("KernelHandleTable", StringComparison.OrdinalIgnoreCase)
            || source.Equals("KernelHandle", StringComparison.OrdinalIgnoreCase));

    private static Dictionary<int, HashSet<string>> CollectKernelHandlePathsByPid(IsolatedHandleScanResult scanResult)
    {
        var byPid = new Dictionary<int, HashSet<string>>();
        foreach (var mp in scanResult.MatchedProcesses)
        {
            var processHasKernelSource = mp.Sources.Any(IsKernelHandleSource);
            var processHasIndependentSource = mp.Sources.Any(s => !string.IsNullOrWhiteSpace(s) && !IsKernelHandleSource(s));

            HashSet<string>? paths = null;
            foreach (var entry in mp.MatchedPaths)
            {
                bool isKernelEntry;
                if (!string.IsNullOrWhiteSpace(entry.Source))
                {
                    isKernelEntry = IsKernelHandleSource(entry.Source);
                }
                else
                {
                    isKernelEntry = processHasKernelSource
                        && !(processHasIndependentSource && entry.Kind == VolumeHandleKind.CurrentWorkingDirectory && !entry.IncrementCount);
                }

                if (!isKernelEntry)
                {
                    continue;
                }

                paths ??= byPid.TryGetValue(mp.ProcessId, out var existing)
                    ? existing
                    : byPid[mp.ProcessId] = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                if (!string.IsNullOrWhiteSpace(entry.Path))
                {
                    paths.Add(entry.Path);
                }
            }

            if (paths is null && processHasKernelSource && mp.MatchedPaths.Count == 0)
            {
                byPid.TryAdd(mp.ProcessId, new HashSet<string>(StringComparer.OrdinalIgnoreCase));
            }
        }

        return byPid;
    }


    private static (bool IsIncomplete, string? IncompleteReason, int CrossBitnessProcessCount) ScanKernelHandleTableInProcess(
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
                return (true, snapshotIncompleteReason ?? "NtQuerySystemInformation(SystemExtendedHandleInformation) returned no handles.", 0);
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
                return (true, "Unable to dynamically resolve File ObjectTypeIndex from handle snapshot.", 0);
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
            var crossBitnessProcesses = new List<(int Pid, string Name)>();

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
                        if (pebInfo.IsCrossBitness)
                        {
                            processNameMap.TryGetValue(pid, out var cbName);
                            lock (mergeLock)
                            {
                                crossBitnessProcesses.Add((pid, cbName ?? $"PID {pid}"));
                            }
                        }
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
                                acc.AddIndependentEvidence("PebCwd", pebInfo.CurrentDirectory.TrimEnd('\\'), VolumeHandleKind.CurrentWorkingDirectory, incrementCount: false);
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
                                    acc.AddKernelHandleEvidence("KernelHandleTable", translatedPath, kind, incrementCount: true);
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

            if (crossBitnessProcesses.Count > 0)
            {
                incompleteReasons.Add(FormatCrossBitnessIncompleteReason(crossBitnessProcesses));
            }

            return (
                incompleteReasons.Count > 0,
                incompleteReasons.Count > 0 ? string.Join("; ", incompleteReasons) : null,
                crossBitnessProcesses.Count);
        }
        finally
        {
            if (snapshotBuffer != nint.Zero)
            {
                Marshal.FreeHGlobal(snapshotBuffer);
            }
        }
    }

    internal static string FormatCrossBitnessIncompleteReason(IReadOnlyCollection<(int Pid, string Name)> crossBitnessProcesses)
    {
        var sample = string.Join(
            ", ",
            crossBitnessProcesses
                .OrderBy(p => p.Pid)
                .Take(5)
                .Select(p => $"{p.Name} (PID {p.Pid})"));
        var moreSuffix = crossBitnessProcesses.Count > 5 ? $" 等共 {crossBitnessProcesses.Count} 个" : string.Empty;
        return $"Cross-bitness/WOW64 PEB CWD/CommandLine attribution skipped for {crossBitnessProcesses.Count} process(es) ({sample}{moreSuffix}); kernel file handles were still inspected, but PEB attribution coverage is incomplete (SR-29).";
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
        if (snapshotBuffer == nint.Zero || handleCount == 0 || headerSize <= 0 || entrySize <= 0)
        {
            return handlesByPid;
        }

        var basePtr = (byte*)snapshotBuffer + headerSize;

        for (ulong i = 0; i < handleCount; i++)
        {
            var entry = *(NtDllNative.SystemHandleTableEntryInfoEx*)(basePtr + checked((long)i * entrySize));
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
    /// strictly against actual returned bytes (<paramref name="returnLength"/>) before computing any
    /// entry pointer offset (SR-29). Never falls back to unvalidated <paramref name="allocatedBufferSize"/>
    /// when <paramref name="returnLength"/> is 0 or exceeds allocation.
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

        // SR-29: STATUS_SUCCESS with returnLength == 0 (or returnLength > allocatedBufferSize) MUST NOT
        // silently parse unvalidated allocated capacity; explicitly fail and report incomplete!
        if (returnLength == 0)
        {
            errorMessage = "NtQuerySystemInformation(SystemExtendedHandleInformation) succeeded with returnLength == 0; refusing to parse unvalidated buffer capacity (SR-29).";
            return false;
        }

        if (returnLength > allocatedBufferSize)
        {
            errorMessage = $"Handle snapshot returnLength ({returnLength:N0} B) exceeded allocated buffer capacity ({allocatedBufferSize:N0} B) (SR-29).";
            return false;
        }

        var effectiveBytes = returnLength;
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

    /// <summary>
    /// Validates that <paramref name="returnLength"/> covers at least <paramref name="requiredHeaderBytes"/>
    /// and does not exceed <paramref name="allocatedBufferSize"/> BEFORE dereferencing any kernel-returned
    /// structure header (SR-29).
    /// </summary>
    internal static bool TryValidateReturnedHeaderLength(
        uint allocatedBufferSize,
        uint returnLength,
        uint requiredHeaderBytes,
        out string? errorMessage)
    {
        errorMessage = null;
        if (requiredHeaderBytes == 0)
        {
            errorMessage = "Invalid required header size (0 bytes).";
            return false;
        }

        if (returnLength == 0)
        {
            errorMessage = "Kernel query succeeded with returnLength == 0; refusing to dereference unvalidated buffer header (SR-29).";
            return false;
        }

        if (returnLength > allocatedBufferSize)
        {
            errorMessage = $"Kernel query returnLength ({returnLength:N0} B) exceeded allocated buffer capacity ({allocatedBufferSize:N0} B) (SR-29).";
            return false;
        }

        if (returnLength < requiredHeaderBytes)
        {
            errorMessage = $"Kernel query returnLength ({returnLength:N0} B) is smaller than required header size ({requiredHeaderBytes:N0} B) (SR-29).";
            return false;
        }

        return true;
    }

    /// <summary>
    /// Strictly validates <paramref name="returnLength"/> covers the snapshot header BEFORE reading
    /// <c>NumberOfHandles</c> from <paramref name="snapshotBuffer"/>, then validates full entry bounds (SR-29).
    /// </summary>
    internal static bool TryReadValidatedHandleSnapshotCount(
        nint snapshotBuffer,
        uint allocatedBufferSize,
        uint returnLength,
        int headerSize,
        int entrySize,
        out ulong safeHandleCount,
        out string? errorMessage)
    {
        safeHandleCount = 0;
        if (snapshotBuffer == nint.Zero)
        {
            errorMessage = "Handle snapshot buffer pointer is null (SR-29).";
            return false;
        }

        if (headerSize <= 0 || entrySize <= 0)
        {
            errorMessage = $"Invalid handle snapshot structure sizes (header={headerSize}, entry={entrySize}).";
            return false;
        }

        if (!TryValidateReturnedHeaderLength(allocatedBufferSize, returnLength, (uint)headerSize, out errorMessage))
        {
            return false;
        }

        var reportedCount = unchecked((ulong)Marshal.ReadIntPtr(snapshotBuffer, 0));
        return TryValidateHandleSnapshotBounds(
            allocatedBufferSize,
            returnLength,
            headerSize,
            entrySize,
            reportedCount,
            out safeHandleCount,
            out errorMessage);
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
                // SR-29: Verify returnLength >= headerSize && returnLength <= bufferSize BEFORE reading handleCount!
                if (!TryReadValidatedHandleSnapshotCount(buffer, bufferSize, returnLength, headerSize, entrySize, out handleCount, out var boundsErr))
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

    /// <summary>
    /// Strictly validates that a kernel-returned <see cref="NtDllNative.UnicodeString"/> payload lies
    /// entirely within the actual returned byte slice <c>[baseBuffer + sizeof(UnicodeString), baseBuffer + returnLength)</c>
    /// (SR-29).
    /// </summary>
    internal static bool TryValidateNtUnicodeStringBuffer(
        nint baseBuffer,
        uint allocatedBytes,
        uint returnLength,
        NtDllNative.UnicodeString ustr,
        out int charCount)
    {
        charCount = 0;
        var minHeaderBytes = (uint)Marshal.SizeOf<NtDllNative.UnicodeString>();
        if (baseBuffer == nint.Zero
            || allocatedBytes < minHeaderBytes
            || returnLength < minHeaderBytes
            || returnLength > allocatedBytes)
        {
            return false;
        }

        if (ustr.Length == 0
            || (ustr.Length & 1) != 0
            || ustr.Length > ustr.MaximumLength
            || ustr.Buffer == nint.Zero)
        {
            return false;
        }

        var bufStart = unchecked((ulong)baseBuffer);
        var validEnd = bufStart + returnLength;
        if (validEnd < bufStart)
        {
            return false;
        }

        var strStart = unchecked((ulong)ustr.Buffer);
        var strEnd = strStart + ustr.Length;
        if (strEnd < strStart
            || strStart < bufStart + minHeaderBytes
            || strEnd > validEnd)
        {
            return false;
        }

        charCount = ustr.Length / 2;
        return true;
    }

    /// <summary>
    /// Validates <paramref name="returnLength"/> covers at least <c>sizeof(UNICODE_STRING)</c> and does not
    /// exceed <paramref name="allocatedBytes"/> BEFORE dereferencing <paramref name="baseBuffer"/>, then validates
    /// that the string payload lies strictly inside <c>[baseBuffer + sizeof(UNICODE_STRING), baseBuffer + returnLength)</c> (SR-29).
    /// </summary>
    internal static unsafe bool TryReadValidatedNtUnicodeString(
        nint baseBuffer,
        uint allocatedBytes,
        uint returnLength,
        out NtDllNative.UnicodeString ustr,
        out int charCount)
    {
        ustr = default;
        charCount = 0;
        var minHeaderBytes = (uint)Marshal.SizeOf<NtDllNative.UnicodeString>();
        if (baseBuffer == nint.Zero
            || !TryValidateReturnedHeaderLength(allocatedBytes, returnLength, minHeaderBytes, out _))
        {
            return false;
        }

        ustr = *(NtDllNative.UnicodeString*)baseBuffer;
        return TryValidateNtUnicodeStringBuffer(baseBuffer, allocatedBytes, returnLength, ustr, out charCount);
    }

    private static string? QueryObjectTypeName(nint handle)
    {
        const uint bufSize = 1024;
        var buffer = Marshal.AllocHGlobal((int)bufSize);
        try
        {
            var status = NtDllNative.NtQueryObject(handle, NtDllNative.ObjectTypeInformation, buffer, bufSize, out var returnLength);
            if (status != NtDllNative.StatusSuccess)
            {
                return null;
            }

            // SR-29: Validate returnLength >= sizeof(UNICODE_STRING) && returnLength <= bufSize BEFORE dereferencing!
            if (!TryReadValidatedNtUnicodeString(buffer, bufSize, returnLength, out var ustr, out var charCount))
            {
                return null;
            }

            return Marshal.PtrToStringUni(ustr.Buffer, charCount);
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

    internal static bool IsNativeX64TargetProcess(
        bool is64BitScanner,
        bool wow64QuerySucceeded,
        ushort processMachine,
        ushort nativeMachine) =>
        is64BitScanner
        && wow64QuerySucceeded
        && nativeMachine == Kernel32Native.ImageFileMachineAmd64
        && processMachine == Kernel32Native.ImageFileMachineUnknown;

    private static PebProcessInfo TryReadProcessPebInfo(nint processHandle)
    {
        if (!Environment.Is64BitProcess)
        {
            return new PebProcessInfo(null, 0, null, IsCrossBitness: true);
        }

        try
        {
            // SR-29: Detect target process bitness via IsWow64Process2 BEFORE reading fixed x64 PEB offsets!
            // Never read x64 offsets out of a 32-bit WOW64 (or mismatched architecture) process!
            var wow64Ok = Kernel32Native.IsWow64Process2(processHandle, out var processMachine, out var nativeMachine);
            if (!IsNativeX64TargetProcess(Environment.Is64BitProcess, wow64Ok, processMachine, nativeMachine))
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

}
