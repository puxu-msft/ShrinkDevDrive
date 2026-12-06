using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using ShrinkDevDrive.Core.Native;

namespace ShrinkDevDrive.Core.Volume;

/// <summary>
/// Thread-safe shared budget coordinating wall-clock limit, cancellation, and abandoned-worker cap
/// across bounded parallel handle-scanning partitions (SR-16).
/// </summary>
internal sealed class SharedHandleQueryBudget
{
    private readonly int _totalBudgetMs;
    private readonly int _maxAbandonedWorkers;
    private readonly CancellationToken _cancellationToken;
    private readonly Stopwatch _budgetWatch = Stopwatch.StartNew();

    private int _abandonedWorkers;
    private int _spawnedWorkers;

    public SharedHandleQueryBudget(
        int totalBudgetMs,
        int maxAbandonedWorkers,
        CancellationToken cancellationToken = default)
    {
        _totalBudgetMs = Math.Max(50, totalBudgetMs);
        _maxAbandonedWorkers = Math.Max(1, maxAbandonedWorkers);
        _cancellationToken = cancellationToken;
    }

    public int AbandonedWorkers => Volatile.Read(ref _abandonedWorkers);
    public int SpawnedWorkers => Volatile.Read(ref _spawnedWorkers);
    public int RemainingBudgetMs => (int)Math.Max(0, _totalBudgetMs - _budgetWatch.ElapsedMilliseconds);

    public bool IsExhausted =>
        _cancellationToken.IsCancellationRequested
        || Volatile.Read(ref _abandonedWorkers) >= _maxAbandonedWorkers
        || _budgetWatch.ElapsedMilliseconds >= _totalBudgetMs;

    public string? ExhaustedReason =>
        _cancellationToken.IsCancellationRequested
            ? "Handle scan was cancelled."
            : Volatile.Read(ref _abandonedWorkers) >= _maxAbandonedWorkers
                ? $"Handle name query abandoned worker cap reached ({Volatile.Read(ref _abandonedWorkers)}/{_maxAbandonedWorkers} wedged kernel IRPs)."
                : _budgetWatch.ElapsedMilliseconds >= _totalBudgetMs
                    ? $"Handle scan exceeded total wall-clock budget ({_totalBudgetMs} ms)."
                    : null;

    public void RecordSpawnedWorker() => Interlocked.Increment(ref _spawnedWorkers);
    public void RecordAbandonedWorker() => Interlocked.Increment(ref _abandonedWorkers);
}

/// <summary>
/// Bounded, atomic-ownership native object-name &amp; file-standard-info querier (SR-16 &amp; SR-29).
/// Guarantees:
///   1. Single atomic CAS ownership state between caller and worker so a timed-out handle is ALWAYS closed
///      exactly once (by the worker upon unwind) and an abandoned worker NEVER returns to wait for another request.
///   2. Hard cap on abandoned workers (<c>maxAbandonedWorkers</c>) and hard total wall-clock budget (<c>totalBudgetMs</c>),
///      optionally coordinated across bounded parallel partitions via <see cref="SharedHandleQueryBudget"/>;
///      when exhausted, stops spawning workers and marks the scan incomplete instead of leaking unbounded threads.
///   3. Safe realloc-before-free buffer growth (never frees the active pointer before the replacement succeeds).
///   4. Performs GetFileType, NtQueryObject(ObjectNameInformation), GetFinalPathNameByHandleW, AND
///      GetFileInformationByHandleEx(FileStandardInfo) all inside the timeout boundary so classification never hangs.
/// </summary>
internal sealed class BoundedAtomicObjectNameQuerier : IDisposable
{
    public readonly record struct HandleQueryOutcome(
        bool Success,
        string? ObjectName,
        bool? IsDirectory,
        bool TimedOut,
        bool BudgetExhausted);

    public delegate (bool Success, string? ObjectName, bool? IsDirectory) CustomQueryDelegate(nint handle, CancellationToken cancellationToken);

    private readonly int _perHandleTimeoutMs;
    private readonly CancellationToken _cancellationToken;
    private readonly CustomQueryDelegate? _customQuery;
    private readonly Action<nint>? _customHandleCloser;
    private readonly string? _normalizedTargetDevicePrefix;
    private readonly SharedHandleQueryBudget _budget;
    private readonly Action<long>? _onWorkerBeforeSignalResponse;
    private readonly int _responseDrainTimeoutMs;

    private WorkerSlot? _activeSlot;
    private bool _disposed;

    public int AbandonedWorkers => _budget.AbandonedWorkers;
    public int SpawnedWorkers => _budget.SpawnedWorkers;
    public bool IsBudgetExhausted => _budget.IsExhausted;
    public string? BudgetExhaustedReason => _budget.ExhaustedReason;

    public BoundedAtomicObjectNameQuerier(
        int perHandleTimeoutMs = 50,
        int totalBudgetMs = 8000,
        int maxAbandonedWorkers = 4,
        CancellationToken cancellationToken = default,
        CustomQueryDelegate? customQuery = null,
        Action<nint>? customHandleCloser = null,
        string? targetNtDevicePrefix = null,
        SharedHandleQueryBudget? sharedBudget = null,
        Action<long>? onWorkerBeforeSignalResponse = null,
        int responseDrainTimeoutMs = 500)
    {
        _perHandleTimeoutMs = Math.Max(5, perHandleTimeoutMs);
        _cancellationToken = cancellationToken;
        _customQuery = customQuery;
        _customHandleCloser = customHandleCloser;
        var trimmedPrefix = targetNtDevicePrefix?.TrimEnd('\\');
        _normalizedTargetDevicePrefix = string.IsNullOrEmpty(trimmedPrefix) ? null : trimmedPrefix;
        _budget = sharedBudget ?? new SharedHandleQueryBudget(totalBudgetMs, maxAbandonedWorkers, cancellationToken);
        _onWorkerBeforeSignalResponse = onWorkerBeforeSignalResponse;
        _responseDrainTimeoutMs = Math.Max(10, responseDrainTimeoutMs);
    }

    /// <summary>
    /// Queries a duplicated file handle under strict per-handle and total-scan budgets.
    /// Ownership rule: if <c>TimedOut == true</c>, ownership of <paramref name="handle"/> transferred to
    /// the abandoned worker (caller MUST NOT close it); otherwise caller retains ownership and closes it.
    /// </summary>
    public HandleQueryOutcome TryQuery(nint handle)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (_budget.IsExhausted)
        {
            return new HandleQueryOutcome(false, null, null, TimedOut: false, BudgetExhausted: true);
        }

        var remainingMs = Math.Max(1, _budget.RemainingBudgetMs);
        var effectiveTimeoutMs = Math.Min(_perHandleTimeoutMs, remainingMs);

        if (_activeSlot is null || !_activeSlot.IsReusable)
        {
            _activeSlot?.RetireAfterCompletion();
            _activeSlot = new WorkerSlot(
                _customQuery,
                _customHandleCloser,
                _normalizedTargetDevicePrefix,
                _onWorkerBeforeSignalResponse,
                _responseDrainTimeoutMs);
            _budget.RecordSpawnedWorker();
        }

        var result = _activeSlot.Execute(handle, effectiveTimeoutMs, _cancellationToken);
        if (result.TimedOut)
        {
            _budget.RecordAbandonedWorker();
            _activeSlot = null; // Worker owns its own resources & handle and will self-clean on exit.
        }
        else if (!_activeSlot.IsReusable)
        {
            // R2-08: If previous response event could not be confirmed drained within the drain window,
            // retire this slot immediately rather than risking a stale wakeup on the next query.
            _activeSlot.RetireAfterCompletion();
            _activeSlot = null;
        }

        return result with { BudgetExhausted = _budget.IsExhausted };
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _activeSlot?.Dispose();
        _activeSlot = null;
    }

    private sealed class WorkerSlot : IDisposable
    {
        private const int InitialBufferBytes = 8192;
        private const int StateIdle = 0;
        private const int StateRunning = 1;
        private const int StateCompleted = 2;
        private const int StateAbandoned = 3;

        private readonly CustomQueryDelegate? _customQuery;
        private readonly Action<nint>? _customHandleCloser;
        private readonly string? _normalizedTargetDevicePrefix;
        private readonly Action<long>? _onWorkerBeforeSignalResponse;
        private readonly int _responseDrainTimeoutMs;
        private readonly AutoResetEvent _requestReady = new(false);
        private readonly AutoResetEvent _responseReady = new(false);
        private readonly Thread _thread;

        private int _requestState = StateIdle;
        private long _requestGeneration;
        private long _completedGeneration;
        private nint _currentHandle;
        private bool _lastSuccess;
        private string? _lastName;
        private bool? _lastIsDir;
        private volatile bool _stop;
        private volatile bool _retired;
        private volatile bool _workerOwnsWaitHandlesOnExit;
        private int _handlesDisposed;

        public bool IsReusable => !_retired;

        public WorkerSlot(
            CustomQueryDelegate? customQuery,
            Action<nint>? customHandleCloser,
            string? normalizedTargetDevicePrefix,
            Action<long>? onWorkerBeforeSignalResponse,
            int responseDrainTimeoutMs)
        {
            _customQuery = customQuery;
            _customHandleCloser = customHandleCloser;
            _normalizedTargetDevicePrefix = normalizedTargetDevicePrefix;
            _onWorkerBeforeSignalResponse = onWorkerBeforeSignalResponse;
            _responseDrainTimeoutMs = responseDrainTimeoutMs;
            _thread = new Thread(Loop)
            {
                IsBackground = true,
                Name = "VolumeLockInspector-BoundedQuery"
            };
            _thread.Start();
        }

        public HandleQueryOutcome Execute(nint handle, int timeoutMs, CancellationToken ct)
        {
            // R2-08: Bind every request to a strictly monotonic generation number so a stale response
            // signal from an earlier generation can NEVER falsely wake or abandon a later request.
            var generation = Interlocked.Increment(ref _requestGeneration);
            _currentHandle = handle;
            _lastSuccess = false;
            _lastName = null;
            _lastIsDir = null;

            Volatile.Write(ref _requestState, StateRunning);
            _requestReady.Set();

            var deadlineTick = Environment.TickCount64 + timeoutMs;
            while (true)
            {
                var remainingMs = (int)Math.Max(0, deadlineTick - Environment.TickCount64);
                var signaled = WaitHandleOrCancel(_responseReady, remainingMs, ct);
                if (!signaled)
                {
                    break;
                }

                // Consume completion ONLY when BOTH state == Completed AND completedGeneration matches THIS generation.
                if (Volatile.Read(ref _requestState) == StateCompleted
                    && Volatile.Read(ref _completedGeneration) == generation)
                {
                    Volatile.Write(ref _requestState, StateIdle);
                    return new HandleQueryOutcome(_lastSuccess, _lastName, _lastIsDir, TimedOut: false, BudgetExhausted: false);
                }

                // Stale signal from an earlier generation: ignore and continue waiting until deadline or cancel.
                if (ct.IsCancellationRequested || Environment.TickCount64 >= deadlineTick)
                {
                    break;
                }
            }

            // Atomically claim abandonment; if worker JUST finished this exact generation in the race window,
            // accept completion cleanly AND drain/reset _responseReady before allowing slot reuse (R2-08).
            var prior = Interlocked.CompareExchange(ref _requestState, StateAbandoned, StateRunning);
            if (prior == StateCompleted && Volatile.Read(ref _completedGeneration) == generation)
            {
                var ok = _lastSuccess;
                var name = _lastName;
                var isDir = _lastIsDir;

                // Worker already won CAS to StateCompleted and is guaranteed to call _responseReady.Set().
                // Wait to consume & reset that exact completion signal before marking the slot Idle/reusable.
                if (_responseReady.WaitOne(_responseDrainTimeoutMs))
                {
                    Volatile.Write(ref _requestState, StateIdle);
                }
                else
                {
                    // Could not confirm the prior event was consumed within the drain window; retire slot
                    // so the next query gets a clean slot with a fresh AutoResetEvent.
                    _retired = true;
                }

                return new HandleQueryOutcome(ok, name, isDir, TimedOut: false, BudgetExhausted: false);
            }

            // Worker saw or will see StateAbandoned and is now sole owner of `handle`, `_requestReady`, `_responseReady`.
            _retired = true;
            return new HandleQueryOutcome(false, null, null, TimedOut: true, BudgetExhausted: false);
        }

        public void RetireAfterCompletion()
        {
            _retired = true;
            _workerOwnsWaitHandlesOnExit = true;
            _stop = true;
            try { _requestReady.Set(); } catch { }
        }

        private static bool WaitHandleOrCancel(WaitHandle waitHandle, int timeoutMs, CancellationToken ct)
        {
            if (!ct.CanBeCanceled)
            {
                return waitHandle.WaitOne(timeoutMs);
            }
            var idx = WaitHandle.WaitAny([waitHandle, ct.WaitHandle], timeoutMs);
            return idx == 0;
        }

        private void CloseOwnedHandle(nint h)
        {
            if (h == nint.Zero) return;
            try
            {
                if (_customHandleCloser is not null)
                {
                    _customHandleCloser(h);
                }
                else
                {
                    Kernel32Native.CloseHandle(h);
                }
            }
            catch
            {
                // Best-effort cleanup on abandoned exit.
            }
        }

        private void Loop()
        {
            var bufferSize = InitialBufferBytes;
            var buffer = Marshal.AllocHGlobal(bufferSize);
            var pathScratch = new char[1024];
            var abandonedSelfOwned = false;
            try
            {
                while (true)
                {
                    _requestReady.WaitOne();
                    if (_stop)
                    {
                        return;
                    }

                    var generation = Volatile.Read(ref _requestGeneration);
                    var h = _currentHandle;
                    bool success = false;
                    string? name = null;
                    bool? isDir = null;

                    try
                    {
                        if (_customQuery is not null)
                        {
                            (success, name, isDir) = _customQuery(h, CancellationToken.None);
                        }
                        else
                        {
                            (success, name, isDir) = ExecuteNativeHandleQuery(
                                h,
                                ref buffer,
                                ref bufferSize,
                                pathScratch,
                                _normalizedTargetDevicePrefix);
                        }
                    }
                    catch
                    {
                        success = false;
                        name = null;
                        isDir = null;
                    }

                    _lastSuccess = success;
                    _lastName = name;
                    _lastIsDir = isDir;
                    Volatile.Write(ref _completedGeneration, generation);

                    // Single atomic handoff: only transition Running -> Completed!
                    // If caller already transitioned Running -> Abandoned, WE own `h` and wait handles and MUST exit immediately!
                    var prev = Interlocked.CompareExchange(ref _requestState, StateCompleted, StateRunning);
                    if (prev != StateRunning)
                    {
                        abandonedSelfOwned = true;
                        CloseOwnedHandle(h);
                        return;
                    }

                    _onWorkerBeforeSignalResponse?.Invoke(generation);
                    _responseReady.Set();
                }
            }
            finally
            {
                if (buffer != nint.Zero)
                {
                    Marshal.FreeHGlobal(buffer);
                }
                if (abandonedSelfOwned || _workerOwnsWaitHandlesOnExit)
                {
                    DisposeWaitHandlesOnce();
                }
            }
        }

        private void DisposeWaitHandlesOnce()
        {
            if (Interlocked.Exchange(ref _handlesDisposed, 1) == 0)
            {
                try { _requestReady.Dispose(); } catch { }
                try { _responseReady.Dispose(); } catch { }
            }
        }

        private static bool MatchesNtDevicePrefix(ReadOnlySpan<char> pathSpan, string normalizedPrefix)
        {
            if (pathSpan.Length < normalizedPrefix.Length)
            {
                return false;
            }
            if (pathSpan.Length > normalizedPrefix.Length && pathSpan[normalizedPrefix.Length] != '\\')
            {
                return false;
            }
            return pathSpan.StartsWith(normalizedPrefix.AsSpan(), StringComparison.OrdinalIgnoreCase);
        }

        private static unsafe (bool Success, string? ObjectName, bool? IsDirectory) ExecuteNativeHandleQuery(
            nint h,
            ref nint buffer,
            ref int bufferSize,
            char[] pathScratch,
            string? normalizedTargetDevicePrefix)
        {
            var fileType = Kernel32Native.GetFileType(h);
            if (fileType != Kernel32Native.FileTypeDisk)
            {
                return (false, null, null);
            }

            var status = NtDllNative.NtQueryObject(
                h,
                NtDllNative.ObjectNameInformation,
                buffer,
                (uint)bufferSize,
                out var requiredLen);

            if ((status == NtDllNative.StatusInfoLengthMismatch
                    || status == NtDllNative.StatusBufferTooSmall
                    || status == NtDllNative.StatusBufferOverflow)
                && requiredLen > (uint)bufferSize
                && requiredLen <= 65536)
            {
                // SR-29 safe realloc: allocate replacement FIRST, then free old pointer on success (zero double-free!)
                var newSize = (int)requiredLen + 256;
                var newBuffer = Marshal.AllocHGlobal(newSize);
                Marshal.FreeHGlobal(buffer);
                buffer = newBuffer;
                bufferSize = newSize;

                status = NtDllNative.NtQueryObject(
                    h,
                    NtDllNative.ObjectNameInformation,
                    buffer,
                    (uint)bufferSize,
                    out requiredLen);
            }

            string? objectName = null;
            var gotValidNtName = false;
            if (status == NtDllNative.StatusSuccess)
            {
                var ustr = *(NtDllNative.UnicodeString*)buffer;
                // SR-29: Validate UNICODE_STRING strictly inside the actual returned byte range (requiredLen).
                if (VolumeLockInspector.TryValidateNtUnicodeStringBuffer(
                        buffer,
                        (uint)bufferSize,
                        requiredLen,
                        ustr,
                        out var charCount))
                {
                    gotValidNtName = true;
                    var nameSpan = new ReadOnlySpan<char>((void*)ustr.Buffer, charCount);
                    if (normalizedTargetDevicePrefix is not null
                        && !MatchesNtDevicePrefix(nameSpan, normalizedTargetDevicePrefix))
                    {
                        // Early exit before string allocation or FileStandardInfo IRP for handles on other volumes.
                        return (false, null, null);
                    }
                    objectName = new string(nameSpan);
                }
            }

            if (!gotValidNtName)
            {
                var chars = Kernel32Native.GetFinalPathNameByHandleW(h, pathScratch, (uint)pathScratch.Length, Kernel32Native.VolumeNameNt);
                if (chars > 0 && chars < pathScratch.Length)
                {
                    var nameSpan = pathScratch.AsSpan(0, (int)chars);
                    if (normalizedTargetDevicePrefix is not null
                        && !MatchesNtDevicePrefix(nameSpan, normalizedTargetDevicePrefix))
                    {
                        return (false, null, null);
                    }
                    objectName = new string(nameSpan);
                }
            }

            if (string.IsNullOrEmpty(objectName))
            {
                return (false, null, null);
            }

            // SR-16: Classify File vs Directory INSIDE the timeout-guarded worker so synchronous
            // GetFileInformationByHandleEx can never stall outside the timeout boundary!
            bool? isDir = null;
            if (Kernel32Native.GetFileInformationByHandleEx(
                    h,
                    Kernel32Native.FileStandardInfoClass,
                    out Kernel32Native.FileStandardInfoNative stdInfo,
                    (uint)Marshal.SizeOf<Kernel32Native.FileStandardInfoNative>()))
            {
                isDir = stdInfo.Directory;
            }

            return (true, objectName, isDir);
        }

        public void Dispose()
        {
            _stop = true;
            try { _requestReady.Set(); } catch { }
            if (_thread.Join(150))
            {
                DisposeWaitHandlesOnce();
            }
            else
            {
                _workerOwnsWaitHandlesOnExit = true;
            }
        }
    }
}

public sealed record IsolatedHandleScanRequest(
    string NtDevicePath,
    string DisplayRoot,
    IReadOnlyList<string> MountPaths,
    int PerHandleTimeoutMs = 50,
    int TotalBudgetMs = 8000,
    int MaxAbandonedWorkers = 4,
    int? ExcludedProcessId = null);

public sealed record IsolatedHandleMatchedProcess(
    int ProcessId,
    string ProcessName,
    string? DisplayName,
    string? ExecutablePath,
    string? CommandLine,
    long? CreationTimeFileTime,
    string? OwnerSid,
    IReadOnlyList<string> Sources,
    IReadOnlyList<IsolatedMatchedPathEntry> MatchedPaths);

public sealed record IsolatedMatchedPathEntry(
    string Path,
    VolumeHandleKind Kind,
    bool IncrementCount);

public sealed record IsolatedHandleScanResult(
    IReadOnlyList<IsolatedHandleMatchedProcess> MatchedProcesses,
    IReadOnlyList<UninspectableProcessInfo> UninspectableProcesses,
    bool IsIncomplete,
    string? IncompleteReason,
    int? HelperProcessId = null,
    bool HelperTerminationUnconfirmed = false,
    bool HelperUnavailable = false,
    int CrossBitnessProcessCount = 0);

/// <summary>
/// Executes kernel handle enumeration inside a short-lived isolated child process (<c>shrinkdevdrive.exe --internal-handle-scan</c>)
/// so that if any wedged kernel IRP or hanging pipe stalls NtQueryObject/GetFileType, the parent terminates the helper
/// process tree after the single unified hard budget (covering startup + stdin + stdout/stderr + exit) and verifies exit
/// before reporting termination (SR-16). Never silently falls back to unisolated host-process scanning.
/// </summary>
public static class IsolatedHandleScannerClient
{
    public const string InternalCliFlag = "--internal-handle-scan";

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    public static string? TryFindHelperExecutable()
    {
        var candidate = Path.Combine(AppContext.BaseDirectory, "shrinkdevdrive.exe");
        return File.Exists(candidate) ? candidate : null;
    }

    public static IsolatedHandleScanResult TryRunInIsolatedHelper(
        IsolatedHandleScanRequest request,
        string? helperExePath = null,
        CancellationToken cancellationToken = default,
        int? hardTimeoutOverrideMs = null,
        int terminationWaitMs = 1500)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (cancellationToken.IsCancellationRequested)
        {
            return new IsolatedHandleScanResult(
                [],
                [],
                IsIncomplete: true,
                IncompleteReason: "Isolated kernel handle scan helper was cancelled before startup.");
        }

        // Prevent infinite recursion if we ARE already inside the helper process
        if (string.Equals(Environment.GetEnvironmentVariable("SHRINKDEVDRIVE_INTERNAL_HANDLE_SCAN"), "1", StringComparison.Ordinal))
        {
            return new IsolatedHandleScanResult(
                [],
                [],
                IsIncomplete: true,
                IncompleteReason: "Refused recursive isolated kernel handle scan inside helper process.",
                HelperUnavailable: true);
        }

        var exe = helperExePath ?? TryFindHelperExecutable();
        if (string.IsNullOrWhiteSpace(exe) || !File.Exists(exe))
        {
            return new IsolatedHandleScanResult(
                [],
                [],
                IsIncomplete: true,
                IncompleteReason: $"Isolated kernel handle scan helper executable was not found ('{exe ?? "shrinkdevdrive.exe"}'); refusing unisolated in-process kernel handle scan to prevent host thread/handle leaks (SR-16).",
                HelperUnavailable: true);
        }

        var hardWaitMs = hardTimeoutOverrideMs.HasValue
            ? Math.Max(50, hardTimeoutOverrideMs.Value)
            : Math.Clamp(request.TotalBudgetMs + 2500, 1000, 30000);
        var effectiveTermWaitMs = Math.Max(10, terminationWaitMs);

        // SR-16: Single unified deadline covering process startup, stdin write, stdout/stderr read, and process exit.
        using var deadlineCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadlineCts.CancelAfter(hardWaitMs);
        var deadlineToken = deadlineCts.Token;

        var psi = new ProcessStartInfo
        {
            FileName = exe,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };
        psi.ArgumentList.Add(InternalCliFlag);
        psi.Environment["SHRINKDEVDRIVE_INTERNAL_HANDLE_SCAN"] = "1";

        var proc = new Process { StartInfo = psi };
        var disposeProcOnReturn = true;
        int? helperPid = null;
        try
        {
            if (deadlineToken.IsCancellationRequested)
            {
                return new IsolatedHandleScanResult(
                    [],
                    [],
                    IsIncomplete: true,
                    IncompleteReason: cancellationToken.IsCancellationRequested
                        ? "Isolated kernel handle scan helper was cancelled before startup."
                        : $"Isolated kernel handle scan helper exceeded hard deadline ({hardWaitMs} ms) before startup.");
            }

            // SR-16: Bound process startup itself under the SAME unified deadline so a stalled CreateProcess
            // (e.g. AV/filter driver delay) cannot bypass hardWaitMs.
            var startTask = Task.Run(() => proc.Start());
            bool started;
            try
            {
                started = startTask.WaitAsync(deadlineToken).GetAwaiter().GetResult();
            }
            catch (OperationCanceledException)
            {
                // Startup timed out / cancelled before CreateProcess returned. Do NOT dispose `proc` while
                // startTask still holds it; attach cleanup so if Start() completes later, it kills & disposes cleanly.
                disposeProcOnReturn = false;
                _ = startTask.ContinueWith(
                    t =>
                    {
                        try
                        {
                            if (t.Status == TaskStatus.RanToCompletion && t.Result)
                            {
                                _ = TerminateProcessTreeAndConfirmExit(proc, effectiveTermWaitMs);
                            }
                        }
                        finally
                        {
                            try { proc.Dispose(); } catch { }
                        }
                    },
                    CancellationToken.None,
                    TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default);

                var trigger = cancellationToken.IsCancellationRequested
                    ? "was cancelled during startup"
                    : $"exceeded unified hard deadline ({hardWaitMs} ms) during startup";
                return new IsolatedHandleScanResult(
                    [],
                    [],
                    IsIncomplete: true,
                    IncompleteReason: $"Isolated kernel handle scan helper {trigger}; helper creation/termination could NOT be confirmed (HelperTerminationUnconfirmed).",
                    HelperTerminationUnconfirmed: true);
            }

            if (!started)
            {
                return new IsolatedHandleScanResult(
                    [],
                    [],
                    IsIncomplete: true,
                    IncompleteReason: $"Isolated kernel handle scan helper failed to start ('{exe}'); refusing unisolated in-process kernel handle scan (SR-16).",
                    HelperUnavailable: true);
            }
            helperPid = proc.Id;
        }
        catch (Exception startEx)
        {
            return new IsolatedHandleScanResult(
                [],
                [],
                IsIncomplete: true,
                IncompleteReason: $"Isolated kernel handle scan helper failed to start ('{exe}'): {startEx.Message}; refusing unisolated in-process kernel handle scan (SR-16).",
                HelperUnavailable: true);
        }
        finally
        {
            if (disposeProcOnReturn && helperPid is null)
            {
                proc.Dispose();
            }
        }

        using (proc)
        try
        {
            var payloadBytes = Utf8NoBom.GetBytes(JsonSerializer.Serialize(request, JsonOpts));
            var (completedWithinDeadline, stdout, stderr, ioError) = RunHelperIoUnderDeadlineAsync(
                proc,
                payloadBytes,
                deadlineToken).GetAwaiter().GetResult();

            if (!completedWithinDeadline || !SafeHasExited(proc))
            {
                var (confirmedExited, termError) = TerminateProcessTreeAndConfirmExit(proc, effectiveTermWaitMs);
                var trigger = cancellationToken.IsCancellationRequested
                    ? "was cancelled"
                    : $"exceeded unified hard deadline ({hardWaitMs} ms)";

                var reason = confirmedExited
                    ? $"Isolated kernel handle scan helper {trigger} and was confirmed terminated to prevent thread/handle leaks."
                    : $"Isolated kernel handle scan helper {trigger}, but termination could NOT be confirmed (HelperTerminationUnconfirmed): {termError}";

                return new IsolatedHandleScanResult(
                    [],
                    [],
                    IsIncomplete: true,
                    IncompleteReason: reason,
                    HelperProcessId: helperPid,
                    HelperTerminationUnconfirmed: !confirmedExited);
            }

            if (ioError is not null)
            {
                return new IsolatedHandleScanResult(
                    [],
                    [],
                    IsIncomplete: true,
                    IncompleteReason: $"Isolated kernel handle scan helper I/O failed: {ioError}",
                    HelperProcessId: helperPid);
            }

            if (proc.ExitCode != 0 || string.IsNullOrWhiteSpace(stdout))
            {
                var errSuffix = string.IsNullOrWhiteSpace(stderr) ? string.Empty : $" StdErr: {stderr.Trim()}";
                return new IsolatedHandleScanResult(
                    [],
                    [],
                    IsIncomplete: true,
                    IncompleteReason: $"Isolated kernel handle scan helper exited with code {proc.ExitCode}.{errSuffix}",
                    HelperProcessId: helperPid);
            }

            var parsed = JsonSerializer.Deserialize<IsolatedHandleScanResult>(stdout, JsonOpts);
            return parsed is not null
                ? parsed with { HelperProcessId = helperPid }
                : new IsolatedHandleScanResult(
                    [],
                    [],
                    IsIncomplete: true,
                    IncompleteReason: "Isolated helper returned empty JSON result.",
                    HelperProcessId: helperPid);
        }
        catch (Exception ex)
        {
            var (confirmedExited, termError) = TerminateProcessTreeAndConfirmExit(proc, effectiveTermWaitMs);
            var reason = confirmedExited
                ? $"Isolated handle scan failed ({ex.Message}); helper process was confirmed terminated."
                : $"Isolated handle scan failed ({ex.Message}) and helper termination could NOT be confirmed (HelperTerminationUnconfirmed): {termError}";
            return new IsolatedHandleScanResult(
                [],
                [],
                IsIncomplete: true,
                IncompleteReason: reason,
                HelperProcessId: helperPid,
                HelperTerminationUnconfirmed: !confirmedExited);
        }
    }

    private static async Task<(bool CompletedWithinDeadline, string StdOut, string StdErr, string? IoError)>
        RunHelperIoUnderDeadlineAsync(Process proc, byte[] payloadBytes, CancellationToken deadlineToken)
    {
        var stdoutTask = proc.StandardOutput.ReadToEndAsync(deadlineToken);
        var stderrTask = proc.StandardError.ReadToEndAsync(deadlineToken);
        var exitTask = proc.WaitForExitAsync(deadlineToken);

        // Execute stdin write on a background task and gate it with WaitAsync(deadlineToken) so a stalled
        // child that never drains stdin can NEVER block past the unified deadline (SR-16).
        // IMPORTANT: On timeout/cancel, do NOT call proc.StandardInput.Close() before killing the child tree —
        // on Windows, closing a synchronous pipe stream while another thread is blocked inside WriteFile deadlocks!
        // Killing the child process closes the pipe's read end and immediately unblocks WriteFile with ERROR_BROKEN_PIPE.
        var stdinTask = Task.Run(() =>
        {
            const int chunkBytes = 4096;
            try
            {
                var offset = 0;
                while (offset < payloadBytes.Length && !deadlineToken.IsCancellationRequested)
                {
                    var toWrite = Math.Min(chunkBytes, payloadBytes.Length - offset);
                    proc.StandardInput.BaseStream.Write(payloadBytes, offset, toWrite);
                    offset += toWrite;
                }
                if (!deadlineToken.IsCancellationRequested)
                {
                    proc.StandardInput.BaseStream.Flush();
                }
                return (string?)null;
            }
            catch (IOException)
            {
                // Broken pipe if child exited early or was killed on deadline expiry.
                return (string?)null;
            }
            catch (ObjectDisposedException)
            {
                return (string?)null;
            }
            catch (Exception ex)
            {
                return ex.Message;
            }
            finally
            {
                try { proc.StandardInput.Close(); } catch { }
            }
        });

        try
        {
            await Task.WhenAll(stdinTask, exitTask, stdoutTask, stderrTask).WaitAsync(deadlineToken).ConfigureAwait(false);
            return (true, await stdoutTask.ConfigureAwait(false), await stderrTask.ConfigureAwait(false), await stdinTask.ConfigureAwait(false));
        }
        catch (OperationCanceledException)
        {
            return (false, string.Empty, string.Empty, null);
        }
    }

    internal static (bool ConfirmedExited, string? FailureDetail) TerminateProcessTreeAndConfirmExit(
        Process proc,
        int waitExitMs = 1500)
    {
        if (SafeHasExited(proc))
        {
            return (true, null);
        }

        Exception? killEx = null;
        try
        {
            proc.Kill(entireProcessTree: true);
        }
        catch (Exception ex)
        {
            killEx = ex;
        }

        var waitReturnedTrue = false;
        Exception? waitEx = null;
        try
        {
            waitReturnedTrue = proc.WaitForExit(waitExitMs);
        }
        catch (Exception ex)
        {
            waitEx = ex;
        }

        var hasExitedAfter = SafeHasExited(proc);
        return EvaluateProcessTerminationOutcome(
            hasExitedBeforeKill: false,
            killException: killEx,
            waitForExitReturnedTrue: waitReturnedTrue,
            waitException: waitEx,
            hasExitedAfterWait: hasExitedAfter,
            waitExitMs: waitExitMs);
    }

    internal static (bool ConfirmedExited, string? FailureDetail) EvaluateProcessTerminationOutcome(
        bool hasExitedBeforeKill,
        Exception? killException,
        bool waitForExitReturnedTrue,
        Exception? waitException,
        bool hasExitedAfterWait,
        int waitExitMs)
    {
        if (hasExitedBeforeKill || (waitForExitReturnedTrue && hasExitedAfterWait))
        {
            return (true, null);
        }

        if (hasExitedAfterWait && waitException is null)
        {
            return (true, null);
        }

        var parts = new List<string>();
        if (killException is not null)
        {
            parts.Add($"Kill failed ({killException.GetType().Name}: {killException.Message})");
        }
        if (waitException is not null)
        {
            parts.Add($"WaitForExit failed ({waitException.GetType().Name}: {waitException.Message})");
        }
        if (!waitForExitReturnedTrue)
        {
            parts.Add($"WaitForExit({waitExitMs} ms) timed out");
        }
        if (!hasExitedAfterWait)
        {
            parts.Add("process HasExited is still false");
        }

        return (false, string.Join("; ", parts));
    }

    private static bool SafeHasExited(Process proc)
    {
        try
        {
            return proc.HasExited;
        }
        catch
        {
            return false;
        }
    }
}
