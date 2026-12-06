using System.Diagnostics;
using System.Runtime.InteropServices;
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
        SharedHandleQueryBudget? sharedBudget = null)
    {
        _perHandleTimeoutMs = Math.Max(5, perHandleTimeoutMs);
        _cancellationToken = cancellationToken;
        _customQuery = customQuery;
        _customHandleCloser = customHandleCloser;
        var trimmedPrefix = targetNtDevicePrefix?.TrimEnd('\\');
        _normalizedTargetDevicePrefix = string.IsNullOrEmpty(trimmedPrefix) ? null : trimmedPrefix;
        _budget = sharedBudget ?? new SharedHandleQueryBudget(totalBudgetMs, maxAbandonedWorkers, cancellationToken);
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

        if (_activeSlot is null)
        {
            _activeSlot = new WorkerSlot(_customQuery, _customHandleCloser, _normalizedTargetDevicePrefix);
            _budget.RecordSpawnedWorker();
        }

        var result = _activeSlot.Execute(handle, effectiveTimeoutMs, _cancellationToken);
        if (result.TimedOut)
        {
            _budget.RecordAbandonedWorker();
            _activeSlot = null; // Worker owns its own resources & handle and will self-clean on exit.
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
        private readonly AutoResetEvent _requestReady = new(false);
        private readonly AutoResetEvent _responseReady = new(false);
        private readonly Thread _thread;

        private int _requestState = StateIdle;
        private nint _currentHandle;
        private bool _lastSuccess;
        private string? _lastName;
        private bool? _lastIsDir;
        private volatile bool _stop;

        public WorkerSlot(
            CustomQueryDelegate? customQuery,
            Action<nint>? customHandleCloser,
            string? normalizedTargetDevicePrefix)
        {
            _customQuery = customQuery;
            _customHandleCloser = customHandleCloser;
            _normalizedTargetDevicePrefix = normalizedTargetDevicePrefix;
            _thread = new Thread(Loop)
            {
                IsBackground = true,
                Name = "VolumeLockInspector-BoundedQuery"
            };
            _thread.Start();
        }

        public HandleQueryOutcome Execute(nint handle, int timeoutMs, CancellationToken ct)
        {
            _currentHandle = handle;
            _lastSuccess = false;
            _lastName = null;
            _lastIsDir = null;

            Volatile.Write(ref _requestState, StateRunning);
            _requestReady.Set();

            var signaled = WaitHandleOrCancel(_responseReady, timeoutMs, ct);
            if (signaled)
            {
                if (Volatile.Read(ref _requestState) == StateCompleted)
                {
                    Volatile.Write(ref _requestState, StateIdle);
                    return new HandleQueryOutcome(_lastSuccess, _lastName, _lastIsDir, TimedOut: false, BudgetExhausted: false);
                }
            }

            // Atomically claim abandonment; if worker JUST finished in the race window, accept completion cleanly!
            var prior = Interlocked.CompareExchange(ref _requestState, StateAbandoned, StateRunning);
            if (prior == StateCompleted)
            {
                Volatile.Write(ref _requestState, StateIdle);
                return new HandleQueryOutcome(_lastSuccess, _lastName, _lastIsDir, TimedOut: false, BudgetExhausted: false);
            }

            // Worker saw or will see StateAbandoned and is now sole owner of `handle`, `_requestReady`, `_responseReady`.
            return new HandleQueryOutcome(false, null, null, TimedOut: true, BudgetExhausted: false);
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

                    // Single atomic handoff: only transition Running -> Completed!
                    // If caller already transitioned Running -> Abandoned, WE own `h` and wait handles and MUST exit immediately!
                    var prev = Interlocked.CompareExchange(ref _requestState, StateCompleted, StateRunning);
                    if (prev != StateRunning)
                    {
                        abandonedSelfOwned = true;
                        CloseOwnedHandle(h);
                        return;
                    }

                    _responseReady.Set();
                }
            }
            finally
            {
                if (buffer != nint.Zero)
                {
                    Marshal.FreeHGlobal(buffer);
                }
                if (abandonedSelfOwned)
                {
                    try { _requestReady.Dispose(); } catch { }
                    try { _responseReady.Dispose(); } catch { }
                }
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
                // Validate UNICODE_STRING bounds inside our allocated buffer (SR-29)
                var bufStart = (ulong)buffer;
                var bufEnd = bufStart + (ulong)bufferSize;
                var strStart = (ulong)ustr.Buffer;
                if (ustr.Length > 0
                    && (ustr.Length & 1) == 0
                    && ustr.Length <= ustr.MaximumLength
                    && ustr.Buffer != nint.Zero
                    && strStart >= bufStart
                    && strStart + ustr.Length <= bufEnd)
                {
                    gotValidNtName = true;
                    var nameSpan = new ReadOnlySpan<char>((void*)ustr.Buffer, ustr.Length / 2);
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
            _requestReady.Set();
            if (_thread.Join(150))
            {
                _requestReady.Dispose();
                _responseReady.Dispose();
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
    int? HelperProcessId = null);

/// <summary>
/// Executes kernel handle enumeration inside a short-lived isolated child process (<c>shrinkdevdrive.exe --internal-handle-scan</c>)
/// so that if any wedged kernel IRP or hanging pipe stalls NtQueryObject/GetFileType, the parent terminates the helper
/// process tree after the hard budget and the OS guarantees zero leaked threads, zero leaked handles, and zero leaked memory (SR-16).
/// </summary>
public static class IsolatedHandleScannerClient
{
    public const string InternalCliFlag = "--internal-handle-scan";

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    public static string? TryFindHelperExecutable()
    {
        var candidate = Path.Combine(AppContext.BaseDirectory, "shrinkdevdrive.exe");
        return File.Exists(candidate) ? candidate : null;
    }

    public static IsolatedHandleScanResult? TryRunInIsolatedHelper(
        IsolatedHandleScanRequest request,
        string? helperExePath = null,
        CancellationToken cancellationToken = default)
    {
        var exe = helperExePath ?? TryFindHelperExecutable();
        if (string.IsNullOrWhiteSpace(exe) || !File.Exists(exe))
        {
            return null;
        }

        // Prevent infinite recursion if we ARE already inside the helper process
        if (string.Equals(Environment.GetEnvironmentVariable("SHRINKDEVDRIVE_INTERNAL_HANDLE_SCAN"), "1", StringComparison.Ordinal))
        {
            return null;
        }

        var psi = new ProcessStartInfo
        {
            FileName = exe,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        psi.ArgumentList.Add(InternalCliFlag);
        psi.Environment["SHRINKDEVDRIVE_INTERNAL_HANDLE_SCAN"] = "1";

        using var proc = new Process { StartInfo = psi };
        int? helperPid = null;
        try
        {
            if (!proc.Start())
            {
                return null;
            }
            helperPid = proc.Id;
        }
        catch
        {
            return null;
        }

        try
        {
            var payload = JsonSerializer.Serialize(request, JsonOpts);
            proc.StandardInput.Write(payload);
            proc.StandardInput.Flush();
            proc.StandardInput.Close();

            var stdoutTask = proc.StandardOutput.ReadToEndAsync(CancellationToken.None);
            var stderrTask = proc.StandardError.ReadToEndAsync(CancellationToken.None);

            var hardWaitMs = Math.Clamp(request.TotalBudgetMs + 2500, 1000, 30000);
            using var waitCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            waitCts.CancelAfter(hardWaitMs);

            var exitedCleanly = false;
            try
            {
                proc.WaitForExitAsync(waitCts.Token).GetAwaiter().GetResult();
                exitedCleanly = true;
            }
            catch (OperationCanceledException)
            {
                exitedCleanly = false;
            }

            if (!exitedCleanly || !proc.HasExited)
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                try { proc.WaitForExit(1500); } catch { }

                var reason = cancellationToken.IsCancellationRequested
                    ? "Isolated kernel handle scan helper was cancelled and terminated cleanly."
                    : $"Isolated kernel handle scan helper exceeded hard timeout ({hardWaitMs} ms) and was terminated to prevent thread/handle leaks.";
                return new IsolatedHandleScanResult([], [], IsIncomplete: true, IncompleteReason: reason, HelperProcessId: helperPid);
            }

            var stdout = stdoutTask.Wait(1500) ? stdoutTask.Result : string.Empty;
            _ = stderrTask.Wait(500);

            if (proc.ExitCode != 0 || string.IsNullOrWhiteSpace(stdout))
            {
                return new IsolatedHandleScanResult(
                    [],
                    [],
                    IsIncomplete: true,
                    IncompleteReason: $"Isolated kernel handle scan helper exited with code {proc.ExitCode}.",
                    HelperProcessId: helperPid);
            }

            var parsed = JsonSerializer.Deserialize<IsolatedHandleScanResult>(stdout, JsonOpts);
            return parsed is not null
                ? parsed with { HelperProcessId = helperPid }
                : new IsolatedHandleScanResult([], [], IsIncomplete: true, IncompleteReason: "Isolated helper returned empty JSON result.", HelperProcessId: helperPid);
        }
        catch (Exception ex)
        {
            try { if (!proc.HasExited) proc.Kill(entireProcessTree: true); } catch { }
            return new IsolatedHandleScanResult([], [], IsIncomplete: true, IncompleteReason: $"Isolated handle scan failed: {ex.Message}", HelperProcessId: helperPid);
        }
    }
}
