using System.Collections.Concurrent;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using ShrinkDevDrive.Core.InPlace;
using ShrinkDevDrive.Core.Migration;
using ShrinkDevDrive.Core.Native;

namespace ShrinkDevDrive.Core.Ipc;

/// <summary>
/// Cross-process exclusive target lease backed by Windows named kernel Mutexes
/// (<c>Local\ShrinkDevDrive.Lease.&lt;sha256-of-file-identity&gt;</c>) protected with a strict DACL
/// (current user SID + Administrators only). All Mutex acquire/release operations run on a dedicated
/// owner thread so async/await continuations never trigger thread-affinity exceptions while still
/// guaranteeing OS-level mutual exclusion across App, Worker, and CLI processes and automatic kernel
/// abandonment recovery on crash (SR-24).
/// </summary>
public static class CrossProcessTargetLease
{
    private sealed class LeaseWorkItem
    {
        public required Action Execute { get; init; }
        public ManualResetEventSlim Done { get; } = new(false);
        public Exception? Error { get; set; }
    }

    internal sealed class AcquiredMutexEntry(string mutexName, Mutex mutex)
    {
        public string MutexName { get; } = mutexName;
        public Mutex Mutex { get; } = mutex;
    }

    private static readonly BlockingCollection<LeaseWorkItem> WorkQueue = new();
    private static readonly HashSet<string> HeldInCurrentProcess = new(StringComparer.Ordinal);
    private static readonly AsyncLocal<HashSet<string>?> AmbientExecutionScopeKeys = new();
    private static readonly Thread OwnerThread;

    /// <summary>
    /// Returns true if the current async execution flow is already inside an enclosing authenticated
    /// command scope (AppBridgeDispatcher, WorkerIpcHandler, or CliApplication) holding the lease for
    /// <paramref name="canonicalKey"/> (SR-24).
    /// </summary>
    public static bool IsKeyCoveredByExecutionScope(string canonicalKey)
    {
        if (string.IsNullOrWhiteSpace(canonicalKey))
        {
            return false;
        }

        var active = AmbientExecutionScopeKeys.Value;
        return active is not null && active.Contains(canonicalKey.Trim().ToUpperInvariant());
    }

    /// <summary>
    /// Enters a scoped ambient lease-inheritance boundary for downstream storage engines invoked within
    /// an already-leased CLI, App, or host-leased Worker operation (preventing self-conflict while still
    /// strictly rejecting any independent thread or external process on the same OS mutex, SR-24).
    /// </summary>
    public static IDisposable EnterExecutionScope(IEnumerable<string> canonicalKeys)
    {
        var previous = AmbientExecutionScopeKeys.Value;
        var next = previous is not null
            ? new HashSet<string>(previous, StringComparer.Ordinal)
            : new HashSet<string>(StringComparer.Ordinal);

        foreach (var k in canonicalKeys)
        {
            if (!string.IsNullOrWhiteSpace(k))
            {
                next.Add(k.Trim().ToUpperInvariant());
            }
        }

        AmbientExecutionScopeKeys.Value = next;
        return new ExecutionScopeReset(previous);
    }

    private sealed class ExecutionScopeReset(HashSet<string>? previous) : IDisposable
    {
        private bool _disposed;
        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            AmbientExecutionScopeKeys.Value = previous;
        }
    }

    static CrossProcessTargetLease()
    {
        OwnerThread = new Thread(RunOwnerLoop)
        {
            IsBackground = true,
            Name = "ShrinkDevDrive.CrossProcessLeaseOwner"
        };
        OwnerThread.Start();
    }

    private static void RunOwnerLoop()
    {
        foreach (var item in WorkQueue.GetConsumingEnumerable())
        {
            try
            {
                item.Execute();
            }
            catch (Exception ex)
            {
                item.Error = ex;
            }
            finally
            {
                item.Done.Set();
            }
        }
    }

    private static T RunOnOwnerThread<T>(Func<T> func)
    {
        T result = default!;
        var work = new LeaseWorkItem { Execute = () => { result = func(); } };
        WorkQueue.Add(work);
        work.Done.Wait();
        work.Done.Dispose();
        if (work.Error is not null)
        {
            throw work.Error;
        }
        return result;
    }

    private static void RunOnOwnerThread(Action action)
    {
        var work = new LeaseWorkItem { Execute = action };
        WorkQueue.Add(work);
        work.Done.Wait();
        work.Done.Dispose();
        if (work.Error is not null)
        {
            throw work.Error;
        }
    }

    /// <summary>
    /// Resolves the OS-level <see cref="FileIdentityInfo"/> for either a file OR an existing directory
    /// using <c>FILE_FLAG_BACKUP_SEMANTICS</c> (SR-20 &amp; SR-24).
    /// </summary>
    public static FileIdentityInfo TryGetFileOrDirectoryIdentity(string rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return default;
        }

        string full;
        try
        {
            full = Path.GetFullPath(rawPath.Trim());
        }
        catch
        {
            return default;
        }

        if (!File.Exists(full) && !Directory.Exists(full))
        {
            return default;
        }

        try
        {
            using var handle = Kernel32Native.CreateFileW(
                full,
                Kernel32Native.FileReadAttributes,
                Kernel32Native.FileShareAll,
                nint.Zero,
                Kernel32Native.OpenExisting,
                Kernel32Native.FileFlagBackupSemantics,
                nint.Zero);
            return handle.IsInvalid ? default : FileIdentityHelper.GetFromHandle(handle);
        }
        catch
        {
            return default;
        }
    }

    /// <summary>
    /// Computes the canonical OS-identity target key (<c>FID:&lt;vol&gt;:&lt;hi&gt;:&lt;lo&gt;</c>).
    /// Refuses silent downgrade to fuzzy <c>PATH:</c> matching for existing files whose OS identity
    /// cannot be verified unless the caller explicitly specifies a directory/volume or read-only/pending contract (SR-20).
    /// </summary>
    public static string ResolveStrictTargetIdentityKey(
        string rawPath,
        bool allowDirectoryOrVolumeFallback = false,
        bool allowMissingPendingPathContract = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(rawPath);
        var trimmed = rawPath.Trim();

        // Explicit volume GUID / drive root path (e.g. \\?\Volume{...}\ or E:\)
        var isVolumeRoot = trimmed.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase)
            || (trimmed.Length is 2 or 3 && char.IsLetter(trimmed[0]) && trimmed[1] == ':' && (trimmed.Length == 2 || trimmed[2] == '\\'));

        var full = isVolumeRoot && trimmed.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase)
            ? trimmed.TrimEnd('\\') + "\\"
            : Path.GetFullPath(trimmed);

        var fileExists = File.Exists(full);
        var dirExists = !fileExists && Directory.Exists(full);

        if (fileExists || dirExists)
        {
            var id = TryGetFileOrDirectoryIdentity(full);
            if (id.IsValid)
            {
                return $"FID:{id.VolumeSerialNumber:X16}:{id.FileIdHigh:X16}:{id.FileIdLow:X16}";
            }

            if (dirExists && allowDirectoryOrVolumeFallback)
            {
                return $"VOLDIR:{full.TrimEnd('\\').ToUpperInvariant()}";
            }

            throw new InvalidOperationException(
                $"TARGET_FILE_IDENTITY_UNAVAILABLE: Unable to verify OS file identity for '{full}'. Refusing to downgrade to fuzzy path matching.");
        }

        if (isVolumeRoot && allowDirectoryOrVolumeFallback)
        {
            return $"VOL:{full.TrimEnd('\\').ToUpperInvariant()}";
        }

        if (allowMissingPendingPathContract)
        {
            return $"PENDING:{full.TrimEnd('\\').ToUpperInvariant()}";
        }

        throw new FileNotFoundException($"Target path does not exist for file-identity binding: '{full}'.", full);
    }

    /// <summary>
    /// Expands a primary target path (VHDX, resume checkpoint, undo journal, swap journal, or directory)
    /// and/or a <see cref="RecoveryApprovalManifest"/> into the full deduplicated, canonically ordered set
    /// of OS file-identity lease keys so shrink, resume, and recovery against the same underlying VHDX
    /// always contend on the exact same cross-process lock (SR-24).
    /// </summary>
    public static IReadOnlyList<string> ExpandLeaseKeys(
        string? primaryPath,
        RecoveryApprovalManifest? manifest = null,
        bool allowDirectoryOrVolume = true)
    {
        var keys = new HashSet<string>(StringComparer.Ordinal);

        void AddPathAndRelated(string? p)
        {
            if (string.IsNullOrWhiteSpace(p)) return;
            var trimmed = p.Trim();
            var isVolGuid = trimmed.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase);
            var full = isVolGuid ? trimmed : Path.GetFullPath(trimmed);

            if (File.Exists(full))
            {
                var id = TryGetFileOrDirectoryIdentity(full);
                if (id.IsValid)
                {
                    keys.Add($"FID:{id.VolumeSerialNumber:X16}:{id.FileIdHigh:X16}:{id.FileIdLow:X16}");
                }
                else
                {
                    throw new InvalidOperationException(
                        $"TARGET_FILE_IDENTITY_UNAVAILABLE: Unable to obtain OS file identity for lease target '{full}'.");
                }

                // Follow sidecar artifacts back to their underlying VHDX target so VHDX shrink & recovery lock the SAME identity!
                if (full.EndsWith(ShrinkResumeCheckpoint.DefaultFileExtension, StringComparison.OrdinalIgnoreCase))
                {
                    if (ShrinkResumeCheckpoint.TryLoad(full, out var cp, out _) && cp is not null)
                    {
                        if (cp.TargetFileIdentity.IsValid)
                        {
                            keys.Add(FileIdentityHelper.FormatCanonicalIdentityKey(cp.TargetFileIdentity));
                        }
                        AddExistingFileIdentity(cp.VhdxPath);
                        AddExistingFileIdentity(cp.IsolatedWorkingVhdxPath);
                        AddExistingFileIdentity(cp.UndoJournalPath);
                    }
                }
                else if (full.EndsWith(".shrink-journal.json", StringComparison.OrdinalIgnoreCase))
                {
                    if (TransactionalSwapManager.TryReadAndVerifyJournal(full, out var sj, out _) && sj is not null)
                    {
                        AddExistingFileIdentity(sj.OriginalPath);
                        AddExistingFileIdentity(sj.NewPath);
                        AddExistingFileIdentity(sj.BackupPath);
                    }
                }
                else if (full.EndsWith(UndoJournal.DefaultFileExtension, StringComparison.OrdinalIgnoreCase)
                         || full.EndsWith(UndoJournal.CompactUndoExtension, StringComparison.OrdinalIgnoreCase)
                         || full.EndsWith(".shrink-undo.journal", StringComparison.OrdinalIgnoreCase))
                {
                    var info = UndoJournal.Inspect(full);
                    if (info.IsHeaderValid)
                    {
                        if (info.TargetFileIdentity.IsValid)
                        {
                            keys.Add(FileIdentityHelper.FormatCanonicalIdentityKey(info.TargetFileIdentity));
                        }
                        AddExistingFileIdentity(info.TargetVhdxPath);
                        AddExistingFileIdentity(info.OriginalVhdxPath);
                    }
                }
            }
            else if (Directory.Exists(full) && allowDirectoryOrVolume)
            {
                var id = TryGetFileOrDirectoryIdentity(full);
                keys.Add(id.IsValid
                    ? FileIdentityHelper.FormatCanonicalIdentityKey(id)
                    : $"VOLDIR:{full.TrimEnd('\\').ToUpperInvariant()}");
            }
            else if (isVolGuid && allowDirectoryOrVolume)
            {
                keys.Add($"VOL:{full.TrimEnd('\\').ToUpperInvariant()}");
            }
            else if (File.Exists(full + ShrinkResumeCheckpoint.DefaultFileExtension))
            {
                // Original VHDX may currently be isolated as .shrink-inprogress-* under its recovery anchor (R2-02)
                AddPathAndRelated(full + ShrinkResumeCheckpoint.DefaultFileExtension);
            }
        }

        void AddExistingFileIdentity(string? p)
        {
            if (string.IsNullOrWhiteSpace(p)) return;
            try
            {
                var f = Path.GetFullPath(p);
                if (!File.Exists(f)) return;
                var id = TryGetFileOrDirectoryIdentity(f);
                if (id.IsValid)
                {
                    keys.Add($"FID:{id.VolumeSerialNumber:X16}:{id.FileIdHigh:X16}:{id.FileIdLow:X16}");
                }
            }
            catch
            {
                // Ignore unresolvable auxiliary paths
            }
        }

        if (manifest is not null)
        {
            if (manifest.ApprovedItems is { Count: > 0 })
            {
                foreach (var item in manifest.ApprovedItems)
                {
                    if (!string.IsNullOrWhiteSpace(item.ArtifactFileIdentity))
                    {
                        keys.Add(item.ArtifactFileIdentity.ToUpperInvariant());
                    }
                    if (!string.IsNullOrWhiteSpace(item.TargetFileIdentity))
                    {
                        keys.Add(item.TargetFileIdentity.ToUpperInvariant());
                    }
                    AddPathAndRelated(item.Path);
                    AddExistingFileIdentity(item.TargetPath);
                }
            }
            else
            {
                foreach (var p in (manifest.ApprovedSwapJournalPaths ?? Array.Empty<string>())
                    .Concat(manifest.ApprovedUndoJournalPaths ?? Array.Empty<string>())
                    .Concat(manifest.ApprovedStagingFilePaths ?? Array.Empty<string>())
                    .Concat(manifest.ApprovedStaleUndoJournalPaths ?? Array.Empty<string>())
                    .Concat(manifest.ApprovedResumeCheckpointPaths ?? Array.Empty<string>()))
                {
                    AddPathAndRelated(p);
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(primaryPath) && (manifest is null || keys.Count == 0))
        {
            AddPathAndRelated(primaryPath);
        }

        return keys.OrderBy(k => k, StringComparer.Ordinal).ToList();
    }

    public static string ComputeMutexName(string canonicalKey) =>
        FileIdentityHelper.ComputeCanonicalLeaseMutexName(canonicalKey);

    public static bool TryAcquire(
        IEnumerable<string> canonicalKeys,
        out CrossProcessTargetLeaseHandle? leaseHandle,
        out string? conflictingKey)
    {
        var orderedKeys = canonicalKeys
            .Where(k => !string.IsNullOrWhiteSpace(k))
            .Select(k => k.Trim().ToUpperInvariant())
            .Distinct(StringComparer.Ordinal)
            .OrderBy(k => k, StringComparer.Ordinal)
            .ToList();

        if (orderedKeys.Count == 0)
        {
            leaseHandle = new CrossProcessTargetLeaseHandle(Array.Empty<AcquiredMutexEntry>(), Array.Empty<string>());
            conflictingKey = null;
            return true;
        }

        string? conflict = null;
        var entries = RunOnOwnerThread(() =>
        {
            var acquired = new List<AcquiredMutexEntry>(orderedKeys.Count);
            var security = CreateRestrictedMutexSecurity();
            try
            {
                foreach (var key in orderedKeys)
                {
                    var mutexName = ComputeMutexName(key);
                    if (HeldInCurrentProcess.Contains(mutexName))
                    {
                        conflict = key;
                        ReleaseEntriesUnsafe(acquired);
                        return (List<AcquiredMutexEntry>?)null;
                    }

                    Mutex mutex;
                    try
                    {
                        mutex = MutexAcl.Create(initiallyOwned: false, name: mutexName, out _, mutexSecurity: security);
                    }
                    catch (UnauthorizedAccessException)
                    {
                        // Existing mutex owned by another security context -> treat as contended!
                        conflict = key;
                        ReleaseEntriesUnsafe(acquired);
                        return null;
                    }

                    bool entered;
                    try
                    {
                        entered = mutex.WaitOne(0);
                    }
                    catch (AbandonedMutexException)
                    {
                        // Previous owner process crashed abnormally; Windows transferred ownership safely to us.
                        entered = true;
                    }

                    if (!entered)
                    {
                        mutex.Dispose();
                        conflict = key;
                        ReleaseEntriesUnsafe(acquired);
                        return null;
                    }

                    HeldInCurrentProcess.Add(mutexName);
                    acquired.Add(new AcquiredMutexEntry(mutexName, mutex));
                }

                return acquired;
            }
            catch
            {
                ReleaseEntriesUnsafe(acquired);
                throw;
            }
        });

        if (entries is null)
        {
            leaseHandle = null;
            conflictingKey = conflict;
            return false;
        }

        leaseHandle = new CrossProcessTargetLeaseHandle(entries, orderedKeys);
        conflictingKey = null;
        return true;
    }

    private static void ReleaseEntriesUnsafe(List<AcquiredMutexEntry> entries)
    {
        for (var i = entries.Count - 1; i >= 0; i--)
        {
            var entry = entries[i];
            try
            {
                entry.Mutex.ReleaseMutex();
            }
            catch
            {
                // Ignore if already released
            }
            finally
            {
                HeldInCurrentProcess.Remove(entry.MutexName);
                entry.Mutex.Dispose();
            }
        }
    }

    private static MutexSecurity CreateRestrictedMutexSecurity()
    {
        var currentUser = WindowsIdentity.GetCurrent().User
            ?? throw new InvalidOperationException("Unable to determine current Windows user SID for cross-process lease mutex.");
        var adminGroup = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

        var security = new MutexSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new MutexAccessRule(currentUser, MutexRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new MutexAccessRule(adminGroup, MutexRights.FullControl, AccessControlType.Allow));
        return security;
    }

    public sealed class CrossProcessTargetLeaseHandle : IDisposable
    {
        private readonly List<AcquiredMutexEntry> _entries;
        private int _state; // 0 = active, 1 = released, 2 = retained-unknown

        public IReadOnlyList<string> LockedKeys { get; }
        public bool IsRetained => Volatile.Read(ref _state) == 2;

        internal CrossProcessTargetLeaseHandle(IReadOnlyList<AcquiredMutexEntry> entries, IReadOnlyList<string> lockedKeys)
        {
            _entries = [.. entries];
            LockedKeys = lockedKeys;
        }

        /// <summary>
        /// Intentionally retains the cross-process mutex(es) when a worker's terminal state is
        /// <see cref="WorkerTerminalState.Unknown"/> or <see cref="WorkerTerminalState.WorkerStillRunning"/> (SR-18 &amp; SR-24),
        /// preventing concurrent mutations until the process exits or the user explicitly recovers.
        /// </summary>
        public void RetainOnUnknownTerminalState()
        {
            Interlocked.CompareExchange(ref _state, 2, 0);
        }

        /// <summary>
        /// Force-releases even a retained lease (used only during explicit dispatcher teardown after warning the user).
        /// </summary>
        public void ForceRelease()
        {
            var prev = Interlocked.Exchange(ref _state, 1);
            if (prev == 1 || _entries.Count == 0)
            {
                return;
            }

            RunOnOwnerThread(() => ReleaseEntriesUnsafe(_entries));
        }

        public void Dispose()
        {
            if (Interlocked.CompareExchange(ref _state, 1, 0) != 0)
            {
                return;
            }

            if (_entries.Count == 0)
            {
                return;
            }

            RunOnOwnerThread(() => ReleaseEntriesUnsafe(_entries));
        }
    }
}
