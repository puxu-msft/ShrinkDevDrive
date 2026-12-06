using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using ShrinkDevDrive.Core.InPlace;
using ShrinkDevDrive.Core.Migration;
using ShrinkDevDrive.Core.Native;

namespace ShrinkDevDrive.Core.Ipc;

/// <summary>
/// Cross-process AND cross-Windows-Session exclusive target lease backed by ACL-protected exclusive
/// OS lock files (<c>%LOCALAPPDATA%\ShrinkDevDrive\locks\lease-&lt;256-bit-sha256&gt;.lock</c>,
/// opened with <c>dwShareMode = 0</c> and atomic create-time DACL for Current User SID + Administrators).
/// Unlike <c>Local\</c> mutexes (which are restricted to a single Terminal Services session), kernel-enforced
/// exclusive file locks operate across all Windows sessions, survive async/await thread hops with zero thread
/// affinity, and automatically release if the owning process crashes abnormally (SR-24).
/// </summary>
public static class CrossProcessTargetLease
{
    private const uint OpenAlways = 4;
    private const int Win32ErrorAccessDenied = 5;
    private const int Win32ErrorSharingViolation = 32;
    private const int Win32ErrorLockViolation = 33;

    internal sealed class AcquiredLockEntry(string lockFilePath, FileStream lockStream)
    {
        public string LockFilePath { get; } = lockFilePath;
        public FileStream LockStream { get; } = lockStream;
    }

    private static readonly object ProcessSync = new();
    private static readonly HashSet<string> HeldInCurrentProcess = new(StringComparer.OrdinalIgnoreCase);
    private static readonly ConcurrentDictionary<string, byte> AclVerifiedLockDirs = new(StringComparer.OrdinalIgnoreCase);
    private static readonly AsyncLocal<HashSet<string>?> AmbientExecutionScopeKeys = new();

    /// <summary>
    /// Returns true if the current async execution flow is already inside an enclosing authenticated
    /// writer command scope (holding the actual OS exclusive lock file for <paramref name="canonicalKey"/>, SR-24).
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
    /// the SAME writer process that already holds the exclusive OS lock file (preventing self-conflict while
    /// strictly blocking any independent thread, process, or Windows session on the same lock file, SR-24).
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

    public static string GetDefaultLockDirectory() =>
        Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "ShrinkDevDrive",
            "locks");

    public static string ComputeLockFilePath(string canonicalKey, string? lockDirectoryOverride = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(canonicalKey);
        var normalized = canonicalKey.Trim().ToUpperInvariant();
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(normalized))).ToLowerInvariant();
        var dir = string.IsNullOrWhiteSpace(lockDirectoryOverride)
            ? GetDefaultLockDirectory()
            : Path.GetFullPath(lockDirectoryOverride);
        return Path.Combine(dir, $"lease-{hash}.lock");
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
                else if (Path.GetFileName(full).Contains(".shrink-staging-", StringComparison.OrdinalIgnoreCase)
                         && RecoveryService.TryReadVerifiedStagingProvenance(full, out var prov, out _)
                         && prov is not null)
                {
                    // R2-07 & SR-24: Link external-directory staging files to their source VHDX lease key!
                    if (!string.IsNullOrWhiteSpace(prov.SourceFileIdentity))
                    {
                        keys.Add(prov.SourceFileIdentity.Trim().ToUpperInvariant());
                    }
                    AddExistingFileIdentity(prov.SourceVhdxPath);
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

    /// <summary>
    /// Non-blocking probe checking whether ANY of <paramref name="canonicalKeys"/> (outside the caller's
    /// active execution scope) is currently held by another thread, process, or Windows session (R2-07 &amp; SR-24).
    /// Uses <c>OPEN_EXISTING</c> so probing never creates new lock files.
    /// </summary>
    public static bool IsAnyKeyCurrentlyContended(
        IEnumerable<string> canonicalKeys,
        string? lockDirectoryOverride = null)
    {
        var lockDir = string.IsNullOrWhiteSpace(lockDirectoryOverride)
            ? GetDefaultLockDirectory()
            : Path.GetFullPath(lockDirectoryOverride);
        if (!Directory.Exists(lockDir))
        {
            return false;
        }

        foreach (var rawKey in canonicalKeys)
        {
            if (string.IsNullOrWhiteSpace(rawKey)) continue;
            var key = rawKey.Trim().ToUpperInvariant();
            if (IsKeyCoveredByExecutionScope(key))
            {
                continue;
            }

            var lockPath = ComputeLockFilePath(key, lockDir);
            lock (ProcessSync)
            {
                if (HeldInCurrentProcess.Contains(lockPath))
                {
                    return true;
                }
            }

            if (!File.Exists(lockPath))
            {
                continue;
            }

            using var probe = Kernel32Native.CreateFileW(
                lockPath,
                Kernel32Native.GenericRead | Kernel32Native.GenericWrite,
                dwShareMode: 0,
                nint.Zero,
                Kernel32Native.OpenExisting,
                Kernel32Native.FileAttributeNormal | Kernel32Native.FileFlagOpenReparsePoint,
                nint.Zero);

            if (probe.IsInvalid)
            {
                var err = Marshal.GetLastWin32Error();
                if (err is Win32ErrorSharingViolation or Win32ErrorLockViolation or Win32ErrorAccessDenied)
                {
                    return true;
                }
            }
        }

        return false;
    }

    public static bool TryAcquire(
        IEnumerable<string> canonicalKeys,
        out CrossProcessTargetLeaseHandle? leaseHandle,
        out string? conflictingKey) =>
        TryAcquire(canonicalKeys, out leaseHandle, out conflictingKey, lockDirectoryOverride: null);

    public static bool TryAcquire(
        IEnumerable<string> canonicalKeys,
        out CrossProcessTargetLeaseHandle? leaseHandle,
        out string? conflictingKey,
        string? lockDirectoryOverride)
    {
        var orderedKeys = canonicalKeys
            .Where(k => !string.IsNullOrWhiteSpace(k))
            .Select(k => k.Trim().ToUpperInvariant())
            .Distinct(StringComparer.Ordinal)
            .OrderBy(k => k, StringComparer.Ordinal)
            .ToList();

        if (orderedKeys.Count == 0)
        {
            leaseHandle = new CrossProcessTargetLeaseHandle(Array.Empty<AcquiredLockEntry>(), Array.Empty<string>());
            conflictingKey = null;
            return true;
        }

        var lockDir = string.IsNullOrWhiteSpace(lockDirectoryOverride)
            ? GetDefaultLockDirectory()
            : Path.GetFullPath(lockDirectoryOverride);
        var needCreateAndAcl = !Directory.Exists(lockDir) || !AclVerifiedLockDirs.ContainsKey(lockDir);

        using var pinnedDirHandle = PipeSecurityHelper.OpenAndVerifyPinnedTrustedDirectory(
            lockDir,
            "Cross-process target lease directory",
            createAndApplyAcl: needCreateAndAcl,
            out var pinnedDirFinalPath);
        if (needCreateAndAcl)
        {
            AclVerifiedLockDirs[lockDir] = 1;
        }

        var currentUserSid = WindowsIdentity.GetCurrent().User?.Value
            ?? throw new InvalidOperationException("Unable to determine current Windows user SID for cross-process lease DACL.");
        var sddl = $"D:P(A;;FA;;;{currentUserSid})(A;;FA;;;BA)";
        if (!AdvApi32Native.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl,
                AdvApi32Native.SddlRevision1,
                out var secDescPtr,
                out _))
        {
            Win32ExceptionHelper.ThrowLastWin32Error(nameof(AdvApi32Native.ConvertStringSecurityDescriptorToSecurityDescriptorW), pinnedDirFinalPath);
        }

        var saPtr = nint.Zero;
        try
        {
            var sa = new Kernel32Native.SecurityAttributes
            {
                Length = (uint)Marshal.SizeOf<Kernel32Native.SecurityAttributes>(),
                SecurityDescriptor = secDescPtr,
                InheritHandle = false
            };
            saPtr = Marshal.AllocHGlobal(Marshal.SizeOf<Kernel32Native.SecurityAttributes>());
            Marshal.StructureToPtr(sa, saPtr, false);

            var acquired = new List<AcquiredLockEntry>(orderedKeys.Count);
            lock (ProcessSync)
            {
                try
                {
                    foreach (var key in orderedKeys)
                    {
                        var lockPath = ComputeLockFilePath(key, pinnedDirFinalPath);
                        if (HeldInCurrentProcess.Contains(lockPath))
                        {
                            ReleaseEntriesUnderLock(acquired);
                            leaseHandle = null;
                            conflictingKey = key;
                            return false;
                        }

                        var handle = Kernel32Native.CreateFileW(
                            lockPath,
                            Kernel32Native.GenericRead | Kernel32Native.GenericWrite | Kernel32Native.FileReadAttributes,
                            dwShareMode: 0, // Exclusive across ALL processes & Windows sessions!
                            saPtr,
                            OpenAlways,
                            Kernel32Native.FileAttributeNormal | Kernel32Native.FileFlagOpenReparsePoint,
                            nint.Zero);

                        if (handle.IsInvalid)
                        {
                            var err = Marshal.GetLastWin32Error();
                            handle.Dispose();
                            if (err is Win32ErrorSharingViolation or Win32ErrorLockViolation or Win32ErrorAccessDenied)
                            {
                                ReleaseEntriesUnderLock(acquired);
                                leaseHandle = null;
                                conflictingKey = key;
                                return false;
                            }

                            ReleaseEntriesUnderLock(acquired);
                            Win32ExceptionHelper.ThrowLastWin32Error("CreateFileW(CrossProcessTargetLease)", lockPath);
                        }

                        FileStream stream;
                        try
                        {
                            PipeSecurityHelper.VerifyFileHandleStrictlyInsidePinnedDirectory(handle, pinnedDirFinalPath, lockPath);
                            stream = new FileStream(handle, FileAccess.ReadWrite, bufferSize: 256, isAsync: false);
                        }
                        catch
                        {
                            handle.Dispose();
                            throw;
                        }

                        try
                        {
                            var meta = Encoding.UTF8.GetBytes(
                                $"pid={Environment.ProcessId};session={Process.GetCurrentProcess().SessionId};utc={DateTimeOffset.UtcNow:O};key={key}\n");
                            stream.SetLength(0);
                            stream.Seek(0, SeekOrigin.Begin);
                            stream.Write(meta, 0, meta.Length);
                            stream.Flush(flushToDisk: false);
                        }
                        catch
                        {
                            // Owner metadata is purely diagnostic; exclusivity is enforced by the open dwShareMode=0 handle.
                        }

                        HeldInCurrentProcess.Add(lockPath);
                        acquired.Add(new AcquiredLockEntry(lockPath, stream));
                    }
                }
                catch
                {
                    ReleaseEntriesUnderLock(acquired);
                    throw;
                }
            }

            leaseHandle = new CrossProcessTargetLeaseHandle(acquired, orderedKeys);
            conflictingKey = null;
            return true;
        }
        finally
        {
            if (saPtr != nint.Zero)
            {
                Marshal.FreeHGlobal(saPtr);
            }
            if (secDescPtr != nint.Zero)
            {
                Kernel32Native.LocalFree(secDescPtr);
            }
        }
    }

    private static void ReleaseEntriesUnderLock(List<AcquiredLockEntry> entries)
    {
        for (var i = entries.Count - 1; i >= 0; i--)
        {
            var entry = entries[i];
            try
            {
                entry.LockStream.Dispose();
            }
            catch
            {
                // Ignore dispose errors
            }
            finally
            {
                HeldInCurrentProcess.Remove(entry.LockFilePath);
            }
        }
    }

    public sealed class CrossProcessTargetLeaseHandle : IDisposable
    {
        private readonly List<AcquiredLockEntry> _entries;
        private int _state; // 0 = active, 1 = released, 2 = retained-unknown

        public IReadOnlyList<string> LockedKeys { get; }
        public IReadOnlyList<string> LockFilePaths { get; }
        public bool IsRetained => Volatile.Read(ref _state) == 2;

        internal CrossProcessTargetLeaseHandle(IReadOnlyList<AcquiredLockEntry> entries, IReadOnlyList<string> lockedKeys)
        {
            _entries = [.. entries];
            LockedKeys = lockedKeys;
            LockFilePaths = _entries.Select(e => e.LockFilePath).ToList();
        }

        /// <summary>
        /// Intentionally retains the cross-session exclusive lock file handle(s) when a writer's terminal state is
        /// <see cref="WorkerTerminalState.Unknown"/> or <see cref="WorkerTerminalState.WorkerStillRunning"/> (SR-18 &amp; SR-24),
        /// preventing concurrent mutations even across teardown until explicitly force-released or OS process exit.
        /// </summary>
        public void RetainOnUnknownTerminalState()
        {
            Interlocked.CompareExchange(ref _state, 2, 0);
        }

        /// <summary>
        /// Force-releases even a retained lease (only for explicit manual/test cleanup; never invoked automatically on shutdown).
        /// </summary>
        public void ForceRelease()
        {
            var prev = Interlocked.Exchange(ref _state, 1);
            if (prev == 1 || _entries.Count == 0)
            {
                return;
            }

            lock (ProcessSync)
            {
                ReleaseEntriesUnderLock(_entries);
            }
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

            lock (ProcessSync)
            {
                ReleaseEntriesUnderLock(_entries);
            }
        }
    }
}
