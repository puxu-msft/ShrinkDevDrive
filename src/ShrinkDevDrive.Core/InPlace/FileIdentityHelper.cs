using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;
using ShrinkDevDrive.Core.Ipc;
using ShrinkDevDrive.Core.Native;

namespace ShrinkDevDrive.Core.InPlace;

/// <summary>
/// Stable OS-level file identity retrieved directly from an open Windows file handle
/// (64-bit VolumeSerialNumber + 128-bit NTFS/ReFS FileId), immune to path rename/replacement TOCTOU.
/// </summary>
public readonly record struct FileIdentityInfo(
    ulong VolumeSerialNumber,
    ulong FileIdLow,
    ulong FileIdHigh)
{
    public bool IsValid => VolumeSerialNumber != 0 || FileIdLow != 0 || FileIdHigh != 0;

    public bool Matches(FileIdentityInfo other) =>
        IsValid
        && other.IsValid
        && VolumeSerialNumber == other.VolumeSerialNumber
        && FileIdLow == other.FileIdLow
        && FileIdHigh == other.FileIdHigh;

    public override string ToString() =>
        $"Vol=0x{VolumeSerialNumber:X16},FileId=0x{FileIdHigh:X16}{FileIdLow:X16}";
}

/// <summary>
/// Persistent FileId-keyed active transaction record stored under %LOCALAPPDATA%\ShrinkDevDrive\active-tx\
/// so an unfinished transaction blocks concurrent or re-entrant shrink attempts even across different
/// StagingDirectories or path aliases after process exit/pause (SR-01).
/// </summary>
public sealed record ActiveFileTransactionRecord(
    int Version,
    Guid TransactionId,
    ulong VolumeSerialNumber,
    ulong FileIdLow,
    ulong FileIdHigh,
    string OriginalVhdxPath,
    string WorkingVhdxPath,
    string CheckpointPath,
    string UndoJournalPath,
    string? MiniUndoJournalPath,
    DateTimeOffset CreatedUtc,
    DateTimeOffset UpdatedUtc)
{
    public const int CurrentVersion = 1;

    public FileIdentityInfo TargetFileIdentity => new(VolumeSerialNumber, FileIdLow, FileIdHigh);
}

/// <summary>
/// Cross-process named mutex lease bound to the full 256-bit SHA-256 hash of a target file's OS identity
/// (VolumeSerialNumber + 128-bit FileId), preventing concurrent transactions via path aliases, symlinks,
/// hardlinks, or separate staging directories (SR-01).
/// </summary>
public sealed class CrossProcessFileTransactionLease : IDisposable
{
    private CrossProcessTargetLease.CrossProcessTargetLeaseHandle? _leaseHandle;
    private bool _disposed;

    public FileIdentityInfo FileIdentity { get; }
    public string MutexName { get; }
    public bool IsInheritedScope { get; }

    internal CrossProcessFileTransactionLease(
        FileIdentityInfo fileIdentity,
        string mutexName,
        CrossProcessTargetLease.CrossProcessTargetLeaseHandle? leaseHandle,
        bool isInheritedScope = false)
    {
        FileIdentity = fileIdentity;
        MutexName = mutexName;
        _leaseHandle = leaseHandle;
        IsInheritedScope = isInheritedScope;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }
        _disposed = true;
        var handle = Interlocked.Exchange(ref _leaseHandle, null);
        handle?.Dispose();
    }
}

public static class FileIdentityHelper
{
    private const int FileRenameInfoClass = 3;
    private const uint InvalidFileAttributes = 0xFFFF_FFFFu;
    private const uint FileAttributeDirectory = 0x0000_0010u;
    internal const int ErrorFileNotFound = 2;
    internal const int ErrorPathNotFound = 3;
    internal const int ErrorAccessDenied = 5;

    internal enum PathExistenceProbeResult
    {
        ExistsFile = 0,
        ExistsDirectory = 1,
        NotFound = 2,
        AccessOrIoError = 3
    }

    [DllImport(Kernel32Native.DllName, CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    private static extern uint GetFileAttributesW(string lpFileName);

    [DllImport(Kernel32Native.DllName, CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    private static extern uint GetFinalPathNameByHandleW(
        SafeFileHandle hFile,
        [Out] char[] lpszFilePath,
        uint cchFilePath,
        uint dwFlags);

    [DllImport(Kernel32Native.DllName, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFileInformationByHandle(
        SafeFileHandle hFile,
        int fileInformationClass,
        nint lpFileInformation,
        uint dwBufferSize);

    public static FileIdentityInfo GetFromHandle(SafeFileHandle handle)
    {
        ArgumentNullException.ThrowIfNull(handle);
        if (handle.IsInvalid || handle.IsClosed)
        {
            return default;
        }

        if (Kernel32Native.GetFileInformationByHandleEx(
                handle,
                Kernel32Native.FileIdInfoClass,
                out Kernel32Native.FileIdInfoNative info,
                (uint)Marshal.SizeOf<Kernel32Native.FileIdInfoNative>()))
        {
            return new FileIdentityInfo(info.VolumeSerialNumber, info.FileId.Low, info.FileId.High);
        }

        return default;
    }

    /// <summary>
    /// Fail-closed OS file identity query on an open handle (SR-01): throws if the OS cannot
    /// produce a non-empty VolumeSerialNumber + 128-bit FileId.
    /// </summary>
    public static FileIdentityInfo GetRequiredFromHandle(SafeFileHandle handle, string? pathForDiagnostics = null)
    {
        var id = GetFromHandle(handle);
        if (!id.IsValid)
        {
            var err = Marshal.GetLastWin32Error();
            throw new InvalidOperationException(
                $"Failed to query stable OS file identity for '{pathForDiagnostics ?? "<handle>"}' (Win32Error={err}); refusing to continue write path without verified file identity (SR-01).");
        }
        return id;
    }

    public static FileIdentityInfo TryGetFromPath(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
        {
            return default;
        }

        try
        {
            using var handle = Kernel32Native.CreateFileW(
                Path.GetFullPath(filePath),
                Kernel32Native.FileReadAttributes,
                Kernel32Native.FileShareAll,
                nint.Zero,
                Kernel32Native.OpenExisting,
                Kernel32Native.FileFlagBackupSemantics,
                nint.Zero);
            return handle.IsInvalid ? default : GetFromHandle(handle);
        }
        catch
        {
            return default;
        }
    }

    /// <summary>
    /// Fail-closed OS file identity query from a path (SR-01): throws if the file does not exist or
    /// its stable VolumeSerialNumber + 128-bit FileId cannot be obtained.
    /// </summary>
    public static FileIdentityInfo GetRequiredFromPath(string filePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        var full = Path.GetFullPath(filePath);
        if (!File.Exists(full))
        {
            throw new FileNotFoundException($"Cannot query stable file identity; file not found: '{full}'.", full);
        }

        using var handle = Kernel32Native.CreateFileW(
            full,
            Kernel32Native.FileReadAttributes,
            Kernel32Native.FileShareAll,
            nint.Zero,
            Kernel32Native.OpenExisting,
            Kernel32Native.FileFlagBackupSemantics,
            nint.Zero);
        if (handle.IsInvalid)
        {
            var err = Marshal.GetLastWin32Error();
            throw new InvalidOperationException(
                $"Failed to open '{full}' for OS file identity verification (Win32Error={err}); refusing write path (SR-01).");
        }
        return GetRequiredFromHandle(handle, full);
    }

    /// <summary>
    /// Formats a valid <see cref="FileIdentityInfo"/> into the unified canonical identity key
    /// (<c>FID:&lt;vol&gt;:&lt;hi&gt;:&lt;lo&gt;</c>) shared by App, Worker, CLI, Recovery, and in-place storage engines (SR-01 &amp; SR-24).
    /// </summary>
    public static string FormatCanonicalIdentityKey(FileIdentityInfo identity)
    {
        if (!identity.IsValid)
        {
            throw new InvalidOperationException("Cannot format canonical identity key for an invalid FileIdentityInfo (SR-01).");
        }

        return $"FID:{identity.VolumeSerialNumber:X16}:{identity.FileIdHigh:X16}:{identity.FileIdLow:X16}";
    }

    /// <summary>
    /// Computes the full 64-hex-character (256-bit) SHA-256 hash of a stable <see cref="FileIdentityInfo"/>
    /// (zero 32-bit truncation) for unified cross-process transaction lease names (SR-01 &amp; SR-24).
    /// </summary>
    public static string ComputeFullIdentityHash(FileIdentityInfo identity)
    {
        var canonicalKey = FormatCanonicalIdentityKey(identity);
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(canonicalKey));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    /// <summary>
    /// Computes the unified cross-process named mutex identifier (<c>Local\ShrinkDevDrive.Lease.&lt;64-hex-sha256&gt;</c>)
    /// shared across AppBridgeDispatcher, CLI, WorkerIpcHandler, and ReFsInPlaceShrinker (SR-01 &amp; SR-24).
    /// </summary>
    public static string ComputeCanonicalLeaseMutexName(string canonicalKey)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(canonicalKey);
        var normalized = canonicalKey.Trim().ToUpperInvariant();
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(normalized))).ToLowerInvariant();
        return $@"Local\ShrinkDevDrive.Lease.{hash}";
    }

    public static string GetCrossProcessLeaseMutexName(FileIdentityInfo identity) =>
        ComputeCanonicalLeaseMutexName(FormatCanonicalIdentityKey(identity));

    /// <summary>
    /// Acquires a non-blocking cross-process named lease bound to the target file's unified 256-bit OS identity
    /// mutex (<c>Local\ShrinkDevDrive.Lease.&lt;sha256&gt;</c>, SR-01 &amp; SR-24).
    /// Fails immediately if another process/session/alias already holds an active operation or transaction on the
    /// same underlying file, unless <paramref name="allowInheritedExecutionScope"/> is true and the enclosing
    /// authenticated App/Worker/CLI command already holds the exact same lease key.
    /// </summary>
    public static CrossProcessFileTransactionLease AcquireCrossProcessTransactionLease(
        FileIdentityInfo identity,
        string? pathForDiagnostics = null,
        bool allowInheritedExecutionScope = false)
    {
        if (!identity.IsValid)
        {
            throw new InvalidOperationException(
                $"Refusing to acquire transaction lease for '{pathForDiagnostics ?? "<unknown>"}': stable OS file identity is missing (SR-01).");
        }

        var canonicalKey = FormatCanonicalIdentityKey(identity);
        var mutexName = ComputeCanonicalLeaseMutexName(canonicalKey);

        if (allowInheritedExecutionScope && CrossProcessTargetLease.IsKeyCoveredByExecutionScope(canonicalKey))
        {
            return new CrossProcessFileTransactionLease(identity, mutexName, leaseHandle: null, isInheritedScope: true);
        }

        if (!CrossProcessTargetLease.TryAcquire([canonicalKey], out var leaseHandle, out _))
        {
            throw new InvalidOperationException(
                $"Refusing to start concurrent transaction on '{pathForDiagnostics ?? identity.ToString()}': " +
                $"another ShrinkDevDrive operation already holds an active cross-process lease ({mutexName}) on this underlying file ({identity}).");
        }

        return new CrossProcessFileTransactionLease(identity, mutexName, leaseHandle, isInheritedScope: false);
    }

    /// <summary>
    /// Opens an exclusive FileShare.None stream with GenericRead | GenericWrite | DeleteAccess so the caller can
    /// validate VHDX geometry, persist the recovery anchor, rename to the isolated working path IN-HANDLE via
    /// <see cref="RenameOpenHandleSameDirectory"/>, and continue writing without EVER releasing the exclusive lock (SR-01 &amp; R2-02).
    /// </summary>
    internal static FileStream OpenExclusiveStreamWithRenameRight(string fullPath)
    {
        var handle = Kernel32Native.CreateFileW(
            fullPath,
            Kernel32Native.GenericRead | Kernel32Native.GenericWrite | Kernel32Native.DeleteAccess,
            dwShareMode: 0, // FileShare.None
            nint.Zero,
            Kernel32Native.OpenExisting,
            Kernel32Native.FileAttributeNormal,
            nint.Zero);
        if (handle.IsInvalid)
        {
            var err = Marshal.GetLastWin32Error();
            handle.Dispose();
            throw new IOException($"Could not open '{fullPath}' exclusively with rename access (Win32Error={err}).", Marshal.GetHRForLastWin32Error());
        }

        try
        {
            return new FileStream(handle, FileAccess.ReadWrite, bufferSize: 4096, isAsync: false);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Atomically renames an already-open exclusive handle to a new filename in the SAME directory
    /// without closing or releasing FileShare.None (uses Win32 SetFileInformationByHandle FileRenameInfo,
    /// ReplaceIfExists = false) so no external process can swap or mount the target mid-rename (SR-01).
    /// </summary>
    internal static void RenameOpenHandleSameDirectory(SafeFileHandle handle, string destinationFullPath)
    {
        ArgumentNullException.ThrowIfNull(handle);
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationFullPath);

        var fullDest = Path.GetFullPath(destinationFullPath);
        var nameBytes = Encoding.Unicode.GetBytes(fullDest);
        // x64/x86 FILE_RENAME_INFO layout:
        // offset 0: BOOLEAN ReplaceIfExists (1 byte + padding to IntPtr.Size)
        // offset IntPtr.Size: HANDLE RootDirectory (IntPtr.Size bytes; 0 => FileName is full DOS path)
        // offset 2 * IntPtr.Size: DWORD FileNameLength (4 bytes, in bytes, excluding null terminator)
        // offset 2 * IntPtr.Size + 4: WCHAR FileName[]
        var headerSize = IntPtr.Size * 2 + 4;
        var totalSize = headerSize + nameBytes.Length + 2; // include trailing UTF-16 NUL
        var buf = Marshal.AllocHGlobal(totalSize);
        try
        {
            unsafe
            {
                new Span<byte>((void*)buf, totalSize).Clear();
                var span = new Span<byte>((void*)buf, totalSize);
                span[0] = 0; // ReplaceIfExists = FALSE (fail if destination exists)
                System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(span.Slice(IntPtr.Size * 2, 4), (uint)nameBytes.Length);
                nameBytes.CopyTo(span.Slice(headerSize));
            }

            if (!SetFileInformationByHandle(handle, FileRenameInfoClass, buf, (uint)totalSize))
            {
                var err = Marshal.GetLastWin32Error();
                throw new IOException(
                    $"Atomic in-handle rename to '{fullDest}' failed (Win32Error={err}).",
                    Marshal.GetHRForLastWin32Error());
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    private static readonly JsonSerializerOptions ActiveTxJsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    internal const string TestStateDirectoryEnvVarName = "SHRINKDEVDRIVE_TEST_STATE_DIR";

    private static readonly AsyncLocal<string?> ActiveTransactionIndexDirectoryOverrideLocal = new();
    private static readonly AsyncLocal<Func<string, bool>?> DirectoryFlushOverrideLocal = new();
    private static readonly AsyncLocal<Func<string, (PathExistenceProbeResult Result, int Win32Error)>?> PathExistenceProbeOverrideLocal = new();
    private static readonly AsyncLocal<Func<string, ulong>?> StrictFreeSpaceOverrideLocal = new();
    private static readonly AsyncLocal<Func<string, (bool Ok, string? VolumeGuidRoot, ulong VolumeSerial)>?> VolumeIdentityOverrideLocal = new();
    internal static readonly TimeSpan DefaultStaleActiveTransactionGracePeriod = TimeSpan.FromMinutes(30);
    private static readonly TimeSpan ThrottledPruneInterval = TimeSpan.FromMinutes(5);
    private static long _lastDefaultDirPruneUtcTicks;

    /// <summary>
    /// Optional process-wide default active-transaction index directory override used by the test harness
    /// so tests (including threads spawned with <see cref="ExecutionContext.SuppressFlow"/>) never pollute
    /// the user's real <c>%LOCALAPPDATA%\ShrinkDevDrive\active-tx</c> directory.
    /// </summary>
    internal static string? ProcessDefaultActiveTransactionIndexDirectoryOverride { get; set; }

    internal static string? ActiveTransactionIndexDirectoryOverrideForTest
    {
        get => ActiveTransactionIndexDirectoryOverrideLocal.Value;
        set => ActiveTransactionIndexDirectoryOverrideLocal.Value = value;
    }

    /// <summary>
    /// Resolves an isolated state subdirectory (such as <c>locks</c> or <c>active-tx</c>) from
    /// <see cref="TestStateDirectoryEnvVarName"/> when test suites spawn real <c>shrinkdevdrive.exe</c>
    /// child processes. Only accepts a strictly non-reparse subdirectory beneath <see cref="Path.GetTempPath"/>.
    /// </summary>
    internal static string? TryResolveValidatedTempTestStateSubdirectory(string subDirectoryName, string? rawStateRootOverride = null)
    {
        if (string.IsNullOrWhiteSpace(subDirectoryName)
            || subDirectoryName.IndexOfAny(['\\', '/', ':']) >= 0
            || subDirectoryName is "." or "..")
        {
            return null;
        }

        var rawRoot = rawStateRootOverride ?? Environment.GetEnvironmentVariable(TestStateDirectoryEnvVarName);
        if (string.IsNullOrWhiteSpace(rawRoot))
        {
            return null;
        }

        try
        {
            var trimmed = rawRoot.Trim();
            if (!Path.IsPathFullyQualified(trimmed))
            {
                return null;
            }

            var tempRoot = Path.GetFullPath(Path.GetTempPath())
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            var fullRoot = Path.GetFullPath(trimmed)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

            if (!fullRoot.StartsWith(tempRoot + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            // Reject any existing reparse point along the path under %TEMP%.
            var current = fullRoot;
            while (!string.IsNullOrEmpty(current)
                   && current.Length > tempRoot.Length
                   && current.StartsWith(tempRoot + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            {
                var attrs = GetFileAttributesW(current);
                if (attrs != InvalidFileAttributes && (attrs & Kernel32Native.FileAttributeReparsePoint) != 0)
                {
                    return null;
                }
                current = Path.GetDirectoryName(current);
            }

            var subPath = Path.Combine(fullRoot, subDirectoryName);
            var subAttrs = GetFileAttributesW(subPath);
            if (subAttrs != InvalidFileAttributes && (subAttrs & Kernel32Native.FileAttributeReparsePoint) != 0)
            {
                return null;
            }

            return subPath;
        }
        catch
        {
            return null;
        }
    }

    internal static Func<string, bool>? DirectoryFlushOverrideForTest
    {
        get => DirectoryFlushOverrideLocal.Value;
        set => DirectoryFlushOverrideLocal.Value = value;
    }

    internal static Func<string, (PathExistenceProbeResult Result, int Win32Error)>? PathExistenceProbeOverrideForTest
    {
        get => PathExistenceProbeOverrideLocal.Value;
        set => PathExistenceProbeOverrideLocal.Value = value;
    }

    internal static Func<string, ulong>? StrictFreeSpaceOverrideForTest
    {
        get => StrictFreeSpaceOverrideLocal.Value;
        set => StrictFreeSpaceOverrideLocal.Value = value;
    }

    internal static Func<string, (bool Ok, string? VolumeGuidRoot, ulong VolumeSerial)>? VolumeIdentityOverrideForTest
    {
        get => VolumeIdentityOverrideLocal.Value;
        set => VolumeIdentityOverrideLocal.Value = value;
    }

    /// <summary>
    /// SR-01: Exact Win32 existence probe using GetFileAttributesW.
    /// Treats ONLY explicit ERROR_FILE_NOT_FOUND (2) and ERROR_PATH_NOT_FOUND (3) as NotFound;
    /// NEVER swallows ERROR_ACCESS_DENIED (5) or other I/O failures as non-existent!
    /// </summary>
    internal static PathExistenceProbeResult ProbePathExistence(string path, out int win32Error)
    {
        win32Error = 0;
        if (string.IsNullOrWhiteSpace(path))
        {
            win32Error = ErrorPathNotFound;
            return PathExistenceProbeResult.NotFound;
        }

        var fullPath = Path.GetFullPath(path);
        if (PathExistenceProbeOverrideForTest is { } testOverride)
        {
            var (res, err) = testOverride(fullPath);
            win32Error = err;
            return res;
        }

        var attrs = GetFileAttributesW(fullPath);
        if (attrs != InvalidFileAttributes)
        {
            return (attrs & FileAttributeDirectory) != 0
                ? PathExistenceProbeResult.ExistsDirectory
                : PathExistenceProbeResult.ExistsFile;
        }

        win32Error = Marshal.GetLastWin32Error();
        if (win32Error is ErrorFileNotFound or ErrorPathNotFound)
        {
            return PathExistenceProbeResult.NotFound;
        }

        return PathExistenceProbeResult.AccessOrIoError;
    }

    private static Exception CreatePathProbeException(string path, int win32Error, string purpose)
    {
        var msg = $"Failed to probe {purpose} '{path}' (Win32Error={win32Error}); refusing to treat access/IO error as non-existent (SR-01).";
        return win32Error == ErrorAccessDenied
            ? new UnauthorizedAccessException(msg)
            : new IOException(msg);
    }

    /// <summary>
    /// Durable flush of a directory's metadata/entries via FlushFileBuffers on an open directory handle (SR-03).
    /// Throws <see cref="IOException"/> if the directory cannot be opened for write-flush or FlushFileBuffers fails.
    /// </summary>
    public static void FlushDirectoryMetadataOrThrow(string directoryPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directoryPath);
        var fullDir = Path.GetFullPath(directoryPath);
        if (!Directory.Exists(fullDir))
        {
            throw new DirectoryNotFoundException($"Cannot flush metadata for non-existent directory '{fullDir}' (SR-03).");
        }

        if (DirectoryFlushOverrideForTest is { } testOverride)
        {
            if (!testOverride(fullDir))
            {
                throw new IOException($"Directory metadata FlushFileBuffers failed for '{fullDir}' (injected test failure, SR-03).");
            }
            return;
        }

        using var dirHandle = Kernel32Native.CreateFileW(
            fullDir,
            Kernel32Native.GenericWrite,
            Kernel32Native.FileShareAll,
            nint.Zero,
            Kernel32Native.OpenExisting,
            Kernel32Native.FileFlagBackupSemantics,
            nint.Zero);
        if (dirHandle.IsInvalid)
        {
            var err = Marshal.GetLastWin32Error();
            throw new IOException(
                $"Failed to open directory '{fullDir}' for durable metadata FlushFileBuffers (Win32Error={err}, SR-03).",
                Marshal.GetHRForLastWin32Error());
        }

        if (!Kernel32Native.FlushFileBuffers(dirHandle))
        {
            var err = Marshal.GetLastWin32Error();
            throw new IOException(
                $"FlushFileBuffers failed for directory '{fullDir}' (Win32Error={err}, SR-03).",
                Marshal.GetHRForLastWin32Error());
        }
    }

    /// <summary>
    /// Best-effort durable flush of a directory's metadata/entries via FlushFileBuffers on an open directory handle (SR-03).
    /// Returns true if the OS flushed the directory handle; returns false if opening or flushing failed.
    /// Prefer <see cref="FlushDirectoryMetadataOrThrow"/> in transactional commit/recovery paths.
    /// </summary>
    public static bool TryFlushDirectoryMetadata(string directoryPath)
    {
        if (string.IsNullOrWhiteSpace(directoryPath) || !Directory.Exists(directoryPath))
        {
            return false;
        }

        try
        {
            FlushDirectoryMetadataOrThrow(directoryPath);
            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Returns the persistent directory storing FileId-keyed active transaction index records (SR-01).
    /// Defaults to %LOCALAPPDATA%\ShrinkDevDrive\active-tx and supports isolated test injection.
    /// </summary>
    public static string GetActiveTransactionIndexDirectory()
    {
        if (!string.IsNullOrWhiteSpace(ActiveTransactionIndexDirectoryOverrideForTest))
        {
            return Path.GetFullPath(ActiveTransactionIndexDirectoryOverrideForTest);
        }

        if (!string.IsNullOrWhiteSpace(ProcessDefaultActiveTransactionIndexDirectoryOverride))
        {
            return Path.GetFullPath(ProcessDefaultActiveTransactionIndexDirectoryOverride);
        }

        if (TryResolveValidatedTempTestStateSubdirectory("active-tx") is { } envIsolatedDir)
        {
            return envIsolatedDir;
        }

        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(localAppData))
        {
            localAppData = Path.GetTempPath();
        }
        return Path.Combine(localAppData, "ShrinkDevDrive", "active-tx");
    }

    public static string GetActiveTransactionIndexPath(FileIdentityInfo identity)
    {
        var hash = ComputeFullIdentityHash(identity);
        return Path.Combine(GetActiveTransactionIndexDirectory(), $"tx-{hash}.json");
    }

    /// <summary>
    /// Reads the persistent FileId-keyed active transaction record if present (SR-01).
    /// Fail-closed: treats ONLY explicit ERROR_FILE_NOT_FOUND / ERROR_PATH_NOT_FOUND as absent;
    /// throws immediately on ERROR_ACCESS_DENIED or any other probe error instead of misreporting absent!
    /// If the index file exists but is unreadable, corrupt, or bound to a different FileId,
    /// returns true with a non-null <paramref name="error"/> so callers refuse to start a new transaction.
    /// </summary>
    public static bool TryGetActiveTransaction(
        FileIdentityInfo identity,
        out ActiveFileTransactionRecord? record,
        out string? error)
    {
        record = null;
        error = null;
        if (!identity.IsValid)
        {
            return false;
        }

        var indexPath = GetActiveTransactionIndexPath(identity);
        var probe = ProbePathExistence(indexPath, out var probeErr);
        if (probe == PathExistenceProbeResult.NotFound)
        {
            // Verify parent directory itself didn't fail with ERROR_ACCESS_DENIED (on Windows, probing a file inside
            // an ACL-denied parent directory can sometimes surface ERROR_ACCESS_DENIED directly or via parent check).
            var parentDir = Path.GetDirectoryName(indexPath);
            if (!string.IsNullOrWhiteSpace(parentDir))
            {
                var parentProbe = ProbePathExistence(parentDir, out var parentErr);
                if (parentProbe == PathExistenceProbeResult.AccessOrIoError)
                {
                    throw CreatePathProbeException(parentDir, parentErr, "active-transaction index directory");
                }
            }
            return false;
        }
        if (probe == PathExistenceProbeResult.AccessOrIoError)
        {
            throw CreatePathProbeException(indexPath, probeErr, "persistent active-transaction index");
        }
        if (probe == PathExistenceProbeResult.ExistsDirectory)
        {
            error = $"Persistent active-transaction index path '{indexPath}' is unexpectedly a directory (SR-01).";
            return true;
        }

        try
        {
            var json = File.ReadAllText(indexPath);
            var parsed = JsonSerializer.Deserialize<ActiveFileTransactionRecord>(json, ActiveTxJsonOptions);
            if (parsed is null || parsed.Version != ActiveFileTransactionRecord.CurrentVersion || parsed.TransactionId == Guid.Empty)
            {
                error = $"Persistent active-transaction index '{indexPath}' is corrupted or has an unsupported version.";
                return true;
            }
            if (!parsed.TargetFileIdentity.Matches(identity))
            {
                error = $"Persistent active-transaction index '{indexPath}' FileId ({parsed.TargetFileIdentity}) does not match queried identity ({identity}).";
                return true;
            }
            record = parsed;
            return true;
        }
        catch (Exception ex)
        {
            error = $"Failed to read persistent active-transaction index '{indexPath}': {ex.Message}";
            return true;
        }
    }

    /// <summary>
    /// Verifies whether any transaction artifact recorded in <paramref name="record"/> still exists or resides
    /// in a currently inaccessible directory / failed probe (fail-closed against offline staging or ACL errors, SR-01).
    /// </summary>
    public static bool HasUnresolvedArtifactsForActiveTransaction(
        ActiveFileTransactionRecord record,
        out IReadOnlyList<string> remainingArtifacts,
        out string? inaccessibleReason)
    {
        ArgumentNullException.ThrowIfNull(record);
        var remaining = new List<string>();
        string? inaccessible = null;

        void ProbeArtifact(string? path, bool checkParentAccessibility)
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                return;
            }
            var full = Path.GetFullPath(path);
            var probe = ProbePathExistence(full, out var probeErr);
            if (probe is PathExistenceProbeResult.ExistsFile or PathExistenceProbeResult.ExistsDirectory)
            {
                remaining.Add(full);
                return;
            }
            if (probe == PathExistenceProbeResult.AccessOrIoError)
            {
                inaccessible ??= $"Artifact '{full}' for prior transaction {record.TransactionId} could not be probed (Win32Error={probeErr}); refusing to treat access/IO error as cleaned up (SR-01).";
                return;
            }
            if (checkParentAccessibility)
            {
                var dir = Path.GetDirectoryName(full);
                if (string.IsNullOrWhiteSpace(dir))
                {
                    inaccessible ??= $"Staging/artifact directory for '{full}' (prior transaction {record.TransactionId}) is invalid; refusing to assume cleanup completed (SR-01).";
                    return;
                }
                var dirProbe = ProbePathExistence(dir, out var dirErr);
                if (dirProbe != PathExistenceProbeResult.ExistsDirectory)
                {
                    inaccessible ??= dirProbe == PathExistenceProbeResult.AccessOrIoError
                        ? $"Staging/artifact directory '{dir}' for prior transaction {record.TransactionId} failed access probe (Win32Error={dirErr}); refusing to assume cleanup completed (SR-01)."
                        : $"Staging/artifact directory '{dir}' for prior transaction {record.TransactionId} is inaccessible; refusing to assume cleanup completed (SR-01).";
                }
            }
        }

        ProbeArtifact(record.CheckpointPath, checkParentAccessibility: true);
        ProbeArtifact(record.UndoJournalPath, checkParentAccessibility: true);
        ProbeArtifact(record.MiniUndoJournalPath, checkParentAccessibility: true);
        if (!string.IsNullOrWhiteSpace(record.WorkingVhdxPath)
            && !string.Equals(Path.GetFullPath(record.WorkingVhdxPath), Path.GetFullPath(record.OriginalVhdxPath), StringComparison.OrdinalIgnoreCase))
        {
            ProbeArtifact(record.WorkingVhdxPath, checkParentAccessibility: true);
        }

        inaccessibleReason = inaccessible;
        remainingArtifacts = remaining;
        return remaining.Count > 0 || inaccessibleReason is not null;
    }

    /// <summary>
    /// Atomically persists or updates the FileId-keyed active transaction index entry (SR-01).
    /// Refuses to overwrite a live or corrupted index entry belonging to a different transaction.
    /// </summary>
    public static void RegisterActiveTransaction(ActiveFileTransactionRecord record, bool allowSameTransactionUpdate = false)
    {
        ArgumentNullException.ThrowIfNull(record);
        if (!record.TargetFileIdentity.IsValid || record.TransactionId == Guid.Empty)
        {
            throw new InvalidOperationException("Cannot register active transaction without valid TargetFileIdentity and TransactionId (SR-01).");
        }

        if (TryGetActiveTransaction(record.TargetFileIdentity, out var existing, out var readErr))
        {
            if (readErr is not null)
            {
                throw new InvalidOperationException(
                    $"Refusing to start transaction {record.TransactionId}: {readErr} Inspect and resolve manually before starting a new shrink (SR-01).");
            }
            if (existing is not null && existing.TransactionId != record.TransactionId)
            {
                if (HasUnresolvedArtifactsForActiveTransaction(existing, out var artifacts, out var inaccessible))
                {
                    var detail = inaccessible ?? $"remaining artifact(s): {string.Join(", ", artifacts)}";
                    throw new InvalidOperationException(
                        $"Refusing to start a new shrink on '{record.OriginalVhdxPath}': persistent FileId index ({record.TargetFileIdentity}) " +
                        $"records an unfinished transaction {existing.TransactionId} ({detail}). " +
                        $"Use '--resume' with '{existing.CheckpointPath}' or 'recover' before starting a new shrink (SR-01).");
                }
            }
            else if (existing is not null && existing.TransactionId == record.TransactionId && !allowSameTransactionUpdate)
            {
                throw new InvalidOperationException(
                    $"Active transaction {record.TransactionId} is already registered for {record.TargetFileIdentity}.");
            }
        }

        var indexPath = GetActiveTransactionIndexPath(record.TargetFileIdentity);
        var dir = Path.GetDirectoryName(indexPath)!;
        Directory.CreateDirectory(dir);

        var tmpPath = $"{indexPath}.{record.TransactionId:N}.tmp";
        var bytes = JsonSerializer.SerializeToUtf8Bytes(record, ActiveTxJsonOptions);
        using (var fs = new FileStream(tmpPath, FileMode.Create, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        {
            fs.Write(bytes);
            fs.Flush(flushToDisk: true);
        }

        File.Move(tmpPath, indexPath, overwrite: true);
        FlushDirectoryMetadataOrThrow(dir);
    }

    /// <summary>
    /// Removes the FileId-keyed active transaction index entry only when it belongs to <paramref name="expectedTransactionId"/> (SR-01).
    /// </summary>
    public static void UnregisterActiveTransaction(FileIdentityInfo identity, Guid expectedTransactionId)
    {
        if (!identity.IsValid)
        {
            return;
        }

        var indexPath = GetActiveTransactionIndexPath(identity);
        var probe = ProbePathExistence(indexPath, out var probeErr);
        if (probe == PathExistenceProbeResult.NotFound)
        {
            return;
        }
        if (probe == PathExistenceProbeResult.AccessOrIoError)
        {
            throw CreatePathProbeException(indexPath, probeErr, "persistent active-transaction index during unregister");
        }

        if (expectedTransactionId != Guid.Empty
            && TryGetActiveTransaction(identity, out var existing, out var err))
        {
            if (err is not null || (existing is not null && existing.TransactionId != expectedTransactionId))
            {
                return;
            }
        }

        File.Delete(indexPath);
        var dir = Path.GetDirectoryName(indexPath);
        if (!string.IsNullOrEmpty(dir))
        {
            TryFlushDirectoryMetadata(dir);
        }
    }

    /// <summary>
    /// Safely prunes stale active-transaction index files (<c>tx-*.json</c>) whose recorded target VHDX and all
    /// sidecar artifact paths (<c>OriginalVhdxPath</c>, <c>WorkingVhdxPath</c>, <c>CheckpointPath</c>,
    /// <c>UndoJournalPath</c>, <c>MiniUndoJournalPath</c>) are ALL provably absent
    /// (<c>ERROR_FILE_NOT_FOUND</c> / <c>ERROR_PATH_NOT_FOUND</c> on an online, accessible volume root),
    /// AND whose record either exceeds <paramref name="gracePeriod"/> or points into an explicitly deleted
    /// subdirectory beneath the OS temporary folder.
    /// Fail-closed: NEVER deletes corrupt/unreadable records, filename-mismatched records, records whose drive
    /// root is offline/inaccessible, records where any probe returns access/IO error, or records where any
    /// single referenced path still exists on disk (SR-01).
    /// </summary>
    public static int PruneStaleActiveTransactionRecords(
        TimeSpan? gracePeriod = null,
        DateTimeOffset? nowUtc = null)
    {
        var dir = GetActiveTransactionIndexDirectory();
        if (ProbePathExistence(dir, out _) != PathExistenceProbeResult.ExistsDirectory)
        {
            return 0;
        }

        string[] indexFiles;
        try
        {
            indexFiles = Directory.GetFiles(dir, "tx-*.json", SearchOption.TopDirectoryOnly);
        }
        catch
        {
            return 0;
        }

        if (indexFiles.Length == 0)
        {
            return 0;
        }

        var effectiveNow = nowUtc ?? DateTimeOffset.UtcNow;
        var effectiveGrace = gracePeriod ?? DefaultStaleActiveTransactionGracePeriod;
        var pruned = 0;

        foreach (var indexPath in indexFiles)
        {
            if (!CanSafelyPruneActiveTransactionIndex(indexPath, effectiveNow, effectiveGrace))
            {
                continue;
            }

            try
            {
                File.Delete(indexPath);
                pruned++;
            }
            catch
            {
                // Best-effort cleanup: never fail caller if file was concurrently deleted or locked.
            }
        }

        if (pruned > 0)
        {
            TryFlushDirectoryMetadata(dir);
        }

        return pruned;
    }

    /// <summary>
    /// Low-frequency best-effort wrapper invoked before transaction startup and after clean completion
    /// so stale active-transaction index entries do not accumulate unboundedly in %LOCALAPPDATA%.
    /// </summary>
    internal static int TryPruneStaleActiveTransactionRecordsThrottled()
    {
        try
        {
            var isUsingDefaultUserDir = string.IsNullOrWhiteSpace(ActiveTransactionIndexDirectoryOverrideForTest)
                && string.IsNullOrWhiteSpace(ProcessDefaultActiveTransactionIndexDirectoryOverride)
                && TryResolveValidatedTempTestStateSubdirectory("active-tx") is null;

            if (isUsingDefaultUserDir)
            {
                var nowTicks = DateTimeOffset.UtcNow.UtcTicks;
                var lastTicks = Volatile.Read(ref _lastDefaultDirPruneUtcTicks);
                if (lastTicks != 0 && (nowTicks - lastTicks) < ThrottledPruneInterval.Ticks)
                {
                    return 0;
                }
                if (Interlocked.CompareExchange(ref _lastDefaultDirPruneUtcTicks, nowTicks, lastTicks) != lastTicks)
                {
                    return 0;
                }
            }

            return PruneStaleActiveTransactionRecords();
        }
        catch
        {
            return 0;
        }
    }

    private static bool CanSafelyPruneActiveTransactionIndex(
        string indexPath,
        DateTimeOffset nowUtc,
        TimeSpan gracePeriod)
    {
        ActiveFileTransactionRecord? parsed;
        DateTimeOffset fileLastWriteUtc;
        try
        {
            if (ProbePathExistence(indexPath, out _) != PathExistenceProbeResult.ExistsFile)
            {
                return false;
            }

            fileLastWriteUtc = new DateTimeOffset(File.GetLastWriteTimeUtc(indexPath), TimeSpan.Zero);
            var json = File.ReadAllText(indexPath);
            parsed = JsonSerializer.Deserialize<ActiveFileTransactionRecord>(json, ActiveTxJsonOptions);
        }
        catch
        {
            // Preserve unreadable/corrupt active-tx records fail-closed for manual inspection (SR-01).
            return false;
        }

        if (parsed is null
            || parsed.Version != ActiveFileTransactionRecord.CurrentVersion
            || parsed.TransactionId == Guid.Empty
            || !parsed.TargetFileIdentity.IsValid
            || string.IsNullOrWhiteSpace(parsed.OriginalVhdxPath))
        {
            return false;
        }

        var expectedFileName = $"tx-{ComputeFullIdentityHash(parsed.TargetFileIdentity)}.json";
        if (!string.Equals(Path.GetFileName(indexPath), expectedFileName, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var recordTimestamp = parsed.UpdatedUtc != default
            ? parsed.UpdatedUtc
            : parsed.CreatedUtc;
        var latestTimestamp = recordTimestamp > fileLastWriteUtc ? recordTimestamp : fileLastWriteUtc;
        var pastGrace = gracePeriod <= TimeSpan.Zero || (nowUtc - latestTimestamp) >= gracePeriod;
        var deletedTempDir = IsInExplicitlyDeletedTempSubdirectory(parsed.OriginalVhdxPath);
        if (!pastGrace && !deletedTempDir)
        {
            return false;
        }

        return IsPathProvablyAbsentOnOnlineVolume(parsed.OriginalVhdxPath)
            && IsOptionalPathProvablyAbsentOnOnlineVolume(parsed.WorkingVhdxPath)
            && IsOptionalPathProvablyAbsentOnOnlineVolume(parsed.CheckpointPath)
            && IsOptionalPathProvablyAbsentOnOnlineVolume(parsed.UndoJournalPath)
            && IsOptionalPathProvablyAbsentOnOnlineVolume(parsed.MiniUndoJournalPath);
    }

    private static bool IsInExplicitlyDeletedTempSubdirectory(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        try
        {
            var tempRoot = Path.GetFullPath(Path.GetTempPath())
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                + Path.DirectorySeparatorChar;
            if (ProbePathExistence(tempRoot, out _) != PathExistenceProbeResult.ExistsDirectory)
            {
                return false;
            }

            var fullPath = Path.GetFullPath(path);
            var dir = Path.GetDirectoryName(fullPath);
            if (string.IsNullOrWhiteSpace(dir))
            {
                return false;
            }

            // Must reside inside a dedicated subdirectory strictly beneath %TEMP% (never %TEMP% itself).
            if (!dir.StartsWith(tempRoot, StringComparison.OrdinalIgnoreCase) || dir.Length <= tempRoot.Length)
            {
                return false;
            }

            var probe = ProbePathExistence(dir, out var err);
            return probe == PathExistenceProbeResult.NotFound
                && err is ErrorFileNotFound or ErrorPathNotFound;
        }
        catch
        {
            return false;
        }
    }

    private static bool IsOptionalPathProvablyAbsentOnOnlineVolume(string? path)
        => string.IsNullOrWhiteSpace(path) || IsPathProvablyAbsentOnOnlineVolume(path);

    private static bool IsPathProvablyAbsentOnOnlineVolume(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        string fullPath;
        string? root;
        try
        {
            fullPath = Path.GetFullPath(path);
            root = Path.GetPathRoot(fullPath);
        }
        catch
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(root))
        {
            return false;
        }

        // Fail-closed: an offline/unmounted or ACL-denied volume root must NEVER be treated as deleted files.
        if (ProbePathExistence(root, out _) != PathExistenceProbeResult.ExistsDirectory)
        {
            return false;
        }

        var probe = ProbePathExistence(fullPath, out var err);
        return probe == PathExistenceProbeResult.NotFound
            && err is ErrorFileNotFound or ErrorPathNotFound;
    }

    /// <summary>
    /// Resolves the true underlying OS volume identity (Volume GUID path + 64-bit VolumeSerialNumber) for a
    /// directory or file path by opening an OS handle without FILE_FLAG_OPEN_REPARSE_POINT, penetrating
    /// directory mount points, NTFS junctions, and symlinks (SR-11).
    /// </summary>
    public static bool TryGetUnderlyingVolumeIdentity(string path, out string? volumeGuidRoot, out ulong volumeSerialNumber)
    {
        volumeGuidRoot = null;
        volumeSerialNumber = 0;
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        if (VolumeIdentityOverrideForTest is { } volOverride)
        {
            var (ok, guidRoot, serial) = volOverride(Path.GetFullPath(path));
            volumeGuidRoot = guidRoot;
            volumeSerialNumber = serial;
            return ok;
        }

        try
        {
            var probe = Path.GetFullPath(path);
            while (!string.IsNullOrEmpty(probe))
            {
                var p = ProbePathExistence(probe, out _);
                if (p is PathExistenceProbeResult.ExistsDirectory or PathExistenceProbeResult.ExistsFile)
                {
                    break;
                }
                if (p == PathExistenceProbeResult.AccessOrIoError)
                {
                    return false;
                }
                var parent = Path.GetDirectoryName(probe);
                if (string.IsNullOrEmpty(parent) || string.Equals(parent, probe, StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
                probe = parent;
            }

            if (ProbePathExistence(probe, out _) is not (PathExistenceProbeResult.ExistsDirectory or PathExistenceProbeResult.ExistsFile))
            {
                return false;
            }

            using var handle = Kernel32Native.CreateFileW(
                probe,
                Kernel32Native.FileReadAttributes,
                Kernel32Native.FileShareAll,
                nint.Zero,
                Kernel32Native.OpenExisting,
                Kernel32Native.FileFlagBackupSemantics,
                nint.Zero);
            if (handle.IsInvalid)
            {
                return false;
            }

            var fid = GetFromHandle(handle);
            volumeSerialNumber = fid.VolumeSerialNumber;

            var buf = new char[1024];
            var len = GetFinalPathNameByHandleW(handle, buf, (uint)buf.Length, Kernel32Native.VolumeNameGuid);
            if (len > 0 && len < buf.Length)
            {
                var finalPath = new string(buf, 0, (int)len);
                // Format: \\?\Volume{GUID}\...
                const string volPrefix = @"\\?\Volume{";
                if (finalPath.StartsWith(volPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    var closeBrace = finalPath.IndexOf('}');
                    if (closeBrace > volPrefix.Length)
                    {
                        volumeGuidRoot = finalPath[..(closeBrace + 1)] + "\\";
                    }
                }
            }

            return !string.IsNullOrEmpty(volumeGuidRoot) || volumeSerialNumber != 0;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Strictly determines whether two paths reside on the same physical/logical Windows volume using open OS handles
    /// (penetrating directory mount points, NTFS junctions, and symlinks) without EVER falling back to string-only
    /// Path.GetPathRoot heuristics (SR-11).
    /// </summary>
    public static bool TryAreSameVolumeByHandle(string pathA, string pathB, out bool areSameVolume, out string? error)
    {
        areSameVolume = false;
        error = null;
        if (string.IsNullOrWhiteSpace(pathA) || string.IsNullOrWhiteSpace(pathB))
        {
            error = "Both paths must be non-empty to verify underlying volume ownership by handle (SR-11).";
            return false;
        }

        var okA = TryGetUnderlyingVolumeIdentity(pathA, out var volA, out var serialA);
        if (!okA)
        {
            error = $"Failed to resolve underlying OS volume identity by handle for '{pathA}' (SR-11).";
            return false;
        }

        var okB = TryGetUnderlyingVolumeIdentity(pathB, out var volB, out var serialB);
        if (!okB)
        {
            error = $"Failed to resolve underlying OS volume identity by handle for '{pathB}' (SR-11).";
            return false;
        }

        if (!string.IsNullOrEmpty(volA) && !string.IsNullOrEmpty(volB))
        {
            areSameVolume = string.Equals(volA, volB, StringComparison.OrdinalIgnoreCase)
                && (serialA == 0 || serialB == 0 || serialA == serialB);
            return true;
        }

        if (serialA != 0 && serialB != 0)
        {
            areSameVolume = serialA == serialB;
            return true;
        }

        error = $"Underlying OS volume identities for '{pathA}' and '{pathB}' could not be conclusively compared (SR-11).";
        return false;
    }

    /// <summary>
    /// Determines whether two paths reside on the same physical/logical Windows volume using open OS handles
    /// (penetrating directory mount points and junctions). Fails closed with <see cref="IOException"/> instead
    /// of guessing via Path.GetPathRoot when handle-based volume resolution fails (SR-11).
    /// </summary>
    public static bool AreSameVolumeByHandle(string pathA, string pathB)
    {
        if (!TryAreSameVolumeByHandle(pathA, pathB, out var sameVolume, out var error))
        {
            throw new IOException(error ?? $"Failed to verify underlying volume ownership by handle for '{pathA}' and '{pathB}' (SR-11).");
        }
        return sameVolume;
    }

    /// <summary>
    /// SR-11: Strictly queries available free bytes on the TRUE underlying OS volume backing <paramref name="directoryPath"/>
    /// (penetrating mount points and junctions via handle-based volume resolution) and throws <see cref="IOException"/>
    /// on probe failure — NEVER silently falling back to logical drive-letter root (<c>Path.GetPathRoot</c> / <c>DriveInfo</c>)!
    /// </summary>
    public static ulong GetAvailableFreeSpaceForDirectoryStrict(string directoryPath)
    {
        if (string.IsNullOrWhiteSpace(directoryPath))
        {
            throw new IOException("Directory path is empty; refusing to guess free disk space from logical drive root (SR-11).");
        }

        var fullDir = Path.GetFullPath(directoryPath);
        if (!TryGetUnderlyingVolumeIdentity(fullDir, out var volumeGuidRoot, out var volumeSerial))
        {
            throw new IOException(
                $"Failed to probe underlying OS volume for directory '{fullDir}'; refusing to fall back to logical drive root for space budget verification (SR-11).");
        }

        if (StrictFreeSpaceOverrideForTest is { } testOverride)
        {
            return testOverride(fullDir);
        }

        // Prefer querying GetDiskFreeSpaceExW directly on the verified directory (honors per-directory quotas and
        // mount-point target volumes) or on the handle-resolved \\?\Volume{GUID}\ root if the directory is not yet created.
        var queryPath = ProbePathExistence(fullDir, out _) == PathExistenceProbeResult.ExistsDirectory
            ? fullDir
            : (!string.IsNullOrEmpty(volumeGuidRoot)
                ? volumeGuidRoot
                : throw new IOException(
                    $"Directory '{fullDir}' does not exist and underlying volume GUID root could not be resolved (serial=0x{volumeSerial:X}); refusing to fall back to logical drive root (SR-11)."));

        if (!Kernel32Native.GetDiskFreeSpaceExW(queryPath, out var freeBytesAvailableToCaller, out _, out _))
        {
            var err = Marshal.GetLastWin32Error();
            throw new IOException(
                $"GetDiskFreeSpaceExW failed for verified directory/volume '{queryPath}' (Win32Error={err}); refusing to fall back to logical drive root (SR-11).",
                Marshal.GetHRForLastWin32Error());
        }

        return freeBytesAvailableToCaller;
    }

    /// <summary>
    /// Computes an 8-hex-character stable disambiguation token from the canonical normalized VHDX full path,
    /// ensuring two identically named VHDX files in different directories never collide in a shared StagingDirectory.
    /// </summary>
    public static string ComputePathDisambiguationHash(string fullVhdxPath)
    {
        var normalized = Path.GetFullPath(fullVhdxPath).Trim().ToUpperInvariant();
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(normalized));
        return Convert.ToHexString(hash.AsSpan(0, 4)).ToLowerInvariant();
    }

    /// <summary>
    /// Resolves a sidecar path (.shrink-undo / .shrink-resume.json / .shrink-compact-undo) for a target VHDX.
    /// When placed in a separate StagingDirectory, embeds the canonical target path hash into the filename
    /// so two different directories' `disk.vhdx` files never collide in a shared staging folder.
    /// </summary>
    public static string GetDisambiguatedSidecarPath(string vhdxPath, string extension, string? stagingDirectory = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(vhdxPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(extension);

        var fullVhdx = Path.GetFullPath(vhdxPath);
        var targetDir = Path.GetDirectoryName(fullVhdx)!;

        if (!string.IsNullOrWhiteSpace(stagingDirectory))
        {
            var fullStaging = Path.GetFullPath(stagingDirectory);
            if (!string.Equals(
                fullStaging.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
                targetDir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
                StringComparison.OrdinalIgnoreCase))
            {
                var tag = ComputePathDisambiguationHash(fullVhdx);
                return Path.Combine(fullStaging, $"{Path.GetFileName(fullVhdx)}.{tag}{extension}");
            }
        }

        return fullVhdx + extension;
    }

    /// <summary>
    /// Builds the same-volume isolated working filename used during Stage 1 mutations so Windows
    /// AutoAttachVirtualDisks or external processes cannot mount the VHDX mid-transaction across a crash/reboot.
    /// Preserves the original <c>.vhdx</c> file extension so Windows VirtDisk <c>OpenVirtualDisk</c> can mount
    /// it during the Stage 1 read-only <c>refs.sys</c> verification gate before atomic rename back.
    /// </summary>
    public static string GetIsolatedWorkingPath(string originalVhdxPath, Guid transactionId)
    {
        var full = Path.GetFullPath(originalVhdxPath);
        var dir = Path.GetDirectoryName(full) ?? string.Empty;
        var stem = Path.GetFileNameWithoutExtension(full);
        var ext = Path.GetExtension(full);
        if (string.IsNullOrEmpty(ext))
        {
            ext = ".vhdx";
        }
        var txTag = transactionId.ToString("N")[..8];
        return Path.Combine(dir, $"{stem}.shrink-inprogress-{txTag}{ext}");
    }
}
