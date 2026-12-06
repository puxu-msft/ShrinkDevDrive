using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;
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
/// Cross-process named mutex lease bound to the full 256-bit SHA-256 hash of a target file's OS identity
/// (VolumeSerialNumber + 128-bit FileId), preventing concurrent transactions via path aliases, symlinks,
/// hardlinks, or separate staging directories (SR-01).
/// </summary>
public sealed class CrossProcessFileTransactionLease : IDisposable
{
    private Mutex? _mutex;
    private bool _disposed;

    public FileIdentityInfo FileIdentity { get; }
    public string MutexName { get; }

    internal CrossProcessFileTransactionLease(FileIdentityInfo fileIdentity, string mutexName, Mutex mutex)
    {
        FileIdentity = fileIdentity;
        MutexName = mutexName;
        _mutex = mutex;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }
        _disposed = true;
        var m = Interlocked.Exchange(ref _mutex, null);
        if (m is not null)
        {
            try { m.ReleaseMutex(); } catch { /* ignore */ }
            m.Dispose();
        }
    }
}

public static class FileIdentityHelper
{
    private const int FileRenameInfoClass = 3;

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
    /// Computes the full 64-hex-character (256-bit) SHA-256 hash of a stable <see cref="FileIdentityInfo"/>
    /// (zero 32-bit truncation) for cross-process transaction lease names (SR-01).
    /// </summary>
    public static string ComputeFullIdentityHash(FileIdentityInfo identity)
    {
        if (!identity.IsValid)
        {
            throw new InvalidOperationException("Cannot compute transaction identity hash for an invalid FileIdentityInfo (SR-01).");
        }

        Span<byte> raw = stackalloc byte[24];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(raw.Slice(0, 8), identity.VolumeSerialNumber);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(raw.Slice(8, 8), identity.FileIdLow);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(raw.Slice(16, 8), identity.FileIdHigh);
        var hash = SHA256.HashData(raw);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    public static string GetCrossProcessLeaseMutexName(FileIdentityInfo identity) =>
        $"Local\\ShrinkDevDrive.Tx.{ComputeFullIdentityHash(identity)}";

    /// <summary>
    /// Acquires a non-blocking cross-process named lease bound to the target file's full 256-bit OS identity hash (SR-01).
    /// Fails immediately if another process/session/alias already holds an active transaction on the same underlying file.
    /// </summary>
    public static CrossProcessFileTransactionLease AcquireCrossProcessTransactionLease(
        FileIdentityInfo identity,
        string? pathForDiagnostics = null)
    {
        if (!identity.IsValid)
        {
            throw new InvalidOperationException(
                $"Refusing to acquire transaction lease for '{pathForDiagnostics ?? "<unknown>"}': stable OS file identity is missing (SR-01).");
        }

        var mutexName = GetCrossProcessLeaseMutexName(identity);
        var mutex = new Mutex(initiallyOwned: false, name: mutexName);
        var acquired = false;
        try
        {
            try
            {
                acquired = mutex.WaitOne(0);
            }
            catch (AbandonedMutexException)
            {
                // Previous holder crashed abruptly without releasing; OS granted ownership to us.
                acquired = true;
            }

            if (!acquired)
            {
                throw new InvalidOperationException(
                    $"Refusing to start concurrent transaction on '{pathForDiagnostics ?? identity.ToString()}': " +
                    $"another ShrinkDevDrive operation already holds an active cross-process lease ({mutexName}) on this underlying file ({identity}).");
            }

            var lease = new CrossProcessFileTransactionLease(identity, mutexName, mutex);
            mutex = null;
            return lease;
        }
        finally
        {
            mutex?.Dispose();
        }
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

    /// <summary>
    /// Best-effort durable flush of a directory's metadata/entries via FlushFileBuffers on an open directory handle (SR-03).
    /// Returns true if the OS flushed the directory handle; returns false only when access rights prevent opening the directory for flush.
    /// </summary>
    public static bool TryFlushDirectoryMetadata(string directoryPath)
    {
        if (string.IsNullOrWhiteSpace(directoryPath) || !Directory.Exists(directoryPath))
        {
            return false;
        }

        try
        {
            using var dirHandle = Kernel32Native.CreateFileW(
                Path.GetFullPath(directoryPath),
                Kernel32Native.GenericWrite,
                Kernel32Native.FileShareAll,
                nint.Zero,
                Kernel32Native.OpenExisting,
                Kernel32Native.FileFlagBackupSemantics,
                nint.Zero);
            if (dirHandle.IsInvalid)
            {
                return false;
            }
            return Kernel32Native.FlushFileBuffers(dirHandle);
        }
        catch
        {
            return false;
        }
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

        try
        {
            var probe = Path.GetFullPath(path);
            while (!string.IsNullOrEmpty(probe) && !Directory.Exists(probe) && !File.Exists(probe))
            {
                var parent = Path.GetDirectoryName(probe);
                if (string.IsNullOrEmpty(parent) || string.Equals(parent, probe, StringComparison.OrdinalIgnoreCase))
                {
                    break;
                }
                probe = parent;
            }

            if (!Directory.Exists(probe) && !File.Exists(probe))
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
    /// Determines whether two paths reside on the same physical/logical Windows volume using open OS handles
    /// (penetrating directory mount points and junctions) rather than string-only Path.GetPathRoot comparison (SR-11).
    /// Falls back to Path.GetPathRoot only when one or both paths do not exist on disk (e.g., pure unit-test mocks).
    /// </summary>
    public static bool AreSameVolumeByHandle(string pathA, string pathB)
    {
        if (string.IsNullOrWhiteSpace(pathA) || string.IsNullOrWhiteSpace(pathB))
        {
            return false;
        }

        var okA = TryGetUnderlyingVolumeIdentity(pathA, out var volA, out var serialA);
        var okB = TryGetUnderlyingVolumeIdentity(pathB, out var volB, out var serialB);
        if (okA && okB)
        {
            if (!string.IsNullOrEmpty(volA) && !string.IsNullOrEmpty(volB))
            {
                return string.Equals(volA, volB, StringComparison.OrdinalIgnoreCase)
                    && (serialA == 0 || serialB == 0 || serialA == serialB);
            }
            if (serialA != 0 && serialB != 0)
            {
                return serialA == serialB;
            }
        }

        var rootA = Path.GetPathRoot(Path.GetFullPath(pathA));
        var rootB = Path.GetPathRoot(Path.GetFullPath(pathB));
        return string.Equals(rootA, rootB, StringComparison.OrdinalIgnoreCase);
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
