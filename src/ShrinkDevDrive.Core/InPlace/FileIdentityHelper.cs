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
        VolumeSerialNumber == other.VolumeSerialNumber
        && FileIdLow == other.FileIdLow
        && FileIdHigh == other.FileIdHigh;

    public override string ToString() =>
        $"Vol=0x{VolumeSerialNumber:X16},FileId=0x{FileIdHigh:X16}{FileIdLow:X16}";
}

public static class FileIdentityHelper
{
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
