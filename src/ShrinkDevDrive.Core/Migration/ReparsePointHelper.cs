using System.Runtime.InteropServices;
using System.Text;
using ShrinkDevDrive.Core.Native;

namespace ShrinkDevDrive.Core.Migration;

public enum ReparseKind
{
    Unknown,
    FileSymlink,
    DirectorySymlink,
    Junction
}

public sealed record ReparsePointInfo(
    uint Tag,
    ReparseKind Kind,
    bool IsDirectory,
    bool IsRelativeSymlink,
    string SubstituteName,
    string PrintName,
    byte[] RawBuffer);

public static class ReparsePointHelper
{
    private const int MaximumReparseDataBufferSize = 16 * 1024;

    public static ReparsePointInfo ReadReparsePoint(string extendedPath, bool isDirectory)
    {
        using var handle = Kernel32Native.CreateFileW(
            extendedPath,
            Kernel32Native.FileReadAttributes,
            Kernel32Native.FileShareAll,
            nint.Zero,
            Kernel32Native.OpenExisting,
            Kernel32Native.FileFlagOpenReparsePoint | Kernel32Native.FileFlagBackupSemantics,
            nint.Zero);

        if (handle.IsInvalid)
        {
            Win32ExceptionHelper.ThrowLastWin32Error("CreateFileW(ReparsePoint)", extendedPath);
        }

        var bufferPtr = Marshal.AllocHGlobal(MaximumReparseDataBufferSize);
        try
        {
            if (!Kernel32Native.DeviceIoControl(
                    handle,
                    Kernel32Native.FsctlGetReparsePoint,
                    nint.Zero,
                    0,
                    bufferPtr,
                    MaximumReparseDataBufferSize,
                    out var bytesReturned,
                    nint.Zero))
            {
                Win32ExceptionHelper.ThrowLastWin32Error("FSCTL_GET_REPARSE_POINT", extendedPath);
            }

            var raw = new byte[bytesReturned];
            Marshal.Copy(bufferPtr, raw, 0, (int)bytesReturned);
            return ParseReparseBuffer(raw, isDirectory);
        }
        finally
        {
            Marshal.FreeHGlobal(bufferPtr);
        }
    }

    public static ReparsePointInfo ParseReparseBuffer(byte[] raw, bool isDirectory)
    {
        if (raw.Length < 8)
        {
            return new ReparsePointInfo(0, ReparseKind.Unknown, isDirectory, false, string.Empty, string.Empty, raw);
        }

        var tag = BitConverter.ToUInt32(raw, 0);

        if (tag == Kernel32Native.IoReparseTagSymlink && raw.Length >= 20)
        {
            var subOffset = BitConverter.ToUInt16(raw, 8);
            var subLen = BitConverter.ToUInt16(raw, 10);
            var printOffset = BitConverter.ToUInt16(raw, 12);
            var printLen = BitConverter.ToUInt16(raw, 14);
            var flags = BitConverter.ToUInt32(raw, 16);
            const int pathBufferStart = 20;

            var subName = ReadUnicodeSlice(raw, pathBufferStart + subOffset, subLen);
            var printName = ReadUnicodeSlice(raw, pathBufferStart + printOffset, printLen);
            var isRelative = (flags & Kernel32Native.SymlinkFlagRelative) != 0;

            return new ReparsePointInfo(
                Tag: tag,
                Kind: isDirectory ? ReparseKind.DirectorySymlink : ReparseKind.FileSymlink,
                IsDirectory: isDirectory,
                IsRelativeSymlink: isRelative,
                SubstituteName: subName,
                PrintName: string.IsNullOrEmpty(printName) ? StripNtPrefix(subName) : printName,
                RawBuffer: raw);
        }

        if (tag == Kernel32Native.IoReparseTagMountPoint && raw.Length >= 16)
        {
            var subOffset = BitConverter.ToUInt16(raw, 8);
            var subLen = BitConverter.ToUInt16(raw, 10);
            var printOffset = BitConverter.ToUInt16(raw, 12);
            var printLen = BitConverter.ToUInt16(raw, 14);
            const int pathBufferStart = 16;

            var subName = ReadUnicodeSlice(raw, pathBufferStart + subOffset, subLen);
            var printName = ReadUnicodeSlice(raw, pathBufferStart + printOffset, printLen);

            return new ReparsePointInfo(
                Tag: tag,
                Kind: ReparseKind.Junction,
                IsDirectory: true,
                IsRelativeSymlink: false,
                SubstituteName: subName,
                PrintName: string.IsNullOrEmpty(printName) ? StripNtPrefix(subName) : printName,
                RawBuffer: raw);
        }

        return new ReparsePointInfo(tag, ReparseKind.Unknown, isDirectory, false, string.Empty, string.Empty, raw);
    }

    public static void CreateReparsePoint(
        string destExtendedPath,
        ReparsePointInfo info,
        string? remapSourcePrefix = null,
        string? remapDestinationPrefix = null)
    {
        if (info.Kind is ReparseKind.FileSymlink or ReparseKind.DirectorySymlink)
        {
            var target = info.IsRelativeSymlink
                ? info.PrintName
                : MaybeRemapTarget(StripNtPrefix(info.SubstituteName), remapSourcePrefix, remapDestinationPrefix);

            uint flags = info.IsDirectory
                ? Kernel32Native.SymbolicLinkFlagDirectory
                : Kernel32Native.SymbolicLinkFlagFile;

            // Try with unprivileged flag first (succeeds under Developer Mode as well as Admin);
            // fall back to standard flags if the OS rejects the flag.
            if (!Kernel32Native.CreateSymbolicLinkW(
                    destExtendedPath,
                    target,
                    flags | Kernel32Native.SymbolicLinkFlagAllowUnprivilegedCreate))
            {
                var err = Marshal.GetLastWin32Error();
                if (!Kernel32Native.CreateSymbolicLinkW(destExtendedPath, target, flags))
                {
                    var err2 = Marshal.GetLastWin32Error();
                    throw Win32ExceptionHelper.Create(err2 != 0 ? err2 : err, nameof(Kernel32Native.CreateSymbolicLinkW), destExtendedPath);
                }
            }
            return;
        }

        if (info.Kind == ReparseKind.Junction)
        {
            var rawTarget = StripNtPrefix(info.SubstituteName);
            var remappedTarget = MaybeRemapTarget(rawTarget, remapSourcePrefix, remapDestinationPrefix);
            CreateJunction(destExtendedPath, remappedTarget);
            return;
        }

        // Best-effort raw reparse replay for other Microsoft/non-standard reparse tags.
        if (info.IsDirectory)
        {
            Directory.CreateDirectory(destExtendedPath);
        }
        else
        {
            using var createHandle = Kernel32Native.CreateFileW(
                destExtendedPath,
                Kernel32Native.GenericWrite,
                Kernel32Native.FileShareAll,
                nint.Zero,
                Kernel32Native.CreateAlways,
                Kernel32Native.FileAttributeNormal,
                nint.Zero);
            if (createHandle.IsInvalid)
            {
                Win32ExceptionHelper.ThrowLastWin32Error("CreateFileW(RawReparse)", destExtendedPath);
            }
        }

        SetRawReparsePoint(destExtendedPath, info.RawBuffer);
    }

    public static void CreateJunction(string destExtendedPath, string targetWin32OrNtPath)
    {
        Directory.CreateDirectory(destExtendedPath);

        string substituteName;
        string printName;

        if (targetWin32OrNtPath.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            substituteName = targetWin32OrNtPath;
            printName = targetWin32OrNtPath.StartsWith(@"\??\Volume{", StringComparison.OrdinalIgnoreCase)
                ? @"\\?\" + targetWin32OrNtPath[4..]
                : targetWin32OrNtPath[4..];
        }
        else if (targetWin32OrNtPath.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase))
        {
            substituteName = @"\??\" + targetWin32OrNtPath[4..];
            printName = targetWin32OrNtPath;
        }
        else
        {
            printName = StripNtPrefix(targetWin32OrNtPath);
            substituteName = @"\??\" + printName;
        }

        var buffer = BuildMountPointReparseBuffer(substituteName, printName);
        SetRawReparsePoint(destExtendedPath, buffer);
    }

    public static byte[] BuildMountPointReparseBuffer(string substituteName, string printName)
    {
        var subBytes = Encoding.Unicode.GetBytes(substituteName);
        var printBytes = Encoding.Unicode.GetBytes(printName);

        // Layout:
        // [0..3]   ReparseTag (0xA0000003)
        // [4..5]   ReparseDataLength = 8 + subLen + 2 + printLen + 2
        // [6..7]   Reserved (0)
        // [8..9]   SubstituteNameOffset (0)
        // [10..11] SubstituteNameLength (subBytes.Length)
        // [12..13] PrintNameOffset (subBytes.Length + 2)
        // [14..15] PrintNameLength (printBytes.Length)
        // [16..]   SubstituteName + \0 + PrintName + \0
        var dataLength = 8 + subBytes.Length + 2 + printBytes.Length + 2;
        var totalLength = 8 + dataLength;
        var buf = new byte[totalLength];

        BitConverter.TryWriteBytes(buf.AsSpan(0, 4), Kernel32Native.IoReparseTagMountPoint);
        BitConverter.TryWriteBytes(buf.AsSpan(4, 2), (ushort)dataLength);
        BitConverter.TryWriteBytes(buf.AsSpan(6, 2), (ushort)0);
        BitConverter.TryWriteBytes(buf.AsSpan(8, 2), (ushort)0);
        BitConverter.TryWriteBytes(buf.AsSpan(10, 2), (ushort)subBytes.Length);
        BitConverter.TryWriteBytes(buf.AsSpan(12, 2), (ushort)(subBytes.Length + 2));
        BitConverter.TryWriteBytes(buf.AsSpan(14, 2), (ushort)printBytes.Length);

        Buffer.BlockCopy(subBytes, 0, buf, 16, subBytes.Length);
        Buffer.BlockCopy(printBytes, 0, buf, 16 + subBytes.Length + 2, printBytes.Length);
        return buf;
    }

    private static void SetRawReparsePoint(string destExtendedPath, byte[] buffer)
    {
        using var handle = Kernel32Native.CreateFileW(
            destExtendedPath,
            Kernel32Native.GenericWrite,
            Kernel32Native.FileShareAll,
            nint.Zero,
            Kernel32Native.OpenExisting,
            Kernel32Native.FileFlagOpenReparsePoint | Kernel32Native.FileFlagBackupSemantics,
            nint.Zero);

        if (handle.IsInvalid)
        {
            Win32ExceptionHelper.ThrowLastWin32Error("CreateFileW(SetReparse)", destExtendedPath);
        }

        var nativeBuf = Marshal.AllocHGlobal(buffer.Length);
        try
        {
            Marshal.Copy(buffer, 0, nativeBuf, buffer.Length);
            if (!Kernel32Native.DeviceIoControl(
                    handle,
                    Kernel32Native.FsctlSetReparsePoint,
                    nativeBuf,
                    (uint)buffer.Length,
                    nint.Zero,
                    0,
                    out _,
                    nint.Zero))
            {
                Win32ExceptionHelper.ThrowLastWin32Error("FSCTL_SET_REPARSE_POINT", destExtendedPath);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(nativeBuf);
        }
    }

    private static string MaybeRemapTarget(string target, string? sourcePrefix, string? destPrefix)
    {
        if (string.IsNullOrEmpty(sourcePrefix) || string.IsNullOrEmpty(destPrefix))
        {
            return target;
        }

        var cleanSource = LongPathHelper.StripExtendedPrefix(sourcePrefix).TrimEnd('\\');
        var cleanDest = LongPathHelper.StripExtendedPrefix(destPrefix).TrimEnd('\\');

        if (target.Equals(cleanSource, StringComparison.OrdinalIgnoreCase))
        {
            return cleanDest;
        }

        if (target.StartsWith(cleanSource + "\\", StringComparison.OrdinalIgnoreCase))
        {
            return cleanDest + target[cleanSource.Length..];
        }

        return target;
    }

    public static string StripNtPrefix(string path)
    {
        if (path.StartsWith(@"\??\Volume{", StringComparison.OrdinalIgnoreCase))
        {
            return @"\\?\" + path[4..];
        }
        if (path.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            return path[4..];
        }
        if (path.StartsWith(@"\\?\", StringComparison.Ordinal)
            && !path.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase))
        {
            return path[4..];
        }
        return path;
    }

    private static string ReadUnicodeSlice(byte[] raw, int offset, int byteLength)
    {
        if (byteLength <= 0 || offset < 0 || offset + byteLength > raw.Length)
        {
            return string.Empty;
        }
        return Encoding.Unicode.GetString(raw, offset, byteLength);
    }
}
