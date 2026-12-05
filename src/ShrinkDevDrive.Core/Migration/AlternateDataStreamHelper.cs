using System.Runtime.InteropServices;
using ShrinkDevDrive.Core.Native;

namespace ShrinkDevDrive.Core.Migration;

public sealed record AlternateStreamEntry(string StreamName, long SizeBytes);

public static class AlternateDataStreamHelper
{
    private const string DefaultDataStream = "::$DATA";

    public static IReadOnlyList<AlternateStreamEntry> EnumerateNamedStreams(string extendedPath)
    {
        var results = new List<AlternateStreamEntry>();
        var findHandle = Kernel32Native.FindFirstStreamW(extendedPath, 0, out var streamData, 0);

        if (findHandle == new nint(-1))
        {
            var err = Marshal.GetLastWin32Error();
            if (err is Win32ExceptionHelper.ErrorHandleEof
                or Win32ExceptionHelper.ErrorFileNotFound
                or Win32ExceptionHelper.ErrorNotSupported)
            {
                return results;
            }
            Win32ExceptionHelper.ThrowIfFailed((uint)err, nameof(Kernel32Native.FindFirstStreamW), extendedPath);
        }

        try
        {
            do
            {
                if (!string.IsNullOrEmpty(streamData.StreamName)
                    && !streamData.StreamName.Equals(DefaultDataStream, StringComparison.OrdinalIgnoreCase))
                {
                    results.Add(new AlternateStreamEntry(streamData.StreamName, streamData.StreamSize));
                }
            }
            while (Kernel32Native.FindNextStreamW(findHandle, out streamData));
        }
        finally
        {
            Kernel32Native.FindClose(findHandle);
        }

        return results;
    }

    public static int CopyNamedStreams(
        string sourceExtendedPath,
        string destExtendedPath,
        byte[] copyBuffer,
        string relativePath,
        ICollection<MigrationWarning> warnings,
        bool strictMode)
    {
        var streams = EnumerateNamedStreams(sourceExtendedPath);
        var copied = 0;

        foreach (var stream in streams)
        {
            try
            {
                var srcStreamPath = sourceExtendedPath + stream.StreamName;
                var dstStreamPath = destExtendedPath + stream.StreamName;

                using var srcHandle = Kernel32Native.CreateFileW(
                    srcStreamPath,
                    Kernel32Native.GenericRead,
                    Kernel32Native.FileShareAll,
                    nint.Zero,
                    Kernel32Native.OpenExisting,
                    Kernel32Native.FileFlagBackupSemantics | Kernel32Native.FileFlagSequentialScan,
                    nint.Zero);

                if (srcHandle.IsInvalid)
                {
                    Win32ExceptionHelper.ThrowLastWin32Error("OpenSourceADS", srcStreamPath);
                }

                using var dstHandle = Kernel32Native.CreateFileW(
                    dstStreamPath,
                    Kernel32Native.GenericWrite,
                    Kernel32Native.FileShareRead,
                    nint.Zero,
                    Kernel32Native.CreateAlways,
                    Kernel32Native.FileFlagBackupSemantics,
                    nint.Zero);

                if (dstHandle.IsInvalid)
                {
                    Win32ExceptionHelper.ThrowLastWin32Error("CreateDestADS", dstStreamPath);
                }

                using var srcFs = new FileStream(srcHandle, FileAccess.Read, bufferSize: 4096, isAsync: false);
                using var dstFs = new FileStream(dstHandle, FileAccess.Write, bufferSize: 4096, isAsync: false);

                int bytesRead;
                while ((bytesRead = srcFs.Read(copyBuffer, 0, copyBuffer.Length)) > 0)
                {
                    dstFs.Write(copyBuffer, 0, bytesRead);
                }

                copied++;
            }
            catch (Exception ex)
            {
                if (strictMode)
                {
                    throw;
                }
                warnings.Add(new MigrationWarning(relativePath, "AlternateDataStream", $"Failed to copy stream '{stream.StreamName}': {ex.Message}"));
            }
        }

        return copied;
    }
}
