using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using ShrinkDevDrive.Core.Native;

namespace ShrinkDevDrive.Tests.Infrastructure;

/// <summary>
/// P/Invoke helper for Windows ReFS Block Cloning (FSCTL_DUPLICATE_EXTENTS_TO_FILE).
/// </summary>
public static class ReFsBlockCloneHelper
{
    public const uint FsctlDuplicateExtentsToFile = 0x00098344;

    [StructLayout(LayoutKind.Sequential)]
    private struct DuplicateExtentsData
    {
        public nint FileHandle;
        public long SourceFileOffset;
        public long TargetFileOffset;
        public long ByteCount;
    }

    private const int HResultSharingViolation = unchecked((int)0x80070020);

    private static FileStream OpenSourceForReadWithSharingRetry(string sourcePath)
    {
        const int maxAttempts = 8;
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                return File.Open(sourcePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            }
            catch (IOException ex) when (ex.HResult == HResultSharingViolation && attempt < maxAttempts)
            {
                Thread.Sleep(50 * attempt);
            }
        }
    }

    public static void CloneFile(string sourcePath, string targetPath, long clusterSizeBytes = 4096)
    {
        using var src = OpenSourceForReadWithSharingRetry(sourcePath);
        var fileLength = src.Length;
        var alignedLength = ((fileLength + clusterSizeBytes - 1) / clusterSizeBytes) * clusterSizeBytes;

        using var dst = File.Open(targetPath, FileMode.Create, FileAccess.ReadWrite, FileShare.None);
        dst.SetLength(fileLength);
        dst.Flush();

        // FSCTL_DUPLICATE_EXTENTS_TO_FILE requires cluster-aligned ByteCount (trailing partial cluster uses aligned cluster multiple).
        // Copy in 16 MiB chunks to stay well below the 4 GiB per-call limit.
        const long maxChunk = 16L * 1024 * 1024;
        long offset = 0;
        var structSize = Marshal.SizeOf<DuplicateExtentsData>();
        var ptr = Marshal.AllocHGlobal(structSize);
        try
        {
            while (offset < alignedLength)
            {
                var chunk = Math.Min(maxChunk, alignedLength - offset);
                var data = new DuplicateExtentsData
                {
                    FileHandle = src.SafeFileHandle.DangerousGetHandle(),
                    SourceFileOffset = offset,
                    TargetFileOffset = offset,
                    ByteCount = chunk
                };
                Marshal.StructureToPtr(data, ptr, fDeleteOld: false);

                var ok = Kernel32Native.DeviceIoControl(
                    dst.SafeFileHandle,
                    FsctlDuplicateExtentsToFile,
                    ptr,
                    (uint)structSize,
                    nint.Zero,
                    0,
                    out _,
                    nint.Zero);

                if (!ok)
                {
                    Win32ExceptionHelper.ThrowLastWin32Error("FSCTL_DUPLICATE_EXTENTS_TO_FILE", $"{sourcePath} -> {targetPath}");
                }

                offset += chunk;
            }
        }
        finally
        {
            Marshal.FreeHGlobal(ptr);
        }

        dst.Flush(flushToDisk: true);
    }
}
