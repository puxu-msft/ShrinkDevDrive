using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using ShrinkDevDrive.Core.Native;

namespace ShrinkDevDrive.Core.Migration;

public sealed record NativeFileMetadata(
    FileId128 FileId,
    uint NumberOfLinks,
    long LogicalSizeBytes,
    long AllocationSizeBytes,
    uint Attributes,
    long CreationTimeFileTime,
    long LastAccessTimeFileTime,
    long LastWriteTimeFileTime,
    long ChangeTimeFileTime)
{
    public bool IsSparse => (Attributes & Kernel32Native.FileAttributeSparseFile) != 0;
    public bool IsReparsePoint => (Attributes & Kernel32Native.FileAttributeReparsePoint) != 0;
    public bool IsDirectory => (Attributes & Kernel32Native.FileAttributeDirectory) != 0;
    public bool IsReadOnly => (Attributes & Kernel32Native.FileAttributeReadOnly) != 0;
}

public static class FileMetadataHelper
{
    // Attributes that can be transferred via SetFileAttributes / FileBasicInfo.
    // Excludes read-only system/structural flags like Directory, ReparsePoint, SparseFile, Compressed, Encrypted.
    private const uint TransferableAttributeMask =
        Kernel32Native.FileAttributeReadOnly
        | Kernel32Native.FileAttributeHidden
        | Kernel32Native.FileAttributeSystem
        | Kernel32Native.FileAttributeArchive
        | Kernel32Native.FileAttributeTemporary
        | Kernel32Native.FileAttributeNotContentIndexed
        | Kernel32Native.FileAttributeIntegrityStream
        | Kernel32Native.FileAttributeNoScrubData;

    public static NativeFileMetadata ReadMetadata(string extendedPath, bool openReparsePoint)
    {
        uint flags = Kernel32Native.FileFlagBackupSemantics;
        if (openReparsePoint)
        {
            flags |= Kernel32Native.FileFlagOpenReparsePoint;
        }

        using var handle = Kernel32Native.CreateFileW(
            extendedPath,
            Kernel32Native.FileReadAttributes,
            Kernel32Native.FileShareAll,
            nint.Zero,
            Kernel32Native.OpenExisting,
            flags,
            nint.Zero);

        if (handle.IsInvalid)
        {
            Win32ExceptionHelper.ThrowLastWin32Error("CreateFileW(ReadMetadata)", extendedPath);
        }

        return ReadMetadataFromHandle(handle, extendedPath);
    }

    public static NativeFileMetadata ReadMetadataFromHandle(SafeFileHandle handle, string displayPath)
    {
        var fileId = default(FileId128);
        if (Kernel32Native.GetFileInformationByHandleEx(
                handle,
                Kernel32Native.FileIdInfoClass,
                out Kernel32Native.FileIdInfoNative idInfo,
                (uint)Marshal.SizeOf<Kernel32Native.FileIdInfoNative>()))
        {
            fileId = new FileId128(idInfo.VolumeSerialNumber, idInfo.FileId.Low, idInfo.FileId.High);
        }

        if (!Kernel32Native.GetFileInformationByHandleEx(
                handle,
                Kernel32Native.FileStandardInfoClass,
                out Kernel32Native.FileStandardInfoNative stdInfo,
                (uint)Marshal.SizeOf<Kernel32Native.FileStandardInfoNative>()))
        {
            Win32ExceptionHelper.ThrowLastWin32Error("GetFileInformationByHandleEx(FileStandardInfo)", displayPath);
        }

        if (!Kernel32Native.GetFileInformationByHandleEx(
                handle,
                Kernel32Native.FileBasicInfoClass,
                out Kernel32Native.FileBasicInfoNative basicInfo,
                (uint)Marshal.SizeOf<Kernel32Native.FileBasicInfoNative>()))
        {
            Win32ExceptionHelper.ThrowLastWin32Error("GetFileInformationByHandleEx(FileBasicInfo)", displayPath);
        }

        return new NativeFileMetadata(
            FileId: fileId,
            NumberOfLinks: stdInfo.NumberOfLinks,
            LogicalSizeBytes: stdInfo.EndOfFile,
            AllocationSizeBytes: stdInfo.AllocationSize,
            Attributes: basicInfo.FileAttributes,
            CreationTimeFileTime: basicInfo.CreationTime,
            LastAccessTimeFileTime: basicInfo.LastAccessTime,
            LastWriteTimeFileTime: basicInfo.LastWriteTime,
            ChangeTimeFileTime: basicInfo.ChangeTime);
    }

    public static void ApplyTimestampsAndAttributes(
        string destExtendedPath,
        NativeFileMetadata sourceMeta,
        bool preserveTimestamps,
        bool preserveAttributes,
        bool openReparsePoint)
    {
        if (!preserveTimestamps && !preserveAttributes)
        {
            return;
        }

        uint flags = Kernel32Native.FileFlagBackupSemantics;
        if (openReparsePoint)
        {
            flags |= Kernel32Native.FileFlagOpenReparsePoint;
        }

        using var handle = Kernel32Native.CreateFileW(
            destExtendedPath,
            Kernel32Native.FileWriteAttributes | Kernel32Native.FileReadAttributes,
            Kernel32Native.FileShareAll,
            nint.Zero,
            Kernel32Native.OpenExisting,
            flags,
            nint.Zero);

        if (handle.IsInvalid)
        {
            Win32ExceptionHelper.ThrowLastWin32Error("CreateFileW(ApplyMetadata)", destExtendedPath);
        }

        uint targetAttrs = 0;
        if (preserveAttributes)
        {
            targetAttrs = sourceMeta.Attributes & TransferableAttributeMask;
            if (targetAttrs == 0)
            {
                targetAttrs = Kernel32Native.FileAttributeNormal;
            }
        }

        var basicInfo = new Kernel32Native.FileBasicInfoNative
        {
            CreationTime = preserveTimestamps ? sourceMeta.CreationTimeFileTime : 0,
            LastAccessTime = preserveTimestamps ? sourceMeta.LastAccessTimeFileTime : 0,
            LastWriteTime = preserveTimestamps ? sourceMeta.LastWriteTimeFileTime : 0,
            ChangeTime = preserveTimestamps ? sourceMeta.ChangeTimeFileTime : 0,
            FileAttributes = targetAttrs
        };

        if (!Kernel32Native.SetFileInformationByHandle(
                handle,
                Kernel32Native.FileBasicInfoClass,
                ref basicInfo,
                (uint)Marshal.SizeOf<Kernel32Native.FileBasicInfoNative>()))
        {
            Win32ExceptionHelper.ThrowLastWin32Error("SetFileInformationByHandle(FileBasicInfo)", destExtendedPath);
        }
    }

    public static void SetSparse(SafeFileHandle handle, string path)
    {
        if (!Kernel32Native.DeviceIoControl(
                handle,
                Kernel32Native.FsctlSetSparse,
                nint.Zero,
                0,
                nint.Zero,
                0,
                out _,
                nint.Zero))
        {
            Win32ExceptionHelper.ThrowLastWin32Error("FSCTL_SET_SPARSE", path);
        }
    }

    public static IReadOnlyList<(long Offset, long Length)> QueryAllocatedRanges(SafeFileHandle handle, long fileLength, string path)
    {
        var results = new List<(long, long)>();
        if (fileLength <= 0)
        {
            return results;
        }

        const int maxRangesPerCall = 1024;
        var entrySize = Marshal.SizeOf<Kernel32Native.FileAllocatedRangeBuffer>();
        var inPtr = Marshal.AllocHGlobal(entrySize);
        var outSize = maxRangesPerCall * entrySize;
        var outPtr = Marshal.AllocHGlobal(outSize);

        try
        {
            long currentOffset = 0;
            while (currentOffset < fileLength)
            {
                var queryRange = new Kernel32Native.FileAllocatedRangeBuffer
                {
                    FileOffset = currentOffset,
                    Length = fileLength - currentOffset
                };
                Marshal.StructureToPtr(queryRange, inPtr, false);

                var ok = Kernel32Native.DeviceIoControl(
                    handle,
                    Kernel32Native.FsctlQueryAllocatedRanges,
                    inPtr,
                    (uint)entrySize,
                    outPtr,
                    (uint)outSize,
                    out var bytesReturned,
                    nint.Zero);

                var err = ok ? Win32ExceptionHelper.ErrorSuccess : Marshal.GetLastWin32Error();
                if (!ok && err != Win32ExceptionHelper.ErrorMoreData)
                {
                    Win32ExceptionHelper.ThrowIfFailed((uint)err, "FSCTL_QUERY_ALLOCATED_RANGES", path);
                }

                var count = (int)(bytesReturned / (uint)entrySize);
                if (count == 0)
                {
                    break;
                }

                for (var i = 0; i < count; i++)
                {
                    var range = Marshal.PtrToStructure<Kernel32Native.FileAllocatedRangeBuffer>(nint.Add(outPtr, i * entrySize));
                    results.Add((range.FileOffset, range.Length));
                    currentOffset = range.FileOffset + range.Length;
                }

                if (ok)
                {
                    break;
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(inPtr);
            Marshal.FreeHGlobal(outPtr);
        }

        return results;
    }

    public static void CopyAclBestEffort(
        string sourceExtendedPath,
        string destExtendedPath,
        bool preserveOwner,
        string relativePath,
        ICollection<MigrationWarning> warnings,
        bool strictMode)
    {
        uint queryFlags = AdvApi32Native.DaclSecurityInformation;
        if (preserveOwner)
        {
            queryFlags |= AdvApi32Native.OwnerSecurityInformation | AdvApi32Native.GroupSecurityInformation;
        }

        var getErr = AdvApi32Native.GetNamedSecurityInfoW(
            sourceExtendedPath,
            AdvApi32Native.SeFileObject,
            queryFlags,
            out var pOwner,
            out var pGroup,
            out var pDacl,
            out _,
            out var pSd);

        if (getErr != Win32ExceptionHelper.ErrorSuccess)
        {
            if (strictMode)
            {
                Win32ExceptionHelper.ThrowIfFailed(getErr, nameof(AdvApi32Native.GetNamedSecurityInfoW), sourceExtendedPath);
            }
            warnings.Add(new MigrationWarning(relativePath, "ACL", $"Could not read security descriptor (Win32 error {getErr})."));
            return;
        }

        try
        {
            uint setFlags = AdvApi32Native.DaclSecurityInformation;
            if (AdvApi32Native.GetSecurityDescriptorControl(pSd, out var control, out _))
            {
                setFlags |= (control & AdvApi32Native.SeDaclProtected) != 0
                    ? AdvApi32Native.ProtectedDaclSecurityInformation
                    : AdvApi32Native.UnprotectedDaclSecurityInformation;
            }

            if (preserveOwner)
            {
                var fullFlags = setFlags | AdvApi32Native.OwnerSecurityInformation | AdvApi32Native.GroupSecurityInformation;
                var errFull = AdvApi32Native.SetNamedSecurityInfoW(
                    destExtendedPath,
                    AdvApi32Native.SeFileObject,
                    fullFlags,
                    pOwner,
                    pGroup,
                    pDacl,
                    nint.Zero);

                if (errFull == Win32ExceptionHelper.ErrorSuccess)
                {
                    return;
                }

                // Gracefully fall back to DACL-only when non-elevated or SeRestorePrivilege is unavailable.
                var errDacl = AdvApi32Native.SetNamedSecurityInfoW(
                    destExtendedPath,
                    AdvApi32Native.SeFileObject,
                    setFlags,
                    nint.Zero,
                    nint.Zero,
                    pDacl,
                    nint.Zero);

                if (errDacl != Win32ExceptionHelper.ErrorSuccess)
                {
                    if (strictMode)
                    {
                        Win32ExceptionHelper.ThrowIfFailed(errDacl, nameof(AdvApi32Native.SetNamedSecurityInfoW), destExtendedPath);
                    }
                    warnings.Add(new MigrationWarning(relativePath, "ACL", $"Could not apply ACL/Owner (owner err={errFull}, dacl err={errDacl})."));
                }
                else
                {
                    warnings.Add(new MigrationWarning(relativePath, "ACL", $"Applied DACL only; setting Owner/Group requires elevation/SeRestorePrivilege (Win32 error {errFull})."));
                }
                return;
            }

            var setErr = AdvApi32Native.SetNamedSecurityInfoW(
                destExtendedPath,
                AdvApi32Native.SeFileObject,
                setFlags,
                nint.Zero,
                nint.Zero,
                pDacl,
                nint.Zero);

            if (setErr != Win32ExceptionHelper.ErrorSuccess)
            {
                if (strictMode)
                {
                    Win32ExceptionHelper.ThrowIfFailed(setErr, nameof(AdvApi32Native.SetNamedSecurityInfoW), destExtendedPath);
                }
                warnings.Add(new MigrationWarning(relativePath, "ACL", $"Could not apply DACL (Win32 error {setErr})."));
            }
        }
        finally
        {
            if (pSd != nint.Zero)
            {
                Kernel32Native.LocalFree(pSd);
            }
        }
    }
}
