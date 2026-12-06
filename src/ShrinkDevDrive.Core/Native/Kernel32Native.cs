using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace ShrinkDevDrive.Core.Native;

public static class Kernel32Native
{
    public const string DllName = "kernel32.dll";

    // Generic access rights
    public const uint GenericRead = 0x80000000;
    public const uint GenericWrite = 0x40000000;
    public const uint FileReadAttributes = 0x0080;
    public const uint FileWriteAttributes = 0x0100;
    public const uint ReadControl = 0x00020000;
    public const uint WriteDac = 0x00040000;
    public const uint WriteOwner = 0x00080000;
    public const uint AccessSystemSecurity = 0x01000000;

    // Share modes
    public const uint FileShareRead = 0x00000001;
    public const uint FileShareWrite = 0x00000002;
    public const uint FileShareDelete = 0x00000004;
    public const uint FileShareAll = FileShareRead | FileShareWrite | FileShareDelete;

    // Creation disposition
    public const uint CreateNew = 1;
    public const uint CreateAlways = 2;
    public const uint OpenExisting = 3;

    // File flags & attributes
    public const uint FileAttributeReadOnly = 0x00000001;
    public const uint FileAttributeHidden = 0x00000002;
    public const uint FileAttributeSystem = 0x00000004;
    public const uint FileAttributeDirectory = 0x00000010;
    public const uint FileAttributeArchive = 0x00000020;
    public const uint FileAttributeNormal = 0x00000080;
    public const uint FileAttributeTemporary = 0x00000100;
    public const uint FileAttributeSparseFile = 0x00000200;
    public const uint FileAttributeReparsePoint = 0x00000400;
    public const uint FileAttributeCompressed = 0x00000800;
    public const uint FileAttributeNotContentIndexed = 0x00002000;
    public const uint FileAttributeEncrypted = 0x00004000;
    public const uint FileAttributeIntegrityStream = 0x00008000;
    public const uint FileAttributeNoScrubData = 0x00020000;

    public const uint FileFlagOpenReparsePoint = 0x00200000;
    public const uint FileFlagBackupSemantics = 0x02000000;
    public const uint FileFlagDeleteOnClose = 0x04000000;
    public const uint FileFlagSequentialScan = 0x08000000;
    public const uint DeleteAccess = 0x00010000;
    public const uint Synchronize = 0x00100000;
    public const uint WaitObject0 = 0x00000000;
    public const ushort ImageFileMachineUnknown = 0x0000;
    public const ushort ImageFileMachineAmd64 = 0x8664;

    // Reparse tags
    public const uint IoReparseTagMountPoint = 0xA0000003;
    public const uint IoReparseTagSymlink = 0xA000000C;
    public const uint SymlinkFlagRelative = 0x00000001;

    // Symbolic link flags
    public const uint SymbolicLinkFlagFile = 0x0;
    public const uint SymbolicLinkFlagDirectory = 0x1;
    public const uint SymbolicLinkFlagAllowUnprivilegedCreate = 0x2;

    // IOCTL / FSCTL codes
    public const uint FsctlLockVolume = 0x00090018;
    public const uint FsctlUnlockVolume = 0x0009001C;
    public const uint FsctlDismountVolume = 0x00090020;
    public const uint FsctlGetReparsePoint = 0x000900A8;
    public const uint FsctlSetReparsePoint = 0x000900A4;
    public const uint FsctlSetSparse = 0x000900C4;
    public const uint FsctlQueryAllocatedRanges = 0x000940CF;
    public const uint FsctlFileLevelTrim = 0x00098208;
    public const uint IoctlStorageGetDeviceNumber = 0x002D1080;
    public const uint IoctlDiskGetDriveLayoutEx = 0x00070050;
    public const uint IoctlDiskGetLengthInfo = 0x0007405C;
    public const uint IoctlVolumeGetVolumeDiskExtents = 0x00560000;
    public const uint IoctlVolumeOnline = 0x0056C008;
    public const uint IoctlVolumeOffline = 0x0056C00C;

    // Process access rights
    public const uint ProcessTerminate = 0x0001;
    public const uint ProcessVmRead = 0x0010;
    public const uint ProcessDupHandle = 0x0040;
    public const uint ProcessQueryInformation = 0x0400;
    public const uint ProcessQueryLimitedInformation = 0x1000;

    // File types returned by GetFileType
    public const uint FileTypeUnknown = 0x0000;
    public const uint FileTypeDisk = 0x0001;
    public const uint FileTypeChar = 0x0002;
    public const uint FileTypePipe = 0x0003;
    public const uint FileTypeRemote = 0x8000;

    // GetFinalPathNameByHandleW flags
    public const uint VolumeNameDos = 0x0;
    public const uint VolumeNameGuid = 0x1;
    public const uint VolumeNameNt = 0x2;

    public const int FileIdInfoClass = 18;
    public const int FileDispositionInfoClass = 4;
    public const int FileStandardInfoClass = 1;
    public const int FileBasicInfoClass = 0;

    [StructLayout(LayoutKind.Sequential)]
    public struct SecurityAttributes
    {
        public uint Length;
        public nint SecurityDescriptor;
        [MarshalAs(UnmanagedType.Bool)]
        public bool InheritHandle;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FileDispositionInfoNative
    {
        [MarshalAs(UnmanagedType.U1)]
        public bool DeleteFile;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FileId128Native
    {
        public ulong Low;
        public ulong High;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FileIdInfoNative
    {
        public ulong VolumeSerialNumber;
        public FileId128Native FileId;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FileStandardInfoNative
    {
        public long AllocationSize;
        public long EndOfFile;
        public uint NumberOfLinks;
        [MarshalAs(UnmanagedType.U1)]
        public bool DeletePending;
        [MarshalAs(UnmanagedType.U1)]
        public bool Directory;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FileBasicInfoNative
    {
        public long CreationTime;
        public long LastAccessTime;
        public long LastWriteTime;
        public long ChangeTime;
        public uint FileAttributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FileAllocatedRangeBuffer
    {
        public long FileOffset;
        public long Length;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct Win32FindStreamData
    {
        public long StreamSize;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 296)]
        public string StreamName;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct StorageDeviceNumber
    {
        public uint DeviceType;
        public uint DeviceNumber;
        public uint PartitionNumber;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct DiskExtent
    {
        public uint DiskNumber;
        public long StartingOffset;
        public long ExtentLength;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct VolumeDiskExtents
    {
        public uint NumberOfDiskExtents;
        public DiskExtent FirstExtent;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct DriveLayoutInformationGpt
    {
        public Guid DiskId;
        public long StartingUsableOffset;
        public long UsableLength;
        public uint MaxPartitionCount;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct PartitionInformationGpt
    {
        public Guid PartitionType;
        public Guid PartitionId;
        public ulong Attributes;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 36)]
        public string Name;
    }

    [StructLayout(LayoutKind.Explicit, Size = 144)]
    public struct PartitionInformationEx
    {
        [FieldOffset(0)] public uint PartitionStyle; // 0=MBR, 1=GPT, 2=RAW
        [FieldOffset(8)] public long StartingOffset;
        [FieldOffset(16)] public long PartitionLength;
        [FieldOffset(24)] public uint PartitionNumber;
        [FieldOffset(28)] public byte RewritePartition;
        [FieldOffset(29)] public byte IsServicePartition;
        [FieldOffset(32)] public PartitionInformationGpt Gpt;
    }

    [StructLayout(LayoutKind.Explicit, Size = 48)]
    public struct DriveLayoutInformationExHeader
    {
        [FieldOffset(0)] public uint PartitionStyle;
        [FieldOffset(4)] public uint PartitionCount;
        [FieldOffset(8)] public DriveLayoutInformationGpt Gpt;
    }

    [DllImport(DllName, CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    public static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        nint lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        nint hTemplateFile);

    [DllImport(DllName, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetFileInformationByHandleEx(
        SafeFileHandle hFile,
        int fileInformationClass,
        out FileIdInfoNative lpFileInformation,
        uint dwBufferSize);

    [DllImport(DllName, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetFileInformationByHandleEx(
        SafeFileHandle hFile,
        int fileInformationClass,
        out FileStandardInfoNative lpFileInformation,
        uint dwBufferSize);

    [DllImport(DllName, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetFileInformationByHandleEx(
        SafeFileHandle hFile,
        int fileInformationClass,
        out FileBasicInfoNative lpFileInformation,
        uint dwBufferSize);

    [DllImport(DllName, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool SetFileInformationByHandle(
        SafeFileHandle hFile,
        int fileInformationClass,
        ref FileBasicInfoNative lpFileInformation,
        uint dwBufferSize);

    [DllImport(DllName, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool SetFileInformationByHandle(
        SafeFileHandle hFile,
        int fileInformationClass,
        ref FileDispositionInfoNative lpFileInformation,
        uint dwBufferSize);

    [DllImport(DllName, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetFileInformationByHandleEx(
        nint hFile,
        int fileInformationClass,
        out FileStandardInfoNative lpFileInformation,
        uint dwBufferSize);

    [DllImport(DllName, CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetVolumePathNameW(
        string lpszFileName,
        [Out] char[] lpszVolumePathName,
        uint cchBufferLength);

    [DllImport(DllName, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetProcessTimes(
        nint hProcess,
        out long lpCreationTime,
        out long lpExitTime,
        out long lpKernelTime,
        out long lpUserTime);

    [DllImport(DllName, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool IsProcessCritical(
        nint hProcess,
        [MarshalAs(UnmanagedType.Bool)] out bool critical);

    [DllImport(DllName, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool IsWow64Process2(
        nint hProcess,
        out ushort pProcessMachine,
        out ushort pNativeMachine);

    [DllImport(DllName, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool TerminateProcess(
        nint hProcess,
        uint uExitCode);

    [DllImport(DllName, SetLastError = true, ExactSpelling = true)]
    public static extern uint WaitForSingleObject(
        nint hHandle,
        uint dwMilliseconds);

    [DllImport(DllName, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetNamedPipeClientProcessId(
        SafePipeHandle pipe,
        out uint clientProcessId);

    [DllImport(DllName, CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CreateHardLinkW(
        string lpFileName,
        string lpExistingFileName,
        nint lpSecurityAttributes);

    [DllImport(DllName, CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.U1)]
    public static extern bool CreateSymbolicLinkW(
        string lpSymlinkFileName,
        string lpTargetFileName,
        uint dwFlags);

    [DllImport(DllName, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool DeviceIoControl(
        SafeFileHandle hDevice,
        uint dwIoControlCode,
        nint lpInBuffer,
        uint nInBufferSize,
        nint lpOutBuffer,
        uint nOutBufferSize,
        out uint lpBytesReturned,
        nint lpOverlapped);

    [DllImport(DllName, CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    public static extern nint FindFirstStreamW(
        string lpFileName,
        int infoLevel,
        out Win32FindStreamData lpFindStreamData,
        uint dwFlags);

    [DllImport(DllName, CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool FindNextStreamW(
        nint hFindStream,
        out Win32FindStreamData lpFindStreamData);

    [DllImport(DllName, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool FindClose(nint hFindFile);

    [DllImport(DllName, CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    public static extern uint GetFileAttributesW(string lpFileName);

    [DllImport(DllName, CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool SetFileAttributesW(string lpFileName, uint dwFileAttributes);

    [DllImport(DllName, CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    public static extern nint FindFirstVolumeW([Out] char[] lpszVolumeName, uint cchBufferLength);

    [DllImport(DllName, CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool FindNextVolumeW(nint hFindVolume, [Out] char[] lpszVolumeName, uint cchBufferLength);

    [DllImport(DllName, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool FindVolumeClose(nint hFindVolume);

    [DllImport(DllName, CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetVolumePathNamesForVolumeNameW(
        string lpszVolumeName,
        [Out] char[] lpszVolumePathNames,
        uint cchBufferLength,
        out uint lpcchReturnLength);

    [DllImport(DllName, CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetVolumeInformationW(
        string lpRootPathName,
        [Out] char[] lpVolumeNameBuffer,
        uint nVolumeNameSize,
        out uint lpVolumeSerialNumber,
        out uint lpMaximumComponentLength,
        out uint lpFileSystemFlags,
        [Out] char[] lpFileSystemNameBuffer,
        uint nFileSystemNameSize);

    [DllImport(DllName, CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetDiskFreeSpaceW(
        string lpRootPathName,
        out uint lpSectorsPerCluster,
        out uint lpBytesPerSector,
        out uint lpNumberOfFreeClusters,
        out uint lpTotalNumberOfClusters);

    [DllImport(DllName, CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetDiskFreeSpaceExW(
        string lpDirectoryName,
        out ulong lpFreeBytesAvailableToCaller,
        out ulong lpTotalNumberOfBytes,
        out ulong lpTotalNumberOfFreeBytes);

    [DllImport(DllName, CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool SetVolumeMountPointW(string lpszVolumeMountPoint, string lpszVolumeName);

    [DllImport(DllName, CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool DeleteVolumeMountPointW(string lpszVolumeMountPoint);

    [DllImport(DllName, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool FlushFileBuffers(SafeFileHandle hFile);

    [DllImport(DllName, SetLastError = true, ExactSpelling = true)]
    public static extern nint LocalFree(nint hMem);

    [DllImport(DllName, CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    public static extern uint QueryDosDeviceW(
        string? lpDeviceName,
        [Out] char[] lpTargetPath,
        uint ucchMax);

    [DllImport(DllName, CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetVolumeNameForVolumeMountPointW(
        string lpszVolumeMountPoint,
        [Out] char[] lpszVolumeName,
        uint cchBufferLength);

    [DllImport(DllName, SetLastError = true, ExactSpelling = true)]
    public static extern nint OpenProcess(
        uint dwDesiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle,
        uint dwProcessId);

    [DllImport(DllName, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CloseHandle(nint hObject);

    [DllImport(DllName, ExactSpelling = true)]
    public static extern nint GetCurrentProcess();

    [DllImport(DllName, SetLastError = true, ExactSpelling = true)]
    public static extern uint GetFileType(nint hFile);

    [DllImport(DllName, CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    public static extern uint GetFinalPathNameByHandleW(
        nint hFile,
        [Out] char[] lpszFilePath,
        uint cchFilePath,
        uint dwFlags);

    [DllImport(DllName, CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool QueryFullProcessImageNameW(
        nint hProcess,
        uint dwFlags,
        [Out] char[] lpExeName,
        ref uint lpdwSize);

    [DllImport(DllName, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool ReadProcessMemory(
        nint hProcess,
        nint lpBaseAddress,
        [Out] byte[] lpBuffer,
        nuint nSize,
        out nuint lpNumberOfBytesRead);

    [DllImport(DllName, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool IsWow64Process(
        nint hProcess,
        [MarshalAs(UnmanagedType.Bool)] out bool wow64Process);

    [DllImport(DllName, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool ProcessIdToSessionId(
        uint dwProcessId,
        out uint pSessionId);
}
