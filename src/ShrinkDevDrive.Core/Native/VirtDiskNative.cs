using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace ShrinkDevDrive.Core.Native;

public static class VirtDiskNative
{
    public const string DllName = "virtdisk.dll";

    public static readonly Guid VendorMicrosoft = new("EC984AEC-A0F9-47E9-901F-71415A66345B");
    public static readonly Guid VendorUnknown = Guid.Empty;

    public const uint DeviceUnknown = 0;
    public const uint DeviceIso = 1;
    public const uint DeviceVhd = 2;
    public const uint DeviceVhdx = 3;
    public const uint DeviceVhdSet = 4;

    public const uint ProviderSubtypeFixed = 2;
    public const uint ProviderSubtypeDynamic = 3;
    public const uint ProviderSubtypeDifferencing = 4;

    public const uint DefaultBlockSize = 0;
    public const uint DefaultSectorSize = 0;

    [Flags]
    public enum VirtualDiskAccessMask : uint
    {
        None = 0x00000000,
        AttachRo = 0x00010000,
        AttachRw = 0x00020000,
        Detach = 0x00040000,
        GetInfo = 0x00080000,
        Create = 0x00100000,
        MetaOps = 0x00200000,
        Read = 0x000D0000,
        All = 0x003F0000,
        Writable = 0x00320000
    }

    [Flags]
    public enum OpenVirtualDiskFlag : uint
    {
        None = 0x00000000,
        NoParents = 0x00000001,
        BlankFile = 0x00000002,
        CachedIo = 0x00000008,
        SupportCompressedVolumes = 0x00000200,
        SupportSparseFilesAnyFs = 0x00000400,
        SupportEncryptedFiles = 0x00000800
    }

    [Flags]
    public enum CreateVirtualDiskFlag : uint
    {
        None = 0x00000000,
        FullPhysicalAllocation = 0x00000001,
        PreventWritesToSourceDisk = 0x00000002,
        SparseFile = 0x00000080,
        SupportCompressedVolumes = 0x00000200,
        SupportSparseFilesAnyFs = 0x00000400
    }

    [Flags]
    public enum AttachVirtualDiskFlag : uint
    {
        None = 0x00000000,
        ReadOnly = 0x00000001,
        NoDriveLetter = 0x00000002,
        PermanentLifetime = 0x00000004,
        NoLocalHost = 0x00000008,
        NoSecurityDescriptor = 0x00000010,
        BypassDefaultEncryptionPolicy = 0x00000020,
        NonPnp = 0x00000040,
        SinglePartition = 0x00000100,
        RegisterVolume = 0x00000200,
        AtBoot = 0x00000400
    }

    [Flags]
    public enum DetachVirtualDiskFlag : uint
    {
        None = 0x00000000
    }

    [Flags]
    public enum CompactVirtualDiskFlag : uint
    {
        None = 0x00000000,
        NoZeroScan = 0x00000001,
        NoBlockMoves = 0x00000002
    }

    [Flags]
    public enum ResizeVirtualDiskFlag : uint
    {
        None = 0x00000000,
        AllowUnsafeVirtualSize = 0x00000001,
        ResizeToSmallestSafeVirtualSize = 0x00000002
    }

    public enum GetVirtualDiskInfoVersion : uint
    {
        Unspecified = 0,
        Size = 1,
        Identifier = 2,
        ParentLocation = 3,
        ParentIdentifier = 4,
        ParentTimestamp = 5,
        VirtualStorageType = 6,
        ProviderSubtype = 7,
        Is4kAligned = 8,
        PhysicalDisk = 9,
        VhdPhysicalSectorSize = 10,
        SmallestSafeVirtualSize = 11,
        Fragmentation = 12,
        IsLoaded = 13,
        VirtualDiskId = 14
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct VirtualStorageType
    {
        public uint DeviceId;
        public Guid VendorId;

        public static VirtualStorageType Vhdx => new()
        {
            DeviceId = DeviceVhdx,
            VendorId = VendorMicrosoft
        };

        public static VirtualStorageType Auto => new()
        {
            DeviceId = DeviceUnknown,
            VendorId = VendorUnknown
        };
    }

    [StructLayout(LayoutKind.Explicit, Size = 28)]
    public struct OpenVirtualDiskParametersV2
    {
        [FieldOffset(0)] public uint Version;
        [FieldOffset(4)] public int GetInfoOnly;
        [FieldOffset(8)] public int ReadOnly;
        [FieldOffset(12)] public Guid ResiliencyGuid;

        public static OpenVirtualDiskParametersV2 Create(bool getInfoOnly = false, bool readOnly = false) => new()
        {
            Version = 2,
            GetInfoOnly = getInfoOnly ? 1 : 0,
            ReadOnly = readOnly ? 1 : 0,
            ResiliencyGuid = Guid.Empty
        };
    }

    // Matches CREATE_VIRTUAL_DISK_PARAMETERS Version2 in Windows SDK virtdisk.h (x64):
    // Union aligns to 8 due to ULONGLONG/PCWSTR, placing UniqueId at offset 8 and ParentPath at offset 48.
    [StructLayout(LayoutKind.Explicit, Size = 128)]
    public struct CreateVirtualDiskParametersV2
    {
        [FieldOffset(0)] public uint Version;
        [FieldOffset(8)] public Guid UniqueId;
        [FieldOffset(24)] public ulong MaximumSize;
        [FieldOffset(32)] public uint BlockSizeInBytes;
        [FieldOffset(36)] public uint SectorSizeInBytes;
        [FieldOffset(40)] public uint PhysicalSectorSizeInBytes;
        [FieldOffset(48)] public nint ParentPath;
        [FieldOffset(56)] public nint SourcePath;
        [FieldOffset(64)] public OpenVirtualDiskFlag OpenFlags;
        [FieldOffset(68)] public VirtualStorageType ParentVirtualStorageType;
        [FieldOffset(88)] public VirtualStorageType SourceVirtualStorageType;
        [FieldOffset(108)] public Guid ResiliencyGuid;
    }

    // Matches ATTACH_VIRTUAL_DISK_PARAMETERS in Windows SDK virtdisk.h (union aligned to 8 for Version2).
    [StructLayout(LayoutKind.Explicit, Size = 24)]
    public struct AttachVirtualDiskParametersV1
    {
        [FieldOffset(0)] public uint Version;
        [FieldOffset(8)] public uint Reserved;

        public static AttachVirtualDiskParametersV1 Default => new() { Version = 1, Reserved = 0 };
    }

    [StructLayout(LayoutKind.Explicit, Size = 8)]
    public struct CompactVirtualDiskParametersV1
    {
        [FieldOffset(0)] public uint Version;
        [FieldOffset(4)] public uint Reserved;

        public static CompactVirtualDiskParametersV1 Default => new() { Version = 1, Reserved = 0 };
    }

    [StructLayout(LayoutKind.Explicit, Size = 16)]
    public struct ResizeVirtualDiskParametersV1
    {
        [FieldOffset(0)] public uint Version;
        [FieldOffset(8)] public ulong NewSize;
    }

    // GET_VIRTUAL_DISK_INFO has 4-byte padding after Version because union contains ULONGLONG,
    // and virtdisk.dll requires VirtualDiskInfoSize >= sizeof(GET_VIRTUAL_DISK_INFO) (32 bytes on x64).
    [StructLayout(LayoutKind.Explicit, Size = 32)]
    public struct GetVirtualDiskInfoSize
    {
        [FieldOffset(0)] public GetVirtualDiskInfoVersion Version;
        [FieldOffset(8)] public ulong VirtualSize;
        [FieldOffset(16)] public ulong PhysicalSize;
        [FieldOffset(24)] public uint BlockSize;
        [FieldOffset(28)] public uint SectorSize;
    }

    [StructLayout(LayoutKind.Explicit, Size = 32)]
    public struct GetVirtualDiskInfoGuid
    {
        [FieldOffset(0)] public GetVirtualDiskInfoVersion Version;
        [FieldOffset(8)] public Guid Value;
    }

    [StructLayout(LayoutKind.Explicit, Size = 32)]
    public struct GetVirtualDiskInfoUInt32
    {
        [FieldOffset(0)] public GetVirtualDiskInfoVersion Version;
        [FieldOffset(8)] public uint Value;
    }

    [StructLayout(LayoutKind.Explicit, Size = 32)]
    public struct GetVirtualDiskInfoUInt64
    {
        [FieldOffset(0)] public GetVirtualDiskInfoVersion Version;
        [FieldOffset(8)] public ulong Value;
    }

    [StructLayout(LayoutKind.Explicit, Size = 32)]
    public struct GetVirtualDiskInfoStorageType
    {
        [FieldOffset(0)] public GetVirtualDiskInfoVersion Version;
        [FieldOffset(8)] public VirtualStorageType Value;
    }

    [DllImport(DllName, CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern uint OpenVirtualDisk(
        ref VirtualStorageType virtualStorageType,
        string path,
        VirtualDiskAccessMask virtualDiskAccessMask,
        OpenVirtualDiskFlag flags,
        ref OpenVirtualDiskParametersV2 parameters,
        out SafeFileHandle handle);

    [DllImport(DllName, CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern uint CreateVirtualDisk(
        ref VirtualStorageType virtualStorageType,
        string path,
        VirtualDiskAccessMask virtualDiskAccessMask,
        nint securityDescriptor,
        CreateVirtualDiskFlag flags,
        uint providerSpecificFlags,
        ref CreateVirtualDiskParametersV2 parameters,
        nint overlapped,
        out SafeFileHandle handle);

    [DllImport(DllName, ExactSpelling = true)]
    public static extern uint AttachVirtualDisk(
        SafeFileHandle virtualDiskHandle,
        nint securityDescriptor,
        AttachVirtualDiskFlag flags,
        uint providerSpecificFlags,
        ref AttachVirtualDiskParametersV1 parameters,
        nint overlapped);

    [DllImport(DllName, ExactSpelling = true)]
    public static extern uint DetachVirtualDisk(
        SafeFileHandle virtualDiskHandle,
        DetachVirtualDiskFlag flags,
        uint providerSpecificFlags);

    [DllImport(DllName, CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern uint GetVirtualDiskPhysicalPath(
        SafeFileHandle virtualDiskHandle,
        ref uint diskPathSizeInBytes,
        [Out] char[] diskPath);

    [DllImport(DllName, ExactSpelling = true)]
    public static extern uint GetVirtualDiskInformation(
        SafeFileHandle virtualDiskHandle,
        ref uint virtualDiskInfoSize,
        ref GetVirtualDiskInfoSize virtualDiskInfo,
        out uint sizeUsed);

    [DllImport(DllName, ExactSpelling = true)]
    public static extern uint GetVirtualDiskInformation(
        SafeFileHandle virtualDiskHandle,
        ref uint virtualDiskInfoSize,
        ref GetVirtualDiskInfoGuid virtualDiskInfo,
        out uint sizeUsed);

    [DllImport(DllName, ExactSpelling = true)]
    public static extern uint GetVirtualDiskInformation(
        SafeFileHandle virtualDiskHandle,
        ref uint virtualDiskInfoSize,
        ref GetVirtualDiskInfoUInt32 virtualDiskInfo,
        out uint sizeUsed);

    [DllImport(DllName, ExactSpelling = true)]
    public static extern uint GetVirtualDiskInformation(
        SafeFileHandle virtualDiskHandle,
        ref uint virtualDiskInfoSize,
        ref GetVirtualDiskInfoUInt64 virtualDiskInfo,
        out uint sizeUsed);

    [DllImport(DllName, ExactSpelling = true)]
    public static extern uint GetVirtualDiskInformation(
        SafeFileHandle virtualDiskHandle,
        ref uint virtualDiskInfoSize,
        ref GetVirtualDiskInfoStorageType virtualDiskInfo,
        out uint sizeUsed);

    [DllImport(DllName, ExactSpelling = true)]
    public static extern uint CompactVirtualDisk(
        SafeFileHandle virtualDiskHandle,
        CompactVirtualDiskFlag flags,
        ref CompactVirtualDiskParametersV1 parameters,
        nint overlapped);

    [DllImport(DllName, ExactSpelling = true)]
    public static extern uint ResizeVirtualDisk(
        SafeFileHandle virtualDiskHandle,
        ResizeVirtualDiskFlag flags,
        ref ResizeVirtualDiskParametersV1 parameters,
        nint overlapped);
}
