namespace ShrinkDevDrive.Core.VirtualDisk;

public enum VirtualDiskFormat
{
    Unknown = 0,
    Iso = 1,
    Vhd = 2,
    Vhdx = 3,
    VhdSet = 4
}

public enum VirtualDiskAllocationType
{
    Unknown = 0,
    Fixed = 2,
    Dynamic = 3,
    Differencing = 4
}

public sealed record VirtualDiskInfo(
    string Path,
    VirtualDiskFormat Format,
    VirtualDiskAllocationType AllocationType,
    ulong VirtualSizeBytes,
    ulong PhysicalSizeBytes,
    ulong HostFileSizeBytes,
    uint BlockSizeBytes,
    uint LogicalSectorSizeBytes,
    uint PhysicalSectorSizeBytes,
    Guid Identifier,
    Guid VirtualDiskId,
    bool Is4kAligned,
    bool IsLoaded,
    uint? FragmentationPercentage,
    ulong? SmallestSafeVirtualSizeBytes);

public sealed record VirtualDiskCreateOptions(
    string Path,
    ulong VirtualSizeBytes,
    bool Dynamic = true,
    uint BlockSizeBytes = 0,
    uint LogicalSectorSizeBytes = 512,
    uint PhysicalSectorSizeBytes = 4096,
    Guid? UniqueId = null);

public sealed record VirtualDiskAttachOptions(
    bool ReadOnly = false,
    bool NoDriveLetter = false,
    bool PermanentLifetime = true,
    bool AtBoot = false);

public sealed record VirtualDiskCompactResult(
    string Path,
    ulong PhysicalSizeBeforeBytes,
    ulong PhysicalSizeAfterBytes,
    ulong HostFileSizeBeforeBytes,
    ulong HostFileSizeAfterBytes,
    TimeSpan Duration,
    string? Diagnostics = null)
{
    public long ReclaimedBytes => (long)HostFileSizeBeforeBytes - (long)HostFileSizeAfterBytes;
}

public sealed record VirtualDiskResizeResult(
    string Path,
    ulong VirtualSizeBeforeBytes,
    ulong VirtualSizeAfterBytes,
    ulong HostFileSizeBeforeBytes,
    ulong HostFileSizeAfterBytes,
    TimeSpan Duration);
