using ShrinkDevDrive.Core.VirtualDisk;

namespace ShrinkDevDrive.Core.Discovery;

public sealed record DiscoveredVhdxItem(
    string Id,
    string? VhdxPath,
    string DisplayName,
    bool ExistsOnDisk,
    ulong? HostFileSizeBytes,
    ulong? VirtualSizeBytes,
    VirtualDiskAllocationType? AllocationType,
    bool IsAutoAttachRegistered,
    string? AutoAttachKeyName,
    bool IsCurrentlyAttached,
    uint? DiskNumber,
    string? VolumeGuidPath,
    IReadOnlyList<string> MountPaths,
    string? FileSystem,
    string? VolumeLabel,
    ulong? TotalVolumeBytes,
    ulong? UsedVolumeBytes,
    ulong? FreeVolumeBytes,
    bool? IsDevDrive,
    bool? IsDevDriveTrusted,
    IReadOnlyList<string> DiscoverySources,
    IReadOnlyList<string> Notes);

public sealed record MountedVirtualDiskRecord(
    uint DiskNumber,
    string LocationPath,
    string FriendlyName,
    ulong SizeBytes,
    bool IsOffline);

public sealed record VhdxDiscoveryReport(
    DateTimeOffset ScannedUtc,
    bool IsAdministrator,
    bool SystemDevDriveEnabled,
    IReadOnlyList<DiscoveredVhdxItem> Items,
    IReadOnlyList<string> Warnings);
