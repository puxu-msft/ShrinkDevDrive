namespace ShrinkDevDrive.Core.Volume;

public enum PartitionTableStyle
{
    Mbr = 0,
    Gpt = 1,
    Raw = 2
}

public enum TargetFileSystemKind
{
    ReFs,
    DevDriveReFs,
    Ntfs
}

public sealed record PartitionInfo(
    uint PartitionNumber,
    PartitionTableStyle Style,
    long StartingOffsetBytes,
    long LengthBytes,
    Guid PartitionType,
    Guid PartitionId,
    string Name);

public sealed record DiskLayoutInfo(
    uint DiskNumber,
    string PhysicalPath,
    PartitionTableStyle Style,
    Guid DiskId,
    long UsableStartOffsetBytes,
    long UsableLengthBytes,
    IReadOnlyList<PartitionInfo> Partitions);

public sealed record DevDriveStatus(
    bool SystemDevDriveEnabled,
    bool IsDevDrive,
    bool IsTrusted,
    string RawQueryOutput);

public sealed record VolumeInfo(
    string VolumeGuidPath,
    IReadOnlyList<string> MountPaths,
    uint? DiskNumber,
    long? DiskExtentStartOffsetBytes,
    long? DiskExtentLengthBytes,
    string FileSystem,
    string Label,
    uint VolumeSerialNumber,
    uint ClusterSizeBytes,
    ulong TotalBytes,
    ulong FreeBytes,
    DevDriveStatus? DevDrive)
{
    public ulong UsedBytes => TotalBytes >= FreeBytes ? TotalBytes - FreeBytes : 0;

    public string? PrimaryDriveLetter =>
        MountPaths.FirstOrDefault(p => p.Length >= 2 && char.IsLetter(p[0]) && p[1] == ':');
}

public sealed record PartitionSupportedSizeRange(
    ulong MinimumBytes,
    ulong MaximumBytes);

public sealed record AutoAttachVirtualDiskEntry(
    string KeyName,
    string RegisteredPath);

public sealed record FormatDiskRequest(
    uint DiskNumber,
    TargetFileSystemKind FileSystemKind,
    string? Label = null,
    uint? AllocationUnitSizeBytes = null,
    bool AssignDriveLetter = false);
