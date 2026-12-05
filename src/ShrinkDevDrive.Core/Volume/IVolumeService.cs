namespace ShrinkDevDrive.Core.Volume;

public interface IVolumeService
{
    /// <summary>
    /// Minimum virtual disk / volume size required by Windows for Dev Drive (50 GiB).
    /// Standard ReFS volumes do not enforce this 50 GiB floor.
    /// </summary>
    const ulong DevDriveMinimumBytes = 50UL * 1024 * 1024 * 1024;

    uint ParseDiskNumber(string physicalDrivePath);

    DiskLayoutInfo GetDiskLayout(uint diskNumber);

    IReadOnlyList<VolumeInfo> EnumerateVolumesForDisk(uint diskNumber, bool queryDevDrive = true);

    VolumeInfo? GetVolumeInfo(string volumeOrRootPath, bool queryDevDrive = true);

    DevDriveStatus QueryDevDriveStatus(string? volumePath = null);

    IReadOnlyList<AutoAttachVirtualDiskEntry> GetAutoAttachVirtualDisks();

    AutoAttachVirtualDiskEntry? FindAutoAttachEntry(string vhdxPath);

    /// <summary>
    /// Removes stale or duplicate AutoAttachVirtualDisks entries pointing to the same VHDX path,
    /// preserving the active entry matching <paramref name="activeVirtualDiskId"/> when provided.
    /// </summary>
    int CleanupStaleAutoAttachEntries(string vhdxPath, Guid? activeVirtualDiskId = null);

    VolumeInfo InitializePartitionAndFormat(FormatDiskRequest request, CancellationToken cancellationToken = default);

    string ReTrimVolume(string volumeGuidOrDrivePath, CancellationToken cancellationToken = default);

    /// <summary>
    /// Flushes all file system caches/checkpoints (FlushFileBuffers) and cleanly locks & dismounts
    /// the volume before DetachVirtualDisk so transactional file systems (especially ReFS / Dev Drive)
    /// commit all pending writes to the VHDX backing file.
    /// </summary>
    void FlushAndDismountVolume(string volumeGuidPath);

    PartitionSupportedSizeRange GetPartitionSupportedSize(uint diskNumber, uint partitionNumber, CancellationToken cancellationToken = default);

    void ResizePartition(uint diskNumber, uint partitionNumber, ulong newSizeBytes, CancellationToken cancellationToken = default);

    void TrustDevDrive(string volumePath, bool forceDismount = false, CancellationToken cancellationToken = default);

    void AddMountPoint(string mountPointPath, string volumeGuidPath);

    void RemoveMountPoint(string mountPointPath);
}
