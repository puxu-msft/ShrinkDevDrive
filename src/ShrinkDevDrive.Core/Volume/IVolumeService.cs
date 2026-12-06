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

    /// <summary>
    /// Flushes all file system caches/checkpoints and dismounts the volume.
    /// When <paramref name="forceDismount"/> is false, throws <see cref="VolumeInUseException"/> if FSCTL_LOCK_VOLUME is denied.
    /// When <paramref name="forceDismount"/> is true, verifies force-dismount safety guardrails, flushes buffers,
    /// executes FSCTL_DISMOUNT_VOLUME to invalidate all open handles, and takes the volume offline via IOCTL_VOLUME_OFFLINE
    /// before closing the handle so no process can auto-remount it prior to DetachVirtualDisk.
    /// </summary>
    void FlushAndDismountVolume(string volumeGuidPath, bool forceDismount) =>
        FlushAndDismountVolume(volumeGuidPath);

    /// <summary>
    /// Ensures any volumes residing on <paramref name="diskNumber"/> that were previously taken offline
    /// via IOCTL_VOLUME_OFFLINE are brought back online via IOCTL_VOLUME_ONLINE after re-attaching a VHDX.
    /// </summary>
    void EnsureDiskVolumesOnline(uint diskNumber) { }

    PartitionSupportedSizeRange GetPartitionSupportedSize(uint diskNumber, uint partitionNumber, CancellationToken cancellationToken = default);

    void ResizePartition(uint diskNumber, uint partitionNumber, ulong newSizeBytes, CancellationToken cancellationToken = default);

    void TrustDevDrive(string volumePath, bool forceDismount = false, CancellationToken cancellationToken = default);

    void AddMountPoint(string mountPointPath, string volumeGuidPath);

    void RemoveMountPoint(string mountPointPath);
}
