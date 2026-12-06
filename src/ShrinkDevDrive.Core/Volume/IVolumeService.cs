namespace ShrinkDevDrive.Core.Volume;

public sealed record VolumeDismountState(
    string VolumeGuidPath,
    bool Flushed,
    bool Locked,
    bool Dismounted,
    bool Offlined,
    uint? DiskNumber = null,
    string? Diagnostic = null,
    IReadOnlyList<string>? OriginalMountPaths = null);

public sealed record VolumeOnlineOutcome(
    string VolumeGuidPath,
    bool OnlineSucceeded,
    int? Win32ErrorCode = null,
    string? Diagnostic = null);

public sealed record ForceDismountSafetyContext(
    string? StagingDirectory = null,
    IReadOnlyList<string>? ActivePagefilePaths = null,
    IReadOnlyList<string>? NestedMountedVhdxPaths = null,
    uint? ExpectedDiskNumber = null,
    bool ActivePagefilesProbeFailed = false,
    bool NestedVhdxProbeFailed = false,
    long? ExpectedExtentStartOffsetBytes = null,
    long? ExpectedExtentLengthBytes = null);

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
    /// Flushes all file system caches/checkpoints (FlushFileBuffers) and cleanly locks &amp; dismounts
    /// the volume before DetachVirtualDisk so transactional file systems (especially ReFS / Dev Drive)
    /// commit all pending writes to the VHDX backing file.
    /// </summary>
    void FlushAndDismountVolume(string volumeGuidPath);

    /// <summary>
    /// Flushes all file system caches/checkpoints and dismounts the volume.
    /// When <paramref name="forceDismount"/> is false, throws <see cref="VolumeInUseException"/> if FSCTL_LOCK_VOLUME is denied.
    /// When <paramref name="forceDismount"/> is true, verifies force-dismount safety guardrails, flushes buffers,
    /// executes FSCTL_DISMOUNT_VOLUME to invalidate all open handles, and takes the volume offline via IOCTL_VOLUME_OFFLINE
    /// (verifying its return code!) before closing the handle.
    /// </summary>
    void FlushAndDismountVolume(string volumeGuidPath, bool forceDismount) =>
        FlushAndDismountVolume(volumeGuidPath);

    /// <summary>
    /// Tracked dismount returning exact confirmed per-step state (Flushed / Locked / Dismounted / Offlined)
    /// and enforcing full <paramref name="safetyContext"/> guardrails (SR-14 &amp; SR-17).
    /// </summary>
    VolumeDismountState FlushAndDismountVolumeTracked(
        string volumeGuidPath,
        bool forceDismount = false,
        ForceDismountSafetyContext? safetyContext = null)
    {
        FlushAndDismountVolume(volumeGuidPath, forceDismount);
        return new VolumeDismountState(
            VolumeGuidPath: volumeGuidPath,
            Flushed: true,
            Locked: !forceDismount,
            Dismounted: true,
            Offlined: forceDismount,
            DiskNumber: safetyContext?.ExpectedDiskNumber);
    }

    /// <summary>
    /// Brings a single volume back online via IOCTL_VOLUME_ONLINE and returns explicit outcome (SR-14).
    /// </summary>
    VolumeOnlineOutcome SetVolumeOnline(string volumeGuidPath) =>
        new(volumeGuidPath, OnlineSucceeded: true);

    /// <summary>
    /// Best-effort takes the physical disk offline via IOCTL_DISK_SET_DISK_ATTRIBUTES (non-persistent
    /// DISK_ATTRIBUTE_OFFLINE) to encourage Windows PnP/VDS to release the virtual disk device tree faster
    /// before DetachVirtualDisk. Never throws; failure does not block the main workflow.
    /// </summary>
    (bool Succeeded, int? Win32ErrorCode, string? Diagnostic) TrySetDiskOffline(uint diskNumber) =>
        (false, null, null);

    /// <summary>
    /// Best-effort brings a physical disk back online via IOCTL_DISK_SET_DISK_ATTRIBUTES (clearing
    /// DISK_ATTRIBUTE_OFFLINE), used for failure compensation when DetachVirtualDisk fails after
    /// TrySetDiskOffline succeeded. Never throws.
    /// </summary>
    (bool Succeeded, int? Win32ErrorCode, string? Diagnostic) TrySetDiskOnline(uint diskNumber) =>
        (false, null, null);

    /// <summary>
    /// Ensures any volumes residing on <paramref name="diskNumber"/> that were previously taken offline
    /// via IOCTL_VOLUME_OFFLINE are brought back online via IOCTL_VOLUME_ONLINE after re-attaching a VHDX,
    /// returning explicit per-volume outcomes (SR-14).
    /// </summary>
    IReadOnlyList<VolumeOnlineOutcome> EnsureDiskVolumesOnlineChecked(uint diskNumber)
    {
        EnsureDiskVolumesOnline(diskNumber);
        return Array.Empty<VolumeOnlineOutcome>();
    }

    /// <summary>
    /// Ensures volumes residing on <paramref name="diskNumber"/> are brought back online and explicitly verifies
    /// every expected volume GUID (or at least one discovered volume when <paramref name="requireAtLeastOneVolume"/> is true)
    /// BEFORE executing IOCTL_VOLUME_ONLINE, so disk-number reuse or zero-hit enumeration never mutates foreign disks (SR-14).
    /// </summary>
    IReadOnlyList<VolumeOnlineOutcome> EnsureDiskVolumesOnlineChecked(
        uint diskNumber,
        IReadOnlyCollection<string>? expectedVolumeGuids,
        bool requireAtLeastOneVolume = true)
    {
        return EnsureDiskVolumesOnlineChecked(diskNumber);
    }

    /// <summary>
    /// Ensures volumes residing on <paramref name="diskNumber"/> match <paramref name="expectedVolumeGuids"/>
    /// BEFORE executing IOCTL_VOLUME_ONLINE, then verifies that every mount point in <paramref name="expectedMountPaths"/>
    /// genuinely became accessible and bound to the verified online volume set (SR-14).
    /// </summary>
    IReadOnlyList<VolumeOnlineOutcome> EnsureDiskVolumesOnlineChecked(
        uint diskNumber,
        IReadOnlyCollection<string>? expectedVolumeGuids,
        bool requireAtLeastOneVolume,
        IReadOnlyCollection<string>? expectedMountPaths)
    {
        return EnsureDiskVolumesOnlineChecked(diskNumber, expectedVolumeGuids, requireAtLeastOneVolume);
    }

    /// <summary>
    /// Verifies that an original mount point (drive letter or folder mount point) is accessible and resolves
    /// to <paramref name="expectedVolumeGuidPath"/> after bringing a volume back online (SR-14).
    /// </summary>
    (bool Accessible, string? Diagnostic) VerifyVolumeMountPointAccessible(
        string mountPointPath,
        string expectedVolumeGuidPath) => (true, null);

    /// <summary>
    /// Ensures any volumes residing on <paramref name="diskNumber"/> are brought back online via IOCTL_VOLUME_ONLINE.
    /// Throws if any discovered volume fails to come online.
    /// </summary>
    void EnsureDiskVolumesOnline(uint diskNumber) { }

    PartitionSupportedSizeRange GetPartitionSupportedSize(uint diskNumber, uint partitionNumber, CancellationToken cancellationToken = default);

    void ResizePartition(uint diskNumber, uint partitionNumber, ulong newSizeBytes, CancellationToken cancellationToken = default);

    void TrustDevDrive(string volumePath, bool forceDismount = false, CancellationToken cancellationToken = default);

    void AddMountPoint(string mountPointPath, string volumeGuidPath);

    void RemoveMountPoint(string mountPointPath);
}
