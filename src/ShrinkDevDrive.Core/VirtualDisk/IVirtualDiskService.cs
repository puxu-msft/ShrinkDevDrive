namespace ShrinkDevDrive.Core.VirtualDisk;

public enum VirtualDiskAttachQueryState
{
    Attached,
    Detached,
    QueryFailed
}

public sealed record VirtualDiskAttachStatus(
    VirtualDiskAttachQueryState State,
    string? PhysicalPath,
    int? Win32ErrorCode = null,
    string? Diagnostic = null)
{
    public bool IsConfirmedAttached => State == VirtualDiskAttachQueryState.Attached && !string.IsNullOrEmpty(PhysicalPath);
    public bool IsConfirmedDetached => State == VirtualDiskAttachQueryState.Detached;
}

public interface IVirtualDiskService
{
    VirtualDiskInfo GetInfo(string vhdxPath);

    void CreateVhdx(VirtualDiskCreateOptions options);

    /// <summary>
    /// Attaches the virtual disk and returns its physical device path (e.g. \\.\PhysicalDriveN).
    /// </summary>
    string Attach(string vhdxPath, VirtualDiskAttachOptions? options = null);

    void Detach(string vhdxPath);

    string? TryGetPhysicalPath(string vhdxPath);

    /// <summary>
    /// Queries whether the VHDX is currently attached, explicitly distinguishing confirmed detached
    /// from open/query errors (such as ACCESS_DENIED or sharing violations) so failures are never
    /// misreported as detached (SR-14).
    /// </summary>
    VirtualDiskAttachStatus GetAttachStatus(string vhdxPath)
    {
        var phys = TryGetPhysicalPath(vhdxPath);
        return string.IsNullOrEmpty(phys)
            ? new VirtualDiskAttachStatus(VirtualDiskAttachQueryState.Detached, null)
            : new VirtualDiskAttachStatus(VirtualDiskAttachQueryState.Attached, phys);
    }

    VirtualDiskCompactResult Compact(string vhdxPath, bool zeroScan = true);

    VirtualDiskResizeResult Resize(
        string vhdxPath,
        ulong? newVirtualSizeBytes,
        bool resizeToSmallestSafe = false,
        bool allowUnsafeVirtualSize = false);
}
