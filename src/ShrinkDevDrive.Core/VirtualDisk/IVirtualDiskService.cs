namespace ShrinkDevDrive.Core.VirtualDisk;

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

    VirtualDiskCompactResult Compact(string vhdxPath, bool zeroScan = true);

    VirtualDiskResizeResult Resize(
        string vhdxPath,
        ulong? newVirtualSizeBytes,
        bool resizeToSmallestSafe = false,
        bool allowUnsafeVirtualSize = false);
}
