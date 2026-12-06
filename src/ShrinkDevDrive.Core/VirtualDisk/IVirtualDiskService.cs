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

/// <summary>
/// Pinned handle to a verified attached virtual disk object so volume guardrails, dismount/offline,
/// and <c>DetachVirtualDisk</c> operate on the exact same virtual disk instance without reopening by path (SR-17).
/// </summary>
public interface IVerifiedVirtualDiskHandle : IDisposable
{
    string VhdxPath { get; }
    string PhysicalPath { get; }
    Guid VirtualDiskId { get; }
    Guid Identifier { get; }

    void Detach();

    VirtualDiskAttachStatus GetAttachStatus();
}

internal sealed class FallbackVerifiedVirtualDiskHandle : IVerifiedVirtualDiskHandle
{
    private readonly IVirtualDiskService _service;

    public FallbackVerifiedVirtualDiskHandle(
        IVirtualDiskService service,
        string vhdxPath,
        string physicalPath,
        Guid virtualDiskId = default,
        Guid identifier = default)
    {
        _service = service;
        VhdxPath = vhdxPath;
        PhysicalPath = physicalPath;
        VirtualDiskId = virtualDiskId;
        Identifier = identifier;
    }

    public string VhdxPath { get; }
    public string PhysicalPath { get; }
    public Guid VirtualDiskId { get; }
    public Guid Identifier { get; }

    public void Detach() => _service.Detach(VhdxPath);

    public VirtualDiskAttachStatus GetAttachStatus() => _service.GetAttachStatus(VhdxPath);

    public void Dispose() { }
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

    /// <summary>
    /// Opens and pins a verified virtual disk handle for an attached VHDX so callers can run volume safety
    /// guardrails and dismount/offline while holding the SAME virtual disk object, then detach via that
    /// handle without path-reopen TOCTOU (SR-17). Returns <c>null</c> if confirmed detached; throws on QueryFailed.
    /// </summary>
    IVerifiedVirtualDiskHandle? OpenVerifiedAttachedHandle(string vhdxPath)
    {
        var status = GetAttachStatus(vhdxPath);
        if (status.State == VirtualDiskAttachQueryState.QueryFailed)
        {
            throw new InvalidOperationException(
                $"Cannot determine attach state for '{vhdxPath}': {status.Diagnostic ?? $"Win32 error {status.Win32ErrorCode}"}");
        }

        if (status.IsConfirmedDetached || string.IsNullOrEmpty(status.PhysicalPath))
        {
            return null;
        }

        return new FallbackVerifiedVirtualDiskHandle(this, vhdxPath, status.PhysicalPath);
    }

    VirtualDiskCompactResult Compact(string vhdxPath, bool zeroScan = true);

    VirtualDiskResizeResult Resize(
        string vhdxPath,
        ulong? newVirtualSizeBytes,
        bool resizeToSmallestSafe = false,
        bool allowUnsafeVirtualSize = false);
}
