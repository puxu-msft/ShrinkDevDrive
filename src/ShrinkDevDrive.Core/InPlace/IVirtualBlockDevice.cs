namespace ShrinkDevDrive.Core.InPlace;

/// <summary>
/// Random-access logical block device abstraction used by GPT and ReFS parsers/editors.
/// </summary>
public interface IVirtualBlockDevice : IDisposable
{
    ulong VirtualDiskSizeBytes { get; }
    uint LogicalSectorSizeBytes { get; }
    uint PhysicalSectorSizeBytes { get; }
    bool IsReadOnly { get; }

    void Read(ulong virtualOffset, Span<byte> destination);
    void Write(ulong virtualOffset, ReadOnlySpan<byte> source);
    void Flush();
}

/// <summary>
/// Internal capability implemented by VHDX-backed block devices so B+ tree scanners can sort
/// sibling page reads by true physical host-file offset instead of virtual/logical order.
/// </summary>
internal interface IHostOffsetResolvableDevice
{
    bool TryGetHostFileOffset(ulong virtualOffset, out ulong hostFileOffset);
}
