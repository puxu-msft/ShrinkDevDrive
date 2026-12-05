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
