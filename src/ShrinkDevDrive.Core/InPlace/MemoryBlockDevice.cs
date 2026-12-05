namespace ShrinkDevDrive.Core.InPlace;

/// <summary>
/// Sparse in-memory IVirtualBlockDevice backed by 4 KiB pages for unit tests and offline dry runs.
/// </summary>
public sealed class MemoryBlockDevice : IVirtualBlockDevice
{
    public const int PageSize = 4096;

    private readonly Dictionary<ulong, byte[]> _pages = new();

    public ulong VirtualDiskSizeBytes { get; private set; }
    public uint LogicalSectorSizeBytes { get; }
    public uint PhysicalSectorSizeBytes { get; }
    public bool IsReadOnly { get; set; }

    public MemoryBlockDevice(
        ulong virtualDiskSizeBytes,
        uint logicalSectorSizeBytes = 512,
        uint physicalSectorSizeBytes = 4096,
        bool isReadOnly = false)
    {
        VirtualDiskSizeBytes = virtualDiskSizeBytes;
        LogicalSectorSizeBytes = logicalSectorSizeBytes;
        PhysicalSectorSizeBytes = physicalSectorSizeBytes;
        IsReadOnly = isReadOnly;
    }

    public int AllocatedPageCount => _pages.Count;

    public IEnumerable<KeyValuePair<ulong, byte[]>> EnumerateAllocatedPages() => _pages;

    public void Resize(ulong newVirtualDiskSizeBytes)
    {
        if (IsReadOnly)
        {
            throw new InvalidOperationException("Device is read-only.");
        }
        if (newVirtualDiskSizeBytes < VirtualDiskSizeBytes)
        {
            var maxPage = (newVirtualDiskSizeBytes + PageSize - 1) / PageSize;
            var toRemove = _pages.Keys.Where(k => k >= maxPage).ToList();
            foreach (var k in toRemove)
            {
                _pages.Remove(k);
            }
        }
        VirtualDiskSizeBytes = newVirtualDiskSizeBytes;
    }

    public void Read(ulong virtualOffset, Span<byte> destination)
    {
        if (destination.IsEmpty) return;
        if (virtualOffset > VirtualDiskSizeBytes || (ulong)destination.Length > VirtualDiskSizeBytes - virtualOffset)
        {
            throw new ArgumentOutOfRangeException(nameof(virtualOffset));
        }

        var remaining = destination.Length;
        var dstPos = 0;
        var cur = virtualOffset;
        while (remaining > 0)
        {
            var pageIdx = cur / PageSize;
            var inPage = (int)(cur % PageSize);
            var chunk = Math.Min(remaining, PageSize - inPage);
            var slice = destination.Slice(dstPos, chunk);

            if (_pages.TryGetValue(pageIdx, out var page))
            {
                page.AsSpan(inPage, chunk).CopyTo(slice);
            }
            else
            {
                slice.Clear();
            }

            cur += (ulong)chunk;
            dstPos += chunk;
            remaining -= chunk;
        }
    }

    public void Write(ulong virtualOffset, ReadOnlySpan<byte> source)
    {
        if (IsReadOnly)
        {
            throw new InvalidOperationException("Device is read-only.");
        }
        if (source.IsEmpty) return;
        if (virtualOffset > VirtualDiskSizeBytes || (ulong)source.Length > VirtualDiskSizeBytes - virtualOffset)
        {
            throw new ArgumentOutOfRangeException(nameof(virtualOffset));
        }

        var remaining = source.Length;
        var srcPos = 0;
        var cur = virtualOffset;
        while (remaining > 0)
        {
            var pageIdx = cur / PageSize;
            var inPage = (int)(cur % PageSize);
            var chunk = Math.Min(remaining, PageSize - inPage);
            var slice = source.Slice(srcPos, chunk);

            if (_pages.TryGetValue(pageIdx, out var page))
            {
                slice.CopyTo(page.AsSpan(inPage, chunk));
            }
            else if (slice.IndexOfAnyExcept((byte)0) >= 0)
            {
                page = new byte[PageSize];
                slice.CopyTo(page.AsSpan(inPage, chunk));
                _pages[pageIdx] = page;
            }

            cur += (ulong)chunk;
            srcPos += chunk;
            remaining -= chunk;
        }
    }

    public void Flush() { }

    public MemoryBlockDevice Clone(bool readOnly = false)
    {
        var copy = new MemoryBlockDevice(VirtualDiskSizeBytes, LogicalSectorSizeBytes, PhysicalSectorSizeBytes, readOnly);
        foreach (var kv in _pages)
        {
            copy._pages[kv.Key] = (byte[])kv.Value.Clone();
        }
        return copy;
    }

    public void Dispose() { }
}
