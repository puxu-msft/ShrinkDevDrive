using System.Buffers.Binary;

namespace ShrinkDevDrive.Core.InPlace.ReFs;

public sealed record ReFsBuiltLeafRow(byte[] Key, byte[] Value, ushort RowFlags = 0);

public sealed record ReFsBuiltPage(
    ulong LogicalLcn,
    ulong PhysicalLcn,
    byte TreeLevel,
    byte[] RawPage,
    ReFsPageReference PageRef,
    byte[] MaxSeparatorKey);

public sealed record ReFsBuiltTree(
    ReFsBuiltPage RootPage,
    IReadOnlyList<ReFsBuiltPage> AllPages,
    int LeafPageCount,
    int InternalPageCount);

public enum ReFsTreeKind
{
    ContainerTable,
    Allocator,
    Generic
}

/// <summary>
/// Byte-exact ReFS 3.14 MSB+ B+ tree builder supporting arbitrary height (1, 2, or 3+ levels)
/// with Windows 11 Build 26300 compliant NodeHeader, RowOffsets, upper-bound separator keys,
/// rightmost sentinel (rFlags=0x0002), and full bottom-up CRC-64/NVME Merkle checksums.
/// </summary>
public static class ReFsBPlusTreeBuilder
{
    private const int PageSize = 16384;
    private const int PageHeaderSize = 0x50;
    private const int NonRootTableDescSize = 0x08;
    private const int NodeHeaderSize = 0x28;
    private const int RowHeaderSize = 0x10;
    private const int PageRefSize = 0x30;

    /// <summary>
    /// Computes how many total 16 KiB pages a tree with the given sorted leaf rows will occupy,
    /// allowing exact up-front page allocation before materializing the tree.
    /// </summary>
    public static int EstimateTotalPages(
        IReadOnlyList<ReFsBuiltLeafRow> sortedLeafRows,
        int rootTableDescriptorLength)
    {
        if (sortedLeafRows.Count == 0)
        {
            return 1;
        }

        // Try fitting all leaf rows in a single Root Leaf page
        var rootNodeCapacity = PageSize - PageHeaderSize - rootTableDescriptorLength - NodeHeaderSize;
        if (FitsInSingleNode(sortedLeafRows, rootNodeCapacity, isLeaf: true))
        {
            return 1;
        }

        // Pack into non-root leaf pages
        var childNodeCapacity = PageSize - PageHeaderSize - NonRootTableDescSize - NodeHeaderSize;
        var leafGroups = PartitionLeafRows(sortedLeafRows, childNodeCapacity);
        var totalPages = leafGroups.Count;
        var currentLevelCount = leafGroups.Count;

        // Build internal levels until they fit in a Root Internal node
        const int maxRootInternalEntries = 180; // conservative vs (15752 - 40) / 84 = 187
        const int maxChildInternalEntries = 184; // matches native Windows 11 Build 26300 CT1 CHILD[0] Count=184!

        while (currentLevelCount > maxRootInternalEntries)
        {
            var nextLevelCount = (currentLevelCount + maxChildInternalEntries - 1) / maxChildInternalEntries;
            totalPages += nextLevelCount;
            currentLevelCount = nextLevelCount;
        }

        // Plus 1 Root Internal page
        totalPages += 1;
        return totalPages;
    }

    public delegate (ulong LogicalLcn, ulong PhysicalLcn) PageLcnAllocator();

    /// <summary>
    /// Builds a complete ReFS 3.14 B+ tree from sorted leaf rows using the provided page allocator.
    /// The caller supplies a template for the Root's TableDescriptor (typically 552 B); this builder
    /// automatically updates TableDescriptor[+0x18] = AllPages.Count - 1 and [+0x20] = sortedLeafRows.Count.
    /// </summary>
    public static ReFsBuiltTree Build(
        IReadOnlyList<ReFsBuiltLeafRow> sortedLeafRows,
        byte[] rootTableDescriptorTemplate,
        ReFsTreeKind treeKind,
        uint volumeSignature,
        ulong virtualClock,
        ulong tableIdHigh,
        PageLcnAllocator allocatePage)
    {
        var allPages = new List<ReFsBuiltPage>();
        var rootDesc = (byte[])rootTableDescriptorTemplate.Clone();

        // Check if all rows fit in a single Root Leaf page
        var rootNodeCapacity = PageSize - PageHeaderSize - rootDesc.Length - NodeHeaderSize;
        if (sortedLeafRows.Count == 0 || FitsInSingleNode(sortedLeafRows, rootNodeCapacity, isLeaf: true))
        {
            BinaryPrimitives.WriteUInt64LittleEndian(rootDesc.AsSpan(0x18, 8), 0UL);
            BinaryPrimitives.WriteUInt64LittleEndian(rootDesc.AsSpan(0x20, 8), (ulong)sortedLeafRows.Count);

            var (logLcn, physLcn) = allocatePage();
            var rootPage = BuildLeafPage(
                logLcn,
                physLcn,
                isRoot: true,
                treeKind,
                rootDesc,
                sortedLeafRows,
                volumeSignature,
                virtualClock,
                tableIdHigh);
            allPages.Add(rootPage);
            return new ReFsBuiltTree(rootPage, allPages, LeafPageCount: 1, InternalPageCount: 0);
        }

        // Multi-level tree: pack leaves into non-root leaf pages
        var childNodeCapacity = PageSize - PageHeaderSize - NonRootTableDescSize - NodeHeaderSize;
        var leafGroups = PartitionLeafRows(sortedLeafRows, childNodeCapacity);
        var currentLevelPages = new List<ReFsBuiltPage>(leafGroups.Count);

        foreach (var group in leafGroups)
        {
            var (logLcn, physLcn) = allocatePage();
            var leaf = BuildLeafPage(
                logLcn,
                physLcn,
                isRoot: false,
                treeKind,
                MakeNonRootTableDesc(),
                group,
                volumeSignature,
                virtualClock,
                tableIdHigh);
            currentLevelPages.Add(leaf);
            allPages.Add(leaf);
        }

        var leafCount = currentLevelPages.Count;
        var internalCount = 0;
        byte treeLevel = 1;

        const int maxRootInternalEntries = 180;
        const int maxChildInternalEntries = 184;

        while (currentLevelPages.Count > maxRootInternalEntries)
        {
            var nextLevel = new List<ReFsBuiltPage>();
            for (var i = 0; i < currentLevelPages.Count; i += maxChildInternalEntries)
            {
                var count = Math.Min(maxChildInternalEntries, currentLevelPages.Count - i);
                var slice = currentLevelPages.GetRange(i, count);
                var (logLcn, physLcn) = allocatePage();
                var internalPage = BuildInternalPage(
                    logLcn,
                    physLcn,
                    isRoot: false,
                    treeLevel,
                    treeKind,
                    MakeNonRootTableDesc(),
                    slice,
                    volumeSignature,
                    virtualClock,
                    tableIdHigh);
                nextLevel.Add(internalPage);
                allPages.Add(internalPage);
                internalCount++;
            }
            currentLevelPages = nextLevel;
            treeLevel++;
        }

        // Final Root Internal page
        var totalNonRootPages = (ulong)allPages.Count;
        BinaryPrimitives.WriteUInt64LittleEndian(rootDesc.AsSpan(0x18, 8), totalNonRootPages);
        BinaryPrimitives.WriteUInt64LittleEndian(rootDesc.AsSpan(0x20, 8), (ulong)sortedLeafRows.Count);

        var (rootLogLcn, rootPhysLcn) = allocatePage();
        var rootInternal = BuildInternalPage(
            rootLogLcn,
            rootPhysLcn,
            isRoot: true,
            treeLevel,
            treeKind,
            rootDesc,
            currentLevelPages,
            volumeSignature,
            virtualClock,
            tableIdHigh);
        allPages.Add(rootInternal);
        internalCount++;

        return new ReFsBuiltTree(rootInternal, allPages, leafCount, internalCount);
    }

    private static ReFsBuiltPage BuildLeafPage(
        ulong logLcn,
        ulong physLcn,
        bool isRoot,
        ReFsTreeKind treeKind,
        byte[] tableDesc,
        IReadOnlyList<ReFsBuiltLeafRow> rows,
        uint volumeSignature,
        ulong virtualClock,
        ulong tableIdHigh)
    {
        var page = new byte[PageSize];
        WritePageHeader(page, volumeSignature, virtualClock, logLcn, tableIdHigh);
        tableDesc.CopyTo(page.AsSpan(PageHeaderSize));

        var nodeBase = PageHeaderSize + tableDesc.Length;
        var nodeEnd = PageSize - nodeBase;
        var dataCursor = NodeHeaderSize;
        var rowOffsets = new uint[rows.Count];

        for (var i = 0; i < rows.Count; i++)
        {
            var row = rows[i];
            // Leaf row format in ReFS 3.14:
            // If Value starts with Key (ContainerTable, Allocators, IntegrityState), kOff = vOff = 16 and rowLen = Align8(16 + Value.Length).
            // Otherwise place Key at 16 and Value at 16 + Key.Length.
            var keyEmbedded = row.Key.Length > 0
                && row.Value.Length >= row.Key.Length
                && row.Value.AsSpan(0, row.Key.Length).SequenceEqual(row.Key);

            ushort kOff = RowHeaderSize;
            ushort kLen = (ushort)row.Key.Length;
            ushort vOff = keyEmbedded ? (ushort)RowHeaderSize : (ushort)(RowHeaderSize + row.Key.Length);
            ushort vLen = (ushort)row.Value.Length;
            var rawPayloadEnd = vOff + vLen;
            var rowLen = Align8(rawPayloadEnd);

            var abs = nodeBase + dataCursor;
            BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(abs + 0, 4), (uint)rowLen);
            BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(abs + 4, 2), kOff);
            BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(abs + 6, 2), kLen);
            BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(abs + 8, 2), row.RowFlags);
            BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(abs + 10, 2), vOff);
            BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(abs + 12, 2), vLen);
            BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(abs + 14, 2), 0);

            if (!keyEmbedded && kLen > 0)
            {
                row.Key.CopyTo(page.AsSpan(abs + kOff));
            }
            if (vLen > 0)
            {
                row.Value.CopyTo(page.AsSpan(abs + vOff));
            }

            rowOffsets[i] = 0xFFFF_0000u | (uint)dataCursor;
            dataCursor += rowLen;
        }

        var rowOffsetsStart = nodeEnd - rows.Count * 4;
        var freeBytes = rowOffsetsStart - dataCursor;
        if (freeBytes < 0)
        {
            throw new InvalidOperationException($"Leaf page overflow: dataCursor=0x{dataCursor:X} > rowOffsetsStart=0x{rowOffsetsStart:X}.");
        }

        byte nodeFlags = 0;
        if (isRoot) nodeFlags |= 0x02;
        if (treeKind == ReFsTreeKind.Allocator) nodeFlags |= 0x04;

        WriteNodeHeader(page, nodeBase, NodeHeaderSize, dataCursor, freeBytes, treeLevel: 0, nodeFlags, rowOffsetsStart, rows.Count, nodeEnd);
        for (var i = 0; i < rows.Count; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(nodeBase + rowOffsetsStart + i * 4, 4), rowOffsets[i]);
        }

        var pageRef = BuildPageReferenceWithChecksum(logLcn, page);
        var maxKey = rows.Count > 0
            ? ComputeSeparatorKeyForLeafRow(rows[^1], treeKind)
            : [];

        return new ReFsBuiltPage(logLcn, physLcn, TreeLevel: 0, page, pageRef, maxKey);
    }

    private static ReFsBuiltPage BuildInternalPage(
        ulong logLcn,
        ulong physLcn,
        bool isRoot,
        byte treeLevel,
        ReFsTreeKind treeKind,
        byte[] tableDesc,
        IReadOnlyList<ReFsBuiltPage> children,
        uint volumeSignature,
        ulong virtualClock,
        ulong tableIdHigh)
    {
        var page = new byte[PageSize];
        WritePageHeader(page, volumeSignature, virtualClock, logLcn, tableIdHigh);
        tableDesc.CopyTo(page.AsSpan(PageHeaderSize));

        var nodeBase = PageHeaderSize + tableDesc.Length;
        var nodeEnd = PageSize - nodeBase;
        var dataCursor = NodeHeaderSize;
        var rowOffsets = new uint[children.Count];

        for (var i = 0; i < children.Count; i++)
        {
            var child = children[i];
            var isRightmost = i == children.Count - 1;
            var abs = nodeBase + dataCursor;

            if (isRoot && isRightmost)
            {
                // Root rightmost sentinel: kLen=0, rFlags=0x0002, vOff=16, vLen=48, rowLen=0x40
                const int rowLen = 0x40;
                BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(abs + 0, 4), rowLen);
                BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(abs + 4, 2), RowHeaderSize);
                BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(abs + 6, 2), 0);
                BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(abs + 8, 2), 0x0002);
                BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(abs + 10, 2), RowHeaderSize);
                BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(abs + 12, 2), PageRefSize);
                BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(abs + 14, 2), 0);
                child.PageRef.RawBytes.AsSpan(0, PageRefSize).CopyTo(page.AsSpan(abs + RowHeaderSize));

                rowOffsets[i] = 0xFFFF_0000u | (uint)dataCursor;
                dataCursor += rowLen;
            }
            else
            {
                // Standard internal entry (or non-root rightmost with rFlags=0x0002 + separator key)
                var sepKey = child.MaxSeparatorKey;
                ushort kOff = RowHeaderSize;
                ushort kLen = (ushort)sepKey.Length;
                ushort vOff = (ushort)(RowHeaderSize + kLen);
                ushort vLen = PageRefSize;
                var rowLen = Align8(vOff + vLen);
                ushort rFlags = isRightmost ? (ushort)0x0002 : (ushort)0x0000;

                BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(abs + 0, 4), (uint)rowLen);
                BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(abs + 4, 2), kOff);
                BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(abs + 6, 2), kLen);
                BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(abs + 8, 2), rFlags);
                BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(abs + 10, 2), vOff);
                BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(abs + 12, 2), vLen);
                BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(abs + 14, 2), 0);
                sepKey.CopyTo(page.AsSpan(abs + kOff));
                child.PageRef.RawBytes.AsSpan(0, PageRefSize).CopyTo(page.AsSpan(abs + vOff));

                rowOffsets[i] = 0xFFFF_0000u | (uint)dataCursor;
                dataCursor += rowLen;
            }
        }

        var rowOffsetsStart = nodeEnd - children.Count * 4;
        var freeBytes = rowOffsetsStart - dataCursor;
        if (freeBytes < 0)
        {
            throw new InvalidOperationException($"Internal page overflow: dataCursor=0x{dataCursor:X} > rowOffsetsStart=0x{rowOffsetsStart:X}.");
        }

        byte nodeFlags = 0x01; // HasInternalChildren
        if (isRoot) nodeFlags |= 0x02;
        if (treeKind == ReFsTreeKind.Allocator) nodeFlags |= 0x04;

        WriteNodeHeader(page, nodeBase, NodeHeaderSize, dataCursor, freeBytes, treeLevel, nodeFlags, rowOffsetsStart, children.Count, nodeEnd);
        for (var i = 0; i < children.Count; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(nodeBase + rowOffsetsStart + i * 4, 4), rowOffsets[i]);
        }

        var pageRef = BuildPageReferenceWithChecksum(logLcn, page);
        var maxKey = children.Count > 0 ? children[^1].MaxSeparatorKey : [];
        return new ReFsBuiltPage(logLcn, physLcn, treeLevel, page, pageRef, maxKey);
    }

    private static byte[] ComputeSeparatorKeyForLeafRow(ReFsBuiltLeafRow row, ReFsTreeKind kind)
    {
        if (kind == ReFsTreeKind.Allocator && row.Key.Length == 16)
        {
            // Verified on Windows 11 ReFS 3.14 (MedAlloc / ContainerAlloc / SmallAlloc):
            // Separator key for allocator range [start, start + len) is [start + len - 1, 1].
            var start = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(0, 8));
            var len = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(8, 8));
            var sep = new byte[16];
            BinaryPrimitives.WriteUInt64LittleEndian(sep.AsSpan(0, 8), start + len - 1);
            BinaryPrimitives.WriteUInt64LittleEndian(sep.AsSpan(8, 8), 1UL);
            return sep;
        }
        return (byte[])row.Key.Clone();
    }

    public static ReFsPageReference BuildPageReferenceWithChecksum(ulong lcn0, ReadOnlySpan<byte> page16k)
    {
        var raw = new byte[PageRefSize];
        BinaryPrimitives.WriteUInt64LittleEndian(raw.AsSpan(0x00, 8), lcn0);
        BinaryPrimitives.WriteUInt64LittleEndian(raw.AsSpan(0x08, 8), lcn0 + 1);
        BinaryPrimitives.WriteUInt64LittleEndian(raw.AsSpan(0x10, 8), lcn0 + 2);
        BinaryPrimitives.WriteUInt64LittleEndian(raw.AsSpan(0x18, 8), lcn0 + 3);
        BinaryPrimitives.WriteUInt16LittleEndian(raw.AsSpan(0x20, 2), 0); // Flags
        raw[0x22] = 2; // ChecksumType = 2 (CRC-64/NVME standard)
        raw[0x23] = 8; // ChecksumOffset from 0x20
        BinaryPrimitives.WriteUInt16LittleEndian(raw.AsSpan(0x24, 2), 8); // ChecksumLength
        BinaryPrimitives.WriteUInt16LittleEndian(raw.AsSpan(0x26, 2), 0);

        var crc64 = ReFsChecksums.ComputeCrc64Nvme(page16k, zeroInit: false);
        BinaryPrimitives.WriteUInt64LittleEndian(raw.AsSpan(0x28, 8), crc64);

        return ReFsVolumeReader.ParsePageReference(raw, 0, PageRefSize);
    }

    private static void WritePageHeader(
        Span<byte> page,
        uint volumeSignature,
        ulong virtualClock,
        ulong lcn0,
        ulong tableIdHigh)
    {
        "MSB+"u8.CopyTo(page.Slice(0, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(page.Slice(0x04, 4), 2u);
        BinaryPrimitives.WriteUInt32LittleEndian(page.Slice(0x08, 4), 0u);
        BinaryPrimitives.WriteUInt32LittleEndian(page.Slice(0x0C, 4), volumeSignature);
        BinaryPrimitives.WriteUInt64LittleEndian(page.Slice(0x10, 8), virtualClock);
        BinaryPrimitives.WriteUInt64LittleEndian(page.Slice(0x18, 8), 0UL);
        BinaryPrimitives.WriteUInt64LittleEndian(page.Slice(0x20, 8), lcn0);
        BinaryPrimitives.WriteUInt64LittleEndian(page.Slice(0x28, 8), lcn0 + 1);
        BinaryPrimitives.WriteUInt64LittleEndian(page.Slice(0x30, 8), lcn0 + 2);
        BinaryPrimitives.WriteUInt64LittleEndian(page.Slice(0x38, 8), lcn0 + 3);
        BinaryPrimitives.WriteUInt64LittleEndian(page.Slice(0x40, 8), 0UL);
        BinaryPrimitives.WriteUInt64LittleEndian(page.Slice(0x48, 8), tableIdHigh);
    }

    private static void WriteNodeHeader(
        Span<byte> page,
        int nodeBase,
        int dataStart,
        int dataEnd,
        int freeBytes,
        byte treeLevel,
        byte nodeFlags,
        int rowOffsetsStart,
        int rowCount,
        int rowOffsetsEnd)
    {
        BinaryPrimitives.WriteUInt32LittleEndian(page.Slice(nodeBase + 0x00, 4), (uint)dataStart);
        BinaryPrimitives.WriteUInt32LittleEndian(page.Slice(nodeBase + 0x04, 4), (uint)dataEnd);
        BinaryPrimitives.WriteUInt32LittleEndian(page.Slice(nodeBase + 0x08, 4), (uint)freeBytes);
        page[nodeBase + 0x0C] = treeLevel;
        page[nodeBase + 0x0D] = nodeFlags;
        BinaryPrimitives.WriteUInt16LittleEndian(page.Slice(nodeBase + 0x0E, 2), 0);
        BinaryPrimitives.WriteUInt32LittleEndian(page.Slice(nodeBase + 0x10, 4), (uint)rowOffsetsStart);
        BinaryPrimitives.WriteUInt32LittleEndian(page.Slice(nodeBase + 0x14, 4), (uint)rowCount);
        BinaryPrimitives.WriteUInt64LittleEndian(page.Slice(nodeBase + 0x18, 8), 0UL);
        BinaryPrimitives.WriteUInt32LittleEndian(page.Slice(nodeBase + 0x20, 4), (uint)rowOffsetsEnd);
        BinaryPrimitives.WriteUInt32LittleEndian(page.Slice(nodeBase + 0x24, 4), 0u);
    }

    private static byte[] MakeNonRootTableDesc()
    {
        var desc = new byte[NonRootTableDescSize];
        BinaryPrimitives.WriteUInt32LittleEndian(desc.AsSpan(0, 4), NonRootTableDescSize);
        return desc;
    }

    private static int ComputeLeafRowCost(ReFsBuiltLeafRow row)
    {
        var keyEmbedded = row.Key.Length > 0
            && row.Value.Length >= row.Key.Length
            && row.Value.AsSpan(0, row.Key.Length).SequenceEqual(row.Key);
        var payload = keyEmbedded ? row.Value.Length : row.Key.Length + row.Value.Length;
        return Align8(RowHeaderSize + payload) + 4; // row bytes + 4-byte RowOffset entry
    }

    private static bool FitsInSingleNode(IReadOnlyList<ReFsBuiltLeafRow> rows, int nodeCapacityBytes, bool isLeaf)
    {
        var used = 0;
        for (var i = 0; i < rows.Count; i++)
        {
            used += ComputeLeafRowCost(rows[i]);
            if (used > nodeCapacityBytes) return false;
        }
        return true;
    }

    private static List<List<ReFsBuiltLeafRow>> PartitionLeafRows(IReadOnlyList<ReFsBuiltLeafRow> rows, int nodeCapacityBytes)
    {
        // Leave a small 16-byte safety margin per leaf page
        var budget = nodeCapacityBytes - 16;
        var groups = new List<List<ReFsBuiltLeafRow>>();
        var current = new List<ReFsBuiltLeafRow>();
        var used = 0;

        foreach (var row in rows)
        {
            var cost = ComputeLeafRowCost(row);
            if (current.Count > 0 && used + cost > budget)
            {
                groups.Add(current);
                current = [];
                used = 0;
            }
            current.Add(row);
            used += cost;
        }
        if (current.Count > 0)
        {
            groups.Add(current);
        }
        return groups;
    }

    private static int Align8(int value) => (value + 7) & ~7;
}
