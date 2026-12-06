using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.InteropServices;
using ShrinkDevDrive.Core.InPlace.Gpt;
using ShrinkDevDrive.Core.InPlace.Vhdx;
using ShrinkDevDrive.Core.Ipc;
using ShrinkDevDrive.Core.Native;

namespace ShrinkDevDrive.Core.InPlace.ReFs;

public sealed partial class ReFsInPlaceShrinker
{
    internal static List<ReFsBuiltLeafRow> BuildMediumAllocatorLeafRows(
        MutableBandState[] bands,
        ulong targetContainers,
        uint cpc,
        out ulong totalFreeClusters,
        out ulong totalSystemReservedClusters)
    {
        var rows = new List<ReFsBuiltLeafRow>();
        totalFreeClusters = 0;
        totalSystemReservedClusters = 0;

        ulong i = 0;
        while (i < targetContainers)
        {
            var iterStart = i;
            var b = bands[i] ?? throw new InvalidDataException($"Missing MediumAlloc band state at band {i}.");

            if (b.HasBitmap)
            {
                if (b.BitmapBytes is null || b.BitmapBytes.Length != 2048)
                {
                    throw new InvalidDataException($"Invalid MediumAlloc bitmap length ({b.BitmapBytes?.Length ?? 0}) at band {i}.");
                }

                var startCluster = i * cpc;
                var ones = CountSetBits(b.BitmapBytes);
                var zeros = cpc - ones;
                totalFreeClusters += zeros;
                if (b.Flags14 == FlagSystemFixed)
                {
                    totalSystemReservedClusters += b.MedPinned16;
                }

                if (b.MedField14 != 0x0218 || b.MedRowType12 is not (0x0001 or 0x0005 or 0x0009))
                {
                    throw new InvalidDataException(
                        $"Refusing to silently normalize unknown MediumAlloc bitmap fields (m12=0x{b.MedRowType12:X4}, m14=0x{b.MedField14:X4}) at band {i} (SR-12).");
                }

                var key = MakeRangeKey(startCluster, cpc);
                var val = new byte[24 + 2048];
                key.CopyTo(val, 0);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x10, 2), (ushort)zeros);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x12, 2), b.MedRowType12);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x14, 2), b.MedField14);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x16, 2), b.MedPinned16);
                b.BitmapBytes.CopyTo(val, 24);
                rows.Add(new ReFsBuiltLeafRow(key, val));
                i++;
            }
            else if (b.ShortRunKind == MediumShortRunKind.AllFree)
            {
                // Coalesce contiguous all-free bands into a single run row
                var runStart = i;
                while (i < targetContainers && bands[i] is { HasBitmap: false, ShortRunKind: MediumShortRunKind.AllFree }) i++;
                var runLen = (i - runStart) * cpc;
                totalFreeClusters += runLen;

                var key = MakeRangeKey(runStart * cpc, runLen);
                var val = new byte[24];
                key.CopyTo(val, 0);
                var satFree = (ushort)Math.Min(0xFFFFUL, runLen);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x10, 2), satFree);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x12, 2), 0x0002);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x14, 2), 0x0200);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x16, 2), 0x0000);
                rows.Add(new ReFsBuiltLeafRow(key, val));
            }
            else if (b.ShortRunKind == MediumShortRunKind.Delegated)
            {
                // Coalesce contiguous delegated sub-allocator bands (SmallAlloc / ContainerAlloc / Redo Log)
                var runStart = i;
                while (i < targetContainers && bands[i] is { HasBitmap: false, ShortRunKind: MediumShortRunKind.Delegated }) i++;
                var runLen = (i - runStart) * cpc;
                totalSystemReservedClusters += runLen;

                var key = MakeRangeKey(runStart * cpc, runLen);
                var val = new byte[24];
                key.CopyTo(val, 0);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x10, 2), 0x0000);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x12, 2), 0x0002);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x14, 2), 0x0200);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x16, 2), 0xFFFF);
                rows.Add(new ReFsBuiltLeafRow(key, val));
            }
            else if (b.ShortRunKind == MediumShortRunKind.FullData)
            {
                // All-full user data short run (f14=0x4000)
                var runStart = i;
                while (i < targetContainers && bands[i] is { HasBitmap: false, ShortRunKind: MediumShortRunKind.FullData }) i++;
                var runLen = (i - runStart) * cpc;

                var key = MakeRangeKey(runStart * cpc, runLen);
                var val = new byte[24];
                key.CopyTo(val, 0);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x10, 2), 0x0000);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x12, 2), 0x0002);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x14, 2), 0x0200);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x16, 2), 0x0000);
                rows.Add(new ReFsBuiltLeafRow(key, val));
            }
            else if (b.ShortRunKind == MediumShortRunKind.FullPinned)
            {
                // Single-band short run with explicit non-zero pinned/system-reserved count (0 < m16 < 0xFFFF),
                // e.g. ReFS 3.14 Band 6 (f14=0x4001, m12=0x0002, m14=0x0200, m16=0x0074). Preserve verbatim!
                totalSystemReservedClusters += b.MedPinned16;

                var key = MakeRangeKey(i * cpc, cpc);
                var val = new byte[24];
                key.CopyTo(val, 0);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x10, 2), 0x0000);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x12, 2), b.MedRowType12 != 0 ? b.MedRowType12 : (ushort)0x0002);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x14, 2), b.MedField14 != 0 ? b.MedField14 : (ushort)0x0200);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x16, 2), b.MedPinned16);
                rows.Add(new ReFsBuiltLeafRow(key, val));
                i++;
            }
            else if (b.ShortRunKind == MediumShortRunKind.FlaggedFree)
            {
                // Flagged all-free short run (e.g. m12 == 0x0006): coalesce only bands with identical (m12, m14)
                var runStart = i;
                var rowType12 = b.MedRowType12;
                var field14 = b.MedField14 != 0 ? b.MedField14 : (ushort)0x0200;
                while (i < targetContainers
                    && bands[i] is { HasBitmap: false, ShortRunKind: MediumShortRunKind.FlaggedFree } cur
                    && cur.MedRowType12 == rowType12
                    && (cur.MedField14 != 0 ? cur.MedField14 : (ushort)0x0200) == field14)
                {
                    i++;
                }
                var runLen = (i - runStart) * cpc;
                totalFreeClusters += runLen;

                var key = MakeRangeKey(runStart * cpc, runLen);
                var val = new byte[24];
                key.CopyTo(val, 0);
                var satFree = (ushort)Math.Min(0xFFFFUL, runLen);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x10, 2), satFree);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x12, 2), rowType12);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x14, 2), field14);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x16, 2), 0x0000);
                rows.Add(new ReFsBuiltLeafRow(key, val));
            }
            else if (b.ShortRunKind == MediumShortRunKind.FlaggedFull)
            {
                // Flagged full/delegated short run (e.g. m12 == 0x0006 with m16 in {0, 0xFFFF})
                var runStart = i;
                var rowType12 = b.MedRowType12;
                var field14 = b.MedField14 != 0 ? b.MedField14 : (ushort)0x0200;
                var pinned16 = b.MedPinned16;
                while (i < targetContainers
                    && bands[i] is { HasBitmap: false, ShortRunKind: MediumShortRunKind.FlaggedFull } cur
                    && cur.MedRowType12 == rowType12
                    && (cur.MedField14 != 0 ? cur.MedField14 : (ushort)0x0200) == field14
                    && cur.MedPinned16 == pinned16)
                {
                    i++;
                }
                var runLen = (i - runStart) * cpc;
                if (pinned16 == 0xFFFF)
                {
                    totalSystemReservedClusters += runLen;
                }

                var key = MakeRangeKey(runStart * cpc, runLen);
                var val = new byte[24];
                key.CopyTo(val, 0);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x10, 2), 0x0000);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x12, 2), rowType12);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x14, 2), field14);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x16, 2), pinned16);
                rows.Add(new ReFsBuiltLeafRow(key, val));
            }
            else
            {
                throw new InvalidDataException(
                    $"Unclassified or unsupported MediumAlloc short-run band state at band {i} (HasBitmap={b.HasBitmap}, ShortRunKind={b.ShortRunKind}, m12=0x{b.MedRowType12:X4}, m14=0x{b.MedField14:X4}, m16=0x{b.MedPinned16:X4}, f14=0x{b.Flags14:X4}).");
            }

            if (i <= iterStart)
            {
                throw new InvalidDataException(
                    $"Internal invariant violation in BuildMediumAllocatorLeafRows: cursor failed to advance at band {iterStart} (ShortRunKind={b.ShortRunKind}).");
            }
        }

        return rows;
    }

    internal static byte[] BuildMediumAllocatorRootDescriptor(
        byte[] origTemplate,
        ulong newTotalClusters,
        ulong newTotalFreeClusters,
        ulong newSystemReservedClusters)
    {
        var desc = (byte[])origTemplate.Clone();
        BinaryPrimitives.WriteUInt64LittleEndian(desc.AsSpan(0x30, 8), newTotalClusters);
        BinaryPrimitives.WriteUInt64LittleEndian(desc.AsSpan(0x38, 8), newTotalFreeClusters);
        BinaryPrimitives.WriteUInt64LittleEndian(desc.AsSpan(0x48, 8), newSystemReservedClusters);

        var old50 = BinaryPrimitives.ReadUInt64LittleEndian(desc.AsSpan(0x50, 8));
        if (old50 > newTotalClusters / 16)
        {
            var scaled = Math.Max(0x10000UL, (newTotalClusters / 250) & ~3UL);
            if (scaled > newTotalClusters / 8) scaled = newTotalClusters / 8;
            BinaryPrimitives.WriteUInt64LittleEndian(desc.AsSpan(0x50, 8), scaled);
        }

        // SR-12: Verify existing Allocation Region Table shape before updating and preserve trailing bytes beyond 0x84!
        if (desc.Length >= 0x84)
        {
            var origTotalClusters = BinaryPrimitives.ReadUInt64LittleEndian(origTemplate.AsSpan(0x30, 8));
            var origStart0 = BinaryPrimitives.ReadUInt64LittleEndian(origTemplate.AsSpan(0x60, 8));
            var origLen0 = BinaryPrimitives.ReadUInt64LittleEndian(origTemplate.AsSpan(0x68, 8));
            var origType0 = BinaryPrimitives.ReadUInt16LittleEndian(origTemplate.AsSpan(0x70, 2));
            var origStart1 = BinaryPrimitives.ReadUInt64LittleEndian(origTemplate.AsSpan(0x72, 8));
            var origLen1 = BinaryPrimitives.ReadUInt64LittleEndian(origTemplate.AsSpan(0x7A, 8));
            var origType1 = BinaryPrimitives.ReadUInt16LittleEndian(origTemplate.AsSpan(0x82, 2));

            var isEmptyTemplate = origStart0 == 0 && origLen0 == 0 && origType0 == 0
                && origStart1 == 0 && origLen1 == 0 && origType1 == 0;
            // On small volumes (2-4 GiB), E0+E1 covers 100% of origTotalClusters; on very large volumes
            // (e.g. 64 TiB), ReFS formats E0 (3%) + E1 (7%) = 10% of origTotalClusters, so E0+E1 <= origTotalClusters.
            var regionSpanWithinTotal = origTotalClusters == 0
                || (origLen0 <= ulong.MaxValue - origLen1 && origLen0 + origLen1 <= origTotalClusters);
            var isKnownTwoEntryLayout = origStart0 == 0
                && origLen0 > 0
                && origType0 != 0
                && (origType0 & 0xFF00) == 0
                && (origLen1 == 0 || (origStart1 == origLen0 && origType1 == (ushort)(origType0 | 0x0100)))
                && regionSpanWithinTotal;

            if (!isEmptyTemplate && !isKnownTwoEntryLayout)
            {
                throw new InvalidDataException(
                    $"Unrecognized MediumAlloc Root Descriptor Allocation Region Table at +0x60 " +
                    $"(total=0x{origTotalClusters:X}, E0=[0x{origStart0:X}, len=0x{origLen0:X}, type=0x{origType0:X4}], E1=[0x{origStart1:X}, len=0x{origLen1:X}, type=0x{origType1:X4}]); refusing to overwrite unknown region layout.");
            }

            // Preserve source volume region boundary and OS region type flags across Windows builds
            // (e.g. Win11 Build 26300 uses 0x0029/0x0129, Windows Server 2025 Build 26100 uses 0x0011/0x0111).
            // When shrinking a multi-region volume below its original E0 boundary (e.g. 64 TiB E0=3% ~1,968 GiB
            // shrunk to 1,500 GiB), fall back to the 0x8000 boundary so both regions remain populated.
            var region0Boundary = isEmptyTemplate || (origLen1 > 0 && origLen0 >= newTotalClusters)
                ? 0x8000UL
                : origLen0;
            var region0Type = isEmptyTemplate ? (ushort)0x0029 : origType0;
            var region1Type = isEmptyTemplate
                ? (ushort)0x0129
                : (origLen1 > 0 ? origType1 : (ushort)(origType0 | 0x0100));

            // Update ONLY the verified 36-byte Allocation Region Table [0x60..0x83], preserving any trailing bytes at >= 0x84 verbatim!
            desc.AsSpan(0x60, 0x24).Clear();
            var region0Len = Math.Min(region0Boundary, newTotalClusters);
            BinaryPrimitives.WriteUInt64LittleEndian(desc.AsSpan(0x60, 8), 0UL);
            BinaryPrimitives.WriteUInt64LittleEndian(desc.AsSpan(0x68, 8), region0Len);
            BinaryPrimitives.WriteUInt16LittleEndian(desc.AsSpan(0x70, 2), region0Type);

            if (newTotalClusters > region0Len)
            {
                BinaryPrimitives.WriteUInt64LittleEndian(desc.AsSpan(0x72, 8), region0Len);
                BinaryPrimitives.WriteUInt64LittleEndian(desc.AsSpan(0x7A, 8), newTotalClusters - region0Len);
                BinaryPrimitives.WriteUInt16LittleEndian(desc.AsSpan(0x82, 2), region1Type);
            }
        }

        return desc;
    }

    private static List<ReFsBuiltLeafRow> BuildAllocatorBitmapLeafRows(
        SortedDictionary<ulong, byte[]> bitmaps,
        uint cpc,
        ushort rowField14,
        out ulong totalManagedClusters,
        out ulong totalFreeClusters)
    {
        var rows = new List<ReFsBuiltLeafRow>(bitmaps.Count);
        totalManagedClusters = 0;
        totalFreeClusters = 0;

        foreach (var kv in bitmaps)
        {
            var startCluster = kv.Key;
            var bm = kv.Value;
            var ones = CountSetBits(bm);
            var zeros = cpc - ones;
            totalManagedClusters += cpc;
            totalFreeClusters += zeros;

            var key = MakeRangeKey(startCluster, cpc);
            var val = new byte[24 + 2048];
            key.CopyTo(val, 0);
            BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x10, 2), (ushort)zeros);
            BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x12, 2), 0x0001);
            BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x14, 2), rowField14);
            BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x16, 2), 0x0000);
            bm.CopyTo(val, 24);
            rows.Add(new ReFsBuiltLeafRow(key, val));
        }

        return rows;
    }

    private static List<ReFsBuiltLeafRow> BuildSmallAllocatorLeafRows(
        ReFsBuiltLeafRow? bootRow,
        SortedDictionary<ulong, byte[]> bitmaps,
        uint cpc,
        out ulong totalManagedClusters,
        out ulong totalFreeClusters)
    {
        var rows = new List<ReFsBuiltLeafRow>(bitmaps.Count + 1);
        totalManagedClusters = 0;
        totalFreeClusters = 0;

        if (bootRow is not null)
        {
            rows.Add(bootRow);
            var bootLen = BinaryPrimitives.ReadUInt64LittleEndian(bootRow.Key.AsSpan(8, 8));
            var bootFree = BinaryPrimitives.ReadUInt16LittleEndian(bootRow.Value.AsSpan(0x10, 2));
            totalManagedClusters += bootLen;
            totalFreeClusters += bootFree;
        }

        var bmRows = BuildAllocatorBitmapLeafRows(bitmaps, cpc, rowField14: 0x0118, out var bmManaged, out var bmFree);
        rows.AddRange(bmRows);
        totalManagedClusters += bmManaged;
        totalFreeClusters += bmFree;

        return rows;
    }

    private static void WriteBuiltTree(IVirtualBlockDevice device, ulong partOff, ReFsBuiltTree tree)
    {
        if (device is JournaledVhdxDevice jdev)
        {
            jdev.PreJournalVirtualRangesAndFlush(tree.AllPages.Select(p => (partOff + p.PhysicalLcn * ClusterSize4K, p.RawPage.Length)));
            foreach (var p in tree.AllPages)
            {
                jdev.WritePreJournaled(partOff + p.PhysicalLcn * ClusterSize4K, p.RawPage);
            }
            return;
        }

        foreach (var p in tree.AllPages)
        {
            device.Write(partOff + p.PhysicalLcn * ClusterSize4K, p.RawPage);
        }
    }

    private static void PatchCheckpointRootRef(byte[] chkpBuf, ReFsCheckpointRootEntry entry, ReFsPageReference newRef)
    {
        newRef.RawBytes.AsSpan(0, 0x30).CopyTo(chkpBuf.AsSpan((int)entry.EntryOffsetInChkp, 0x30));
    }

    private static byte[] FinalizeCheckpointPage(
        byte[] template,
        ulong physicalLcn,
        ulong virtualClock,
        ulong allocClock,
        uint selfOff,
        uint selfLen)
    {
        var page = (byte[])template.Clone();

        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x10, 8), virtualClock);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x20, 8), physicalLcn);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x28, 8), 0UL);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x30, 8), 0UL);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x38, 8), 0UL);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x60, 8), virtualClock);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x68, 8), allocClock);

        // Zero entire SelfDescriptor before computing standard CRC-32C over full 4 KiB page
        page.AsSpan((int)selfOff, (int)selfLen).Clear();
        var crc32c = ReFsChecksums.ComputeCrc32C(page, zeroInit: false);

        // Populate SelfDescriptor
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan((int)selfOff + 0x00, 8), physicalLcn);
        page[(int)selfOff + 0x22] = 1; // ChecksumType = 1 (CRC-32C)
        page[(int)selfOff + 0x23] = 8; // ChecksumOffset from +0x20
        BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan((int)selfOff + 0x24, 2), 4);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan((int)selfOff + 0x28, 4), crc32c);
        return page;
    }

    private static byte[] FinalizeSuperblockPage(byte[] template, ulong physicalLcn, uint selfOff, uint selfLen)
    {
        var page = (byte[])template.Clone();
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x20, 8), physicalLcn);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x28, 8), 0UL);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x30, 8), 0UL);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x38, 8), 0UL);

        page.AsSpan((int)selfOff, (int)selfLen).Clear();
        var crc32c = ReFsChecksums.ComputeCrc32C(page, zeroInit: false);

        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan((int)selfOff + 0x00, 8), physicalLcn);
        page[(int)selfOff + 0x22] = 1;
        page[(int)selfOff + 0x23] = 8;
        BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan((int)selfOff + 0x24, 2), 4);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan((int)selfOff + 0x28, 4), crc32c);
        return page;
    }

    private static List<ReFsBPlusPage> CollectAllTreePages(
        ReFsVolumeReader reader,
        ReFsPageReference rootRef,
        bool isPhysical,
        ReFsVbr vbr,
        Dictionary<ulong, ReFsContainerMapping> ctMap)
    {
        var list = new List<ReFsBPlusPage>();
        var queue = new Queue<ReFsPageReference>();
        var seen = new HashSet<ulong>();
        queue.Enqueue(rootRef);
        while (queue.Count > 0)
        {
            var pr = queue.Dequeue();
            if (pr.IsEmpty || !seen.Add(pr.Lcn0)) continue;
            var page = reader.ReadBPlusPage(pr, isPhysical, vbr, ctMap, out _);
            list.Add(page);
            if (page.TreeLevel > 0)
            {
                foreach (var row in page.Rows)
                {
                    if (!row.IsDeleted && row.Value.Length >= 0x28)
                    {
                        var child = ReFsVolumeReader.ParsePageReference(row.Value, 0, row.Value.Length);
                        if (!child.IsEmpty) queue.Enqueue(child);
                    }
                }
            }
        }
        return list;
    }

    private static byte[] MakeRangeKey(ulong startCluster, ulong lengthClusters)
    {
        var key = new byte[16];
        BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(0, 8), startCluster);
        BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(8, 8), lengthClusters);
        return key;
    }

    private static int FindAlignedFreeRun(ReadOnlySpan<byte> bitmap, int runLen, int alignment)
    {
        var totalBits = bitmap.Length * 8;
        for (var pos = 0; pos + runLen <= totalBits; pos += alignment)
        {
            var allFree = true;
            for (var k = 0; k < runLen; k++)
            {
                var bitIdx = pos + k;
                if ((bitmap[bitIdx >> 3] & (1 << (bitIdx & 7))) != 0)
                {
                    allFree = false;
                    break;
                }
            }
            if (allFree) return pos;
        }
        return -1;
    }

    private static void SetBits(Span<byte> bitmap, int startBit, int count)
    {
        for (var i = 0; i < count; i++)
        {
            var b = startBit + i;
            bitmap[b >> 3] |= (byte)(1 << (b & 7));
        }
    }

    private static void VerifyPostShrinkSystemClusterAllocations(
        MutableBandState[] finalBands,
        ulong targetContainers,
        uint cpc,
        ulong chkp0Lcn,
        ulong chkp1Lcn)
    {
        void EnsureClusterRangeAllocated(ulong startLcn, int count, string label)
        {
            var band = startLcn / cpc;
            var offset = (int)(startLcn % cpc);
            if (band >= targetContainers || finalBands[band] is not { } st)
            {
                throw new InvalidDataException($"Post-shrink {label} band {band} is out of target volume bounds ({targetContainers}).");
            }
            if (st.HasBitmap && st.BitmapBytes is not null)
            {
                for (var k = 0; k < count; k++)
                {
                    var bit = offset + k;
                    if (bit < 0 || bit >= (int)cpc || (st.BitmapBytes[bit >> 3] & (1 << (bit & 7))) == 0)
                    {
                        throw new InvalidDataException($"Post-shrink MediumAlloc bitmap does not mark {label} cluster 0x{startLcn + (ulong)k:X} allocated (SR-05).");
                    }
                }
            }
            else if (st.ShortRunKind is MediumShortRunKind.AllFree or MediumShortRunKind.FlaggedFree)
            {
                throw new InvalidDataException($"Post-shrink MediumAlloc marks {label} band {band} as free (SR-05).");
            }
        }

        EnsureClusterRangeAllocated(chkp0Lcn, 4, "CHKP#0");
        EnsureClusterRangeAllocated(chkp1Lcn, 4, "CHKP#1");
        EnsureClusterRangeAllocated((targetContainers - 1) * cpc + (cpc - 4), 4, "TailBackupSupbVbr");
    }

    /// <summary>
    /// SR-05: Parses ON-DISK MediumAlloc (Root #1), ContainerAlloc (Root #2), and SmallAlloc (Root #12)
    /// leaf pages freshly read back from disk in <paramref name="postSnap"/> and cross-checks EVERY cluster
    /// in <see cref="ReFsVolumeSnapshot.ClusterOwnerMap"/> plus Primary VBR/SUPB, both 4-cluster CHKP spans,
    /// and the new tail Backup SUPB2/SUPB1/VBR span before committing GPT!
    /// </summary>
    private static void VerifyPostShrinkOnDiskAllocations(
        ReFsVolumeSnapshot postSnap,
        ReFsVolumeReader reader,
        ulong targetContainers,
        uint cpc,
        ulong chkp0Lcn,
        ulong chkp1Lcn)
    {
        var vbr = postSnap.PrimaryVbr;
        var medPages = GetOrCollectTreePages(reader, postSnap, 1, isPhysical: false, vbr);
        var caPages = GetOrCollectTreePages(reader, postSnap, 2, isPhysical: false, vbr);
        var saPages = GetOrCollectTreePages(reader, postSnap, 12, isPhysical: true, vbr);

        var onDiskMedBitmaps = new Dictionary<ulong, byte[]>();
        var onDiskMedShortKind = new Dictionary<ulong, MediumShortRunKind>();

        foreach (var page in medPages)
        {
            if (page.TreeLevel != 0) continue;
            foreach (var row in page.Rows)
            {
                if (row.IsDeleted) continue;
                if (row.Key.Length != 16 || row.Value.Length < 24)
                {
                    throw new InvalidDataException($"Post-shrink on-disk MediumAlloc row has invalid shape (keyLen={row.Key.Length}, valLen={row.Value.Length}, SR-05/SR-12).");
                }
                var startCluster = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(0, 8));
                var lenClusters = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(8, 8));
                if (lenClusters == 0 || startCluster % cpc != 0 || lenClusters % cpc != 0)
                {
                    throw new InvalidDataException($"Post-shrink on-disk MediumAlloc row is unaligned [0x{startCluster:X}, len=0x{lenClusters:X}] (SR-05).");
                }
                if (row.Value.Length == 24 + 2048 && lenClusters == cpc)
                {
                    onDiskMedBitmaps[startCluster / cpc] = row.Value.AsSpan(24, 2048).ToArray();
                }
                else if (row.Value.Length == 24)
                {
                    var m10 = BinaryPrimitives.ReadUInt16LittleEndian(row.Value.AsSpan(0x10, 2));
                    var m12 = BinaryPrimitives.ReadUInt16LittleEndian(row.Value.AsSpan(0x12, 2));
                    var m14 = BinaryPrimitives.ReadUInt16LittleEndian(row.Value.AsSpan(0x14, 2));
                    var m16 = BinaryPrimitives.ReadUInt16LittleEndian(row.Value.AsSpan(0x16, 2));
                    var startBand = startCluster / cpc;
                    var count = lenClusters / cpc;
                    var kind = ClassifyMediumShortRun(m10, m12, m14, m16, count);
                    for (ulong k = 0; k < count; k++)
                    {
                        onDiskMedShortKind[startBand + k] = kind;
                    }
                }
                else
                {
                    throw new InvalidDataException($"Post-shrink on-disk MediumAlloc row has unexpected value length {row.Value.Length} (SR-05/SR-12).");
                }
            }
        }

        var onDiskCaBitmaps = new Dictionary<ulong, byte[]>();
        foreach (var page in caPages)
        {
            if (page.TreeLevel != 0) continue;
            foreach (var row in page.Rows)
            {
                if (row.IsDeleted || row.Key.Length != 16 || row.Value.Length != 24 + 2048) continue;
                var st = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(0, 8));
                onDiskCaBitmaps[st / cpc] = row.Value.AsSpan(24, 2048).ToArray();
            }
        }

        var onDiskSaBitmaps = new Dictionary<ulong, byte[]>();
        foreach (var page in saPages)
        {
            if (page.TreeLevel != 0) continue;
            foreach (var row in page.Rows)
            {
                if (row.IsDeleted || row.Key.Length != 16 || row.Value.Length != 24 + 2048) continue;
                var st = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(0, 8));
                onDiskSaBitmaps[st / cpc] = row.Value.AsSpan(24, 2048).ToArray();
            }
        }

        void EnsureOnDiskMediumAllocated(ulong plcn, string label)
        {
            var band = plcn / cpc;
            var off = (int)(plcn % cpc);
            if (band >= targetContainers)
            {
                throw new InvalidDataException($"Post-shrink on-disk audit: {label} cluster 0x{plcn:X} (band {band}) exceeds targetContainers {targetContainers} (SR-05).");
            }
            if (onDiskMedBitmaps.TryGetValue(band, out var bm))
            {
                if ((bm[off >> 3] & (1 << (off & 7))) == 0)
                {
                    throw new InvalidDataException($"Post-shrink on-disk MediumAlloc bitmap leaves {label} cluster 0x{plcn:X} (band {band}+{off}) UNALLOCATED (SR-05).");
                }
                return;
            }
            if (!onDiskMedShortKind.TryGetValue(band, out var kind)
                || kind is MediumShortRunKind.AllFree or MediumShortRunKind.FlaggedFree or MediumShortRunKind.Unknown or MediumShortRunKind.None)
            {
                throw new InvalidDataException($"Post-shrink on-disk MediumAlloc marks {label} band {band} free/missing (kind={kind}, SR-05).");
            }
        }

        EnsureOnDiskMediumAllocated(0, "PrimaryVBR");
        EnsureOnDiskMediumAllocated(ReFsVolumeReader.PrimarySuperblockLcn, "PrimarySUPB");
        for (ulong k = 0; k < 4; k++) EnsureOnDiskMediumAllocated(chkp0Lcn + k, "CHKP#0");
        for (ulong k = 0; k < 4; k++) EnsureOnDiskMediumAllocated(chkp1Lcn + k, "CHKP#1");
        var tailBase = (targetContainers - 1) * cpc + (cpc - 4);
        for (ulong k = 0; k < 4; k++) EnsureOnDiskMediumAllocated(tailBase + k, "TailBackupSupbVbr");

        if (postSnap.ClusterOwnerMap is { } postOwnerMap)
        {
            if (postOwnerMap.BudgetExceeded || postOwnerMap.OwnershipConflicts.Count > 0)
            {
                throw new InvalidDataException(
                    $"Post-shrink on-disk global cluster ownership audit failed (budgetExceeded={postOwnerMap.BudgetExceeded}, conflicts={postOwnerMap.OwnershipConflicts.Count}): " +
                    $"{string.Join("; ", postOwnerMap.OwnershipConflicts.Take(4))} (SR-05/SR-07).");
            }

            foreach (var (band, off, plcn, ownerLabel, isTreePage, isPhysicalTree, isStandbyOnly, isRebuiltRoot) in postOwnerMap.EnumerateAllClaimedClusters())
            {
                if (isStandbyOnly && isRebuiltRoot) continue;
                EnsureOnDiskMediumAllocated(plcn, ownerLabel);
                if (isStandbyOnly) continue;
                if (isTreePage && !isPhysicalTree && onDiskCaBitmaps.TryGetValue(band, out var caBm))
                {
                    if ((caBm[off >> 3] & (1 << (off & 7))) == 0)
                    {
                        throw new InvalidDataException($"Post-shrink on-disk ContainerAlloc bitmap leaves {ownerLabel} cluster 0x{plcn:X} UNALLOCATED (SR-05/SR-07).");
                    }
                }
                else if (isTreePage && isPhysicalTree && onDiskSaBitmaps.TryGetValue(band, out var saBm))
                {
                    if ((saBm[off >> 3] & (1 << (off & 7))) == 0)
                    {
                        throw new InvalidDataException($"Post-shrink on-disk SmallAlloc bitmap leaves {ownerLabel} cluster 0x{plcn:X} UNALLOCATED (SR-05/SR-07).");
                    }
                }
            }

            foreach (var (extBand, extBm) in postOwnerMap.EnumerateNonTreeExtentBandBitsets())
            {
                if (extBand >= targetContainers)
                {
                    throw new InvalidDataException($"Post-shrink on-disk audit: NonTreeExtent band {extBand} exceeds targetContainers {targetContainers} (SR-07).");
                }
                if (onDiskMedBitmaps.TryGetValue(extBand, out var medBm))
                {
                    var len = Math.Min(extBm.Length, medBm.Length);
                    for (var bi = 0; bi < len; bi++)
                    {
                        var unallocMask = (byte)(extBm[bi] & ~medBm[bi]);
                        if (unallocMask != 0)
                        {
                            var bitInByte = BitOperations.TrailingZeroCount(unallocMask);
                            var off = (bi << 3) + bitInByte;
                            var plcn = extBand * cpc + (ulong)off;
                            throw new InvalidDataException($"Post-shrink on-disk MediumAlloc bitmap leaves NonTreeExtent cluster 0x{plcn:X} (band {extBand}+{off}) UNALLOCATED (SR-05/SR-07).");
                        }
                    }
                }
                else if (!onDiskMedShortKind.TryGetValue(extBand, out var kind)
                    || kind is MediumShortRunKind.AllFree or MediumShortRunKind.FlaggedFree or MediumShortRunKind.Unknown or MediumShortRunKind.None)
                {
                    throw new InvalidDataException($"Post-shrink on-disk MediumAlloc marks NonTreeExtent band {extBand} free/missing (kind={kind}, SR-05/SR-07).");
                }
            }
        }
    }

    private static void ClearBits(Span<byte> bitmap, int startBit, int count)
    {
        for (var i = 0; i < count; i++)
        {
            var b = startBit + i;
            bitmap[b >> 3] &= (byte)~(1 << (b & 7));
        }
    }

    private static ulong CountSetBits(ReadOnlySpan<byte> bytes)
    {
        ulong total = 0;
        var i = 0;
        while (i + 8 <= bytes.Length)
        {
            total += (ulong)BitOperations.PopCount(BinaryPrimitives.ReadUInt64LittleEndian(bytes.Slice(i, 8)));
            i += 8;
        }
        while (i < bytes.Length)
        {
            total += (ulong)BitOperations.PopCount(bytes[i++]);
        }
        return total;
    }


    internal enum MediumShortRunKind
    {
        None = 0,
        AllFree = 1,
        Delegated = 2,
        FullData = 3,
        FullPinned = 4,
        FlaggedFree = 5,
        FlaggedFull = 6,
        Unknown = 7
    }

    internal sealed class MutableBandState
    {
        public ulong Band;
        public ulong ContainerId;
        public uint Flags14;
        public byte[] RawContainerKey = [];
        public byte[] RawContainerValue = [];

        // MediumAlloc state for this physical band
        public bool HasBitmap;
        public byte[]? BitmapBytes; // 2048 bytes when HasBitmap == true
        public ushort MedRowType12; // 1 = normal bitmap, 5/9 = MLog bitmap, 2 = short run, 6/10 = flagged short run
        public ushort MedField14;   // 0x0218 for bitmap, 0x0200 for short run
        public ushort MedPinned16;  // m16 (pinned clusters for bitmap/FullPinned, 0xFFFF for delegated short run, 0 for free/full data)
        public MediumShortRunKind ShortRunKind;

        public bool IsFullDataShortRun => ShortRunKind == MediumShortRunKind.FullData;
        public bool IsDelegatedShortRun => ShortRunKind == MediumShortRunKind.Delegated;
        public bool IsAllFreeShortRun => ShortRunKind is MediumShortRunKind.AllFree or MediumShortRunKind.FlaggedFree;

        public ulong AllocatedClusters => HasBitmap && BitmapBytes is not null
            ? CountSetBits(BitmapBytes)
            : ShortRunKind switch
            {
                MediumShortRunKind.AllFree or MediumShortRunKind.FlaggedFree => 0UL,
                MediumShortRunKind.Delegated
                    or MediumShortRunKind.FullData
                    or MediumShortRunKind.FullPinned
                    or MediumShortRunKind.FlaggedFull => 16384UL,
                _ => 16384UL // Conservative default: never treat an unclassified band as empty/reclaimable.
            };
    }

    /// <summary>
    /// Classifies a 24-byte (non-bitmap) ReFS 3.14 MediumAlloc short-run leaf row.
    /// Empirically verified against Windows 11 Build 26300 ReFS 3.14:
    /// - m12 == 0x0002, m10 == 0, m16 == 0xFFFF -> Delegated sub-allocator band(s) (sysReserved += bandCount * cpc)
    /// - m12 == 0x0002, m10 &gt; 0, m16 == 0      -> AllFree band(s) (totalFree += bandCount * cpc)
    /// - m12 == 0x0002, m10 == 0, m16 == 0      -> FullData band(s) (f14=0x4000)
    /// - (m12 &amp; 0x0002) != 0, m10 == 0, 0 &lt; m16 &lt; 0xFFFF, bandCount == 1
    ///                                          -> FullPinned single band (e.g. f14=0x4001 with m16=0x0074; sysReserved += m16)
    /// - m12 != 0x0002 &amp;&amp; (m12 &amp; 0x0002) != 0 (e.g. m12=0x0006/0x000A)
    ///                                          -> FlaggedFree (m10 &gt; 0, m16 == 0) or FlaggedFull (m10 == 0, m16 in {0, 0xFFFF})
    /// Any other encoding returns Unknown so pre-check blocks safely and BuildMediumAllocatorLeafRows fails loudly.
    /// </summary>
    internal static MediumShortRunKind ClassifyMediumShortRun(
        ushort m10,
        ushort m12,
        ushort m14,
        ushort m16,
        ulong bandCount)
    {
        // SR-12: Strictly enforce verified ReFS 3.14 short-run field invariants (m14 == 0x0200 and
        // m12 in verified set {0x0002, 0x0006, 0x000A}); reject any unknown shape as Unknown.
        if (bandCount == 0 || m14 != 0x0200)
        {
            return MediumShortRunKind.Unknown;
        }

        if (m12 == 0x0002)
        {
            if (m16 == 0xFFFF && m10 == 0) return MediumShortRunKind.Delegated;
            if (m16 == 0 && m10 > 0) return MediumShortRunKind.AllFree;
            if (m16 == 0 && m10 == 0) return MediumShortRunKind.FullData;
            if (m16 > 0 && m16 < 0xFFFF && m10 == 0 && bandCount == 1) return MediumShortRunKind.FullPinned;
            return MediumShortRunKind.Unknown;
        }

        if (m12 is 0x0006 or 0x000A)
        {
            if (m16 == 0 && m10 > 0) return MediumShortRunKind.FlaggedFree;
            if ((m16 == 0 || m16 == 0xFFFF) && m10 == 0) return MediumShortRunKind.FlaggedFull;
            if (m16 > 0 && m16 < 0xFFFF && m10 == 0 && bandCount == 1) return MediumShortRunKind.FullPinned;
            return MediumShortRunKind.Unknown;
        }

        return MediumShortRunKind.Unknown;
    }


    private static MutableBandState CloneBandState(MutableBandState src) => new()
    {
        Band = src.Band,
        ContainerId = src.ContainerId,
        Flags14 = src.Flags14,
        RawContainerKey = (byte[])src.RawContainerKey.Clone(),
        RawContainerValue = (byte[])src.RawContainerValue.Clone(),
        HasBitmap = src.HasBitmap,
        BitmapBytes = src.BitmapBytes is not null ? (byte[])src.BitmapBytes.Clone() : null,
        MedRowType12 = src.MedRowType12,
        MedField14 = src.MedField14,
        MedPinned16 = src.MedPinned16,
        ShortRunKind = src.ShortRunKind
    };

    private static MutableBandState MakeFreeBandState(ulong band, ulong cid, byte[] rawKey, byte[] rawVal) => new()
    {
        Band = band,
        ContainerId = cid,
        Flags14 = FlagFreeContainer,
        RawContainerKey = (byte[])rawKey.Clone(),
        RawContainerValue = (byte[])rawVal.Clone(),
        HasBitmap = false,
        ShortRunKind = MediumShortRunKind.AllFree,
        MedRowType12 = 2,
        MedField14 = 0x0200,
        MedPinned16 = 0
    };

    private static MutableBandState MakeDelegatedPoolBandState(ulong band, ulong cid, uint f14, byte[] rawKey, byte[] rawVal) => new()
    {
        Band = band,
        ContainerId = cid,
        Flags14 = f14,
        RawContainerKey = (byte[])rawKey.Clone(),
        RawContainerValue = (byte[])rawVal.Clone(),
        HasBitmap = false,
        ShortRunKind = MediumShortRunKind.Delegated,
        MedRowType12 = 2,
        MedField14 = 0x0200,
        MedPinned16 = 0xFFFF
    };

    private static MutableBandState MakeTailSystemBandState(ulong band, ulong cid, byte[] rawKey, byte[] rawVal, uint cpc)
    {
        var bm = new byte[2048];
        // Last 4 clusters of the band [cpc - 4 .. cpc - 1] hold Backup SUPB2, Backup SUPB1, Backup VBR (+1 reserved)
        SetBits(bm, (int)cpc - 4, 4);
        return new MutableBandState
        {
            Band = band,
            ContainerId = cid,
            Flags14 = FlagSystemFixed,
            RawContainerKey = (byte[])rawKey.Clone(),
            RawContainerValue = (byte[])rawVal.Clone(),
            HasBitmap = true,
            BitmapBytes = bm,
            MedRowType12 = 1,
            MedField14 = 0x0218,
            MedPinned16 = 4
        };
    }

    private static MutableBandState MakeCheckpointBandState(ulong band, ulong cid, byte[] rawKey, byte[] rawVal, int chkpOffsetInBand)
    {
        var bm = new byte[2048];
        SetBits(bm, chkpOffsetInBand, 4);
        return new MutableBandState
        {
            Band = band,
            ContainerId = cid,
            Flags14 = FlagSystemFixed,
            RawContainerKey = (byte[])rawKey.Clone(),
            RawContainerValue = (byte[])rawVal.Clone(),
            HasBitmap = true,
            BitmapBytes = bm,
            MedRowType12 = 1,
            MedField14 = 0x0218,
            MedPinned16 = 4
        };
    }

}

