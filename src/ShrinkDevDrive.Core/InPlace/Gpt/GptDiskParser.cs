using System.Buffers.Binary;
using System.Text;

namespace ShrinkDevDrive.Core.InPlace.Gpt;

/// <summary>
/// Pure C# UEFI GPT & Protective MBR parser with strict IEEE CRC-32 validation.
/// </summary>
public static class GptDiskParser
{
    private const uint IeeeCrc32Poly = 0xEDB88320u;
    private static readonly uint[] Crc32Table = BuildCrc32Table();
    private static ReadOnlySpan<byte> GptSignature => "EFI PART"u8;

    private static uint[] BuildCrc32Table()
    {
        var table = new uint[256];
        for (uint i = 0; i < 256; i++)
        {
            var crc = i;
            for (var b = 0; b < 8; b++)
            {
                crc = (crc & 1) != 0 ? (crc >> 1) ^ IeeeCrc32Poly : crc >> 1;
            }
            table[i] = crc;
        }
        return table;
    }

    public static uint ComputeIeeeCrc32(ReadOnlySpan<byte> data)
    {
        uint crc = 0xFFFF_FFFFu;
        for (var i = 0; i < data.Length; i++)
        {
            crc = Crc32Table[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
        }
        return ~crc;
    }

    public static uint ComputeGptHeaderCrc32(ReadOnlySpan<byte> headerBytes, uint headerSize)
    {
        if (headerSize < 92 || headerSize > (uint)headerBytes.Length)
        {
            throw new ArgumentOutOfRangeException(nameof(headerSize), $"Invalid GPT header size {headerSize}.");
        }

        Span<byte> copy = headerSize <= 512 ? stackalloc byte[(int)headerSize] : new byte[headerSize];
        headerBytes.Slice(0, (int)headerSize).CopyTo(copy);
        copy.Slice(16, 4).Clear();
        return ComputeIeeeCrc32(copy);
    }

    public static GptDiskLayout Parse(IVirtualBlockDevice device)
    {
        ArgumentNullException.ThrowIfNull(device);
        var sectorSize = device.LogicalSectorSizeBytes;
        if (sectorSize < 512 || (sectorSize & (sectorSize - 1)) != 0)
        {
            throw new InvalidDataException($"Unsupported logical sector size: {sectorSize}.");
        }

        var totalSectors = device.VirtualDiskSizeBytes / sectorSize;
        if (totalSectors < 68)
        {
            throw new InvalidDataException($"Virtual disk too small for GPT ({totalSectors} sectors).");
        }

        // LBA 0: Protective MBR
        var mbrBuf = new byte[sectorSize];
        device.Read(0, mbrBuf);
        var mbr = ParseProtectiveMbr(mbrBuf);

        // LBA 1: Primary GPT Header + Partition Entries
        var primaryBuf = new byte[sectorSize];
        device.Read(sectorSize, primaryBuf);
        var (primaryHeader, primaryArrayRaw) = ParseHeaderAndArray(device, 1, primaryBuf, sectorSize);

        // Backup GPT Header (typically Last LBA = totalSectors - 1)
        var backupLba = primaryHeader.IsSignatureValid && primaryHeader.AlternateLba > 1 && primaryHeader.AlternateLba < totalSectors
            ? primaryHeader.AlternateLba
            : totalSectors - 1;

        GptHeader? backupHeader = null;
        byte[]? backupArrayRaw = null;
        if (backupLba < totalSectors)
        {
            var backupBuf = new byte[sectorSize];
            device.Read(checked(backupLba * sectorSize), backupBuf);
            (backupHeader, backupArrayRaw) = ParseHeaderAndArray(device, backupLba, backupBuf, sectorSize);
        }

        var partitions = ParsePartitionEntries(primaryArrayRaw, primaryHeader.NumberOfPartitionEntries, primaryHeader.SizeOfPartitionEntry);
        var arraysMatch = backupArrayRaw is not null
            && primaryArrayRaw.Length > 0
            && primaryArrayRaw.AsSpan().SequenceEqual(backupArrayRaw);

        return new GptDiskLayout(
            LogicalSectorSizeBytes: sectorSize,
            TotalSectors: totalSectors,
            ProtectiveMbr: mbr,
            PrimaryHeader: primaryHeader,
            BackupHeader: backupHeader,
            Partitions: partitions,
            BackupPartitionArrayMatchesPrimary: arraysMatch);
    }

    /// <summary>
    /// Strict semantic validation gate required before any destructive GPT or partition shrink.
    /// Separates CRC validity from full UEFI GPT semantic consistency between Primary &amp; Backup
    /// headers, Protective MBR, partition array bounds, and non-overlapping partition extents.
    /// </summary>
    public static IReadOnlyList<string> ValidateForWrite(GptDiskLayout layout)
    {
        ArgumentNullException.ThrowIfNull(layout);
        var errors = new List<string>();

        if (layout.LogicalSectorSizeBytes is not (512 or 4096))
        {
            errors.Add($"Unsupported GPT logical sector size {layout.LogicalSectorSizeBytes} (expected 512 or 4096).");
        }

        // SR-09: Strictly validate standard UEFI Protective MBR across all 4 MBR partition slots:
        // - 0x55AA boot signature;
        // - EXACTLY ONE 0xEE protective partition with BootIndicator == 0x00 and StartingLba == 1;
        // - SizeInLba covering full disk (min(0xFFFFFFFF, TotalSectors - 1)) or 0xFFFFFFFF;
        // - ALL 3 other MBR partition slots completely zeroed (rejects Hybrid MBR & duplicate/stray entries).
        var pmbr = layout.ProtectiveMbr;
        if (!pmbr.HasBootSignature || !pmbr.HasGptProtectivePartition)
        {
            errors.Add("Missing valid GPT Protective MBR (0xEE partition or 0x55AA boot signature).");
        }
        else
        {
            if (pmbr.ProtectivePartitionCount != 1)
            {
                errors.Add($"Unsupported Protective MBR layout: found {pmbr.ProtectivePartitionCount} 0xEE protective partition entries (expected exact 1, SR-09).");
            }
            if (pmbr.NonEmptyNonProtectivePartitionCount > 0 || pmbr.HasNonZeroOtherMbrSlots)
            {
                errors.Add(
                    $"Unsupported Hybrid or non-standard MBR layout: detected {pmbr.NonEmptyNonProtectivePartitionCount} additional non-0xEE MBR partition(s) / non-zero bytes in other MBR slots; only standard Protective MBR is supported (SR-09).");
            }
            if (pmbr.ProtectiveBootIndicator != 0x00)
            {
                errors.Add($"Invalid Protective MBR BootIndicator 0x{pmbr.ProtectiveBootIndicator:X2} (expected 0x00 per UEFI specification, SR-09).");
            }
            if (pmbr.StartingLba != 1)
            {
                errors.Add($"Unsupported Protective MBR StartingLba {pmbr.StartingLba} (expected 1).");
            }
            var expectedPmbrSize = layout.TotalSectors > 0
                ? (uint)Math.Min(0xFFFF_FFFFUL, layout.TotalSectors - 1)
                : 0u;
            // SR-09: Accept exact UEFI 2.10 SizeInLba == min(LastLba, 0xFFFFFFFF) as well as Windows partmgr.sys /
            // Initialize-Disk's native 0xFFFFFFFF protective sentinel (which Windows writes even on < 2 TiB GPT disks),
            // while rejecting zero, truncated, or arbitrary mismatched values. GptDiskEditor still normalizes to
            // exact min(LastLba, 0xFFFFFFFF) when rewriting PMBR.
            if (pmbr.SizeInLba == 0 || (pmbr.SizeInLba != expectedPmbrSize && pmbr.SizeInLba != 0xFFFF_FFFFu))
            {
                errors.Add(
                    $"Invalid Protective MBR SizeInLba 0x{pmbr.SizeInLba:X8} (expected 0x{expectedPmbrSize:X8} = min(LastLba, 0xFFFFFFFF) or Windows 0xFFFFFFFF sentinel per SR-09).");
            }
        }

        var primary = layout.PrimaryHeader;
        if (!primary.IsValid)
        {
            errors.Add("Primary GPT header or partition entry array CRC-32 is invalid.");
        }
        if (primary.Revision != 0x00010000u)
        {
            errors.Add($"Unsupported Primary GPT revision 0x{primary.Revision:X8} (expected 0x00010000).");
        }
        if (primary.HeaderSize < 92 || primary.HeaderSize > layout.LogicalSectorSizeBytes)
        {
            errors.Add($"Invalid Primary GPT HeaderSize {primary.HeaderSize}.");
        }
        if (primary.MyLba != 1)
        {
            errors.Add($"Primary GPT MyLba is {primary.MyLba} (expected 1).");
        }
        if (primary.DiskGuid == Guid.Empty)
        {
            errors.Add("Primary GPT DiskGuid is empty.");
        }

        var backup = layout.BackupHeader;
        if (backup is null || !backup.IsValid)
        {
            errors.Add("Backup GPT header or partition entry array CRC-32 is invalid.");
        }
        else
        {
            if (backup.Revision != 0x00010000u)
            {
                errors.Add($"Unsupported Backup GPT revision 0x{backup.Revision:X8}.");
            }
            if (backup.HeaderSize < 92 || backup.HeaderSize > layout.LogicalSectorSizeBytes)
            {
                errors.Add($"Invalid Backup GPT HeaderSize {backup.HeaderSize}.");
            }
            if (backup.MyLba != layout.TotalSectors - 1)
            {
                errors.Add($"Backup GPT MyLba is {backup.MyLba}, expected disk last LBA {layout.TotalSectors - 1}.");
            }
            if (primary.AlternateLba != backup.MyLba || backup.AlternateLba != 1)
            {
                errors.Add($"Primary/Backup GPT cross-links inconsistent (Primary.AlternateLba={primary.AlternateLba}, Backup.MyLba={backup.MyLba}, Backup.AlternateLba={backup.AlternateLba}).");
            }
            if (primary.DiskGuid != backup.DiskGuid)
            {
                errors.Add($"Primary DiskGuid ({primary.DiskGuid}) differs from Backup DiskGuid ({backup.DiskGuid}).");
            }
            if (primary.FirstUsableLba != backup.FirstUsableLba || primary.LastUsableLba != backup.LastUsableLba)
            {
                errors.Add($"Primary usable LBA range [{primary.FirstUsableLba}..{primary.LastUsableLba}] differs from Backup [{backup.FirstUsableLba}..{backup.LastUsableLba}].");
            }
            if (primary.NumberOfPartitionEntries != backup.NumberOfPartitionEntries || primary.SizeOfPartitionEntry != backup.SizeOfPartitionEntry)
            {
                errors.Add("Primary and Backup GPT partition entry geometry differ.");
            }
            if (!layout.BackupPartitionArrayMatchesPrimary)
            {
                errors.Add("Backup GPT partition entry array does not match Primary GPT partition entry array.");
            }
        }

        if (primary.FirstUsableLba > primary.LastUsableLba || primary.LastUsableLba >= layout.TotalSectors)
        {
            errors.Add($"Invalid GPT usable LBA range [{primary.FirstUsableLba}..{primary.LastUsableLba}] for TotalSectors={layout.TotalSectors}.");
        }

        if (primary.NumberOfPartitionEntries == 0 || primary.SizeOfPartitionEntry < 128 || (primary.SizeOfPartitionEntry & (primary.SizeOfPartitionEntry - 1)) != 0)
        {
            errors.Add($"Invalid GPT partition entry table geometry (count={primary.NumberOfPartitionEntries}, entrySize={primary.SizeOfPartitionEntry}).");
        }
        else if (layout.LogicalSectorSizeBytes > 0)
        {
            try
            {
                var arrayBytes = checked((ulong)primary.NumberOfPartitionEntries * primary.SizeOfPartitionEntry);
                var arraySectors = checked((arrayBytes + layout.LogicalSectorSizeBytes - 1) / layout.LogicalSectorSizeBytes);
                if (primary.PartitionEntryLba < 2 || checked(primary.PartitionEntryLba + arraySectors) > primary.FirstUsableLba)
                {
                    errors.Add($"Primary GPT partition array [LBA {primary.PartitionEntryLba}, +{arraySectors}) overlaps header or usable LBA range (FirstUsableLba={primary.FirstUsableLba}).");
                }
                if (backup is not null)
                {
                    if (backup.PartitionEntryLba <= backup.LastUsableLba || checked(backup.PartitionEntryLba + arraySectors) > backup.MyLba)
                    {
                        errors.Add($"Backup GPT partition array [LBA {backup.PartitionEntryLba}, +{arraySectors}) overlaps usable area or Backup header (LastUsableLba={backup.LastUsableLba}, MyLba={backup.MyLba}).");
                    }
                }
            }
            catch (OverflowException)
            {
                errors.Add("GPT partition array byte/sector geometry overflowed.");
            }
        }

        var seenGuids = new HashSet<Guid>();
        var sortedPartitions = layout.Partitions.OrderBy(p => p.StartingLba).ThenBy(p => p.EndingLba).ToList();
        for (var i = 0; i < sortedPartitions.Count; i++)
        {
            var p = sortedPartitions[i];
            if (p.UniquePartitionGuid == Guid.Empty)
            {
                errors.Add($"Partition slot {p.SlotIndex} has an empty UniquePartitionGuid.");
            }
            else if (!seenGuids.Add(p.UniquePartitionGuid))
            {
                errors.Add($"Duplicate UniquePartitionGuid {p.UniquePartitionGuid} in GPT partition table.");
            }

            if (p.StartingLba > p.EndingLba)
            {
                errors.Add($"Partition slot {p.SlotIndex} has StartingLba ({p.StartingLba}) > EndingLba ({p.EndingLba}).");
            }
            if (p.StartingLba < primary.FirstUsableLba || p.EndingLba > primary.LastUsableLba)
            {
                errors.Add($"Partition slot {p.SlotIndex} [LBA {p.StartingLba}..{p.EndingLba}] lies outside usable range [{primary.FirstUsableLba}..{primary.LastUsableLba}].");
            }
            if (i > 0 && sortedPartitions[i - 1].EndingLba >= p.StartingLba)
            {
                errors.Add($"Partitions slot {sortedPartitions[i - 1].SlotIndex} [..{sortedPartitions[i - 1].EndingLba}] and slot {p.SlotIndex} [{p.StartingLba}..] overlap.");
            }
        }

        return errors;
    }

    private static ProtectiveMbrInfo ParseProtectiveMbr(ReadOnlySpan<byte> mbr)
    {
        var bootSig = mbr[510] == 0x55 && mbr[511] == 0xAA;
        var protectiveCount = 0;
        var nonProtectiveCount = 0;
        var hasNonZeroOtherSlots = false;
        byte firstProtectiveBootInd = 0;
        uint firstProtectiveStart = 0;
        uint firstProtectiveSize = 0;

        for (var i = 0; i < 4; i++)
        {
            var off = 446 + i * 16;
            var slot = mbr.Slice(off, 16);
            var isAllZero = slot.IndexOfAnyExcept((byte)0) < 0;
            if (isAllZero)
            {
                continue;
            }

            var type = slot[4];
            if (type == 0xEE)
            {
                if (protectiveCount == 0)
                {
                    firstProtectiveBootInd = slot[0];
                    firstProtectiveStart = BinaryPrimitives.ReadUInt32LittleEndian(slot.Slice(8, 4));
                    firstProtectiveSize = BinaryPrimitives.ReadUInt32LittleEndian(slot.Slice(12, 4));
                }
                protectiveCount++;
            }
            else
            {
                hasNonZeroOtherSlots = true;
                if (type != 0)
                {
                    nonProtectiveCount++;
                }
            }
        }

        if (protectiveCount > 0)
        {
            return new ProtectiveMbrInfo(
                HasBootSignature: bootSig,
                HasGptProtectivePartition: true,
                PartitionType: 0xEE,
                StartingLba: firstProtectiveStart,
                SizeInLba: firstProtectiveSize,
                ProtectivePartitionCount: protectiveCount,
                NonEmptyNonProtectivePartitionCount: nonProtectiveCount,
                HasNonZeroOtherMbrSlots: hasNonZeroOtherSlots,
                ProtectiveBootIndicator: firstProtectiveBootInd);
        }

        return new ProtectiveMbrInfo(
            HasBootSignature: bootSig,
            HasGptProtectivePartition: false,
            PartitionType: mbr[446 + 4],
            StartingLba: 0,
            SizeInLba: 0,
            ProtectivePartitionCount: 0,
            NonEmptyNonProtectivePartitionCount: nonProtectiveCount,
            HasNonZeroOtherMbrSlots: hasNonZeroOtherSlots,
            ProtectiveBootIndicator: 0);
    }

    private static (GptHeader Header, byte[] RawArray) ParseHeaderAndArray(
        IVirtualBlockDevice device,
        ulong lba,
        ReadOnlySpan<byte> sector,
        uint sectorSize)
    {
        var sigOk = sector.Slice(0, 8).SequenceEqual(GptSignature);
        var revision = BinaryPrimitives.ReadUInt32LittleEndian(sector.Slice(8, 4));
        var headerSize = BinaryPrimitives.ReadUInt32LittleEndian(sector.Slice(12, 4));
        var storedHeaderCrc = BinaryPrimitives.ReadUInt32LittleEndian(sector.Slice(16, 4));
        var myLba = BinaryPrimitives.ReadUInt64LittleEndian(sector.Slice(24, 8));
        var altLba = BinaryPrimitives.ReadUInt64LittleEndian(sector.Slice(32, 8));
        var firstUsable = BinaryPrimitives.ReadUInt64LittleEndian(sector.Slice(40, 8));
        var lastUsable = BinaryPrimitives.ReadUInt64LittleEndian(sector.Slice(48, 8));
        var diskGuid = new Guid(sector.Slice(56, 16));
        var partEntryLba = BinaryPrimitives.ReadUInt64LittleEndian(sector.Slice(72, 8));
        var numEntries = BinaryPrimitives.ReadUInt32LittleEndian(sector.Slice(80, 4));
        var entrySize = BinaryPrimitives.ReadUInt32LittleEndian(sector.Slice(84, 4));
        var storedArrayCrc = BinaryPrimitives.ReadUInt32LittleEndian(sector.Slice(88, 4));

        var computedHeaderCrc = sigOk && headerSize >= 92 && headerSize <= sectorSize
            ? ComputeGptHeaderCrc32(sector, headerSize)
            : 0u;

        byte[] rawArray = [];
        uint computedArrayCrc = 0u;
        if (sigOk && numEntries > 0 && numEntries <= 4096 && entrySize >= 128 && entrySize <= 1024)
        {
            try
            {
                var arrayLen = checked((ulong)numEntries * entrySize);
                var arrayOffset = checked(partEntryLba * sectorSize);
                if (arrayOffset <= device.VirtualDiskSizeBytes && arrayLen <= device.VirtualDiskSizeBytes - arrayOffset)
                {
                    rawArray = new byte[checked((int)arrayLen)];
                    device.Read(arrayOffset, rawArray);
                    computedArrayCrc = ComputeIeeeCrc32(rawArray);
                }
            }
            catch (OverflowException)
            {
                rawArray = [];
                computedArrayCrc = 0u;
            }
        }

        var header = new GptHeader(
            Lba: lba,
            Revision: revision,
            HeaderSize: headerSize,
            StoredHeaderCrc32: storedHeaderCrc,
            ComputedHeaderCrc32: computedHeaderCrc,
            MyLba: myLba,
            AlternateLba: altLba,
            FirstUsableLba: firstUsable,
            LastUsableLba: lastUsable,
            DiskGuid: diskGuid,
            PartitionEntryLba: partEntryLba,
            NumberOfPartitionEntries: numEntries,
            SizeOfPartitionEntry: entrySize,
            StoredPartitionArrayCrc32: storedArrayCrc,
            ComputedPartitionArrayCrc32: computedArrayCrc,
            IsSignatureValid: sigOk);

        return (header, rawArray);
    }

    private static List<GptPartitionEntry> ParsePartitionEntries(ReadOnlySpan<byte> rawArray, uint count, uint entrySize)
    {
        var list = new List<GptPartitionEntry>();
        if (rawArray.IsEmpty || entrySize < 128)
        {
            return list;
        }

        for (var i = 0; i < (int)count; i++)
        {
            var off = i * (int)entrySize;
            if (off + 128 > rawArray.Length)
            {
                break;
            }
            var slice = rawArray.Slice(off, (int)entrySize);
            var typeGuid = new Guid(slice.Slice(0, 16));
            if (typeGuid == Guid.Empty)
            {
                continue;
            }
            var uniqueGuid = new Guid(slice.Slice(16, 16));
            var startLba = BinaryPrimitives.ReadUInt64LittleEndian(slice.Slice(32, 8));
            var endLba = BinaryPrimitives.ReadUInt64LittleEndian(slice.Slice(40, 8));
            var attributes = BinaryPrimitives.ReadUInt64LittleEndian(slice.Slice(48, 8));
            var name = Encoding.Unicode.GetString(slice.Slice(56, 72)).TrimEnd('\0');
            list.Add(new GptPartitionEntry(i, typeGuid, uniqueGuid, startLba, endLba, attributes, name));
        }

        return list;
    }
}
