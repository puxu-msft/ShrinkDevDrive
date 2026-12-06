using System.Buffers.Binary;

namespace ShrinkDevDrive.Core.InPlace.Gpt;

public sealed record GptShrinkResult(
    ulong OldPartitionEndingLba,
    ulong NewPartitionEndingLba,
    ulong OldDiskTotalSectors,
    ulong NewDiskTotalSectors,
    ulong NewBackupHeaderLba,
    ulong NewBackupPartitionEntryLba,
    uint NewPartitionArrayCrc32,
    uint NewPrimaryHeaderCrc32,
    uint NewBackupHeaderCrc32);

/// <summary>
/// In-place UEFI GPT + Protective MBR editor that shrinks a target partition and rewrites both
/// Primary GPT (LBA 1) and Backup GPT (at the new disk end) with exact IEEE CRC-32 checksums.
/// </summary>
public static class GptDiskEditor
{
    public static GptShrinkResult ShrinkPartitionAndPrepareDiskEnd(
        IVirtualBlockDevice device,
        Guid targetUniquePartitionGuid,
        ulong newPartitionSectorCount,
        ulong newTotalDiskSectors)
    {
        ArgumentNullException.ThrowIfNull(device);
        if (device.IsReadOnly)
        {
            throw new InvalidOperationException("Cannot edit GPT on a read-only block device.");
        }

        var layout = GptDiskParser.Parse(device);
        var validationErrors = GptDiskParser.ValidateForWrite(layout);
        if (validationErrors.Count > 0)
        {
            throw new InvalidDataException($"GPT pre-write validation failed: {string.Join(" | ", validationErrors)}");
        }

        var primary = layout.PrimaryHeader;
        var sectorSize = layout.LogicalSectorSizeBytes;
        var target = layout.Partitions.FirstOrDefault(p => p.UniquePartitionGuid == targetUniquePartitionGuid)
            ?? throw new KeyNotFoundException($"Partition with UniquePartitionGuid {targetUniquePartitionGuid} not found.");

        if (newPartitionSectorCount == 0)
        {
            throw new ArgumentOutOfRangeException(nameof(newPartitionSectorCount), "New partition sector count must be positive.");
        }

        var newEndingLba = checked(target.StartingLba + newPartitionSectorCount - 1);
        if (newEndingLba > target.EndingLba)
        {
            throw new ArgumentOutOfRangeException(
                nameof(newPartitionSectorCount),
                $"New EndingLba {newEndingLba} exceeds current EndingLba {target.EndingLba}.");
        }

        var arrayBytesLen = checked((ulong)primary.NumberOfPartitionEntries * primary.SizeOfPartitionEntry);
        var arraySectors = checked((arrayBytesLen + sectorSize - 1) / sectorSize);
        if (newTotalDiskSectors <= checked(primary.FirstUsableLba + arraySectors + 2))
        {
            throw new ArgumentOutOfRangeException(nameof(newTotalDiskSectors), "New disk sector count is too small for GPT overhead.");
        }

        var newBackupHeaderLba = newTotalDiskSectors - 1;
        var newBackupArrayLba = newBackupHeaderLba - arraySectors;
        var newLastUsableLba = newBackupArrayLba - 1;

        if (newEndingLba > newLastUsableLba)
        {
            throw new InvalidOperationException(
                $"New partition EndingLba ({newEndingLba}) exceeds new LastUsableLba ({newLastUsableLba}).");
        }

        foreach (var p in layout.Partitions)
        {
            if (p.UniquePartitionGuid == targetUniquePartitionGuid)
            {
                continue;
            }
            if (p.EndingLba > newLastUsableLba)
            {
                throw new InvalidOperationException(
                    $"Other partition '{p.Name}' ({p.UniquePartitionGuid}) ends at LBA {p.EndingLba}, beyond new LastUsableLba {newLastUsableLba}.");
            }
        }

        // 1. Update Protective MBR (LBA 0) so SizeInLba matches min(0xFFFFFFFF, newTotalDiskSectors - 1)
        var mbrBuf = new byte[sectorSize];
        device.Read(0, mbrBuf);
        for (var i = 0; i < 4; i++)
        {
            var off = 446 + i * 16;
            if (mbrBuf[off + 4] == 0xEE)
            {
                var newMbrSize = (uint)Math.Min(0xFFFF_FFFFUL, newTotalDiskSectors - 1);
                BinaryPrimitives.WriteUInt32LittleEndian(mbrBuf.AsSpan(off + 12, 4), newMbrSize);
                break;
            }
        }
        device.Write(0, mbrBuf);

        // 2. Load and update Partition Entry Array
        var arrayBuf = new byte[checked((int)arrayBytesLen)];
        device.Read(checked(primary.PartitionEntryLba * sectorSize), arrayBuf);
        var entryOff = checked(target.SlotIndex * (int)primary.SizeOfPartitionEntry);
        BinaryPrimitives.WriteUInt64LittleEndian(arrayBuf.AsSpan(entryOff + 40, 8), newEndingLba);
        var newArrayCrc = GptDiskParser.ComputeIeeeCrc32(arrayBuf);

        // Write Primary and Backup Partition Entry Arrays
        device.Write(checked(primary.PartitionEntryLba * sectorSize), arrayBuf);
        device.Write(checked(newBackupArrayLba * sectorSize), arrayBuf);

        // 3. Read Primary Header template, update Primary Header (LBA 1)
        var primaryBuf = new byte[sectorSize];
        device.Read(sectorSize, primaryBuf);
        BinaryPrimitives.WriteUInt64LittleEndian(primaryBuf.AsSpan(24, 8), 1UL); // MyLba
        BinaryPrimitives.WriteUInt64LittleEndian(primaryBuf.AsSpan(32, 8), newBackupHeaderLba); // AlternateLba
        BinaryPrimitives.WriteUInt64LittleEndian(primaryBuf.AsSpan(48, 8), newLastUsableLba); // LastUsableLba
        BinaryPrimitives.WriteUInt64LittleEndian(primaryBuf.AsSpan(72, 8), primary.PartitionEntryLba);
        BinaryPrimitives.WriteUInt32LittleEndian(primaryBuf.AsSpan(88, 4), newArrayCrc);
        var newPrimaryCrc = GptDiskParser.ComputeGptHeaderCrc32(primaryBuf, primary.HeaderSize);
        BinaryPrimitives.WriteUInt32LittleEndian(primaryBuf.AsSpan(16, 4), newPrimaryCrc);
        device.Write(sectorSize, primaryBuf);

        // 4. Construct and write Backup Header at newBackupHeaderLba
        var backupBuf = new byte[sectorSize];
        primaryBuf.AsSpan().CopyTo(backupBuf);
        BinaryPrimitives.WriteUInt64LittleEndian(backupBuf.AsSpan(24, 8), newBackupHeaderLba); // MyLba
        BinaryPrimitives.WriteUInt64LittleEndian(backupBuf.AsSpan(32, 8), 1UL); // AlternateLba
        BinaryPrimitives.WriteUInt64LittleEndian(backupBuf.AsSpan(48, 8), newLastUsableLba); // LastUsableLba
        BinaryPrimitives.WriteUInt64LittleEndian(backupBuf.AsSpan(72, 8), newBackupArrayLba); // PartitionEntryLba
        BinaryPrimitives.WriteUInt32LittleEndian(backupBuf.AsSpan(88, 4), newArrayCrc);
        var newBackupCrc = GptDiskParser.ComputeGptHeaderCrc32(backupBuf, primary.HeaderSize);
        BinaryPrimitives.WriteUInt32LittleEndian(backupBuf.AsSpan(16, 4), newBackupCrc);
        device.Write(checked(newBackupHeaderLba * sectorSize), backupBuf);

        return new GptShrinkResult(
            OldPartitionEndingLba: target.EndingLba,
            NewPartitionEndingLba: newEndingLba,
            OldDiskTotalSectors: layout.TotalSectors,
            NewDiskTotalSectors: newTotalDiskSectors,
            NewBackupHeaderLba: newBackupHeaderLba,
            NewBackupPartitionEntryLba: newBackupArrayLba,
            NewPartitionArrayCrc32: newArrayCrc,
            NewPrimaryHeaderCrc32: newPrimaryCrc,
            NewBackupHeaderCrc32: newBackupCrc);
    }
}
