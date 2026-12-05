using System.Buffers.Binary;
using System.Text;
using ShrinkDevDrive.Core.InPlace;
using ShrinkDevDrive.Core.InPlace.Gpt;
using ShrinkDevDrive.Core.InPlace.ReFs;
using ShrinkDevDrive.Core.InPlace.Vhdx;
using ShrinkDevDrive.Core.VirtualDisk;
using ShrinkDevDrive.Tests.Infrastructure;

namespace ShrinkDevDrive.Tests;

[Trait(TestLayers.TraitName, TestLayers.Unit)]
public sealed class InPlaceParserUnitTests
{
    [Fact]
    public void VhdxChecksums_Crc32C_MatchesStandardTestVector()
    {
        var data = Encoding.ASCII.GetBytes("123456789");
        var crc = VhdxChecksums.ComputeCrc32C(data);
        Assert.Equal(0xE3069283u, crc);
    }

    [Fact]
    public void ReFsChecksums_CrcVectors_MatchKnownReferenceValues()
    {
        var data = Encoding.ASCII.GetBytes("123456789");

        // Standard Castagnoli CRC-32C check value: 0xE3069283
        Assert.Equal(0xE3069283u, ReFsChecksums.ComputeCrc32C(data, zeroInit: false));

        // Standard NVMe/Rocksoft CRC-64 check value ("123456789"): 0xAE8B14860A799888
        Assert.Equal(0xAE8B14860A799888UL, ReFsChecksums.ComputeCrc64Nvme(data, zeroInit: false));

        // Standard ECMA-182 (CRC-64/XZ) check value ("123456789"): 0x995DC9BBDF1939FA
        Assert.Equal(0x995DC9BBDF1939FAUL, ReFsChecksums.ComputeCrc64Ecma182(data, zeroInit: false));

        // VBR 16-bit rotate-right-1-then-add self-checksum roundtrip
        var vbr = new byte[512];
        "ReFS\0\0\0\0"u8.CopyTo(vbr.AsSpan(3));
        "FSRS"u8.CopyTo(vbr.AsSpan(0x10));
        BinaryPrimitives.WriteUInt16LittleEndian(vbr.AsSpan(0x14), 512);
        BinaryPrimitives.WriteUInt64LittleEndian(vbr.AsSpan(0x18), 0x0000_0000_0040_0000UL);
        BinaryPrimitives.WriteUInt32LittleEndian(vbr.AsSpan(0x20), 512u);
        BinaryPrimitives.WriteUInt32LittleEndian(vbr.AsSpan(0x24), 8u);
        var ck = ReFsChecksums.ComputeVbrChecksum(vbr, 512);
        BinaryPrimitives.WriteUInt16LittleEndian(vbr.AsSpan(0x16), ck);
        Assert.Equal(ck, ReFsChecksums.ComputeVbrChecksum(vbr, 512));
    }

    [Fact]
    public void GptParserAndEditor_ShrinksDiskAndPreservesStrictCrc32Integrity()
    {
        // Build a synthetic 4 GiB GPT disk with MSR + Basic Data Partition
        const uint sectorSize = 512;
        const ulong oldDiskSize = 4UL * 1024 * 1024 * 1024;
        const ulong newDiskSize = 2UL * 1024 * 1024 * 1024;
        const ulong oldTotalSectors = oldDiskSize / sectorSize;
        const ulong newTotalSectors = newDiskSize / sectorSize;

        using var dev = new MemoryBlockDevice(oldDiskSize, sectorSize, 4096);
        var diskGuid = Guid.NewGuid();
        var dataPartGuid = Guid.NewGuid();
        var msrPartGuid = Guid.NewGuid();

        WriteSyntheticGpt(dev, diskGuid, msrPartGuid, dataPartGuid, oldTotalSectors);

        var parsedBefore = GptDiskParser.Parse(dev);
        Assert.True(parsedBefore.PrimaryHeader.IsValid);
        Assert.NotNull(parsedBefore.BackupHeader);
        Assert.True(parsedBefore.BackupHeader!.IsValid);
        Assert.True(parsedBefore.BackupPartitionArrayMatchesPrimary);
        Assert.Equal(2, parsedBefore.Partitions.Count);

        var dataPartBefore = parsedBefore.Partitions.Single(p => p.UniquePartitionGuid == dataPartGuid);
        var newPartSectors = (newTotalSectors - 34) - dataPartBefore.StartingLba + 1 - 1024;

        var shrinkRes = GptDiskEditor.ShrinkPartitionAndPrepareDiskEnd(
            dev,
            dataPartGuid,
            newPartSectors,
            newTotalSectors);

        dev.Resize(newDiskSize);

        var parsedAfter = GptDiskParser.Parse(dev);
        Assert.True(parsedAfter.PrimaryHeader.IsValid);
        Assert.NotNull(parsedAfter.BackupHeader);
        Assert.True(parsedAfter.BackupHeader!.IsValid);
        Assert.True(parsedAfter.BackupPartitionArrayMatchesPrimary);
        Assert.Equal(newTotalSectors - 1, parsedAfter.PrimaryHeader.AlternateLba);
        Assert.Equal(newTotalSectors - 1, parsedAfter.BackupHeader.MyLba);
        Assert.Equal(shrinkRes.NewPartitionEndingLba, parsedAfter.Partitions.Single(p => p.UniquePartitionGuid == dataPartGuid).EndingLba);
        Assert.Equal((uint)(newTotalSectors - 1), parsedAfter.ProtectiveMbr.SizeInLba);
    }

    [Fact]
    public void VhdxRawDisk_OpensNativeCreatedDynamicVhdx_ReadsWritesAndTruncatesCleanly()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"ShrinkDevDrive-UnitVhdx-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var vhdxPath = Path.Combine(tempDir, "unit-4g.vhdx");
            var svc = new VirtualDiskService();
            svc.CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 4UL * 1024 * 1024 * 1024, Dynamic: true));

            // Strict read-only inspection
            using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPath))
            {
                var summary = ro.GetSummary();
                Assert.True(summary.ActiveHeader.IsChecksumValid);
                Assert.True(summary.RegionTable1.IsChecksumValid);
                Assert.True(summary.RegionTable2.IsChecksumValid);
                Assert.Equal(4UL * 1024 * 1024 * 1024, summary.VirtualDiskSizeBytes);
                Assert.Equal(512u, summary.LogicalSectorSizeBytes);
                Assert.Equal(0UL, summary.PresentPayloadBlocks);
                Assert.False(summary.HasPendingLog);

                // Read-only handle must reject writes
                Assert.Throws<InvalidOperationException>(() => ro.Write(0, new byte[512]));
            }

            // Write blocks in low region (<2 GiB) and high region (>=2 GiB), then truncate to 2 GiB
            var lowPattern = new byte[4096];
            var highPattern = new byte[4096];
            Random.Shared.NextBytes(lowPattern);
            Random.Shared.NextBytes(highPattern);

            using (var rw = VhdxRawDisk.OpenReadWrite(vhdxPath))
            {
                rw.Write(1024UL * 1024, lowPattern);
                rw.Write(3UL * 1024 * 1024 * 1024, highPattern);
                rw.Flush();

                var readBackLow = new byte[4096];
                rw.Read(1024UL * 1024, readBackLow);
                Assert.Equal(lowPattern, readBackLow);

                var truncRes = rw.TruncateVirtualDisk(2UL * 1024 * 1024 * 1024, compactHostFile: true);
                Assert.Equal(2UL * 1024 * 1024 * 1024, truncRes.NewVirtualDiskSizeBytes);
                Assert.Equal(1UL, truncRes.FreedHighBatBlocks);
                Assert.True(truncRes.NewHostFileSizeBytes < truncRes.OldHostFileSizeBytes,
                    $"Expected host file to shrink: {truncRes.OldHostFileSizeBytes} -> {truncRes.NewHostFileSizeBytes}");
            }

            // Cross-verify with Windows virtdisk.dll GetInfo
            var nativeInfo = svc.GetInfo(vhdxPath);
            Assert.Equal(2UL * 1024 * 1024 * 1024, nativeInfo.VirtualSizeBytes);

            using (var ro2 = VhdxRawDisk.OpenReadOnly(vhdxPath))
            {
                var verifyLow = new byte[4096];
                ro2.Read(1024UL * 1024, verifyLow);
                Assert.Equal(lowPattern, verifyLow);
            }
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { /* ignore */ }
        }
    }

    [Fact]
    public void UndoJournal_FaultRollback_RestoresByteIdenticalSha256AndOriginalLength()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"ShrinkDevDrive-UndoUnit-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var targetFile = Path.Combine(tempDir, "target.bin");
            var journalFile = Path.Combine(tempDir, "target.bin.undo");
            var original = new byte[256 * 1024];
            new Random(42).NextBytes(original);
            File.WriteAllBytes(targetFile, original);
            var originalSha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(original));

            using (var journal = UndoJournal.Create(journalFile, (ulong)original.Length))
            {
                using var fs = new FileStream(targetFile, FileMode.Open, FileAccess.ReadWrite, FileShare.None);

                // Mutate 3 overlapping/non-overlapping regions and truncate file length
                var patches = new[] { (4096UL, 8192), (8192UL, 4096), (200_000UL, 16384) };
                foreach (var (off, len) in patches)
                {
                    var pre = new byte[len];
                    fs.Seek((long)off, SeekOrigin.Begin);
                    fs.ReadExactly(pre);
                    journal.RecordPreImage(off, pre);

                    var dirty = new byte[len];
                    Array.Fill(dirty, (byte)0xEE);
                    fs.Seek((long)off, SeekOrigin.Begin);
                    fs.Write(dirty);
                }

                // Back up truncated tail [128 KiB .. 256 KiB) before SetLength, then simulate mid-flight truncation before crash
                var truncTail = new byte[128 * 1024];
                fs.Seek(128 * 1024, SeekOrigin.Begin);
                fs.ReadExactly(truncTail);
                journal.RecordPreImage(128 * 1024, truncTail);

                fs.SetLength(128 * 1024);
                fs.Flush(true);
                journal.Flush();
            }

            // Confirm file is mutated & truncated
            Assert.Equal(128 * 1024, new FileInfo(targetFile).Length);

            // Execute rollback
            var replayed = UndoJournal.Rollback(journalFile, targetFile);
            Assert.Equal(4, replayed);

            var restored = File.ReadAllBytes(targetFile);
            Assert.Equal(original.Length, restored.Length);
            Assert.Equal(originalSha, Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(restored)));
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { /* ignore */ }
        }
    }

    [Fact]
    public void ReFsBPlusTreeBuilder_MultiLevelTree_RoundTripsThroughReFsVolumeReaderWithZeroMismatch()
    {
        // Build a 300-row Container Table B+ tree (spans multiple leaf pages + 1 root internal page)
        var rows = new List<ReFsBuiltLeafRow>(300);
        for (ulong cid = 2; cid < 302; cid++)
        {
            var key = new byte[16];
            BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(0, 8), cid);
            BinaryPrimitives.WriteUInt32LittleEndian(key.AsSpan(12, 4), 1u);

            var val = new byte[160];
            key.CopyTo(val, 0);
            BinaryPrimitives.WriteUInt32LittleEndian(val.AsSpan(0x10, 4), 1u);
            BinaryPrimitives.WriteUInt32LittleEndian(val.AsSpan(0x14, 4), 0x2000u);
            BinaryPrimitives.WriteUInt64LittleEndian(val.AsSpan(0x18, 8), 0x4000UL);
            BinaryPrimitives.WriteUInt64LittleEndian(val.AsSpan(val.Length - 16, 8), (cid - 2) * 0x4000UL);
            BinaryPrimitives.WriteUInt64LittleEndian(val.AsSpan(val.Length - 8, 8), 0x4000UL);
            rows.Add(new ReFsBuiltLeafRow(key, val));
        }

        var rootDesc = new byte[552];
        BinaryPrimitives.WriteUInt32LittleEndian(rootDesc.AsSpan(0, 4), 552u);
        BinaryPrimitives.WriteUInt16LittleEndian(rootDesc.AsSpan(4, 2), 0x28);
        BinaryPrimitives.WriteUInt32LittleEndian(rootDesc.AsSpan(8, 4), 1u);
        BinaryPrimitives.WriteUInt32LittleEndian(rootDesc.AsSpan(0x0C, 4), 0xE0C0u);
        BinaryPrimitives.WriteUInt32LittleEndian(rootDesc.AsSpan(0x10, 4), 0xE0C0u);
        BinaryPrimitives.WriteUInt32LittleEndian(rootDesc.AsSpan(0x14, 4), 2u);
        BinaryPrimitives.WriteUInt64LittleEndian(rootDesc.AsSpan(0x28, 8), 301UL);

        var est = ReFsBPlusTreeBuilder.EstimateTotalPages(rows, rootDesc.Length);
        ulong nextLcn = 0x4000;
        var built = ReFsBPlusTreeBuilder.Build(
            rows,
            rootDesc,
            ReFsTreeKind.ContainerTable,
            volumeSignature: 0x12345678u,
            virtualClock: 42,
            tableIdHigh: ReFsVolumeReader.ContainerTablePrimaryId,
            () => { var l = nextLcn; nextLcn += 4; return (l, l); });

        Assert.Equal(est, built.AllPages.Count);
        Assert.True(built.LeafPageCount >= 4);
        Assert.Equal(1, built.InternalPageCount);

        // Write to MemoryBlockDevice and verify every single page & row via ReFsVolumeReader
        using var mem = new MemoryBlockDevice(512UL * 1024 * 1024);
        foreach (var p in built.AllPages)
        {
            mem.Write(p.PhysicalLcn * 4096UL, p.RawPage);
        }

        var dummyVbr = new ReFsVbr(0, "ReFS", "FSRS", 512, 0, 0, 1024 * 1024, 512, 8, 3, 14, 1, 64UL * 1024 * 1024, new byte[512]);
        var reader = new ReFsVolumeReader(mem, 0, mem.VirtualDiskSizeBytes);
        var rootPage = reader.ReadBPlusPage(built.RootPage.PageRef, isPhysicalAddressed: true, dummyVbr, new Dictionary<ulong, ReFsContainerMapping>(), out var rootFail);
        Assert.Null(rootFail);
        Assert.True(rootPage.IsChecksumValid);
        Assert.Equal(1, rootPage.TreeLevel);
        Assert.Equal(built.LeafPageCount, rootPage.Rows.Count);

        var readCids = new List<ulong>();
        foreach (var ptrRow in rootPage.Rows)
        {
            var childRef = ReFsVolumeReader.ParsePageReference(ptrRow.Value, 0, ptrRow.Value.Length);
            var leafPage = reader.ReadBPlusPage(childRef, isPhysicalAddressed: true, dummyVbr, new Dictionary<ulong, ReFsContainerMapping>(), out var leafFail);
            Assert.Null(leafFail);
            Assert.True(leafPage.IsChecksumValid);
            Assert.Equal(0, leafPage.TreeLevel);
            foreach (var r in leafPage.Rows)
            {
                readCids.Add(BinaryPrimitives.ReadUInt64LittleEndian(r.Key.AsSpan(0, 8)));
            }
        }
        Assert.Equal(300, readCids.Count);
        Assert.Equal(2UL, readCids[0]);
        Assert.Equal(301UL, readCids[^1]);
    }

    private static void WriteSyntheticGpt(
        MemoryBlockDevice dev,
        Guid diskGuid,
        Guid msrGuid,
        Guid dataGuid,
        ulong totalSectors)
    {
        const uint sectorSize = 512;
        var mbr = new byte[sectorSize];
        mbr[446 + 4] = 0xEE;
        BinaryPrimitives.WriteUInt32LittleEndian(mbr.AsSpan(446 + 8), 1u);
        BinaryPrimitives.WriteUInt32LittleEndian(mbr.AsSpan(446 + 12), (uint)Math.Min(0xFFFF_FFFFUL, totalSectors - 1));
        mbr[510] = 0x55;
        mbr[511] = 0xAA;
        dev.Write(0, mbr);

        var array = new byte[128 * 128];
        // Entry 0: MSR [34..32767]
        GptDiskLayout.MicrosoftReservedPartitionTypeGuid.TryWriteBytes(array.AsSpan(0, 16));
        msrGuid.TryWriteBytes(array.AsSpan(16, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(array.AsSpan(32, 8), 34UL);
        BinaryPrimitives.WriteUInt64LittleEndian(array.AsSpan(40, 8), 32767UL);
        Encoding.Unicode.GetBytes("Microsoft reserved partition").CopyTo(array.AsSpan(56));

        // Entry 1: Basic Data [32768..totalSectors-34]
        var e1 = array.AsSpan(128, 128);
        GptDiskLayout.BasicDataPartitionTypeGuid.TryWriteBytes(e1.Slice(0, 16));
        dataGuid.TryWriteBytes(e1.Slice(16, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(e1.Slice(32, 8), 32768UL);
        BinaryPrimitives.WriteUInt64LittleEndian(e1.Slice(40, 8), totalSectors - 34);
        Encoding.Unicode.GetBytes("Basic data partition").CopyTo(e1.Slice(56));

        var arrayCrc = GptDiskParser.ComputeIeeeCrc32(array);
        dev.Write(2UL * sectorSize, array);
        dev.Write((totalSectors - 33) * sectorSize, array);

        WriteGptHeader(dev, 1, totalSectors - 1, 34, totalSectors - 34, diskGuid, 2, arrayCrc);
        WriteGptHeader(dev, totalSectors - 1, 1, 34, totalSectors - 34, diskGuid, totalSectors - 33, arrayCrc);
    }

    private static void WriteGptHeader(
        MemoryBlockDevice dev,
        ulong myLba,
        ulong altLba,
        ulong firstUsable,
        ulong lastUsable,
        Guid diskGuid,
        ulong entryLba,
        uint arrayCrc)
    {
        var hdr = new byte[512];
        "EFI PART"u8.CopyTo(hdr.AsSpan(0, 8));
        BinaryPrimitives.WriteUInt32LittleEndian(hdr.AsSpan(8, 4), 0x00010000u);
        BinaryPrimitives.WriteUInt32LittleEndian(hdr.AsSpan(12, 4), 92u);
        BinaryPrimitives.WriteUInt64LittleEndian(hdr.AsSpan(24, 8), myLba);
        BinaryPrimitives.WriteUInt64LittleEndian(hdr.AsSpan(32, 8), altLba);
        BinaryPrimitives.WriteUInt64LittleEndian(hdr.AsSpan(40, 8), firstUsable);
        BinaryPrimitives.WriteUInt64LittleEndian(hdr.AsSpan(48, 8), lastUsable);
        diskGuid.TryWriteBytes(hdr.AsSpan(56, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(hdr.AsSpan(72, 8), entryLba);
        BinaryPrimitives.WriteUInt32LittleEndian(hdr.AsSpan(80, 4), 128u);
        BinaryPrimitives.WriteUInt32LittleEndian(hdr.AsSpan(84, 4), 128u);
        BinaryPrimitives.WriteUInt32LittleEndian(hdr.AsSpan(88, 4), arrayCrc);
        var crc = GptDiskParser.ComputeGptHeaderCrc32(hdr, 92);
        BinaryPrimitives.WriteUInt32LittleEndian(hdr.AsSpan(16, 4), crc);
        dev.Write(myLba * 512, hdr);
    }
}
