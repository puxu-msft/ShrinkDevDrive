using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using ShrinkDevDrive.Core.InPlace;
using ShrinkDevDrive.Core.InPlace.Gpt;
using ShrinkDevDrive.Core.InPlace.ReFs;
using ShrinkDevDrive.Core.InPlace.Vhdx;
using ShrinkDevDrive.Core.VirtualDisk;
using ShrinkDevDrive.Tests.Infrastructure;

namespace ShrinkDevDrive.Tests;

[Trait(TestLayers.TraitName, TestLayers.Unit)]
public sealed class InPlaceParserUnitTests : IDisposable
{
    private readonly string _activeTxTempDir;
    private readonly string? _prevActiveTxDir;

    public InPlaceParserUnitTests()
    {
        _activeTxTempDir = Path.Combine(Path.GetTempPath(), $"ShrinkDevDrive-ParserActiveTx-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_activeTxTempDir);
        _prevActiveTxDir = FileIdentityHelper.ActiveTransactionIndexDirectoryOverrideForTest;
        FileIdentityHelper.ActiveTransactionIndexDirectoryOverrideForTest = _activeTxTempDir;
    }

    public void Dispose()
    {
        FileIdentityHelper.ActiveTransactionIndexDirectoryOverrideForTest = _prevActiveTxDir;
        if (Directory.Exists(_activeTxTempDir))
        {
            try { Directory.Delete(_activeTxTempDir, recursive: true); } catch { /* ignore */ }
        }
    }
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

            using (var journal = UndoJournal.Create(journalFile, (ulong)original.Length, targetVhdxPath: targetFile))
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

    [Fact]
    public void LowRegionBatUnmap_GeometryBoundaryProof_NeverTouchesActiveNeighborsMbrGptBand0OrTail()
    {
        const ulong miB = 1024UL * 1024UL;
        const ulong partOff = 16 * miB;
        const ulong bandBytes = 64 * miB;
        const uint blockSize = (uint)(32 * miB);
        const ulong targetVirtualSize = 2UL * 1024 * miB; // 2 GiB -> 64 payload blocks
        const ulong targetContainers = 31; // Bands 0..30 => [16 MiB .. 2000 MiB)

        // All 64 low payload blocks start FullyPresent
        static VhdxBatPayloadState AllPresent(ulong _) => VhdxBatPayloadState.FullyPresent;

        // Case 1: Single isolated free Band 5 ([336..400) MiB) between active Band 4 and active Band 6.
        //   Block 10 [320..352) spans Band 4 & 5 -> MUST NOT unmap
        //   Block 11 [352..384) lies strictly inside Band 5 -> MUST unmap
        //   Block 12 [384..416) spans Band 5 & 6 -> MUST NOT unmap
        var singleFree = ReFsInPlaceShrinker.FindUnmappableLowRegionVhdxBlocks(
            partOff, targetContainers, bandBytes, blockSize, targetVirtualSize,
            new HashSet<ulong> { 5 }, AllPresent);
        Assert.Equal([11UL], singleFree);

        // Case 2: Two adjacent free Bands 5 & 6 ([336..464) MiB) between active Band 4 and active Band 7.
        //   Must unmap Block 11 [352..384), boundary Block 12 [384..416), and Block 13 [416..448) (96 MiB total),
        //   while NEVER unmapping Block 10 (Band 4|5) or Block 14 (Band 6|7)!
        var adjacentFree = ReFsInPlaceShrinker.FindUnmappableLowRegionVhdxBlocks(
            partOff, targetContainers, bandBytes, blockSize, targetVirtualSize,
            new HashSet<ulong> { 5, 6 }, AllPresent);
        Assert.Equal([11UL, 12UL, 13UL], adjacentFree);

        // Case 3: Defensive guard — even if caller includes Band 0 (VBR/SUPB/boot) and tail band 30 (Backup SUPB/VBR),
        //   MBR/GPT Block 0 [0..32), Band 0 Block 1 [32..64), Band 0|1 boundary Block 2 [64..96),
        //   Band 29|30 boundary Block 60 [1920..1952), tail Band 30 Block 61 [1952..1984), and unmapped tail/BackupGPT
        //   Blocks 62 & 63 MUST NEVER be unmapped!
        var allBandsClaimedFree = Enumerable.Range(0, (int)targetContainers).Select(i => (ulong)i).ToHashSet();
        var safeBlocks = ReFsInPlaceShrinker.FindUnmappableLowRegionVhdxBlocks(
            partOff, targetContainers, bandBytes, blockSize, targetVirtualSize,
            allBandsClaimedFree, AllPresent);

        Assert.DoesNotContain(0UL, safeBlocks);
        Assert.DoesNotContain(1UL, safeBlocks);
        Assert.DoesNotContain(2UL, safeBlocks);
        Assert.DoesNotContain(60UL, safeBlocks);
        Assert.DoesNotContain(61UL, safeBlocks);
        Assert.DoesNotContain(62UL, safeBlocks);
        Assert.DoesNotContain(63UL, safeBlocks);
        // Bands 1..29 occupy [80 MiB .. 1936 MiB). Fully contained 32 MiB blocks are Blocks 3 [96..128) .. 59 [1888..1920) = 57 blocks (= 2*29 - 1).
        Assert.Equal(57, safeBlocks.Count);
        Assert.Equal(3UL, safeBlocks[0]);
        Assert.Equal(59UL, safeBlocks[^1]);

        // Case 4: Non-standard geometry — 128 MiB VHDX block size (larger than 1 ReFS band!) with partOff = 16 MiB.
        //   Block 1 [128..256) MiB covers offsets [112..240) inside partition => Bands 1, 2, 3.
        //   Only unmapped when ALL THREE Bands 1, 2, 3 are provably free!
        var block128MissingBand2 = ReFsInPlaceShrinker.FindUnmappableLowRegionVhdxBlocks(
            partOff, targetContainers, bandBytes, (uint)(128 * miB), targetVirtualSize,
            new HashSet<ulong> { 1, 3 }, AllPresent);
        Assert.Empty(block128MissingBand2);

        var block128AllThree = ReFsInPlaceShrinker.FindUnmappableLowRegionVhdxBlocks(
            partOff, targetContainers, bandBytes, (uint)(128 * miB), targetVirtualSize,
            new HashSet<ulong> { 1, 2, 3 }, AllPresent);
        Assert.Equal([1UL], block128AllThree);

        // Case 5: NotPresent blocks are never emitted for unmap (already zero on host)
        var onlyBlock11Present = ReFsInPlaceShrinker.FindUnmappableLowRegionVhdxBlocks(
            partOff, targetContainers, bandBytes, blockSize, targetVirtualSize,
            new HashSet<ulong> { 5, 6 }, blk => blk == 11 ? VhdxBatPayloadState.FullyPresent : VhdxBatPayloadState.NotPresent);
        Assert.Equal([11UL], onlyBlock11Present);
    }

    [Fact]
    public void SelectCompactLowDestinationBands_MaximizesContiguousFreeRunsAndPacksFrontContiguously()
    {
        // Free runs: [10..29] (len 20), [40..41] (len 2), [50] (len 1), [100..200] (len 101)
        var freeBands = new List<ulong>();
        for (ulong b = 10; b <= 29; b++) freeBands.Add(b);
        freeBands.Add(40); freeBands.Add(41);
        freeBands.Add(50);
        for (ulong b = 100; b <= 200; b++) freeBands.Add(b);

        // Need 6 destination bands:
        //   Step A consumes shortest complete runs: [50] (len 1), [40, 41] (len 2) => 3 bands
        //   Step B packs remaining 3 bands contiguously at front of earliest remaining run [10..29] => 10, 11, 12
        //   Surviving free runs: [13..29] (17) and [100..200] (101) -> ONLY 2 runs instead of 4 (saves +64 MiB boundary blocks!)
        var ordered = ReFsInPlaceShrinker.SelectCompactLowDestinationBands(freeBands, neededCount: 6);
        var chosen = ordered.Take(6).ToList();
        Assert.Equal([50UL, 40UL, 41UL, 10UL, 11UL, 12UL], chosen);

        // Single huge free run [50..200], need 5: must fill contiguously [50, 51, 52, 53, 54], leaving [55..200] unbroken!
        var singleRun = Enumerable.Range(50, 151).Select(i => (ulong)i).ToList();
        var orderedSingle = ReFsInPlaceShrinker.SelectCompactLowDestinationBands(singleRun, neededCount: 5);
        Assert.Equal([50UL, 51UL, 52UL, 53UL, 54UL], orderedSingle.Take(5).ToList());
    }

    [Fact]
    public void TwoStageVhdxShrink_Stage1JournalExcludesDeadTail_AndStage2CompactionIsCrashAndCancelSafe()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"ShrinkDevDrive-TwoStageUnit-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            const ulong miB = 1024UL * 1024UL;
            const ulong giB = 1024UL * miB;
            var vhdxPath = Path.Combine(tempDir, "twostage-4g.vhdx");
            var journalPath = vhdxPath + UndoJournal.DefaultFileExtension;

            var svc = new VirtualDiskService();
            svc.CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 4 * giB, Dynamic: true));

            // Write:
            //   - Retained low blocks at payload blocks 0, 1, 10, 11 (4 x 32 MiB = 128 MiB)
            //   - Provably-free low blocks at payload blocks 3, 4, 5, 6 (4 x 32 MiB = 128 MiB)
            //   - High dead-tail blocks (>= 2 GiB, payload blocks 64..71 = 8 x 32 MiB = 256 MiB)
            var retainedPatterns = new Dictionary<ulong, byte[]>();
            var rng = new Random(20261206);
            using (var rw = VhdxRawDisk.OpenReadWrite(vhdxPath))
            {
                var blkSize = (ulong)rw.BlockSizeBytes;
                Assert.Equal(32 * miB, blkSize);

                foreach (var lowFreeBlk in new ulong[] { 3, 4, 5, 6 })
                {
                    var noise = new byte[4096];
                    rng.NextBytes(noise);
                    rw.Write(lowFreeBlk * blkSize, noise);
                }

                foreach (var highBlk in new ulong[] { 64, 65, 66, 67, 68, 69, 70, 71 })
                {
                    var dead = new byte[4096];
                    rng.NextBytes(dead);
                    rw.Write(highBlk * blkSize, dead);
                }

                // Put retained blocks at BOTH low host offsets (blk 0, 1) AND high host offsets (blk 10, 11 after high dead blocks!)
                // so Stage 2 genuinely has to copy retained blocks into freed holes!
                foreach (var keepBlk in new ulong[] { 0, 1, 10, 11 })
                {
                    var pat = new byte[4096];
                    rng.NextBytes(pat);
                    retainedPatterns[keepBlk] = pat;
                    rw.Write(keepBlk * blkSize + 4096, pat);
                }
                rw.Flush();
            }

            var hostBefore = (ulong)new FileInfo(vhdxPath).Length;
            Assert.True(hostBefore >= 512 * miB, $"Expected >= 512 MiB host file before shrink, got {hostBefore:N0}.");
            var shaBefore = ComputeSha256(vhdxPath);

            // 1. Stage 1 logical shrink + low-region BAT unmap (NO host compaction, NO SetLength)
            //    Verify Stage 1 UndoJournal is TINY (only BAT + VDS + Headers, ZERO dead-tail backup!)
            //    AND verify Stage 1 UndoJournal rolls back to 100% byte-identical original SHA-256!
            ulong stage1JournalSize;
            var txId1 = Guid.NewGuid();
            var txFileGuid1 = Guid.NewGuid();
            var txDataGuid1 = Guid.NewGuid();
            using (var journal = UndoJournal.Create(
                journalPath,
                hostBefore,
                targetVhdxPath: vhdxPath,
                transactionId: txId1,
                expectedPostFileWriteGuid: txFileGuid1,
                expectedPostDataWriteGuid: txDataGuid1))
            {
                using (var rw = VhdxRawDisk.OpenReadWrite(vhdxPath))
                {
                    var s1 = rw.CommitLogicalShrinkWithoutCompaction(
                        newVirtualDiskSizeBytes: 2 * giB,
                        lowPayloadBlocksToUnmap: new ulong[] { 3, 4, 5, 6 },
                        onBeforeRawFileOverwrite: (off, pre) => journal.RecordPreImage(off, pre),
                        onWalBarrier: () => journal.Flush(),
                        explicitFileWriteGuid: txFileGuid1,
                        explicitDataWriteGuid: txDataGuid1,
                        logGuidProvider: preSeq => UndoJournal.DeriveTransactionLogGuid(txId1, preSeq));

                    Assert.Equal(8UL, s1.FreedHighBatBlocks);
                    Assert.Equal(4UL, s1.UnmappedLowBatBlocks);
                    Assert.Equal(hostBefore, s1.HostFileSizeBytes); // Stage 1 does NOT truncate tail
                }
                stage1JournalSize = journal.CurrentJournalSizeBytes;
                Assert.True(stage1JournalSize < 4 * miB,
                    $"Stage 1 UndoJournal should NOT back up 384 MiB dead tail/free blocks; actual size={stage1JournalSize:N0} B.");
            }

            // Roll back Stage 1 and assert byte-for-byte identical original SHA-256!
            var replayed = UndoJournal.Rollback(journalPath, vhdxPath);
            Assert.True(replayed > 0);
            File.Delete(journalPath);
            Assert.Equal((long)hostBefore, new FileInfo(vhdxPath).Length);
            Assert.Equal(shaBefore, ComputeSha256(vhdxPath));

            // 2. Re-apply Stage 1 and commit it (deleting Stage 1 UndoJournal)
            using (var journal = UndoJournal.Create(journalPath, hostBefore, targetVhdxPath: vhdxPath))
            {
                using var rw = VhdxRawDisk.OpenReadWrite(vhdxPath);
                rw.CommitLogicalShrinkWithoutCompaction(
                    2 * giB,
                    lowPayloadBlocksToUnmap: new ulong[] { 3, 4, 5, 6 },
                    onBeforeRawFileOverwrite: (off, pre) => journal.RecordPreImage(off, pre),
                    onWalBarrier: () => journal.Flush());
                journal.CommitAndDelete();
            }
            Assert.False(File.Exists(journalPath));

            // 3. Stage 2 fault injection during block copy AND before BAT commit:
            //    on-disk BAT must remain untouched and all retained data 100% readable!
            using (var rw = VhdxRawDisk.OpenReadWrite(vhdxPath))
            {
                var plan = rw.PlanHostCompaction();
                Assert.True(plan.Moves.Count >= 2, $"Expected >= 2 host blocks to move in Stage 2, got {plan.Moves.Count}.");

                // 3a. Simulated crash mid-copy
                Assert.Throws<IOException>(() => rw.CopyHostBlocksForCompaction(
                    plan.Moves,
                    onBlockMovedProgress: null,
                    faultInjectionHook: stage => { if (stage == "Stage2DuringBlockCopy") throw new IOException("Simulated Stage 2 copy crash"); }));

                // 3b. Simulated cancellation mid-copy
                using var cts = new CancellationTokenSource();
                var (_, _, cancelled) = rw.CopyHostBlocksForCompaction(
                    plan.Moves,
                    onBlockMovedProgress: (_, _, _, _) => cts.Cancel(),
                    faultInjectionHook: null,
                    cancellationToken: cts.Token);
                Assert.True(cancelled);
            }
            AssertAllRetainedBlocksIntact(vhdxPath, retainedPatterns);

            // 3c. Simulated fault during Stage 2 mini-journal BAT commit -> rollback mini-journal preserves valid Stage 1 VHDX!
            var stage2FileGuid = Guid.NewGuid();
            var stage2LogGuid = Guid.NewGuid();
            using (var miniJournal = UndoJournal.Create(
                journalPath,
                hostBefore,
                targetVhdxPath: vhdxPath,
                journalKind: UndoJournalKind.Stage2MiniBatUndo,
                batchNumber: 1,
                expectedPostFileWriteGuid: stage2FileGuid,
                expectedBatchLogGuid: stage2LogGuid))
            {
                using var rw = VhdxRawDisk.OpenReadWrite(vhdxPath);
                var plan = rw.PlanHostCompaction();
                rw.CopyHostBlocksForCompaction(plan.Moves, null, null);
                rw.FlushStreamToDisk();
                rw.ApplyCompactionBatAndHeaders(
                    plan.Moves,
                    onBeforeRawFileOverwrite: (off, pre) => miniJournal.RecordPreImage(off, pre),
                    onWalBarrier: () => miniJournal.Flush(),
                    explicitFileWriteGuid: stage2FileGuid,
                    explicitLogGuid: stage2LogGuid);
                // Simulate crash BEFORE miniJournal.CommitAndDelete() and BEFORE TruncateHostFileTail
            }
            Assert.True(UndoJournal.Rollback(journalPath, vhdxPath) > 0);
            File.Delete(journalPath);
            AssertAllRetainedBlocksIntact(vhdxPath, retainedPatterns);

            // 4. Full Stage 2 compaction completion -> host file shrinks from >=512 MiB to ~128 MiB + overhead!
            using (var rw = VhdxRawDisk.OpenReadWrite(vhdxPath))
            {
                var plan = rw.PlanHostCompaction();
                var (moved, bytesMoved, cancelled) = rw.CopyHostBlocksForCompaction(plan.Moves, null, null);
                Assert.False(cancelled);
                Assert.Equal((ulong)plan.Moves.Count, moved);
                Assert.Equal(plan.TotalBytesToMove, bytesMoved);
                rw.FlushStreamToDisk();

                using (var miniJournal = UndoJournal.Create(journalPath, rw.HostFileSizeBytes, targetVhdxPath: vhdxPath))
                {
                    rw.ApplyCompactionBatAndHeaders(
                        plan.Moves,
                        onBeforeRawFileOverwrite: (off, pre) => miniJournal.RecordPreImage(off, pre),
                        onWalBarrier: () => miniJournal.Flush());
                    miniJournal.CommitAndDelete();
                }

                rw.TruncateHostFileTail(plan.ProjectedHostFileSizeBytes);
            }

            var hostAfter = (ulong)new FileInfo(vhdxPath).Length;
            Assert.True(hostAfter <= 160 * miB,
                $"Expected compacted host file <= 160 MiB (4 retained 32 MiB blocks + VHDX overhead), got {hostAfter:N0} B.");
            Assert.True(hostBefore - hostAfter >= 352 * miB,
                $"Expected >= 352 MiB total reclaimed (256 MiB high + 128 MiB low), got {hostBefore - hostAfter:N0} B.");
            AssertAllRetainedBlocksIntact(vhdxPath, retainedPatterns);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { /* ignore */ }
        }

        static void AssertAllRetainedBlocksIntact(string path, Dictionary<ulong, byte[]> expected)
        {
            using var ro = VhdxRawDisk.OpenReadOnly(path);
            var blkSize = (ulong)ro.BlockSizeBytes;
            foreach (var (blk, pat) in expected)
            {
                var actual = new byte[pat.Length];
                ro.Read(blk * blkSize + 4096, actual);
                Assert.Equal(pat, actual);
            }
            // Verify unmapped low blocks read as pure zero
            var zeroCheck = new byte[4096];
            ro.Read(3 * blkSize, zeroCheck);
            Assert.All(zeroCheck, b => Assert.Equal((byte)0, b));
        }

        static string ComputeSha256(string path)
        {
            using var fs = File.OpenRead(path);
            return Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(fs));
        }
    }

    [Fact]
    public void HostCompactionPlan_ProtectsMidFileRelocatedBatRegion_LikeExpanded64TiBVhdx()
    {
        // Mirrors real Windows vhdmp.sys expanded VHDX layout (e.g. D:\DD.vhdx):
        //   [0..1 MiB) Header, [1..2 MiB) Log, [2..3 MiB) Metadata,
        //   payload blocks at 4 MiB .. 200 MiB,
        //   relocated BAT region MID-FILE at [200 MiB .. 217 MiB),
        //   more payload blocks after 217 MiB!
        const ulong miB = 1024UL * 1024UL;
        const uint blockSize = (uint)(32 * miB);

        var sysRegions = new (ulong Start, ulong End)[]
        {
            (0UL, 1 * miB),
            (1 * miB, 2 * miB),
            (2 * miB, 3 * miB),
            (200 * miB, 217 * miB), // Mid-file relocated BAT region!
        };

        // Retained blocks:
        //   blk 0 at 4 MiB ([4..36)), hole at [36..68), [68..100), [100..132), [132..164), [164..196) (5 holes before BAT!)
        //   blk 1 at 217 MiB ([217..249)), hole at [249..281)
        //   blk 2 at 313 MiB ([313..345)), blk 3 at 345 MiB ([345..377))
        var retained = new (ulong PayloadBlockIndex, int BatEntryIndex, ulong HostOffset)[]
        {
            (0, 0, 4 * miB),
            (1, 1, 217 * miB),
            (2, 2, 313 * miB),
            (3, 3, 345 * miB),
        };

        var plan = VhdxRawDisk.ComputeHostCompactionPlan(sysRegions, 400 * miB, blockSize, retained);

        // Highest 3 blocks (345, 313, 217) should move into holes BELOW the mid-file BAT (36, 68, 100)!
        Assert.Equal(3, plan.Moves.Count);
        Assert.Equal(3UL * blockSize, plan.TotalBytesToMove);
        // Every destination MUST NOT overlap [200..217) BAT or any other system region or retained block!
        foreach (var m in plan.Moves)
        {
            var dStart = m.DestinationHostOffset;
            var dEnd = dStart + blockSize;
            foreach (var (sStart, sEnd) in sysRegions)
            {
                Assert.False(dStart < sEnd && sStart < dEnd,
                    $"Move destination [0x{dStart:X}..0x{dEnd:X}) overlapped system region [0x{sStart:X}..0x{sEnd:X})!");
            }
            Assert.True(dStart < m.SourceHostOffset);
        }
        // Projected end MUST NEVER truncate below the mid-file BAT end (217 MiB)!
        Assert.Equal(217 * miB, plan.ProjectedHostFileSizeBytes);
    }

    [Fact]
    public void UndoJournal_OpenForAppend_TruncatesPartialAndCorruptTail_AndRollsBackByteIdenticalToOrigin()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"ShrinkDevDrive-UndoAppend-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var targetFile = Path.Combine(tempDir, "disk.vhdx");
            var journalFile = targetFile + UndoJournal.DefaultFileExtension;

            var original = new byte[512 * 1024];
            new Random(20261206).NextBytes(original);
            var originalSha = SHA256.HashData(original);
            File.WriteAllBytes(targetFile, original);

            long checkpointValidLen;
            // Session 1: write two pre-image frames + mutate target + extend target length
            using (var j1 = UndoJournal.Create(journalFile, (ulong)original.Length, targetVhdxPath: targetFile))
            {
                using var fs = new FileStream(targetFile, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
                var pre0 = new byte[8192];
                fs.Seek(4096, SeekOrigin.Begin);
                fs.ReadExactly(pre0);
                j1.RecordPreImage(4096, pre0);

                var pre1 = new byte[16384];
                fs.Seek(128 * 1024, SeekOrigin.Begin);
                fs.ReadExactly(pre1);
                j1.RecordPreImage(128 * 1024, pre1);
                j1.Flush();
                checkpointValidLen = j1.CurrentValidLengthBytes;

                // Apply session 1 mutations
                var mut1 = new byte[8192];
                Array.Fill(mut1, (byte)0xA1);
                fs.Seek(4096, SeekOrigin.Begin);
                fs.Write(mut1);

                var mut2 = new byte[16384];
                Array.Fill(mut2, (byte)0xB2);
                fs.Seek(128 * 1024, SeekOrigin.Begin);
                fs.Write(mut2);

                // Simulate dynamic VHDX host growth during session 1
                fs.SetLength(original.Length + 65536);
                fs.Flush(true);
            }

            // Simulate power-loss half-written trailing frame (valid 16-byte header claiming 4096 bytes, only 100 bytes present)
            using (var corruptTail = new FileStream(journalFile, FileMode.Append, FileAccess.Write, FileShare.None))
            {
                var partialPrefix = new byte[16];
                BinaryPrimitives.WriteUInt64LittleEndian(partialPrefix.AsSpan(0, 8), 200 * 1024);
                BinaryPrimitives.WriteUInt32LittleEndian(partialPrefix.AsSpan(8, 4), 4096u);
                BinaryPrimitives.WriteUInt32LittleEndian(partialPrefix.AsSpan(12, 4), 0x12345678u);
                corruptTail.Write(partialPrefix);
                corruptTail.Write(new byte[100]);
                corruptTail.Flush(true);
            }

            // Session 2: OpenForAppend validates header & prefix frames, truncates incomplete tail, and appends frame #3
            using (var j2 = UndoJournal.OpenForAppend(journalFile, targetFile, expectedValidLength: checkpointValidLen))
            {
                Assert.True(j2.TruncatedIncompleteTailOnOpen);
                Assert.Equal(2, j2.EntryCount);
                Assert.Equal(checkpointValidLen, j2.CurrentValidLengthBytes);
                Assert.Equal((ulong)original.Length, j2.OriginalFileLength);

                using var fs = new FileStream(targetFile, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
                // Re-mutate overlapping region + new region (testing strict reverse replay!)
                var pre2 = new byte[8192];
                fs.Seek(4096, SeekOrigin.Begin);
                fs.ReadExactly(pre2);
                j2.RecordPreImage(4096, pre2);

                var pre3 = new byte[32768];
                fs.Seek(300 * 1024, SeekOrigin.Begin);
                fs.ReadExactly(pre3);
                j2.RecordPreImage(300 * 1024, pre3);
                j2.Flush();

                var mut3 = new byte[8192];
                Array.Fill(mut3, (byte)0xC3);
                fs.Seek(4096, SeekOrigin.Begin);
                fs.Write(mut3);

                var mut4 = new byte[32768];
                Array.Fill(mut4, (byte)0xD4);
                fs.Seek(300 * 1024, SeekOrigin.Begin);
                fs.Write(mut4);
                fs.Flush(true);
            }

            // Simulate a second power-loss corrupt-CRC trailing frame past valid frames
            var validAfterSession2 = new FileInfo(journalFile).Length;
            using (var corruptTail2 = new FileStream(journalFile, FileMode.Append, FileAccess.Write, FileShare.None))
            {
                var badFrame = new byte[16 + 64];
                BinaryPrimitives.WriteUInt64LittleEndian(badFrame.AsSpan(0, 8), 64 * 1024);
                BinaryPrimitives.WriteUInt32LittleEndian(badFrame.AsSpan(8, 4), 64u);
                BinaryPrimitives.WriteUInt32LittleEndian(badFrame.AsSpan(12, 4), 0xDEADBEEFu); // invalid CRC
                corruptTail2.Write(badFrame);
                corruptTail2.Flush(true);
            }

            // OpenForAppend again safely truncates bad trailing CRC frame past validAfterSession2
            using (var j3 = UndoJournal.OpenForAppend(journalFile, targetFile, expectedValidLength: validAfterSession2))
            {
                Assert.True(j3.TruncatedIncompleteTailOnOpen);
                Assert.Equal(4, j3.EntryCount);
                Assert.Equal(validAfterSession2, j3.CurrentValidLengthBytes);
            }

            // Verify corruption BEFORE expectedValidLength is strictly rejected!
            var corruptedCopy = Path.Combine(tempDir, "corrupted.shrink-undo");
            File.Copy(journalFile, corruptedCopy);
            using (var fsBad = new FileStream(corruptedCopy, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                fsBad.Seek(checkpointValidLen - 10, SeekOrigin.Begin);
                var b = (byte)fsBad.ReadByte();
                fsBad.Seek(-1, SeekOrigin.Current);
                fsBad.WriteByte((byte)(b ^ 0xFF));
            }
            Assert.Throws<InvalidDataException>(() => UndoJournal.OpenForAppend(corruptedCopy, targetFile, expectedValidLength: checkpointValidLen));

            // Full rollback across multi-session appended journal restores byte-identical original file + length!
            var replayed = UndoJournal.Rollback(journalFile, targetFile);
            Assert.Equal(4, replayed);
            var restored = File.ReadAllBytes(targetFile);
            Assert.Equal(original.Length, restored.Length);
            Assert.Equal(originalSha, SHA256.HashData(restored));
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { /* ignore */ }
        }
    }

    [Fact]
    public void ShrinkResumeCheckpoint_AtomicPersistence_RejectsAnyHeaderFingerprintMutation_AndBlocksStage1BResume()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"ShrinkDevDrive-CpTest-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var vhdxPath = Path.Combine(tempDir, "fp-test.vhdx");
            var cpPath = ShrinkResumeCheckpoint.GetDefaultPath(vhdxPath);
            var undoPath = vhdxPath + UndoJournal.DefaultFileExtension;

            new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 256UL * 1024 * 1024, Dynamic: true));
            long undoValidLen;
            using (var j = UndoJournal.Create(undoPath, (ulong)new FileInfo(vhdxPath).Length, targetVhdxPath: vhdxPath))
            {
                j.Flush();
                undoValidLen = j.CurrentValidLengthBytes;
            }

            ShrinkResumeCheckpoint saved;
            using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPath))
            {
                saved = new ShrinkResumeCheckpoint(
                    Version: ShrinkResumeCheckpoint.CurrentVersion,
                    VhdxPath: vhdxPath,
                    TargetVirtualDiskSizeBytes: 128UL * 1024 * 1024,
                    ReclaimExcessMetadataPools: true,
                    ReclaimFreeLowRegionVhdxBlocks: true,
                    CompactHostVhdxFile: true,
                    UndoJournalPath: undoPath,
                    UndoJournalValidLengthBytes: undoValidLen,
                    Phase: ShrinkResumePhase.Stage1RelocatingContainers,
                    ExpectedSequenceNumber: ro.ActiveHeader.SequenceNumber,
                    ExpectedFileWriteGuid: ro.ActiveHeader.FileWriteGuid,
                    ExpectedDataWriteGuid: ro.ActiveHeader.DataWriteGuid,
                    ExpectedHostFileLength: ro.HostFileSizeBytes,
                    RelocationPlan: [new ReFsContainerRelocationPlan(0x10, 0x4000, 10, 2, 16384)],
                    CompletedContainerCount: 1,
                    Stage2TotalBlocksToMove: 0,
                    Stage2CompletedBlocksMoved: 0,
                    WasAlreadyAttached: true,
                    OriginalMountPaths: [@"E:\"],
                    WasAutoAttach: true,
                    WasTrustedDevDrive: true,
                    OriginalVirtualDiskSizeBytes: ro.VirtualDiskSizeBytes,
                    OriginalHostFileSizeBytes: ro.HostFileSizeBytes,
                    CreatedUtc: DateTimeOffset.UtcNow,
                    UpdatedUtc: DateTimeOffset.UtcNow);

                ShrinkResumeCheckpoint.SaveAtomic(cpPath, saved);
                Assert.True(File.Exists(cpPath));
                Assert.False(File.Exists(cpPath + ".tmp"));

                var loaded = ShrinkResumeCheckpoint.Load(cpPath);
                Assert.Equal(saved.ExpectedSequenceNumber, loaded.ExpectedSequenceNumber);
                Assert.Equal(saved.ExpectedFileWriteGuid, loaded.ExpectedFileWriteGuid);
                Assert.Equal(saved.ExpectedDataWriteGuid, loaded.ExpectedDataWriteGuid);
                Assert.Equal(saved.ExpectedHostFileLength, loaded.ExpectedHostFileLength);
                Assert.True(loaded.IsFingerprintMatch(ro, out _));
                loaded.ValidateFingerprintOrThrow(cpPath, ro);

                // Any single one of the 4 fingerprint fields differing MUST throw RESUME_FINGERPRINT_MISMATCH
                var exSeq = Assert.Throws<ResumeFingerprintMismatchException>(() =>
                    (loaded with { ExpectedSequenceNumber = loaded.ExpectedSequenceNumber + 1 }).ValidateFingerprintOrThrow(cpPath, ro));
                Assert.Equal(ResumeFingerprintMismatchException.DefaultErrorCode, exSeq.ErrorCode);

                var exFwg = Assert.Throws<ResumeFingerprintMismatchException>(() =>
                    (loaded with { ExpectedFileWriteGuid = Guid.NewGuid() }).ValidateFingerprintOrThrow(cpPath, ro));
                Assert.Equal(ResumeFingerprintMismatchException.DefaultErrorCode, exFwg.ErrorCode);

                var exDwg = Assert.Throws<ResumeFingerprintMismatchException>(() =>
                    (loaded with { ExpectedDataWriteGuid = Guid.NewGuid() }).ValidateFingerprintOrThrow(cpPath, ro));
                Assert.Equal(ResumeFingerprintMismatchException.DefaultErrorCode, exDwg.ErrorCode);

                var exLen = Assert.Throws<ResumeFingerprintMismatchException>(() =>
                    (loaded with { ExpectedHostFileLength = loaded.ExpectedHostFileLength + 1024 * 1024 }).ValidateFingerprintOrThrow(cpPath, ro));
                Assert.Equal(ResumeFingerprintMismatchException.DefaultErrorCode, exLen.ErrorCode);
            }

            // External modification to VHDX (e.g. Flush bumps SequenceNumber & FileWriteGuid/DataWriteGuid) -> ResumeVhdx MUST reject!
            using (var rw = VhdxRawDisk.OpenReadWrite(vhdxPath))
            {
                rw.Write(0, new byte[4096]);
                rw.Flush();
            }

            var shrinker = new ReFsInPlaceShrinker();
            var fpEx = Assert.Throws<ResumeFingerprintMismatchException>(() =>
                shrinker.ResumeVhdx(new ReFsInPlaceResumeOptions(cpPath)));
            Assert.Equal("RESUME_FINGERPRINT_MISMATCH", fpEx.ErrorCode);

            // Stage1CommittingMetadata MUST refuse direct resume and require UndoJournal rollback!
            var stage1BCp = saved with { Phase = ShrinkResumePhase.Stage1CommittingMetadata };
            ShrinkResumeCheckpoint.SaveAtomic(cpPath, stage1BCp);
            var rbEx = Assert.Throws<ResumeRequiresRollbackException>(() =>
                shrinker.ResumeVhdx(new ReFsInPlaceResumeOptions(cpPath)));
            Assert.Equal(ResumeRequiresRollbackException.DefaultErrorCode, rbEx.ErrorCode);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { /* ignore */ }
        }
    }

    [Fact]
    public void VhdxRawDisk_Stage2BatchedCompaction_PauseAndResumeWithBatchSize2_MovesRemainingOnlyAndMatchesByteIdentical()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"ShrinkDevDrive-Stage2Batch-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            const ulong miB = 1024UL * 1024UL;
            const ulong blockSize = 32 * miB;
            var vhdxPath = Path.Combine(tempDir, "stage2-batched.vhdx");
            var miniJournalPath = vhdxPath + UndoJournal.CompactUndoExtension;
            var cpPath = ShrinkResumeCheckpoint.GetDefaultPath(vhdxPath);

            // Create 512 MiB dynamic VHDX (16 x 32 MiB blocks)
            new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 512 * miB, Dynamic: true));

            // Write 14 blocks so host layout has alternating freeable and retained blocks:
            // Blocks 0..3 -> free later (unmapped low holes at low host offsets)
            // Blocks 4..9 -> retained low blocks sitting at higher host offsets (6 blocks to compact into the 4+ holes!)
            // Blocks 10..13 -> high region blocks >= 320 MiB freed by logical shrink
            var blockHashes = new Dictionary<int, byte[]>();
            var rng = new Random(20261207);
            using (var rw = VhdxRawDisk.OpenReadWrite(vhdxPath))
            {
                var buf = new byte[4 * 1024 * 1024];
                for (var blk = 0; blk < 14; blk++)
                {
                    rng.NextBytes(buf);
                    BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(0, 4), blk + 1000);
                    rw.Write((ulong)blk * blockSize, buf);
                    if (blk is >= 4 and <= 9)
                    {
                        blockHashes[blk] = SHA256.HashData(buf);
                    }
                }
                rw.Flush();

                // Logical Stage 1 shrink to 320 MiB (10 blocks: 0..9) + unmap provably-free low blocks 0..3 (4 holes)
                // Now retained blocks 4..9 sit at higher host offsets while blocks 0..3 left 4 x 32 MiB unreferenced holes!
                var s1 = rw.CommitLogicalShrinkWithoutCompaction(
                    newVirtualDiskSizeBytes: 320 * miB,
                    lowPayloadBlocksToUnmap: [0UL, 1UL, 2UL, 3UL]);
                Assert.Equal(4UL, s1.FreedHighBatBlocks);
                Assert.Equal(4UL, s1.UnmappedLowBatBlocks);
            }

            ulong hostBeforeStage2;
            ulong totalMovesInitial;
            using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPath))
            {
                hostBeforeStage2 = ro.HostFileSizeBytes;
                totalMovesInitial = (ulong)ro.PlanHostCompaction().Moves.Count;
                Assert.Equal(4UL, totalMovesInitial); // 4 lowest holes pull down the 4 highest retained blocks
            }

            // Run 1: batchSizeBlocks = 2, pause immediately after Batch #1 commits (2 blocks moved)
            using var pauseCts = new CancellationTokenSource();
            ShrinkResumeCheckpoint? midCheckpoint = null;
            VhdxHostCompactionResult run1Res;
            using (var rw = VhdxRawDisk.OpenReadWrite(vhdxPath))
            {
                run1Res = rw.CompactHostFileCrashSafe(
                    miniBatJournalPath: miniJournalPath,
                    batchSizeBlocks: 2,
                    onBatchCommitted: batch =>
                    {
                        midCheckpoint = new ShrinkResumeCheckpoint(
                            Version: ShrinkResumeCheckpoint.CurrentVersion,
                            VhdxPath: vhdxPath,
                            TargetVirtualDiskSizeBytes: 320 * miB,
                            ReclaimExcessMetadataPools: true,
                            ReclaimFreeLowRegionVhdxBlocks: true,
                            CompactHostVhdxFile: true,
                            UndoJournalPath: string.Empty,
                            UndoJournalValidLengthBytes: 0,
                            Phase: ShrinkResumePhase.Stage2CompactingHost,
                            ExpectedSequenceNumber: batch.ActiveHeader.SequenceNumber,
                            ExpectedFileWriteGuid: batch.ActiveHeader.FileWriteGuid,
                            ExpectedDataWriteGuid: batch.ActiveHeader.DataWriteGuid,
                            ExpectedHostFileLength: batch.HostFileSizeBytes,
                            RelocationPlan: [],
                            CompletedContainerCount: 0,
                            Stage2TotalBlocksToMove: batch.TotalBlocksToMove,
                            Stage2CompletedBlocksMoved: batch.CumulativeBlocksMoved,
                            WasAlreadyAttached: false,
                            OriginalMountPaths: [],
                            WasAutoAttach: false,
                            WasTrustedDevDrive: false,
                            OriginalVirtualDiskSizeBytes: 512 * miB,
                            OriginalHostFileSizeBytes: hostBeforeStage2,
                            CreatedUtc: DateTimeOffset.UtcNow,
                            UpdatedUtc: DateTimeOffset.UtcNow);
                        ShrinkResumeCheckpoint.SaveAtomic(cpPath, midCheckpoint);

                        if (batch.BatchNumber == 1)
                        {
                            pauseCts.Cancel();
                        }
                    },
                    pauseToken: pauseCts.Token);
            }

            Assert.True(run1Res.PausedOrCancelled);
            Assert.False(run1Res.TruncatedHostTail);
            Assert.Equal(1, run1Res.BatchesCommitted);
            Assert.Equal(2UL, run1Res.TotalBlocksMovedThisRun);
            Assert.False(File.Exists(miniJournalPath));
            Assert.NotNull(midCheckpoint);

            // Verify interrupted mid-state VHDX is 100% readable with 0-mismatch across ALL blocks AND matches checkpoint fingerprint!
            using (var roMid = VhdxRawDisk.OpenReadOnly(vhdxPath))
            {
                var loadedMidCp = ShrinkResumeCheckpoint.Load(cpPath);
                Assert.True(loadedMidCp.IsFingerprintMatch(roMid, out _));
                Assert.Equal(2UL, loadedMidCp.Stage2CompletedBlocksMoved);
                Assert.Equal(2, roMid.PlanHostCompaction().Moves.Count); // Only 2 remaining blocks!

                var verifyBuf = new byte[4 * 1024 * 1024];
                foreach (var (blk, expectedHash) in blockHashes)
                {
                    roMid.Read((ulong)blk * blockSize, verifyBuf);
                    Assert.Equal(expectedHash, SHA256.HashData(verifyBuf));
                }
            }

            // Run 2 (Resume): moves ONLY the remaining 2 blocks and truncates host tail cleanly!
            VhdxHostCompactionResult run2Res;
            using (var rw = VhdxRawDisk.OpenReadWrite(vhdxPath))
            {
                var loadedCp = ShrinkResumeCheckpoint.Load(cpPath);
                loadedCp.ValidateFingerprintOrThrow(cpPath, rw);
                run2Res = rw.CompactHostFileCrashSafe(
                    miniBatJournalPath: miniJournalPath,
                    batchSizeBlocks: 2,
                    priorCompletedBlocks: loadedCp.Stage2CompletedBlocksMoved,
                    overallTotalBlocks: loadedCp.Stage2TotalBlocksToMove);
            }

            Assert.False(run2Res.PausedOrCancelled);
            Assert.True(run2Res.TruncatedHostTail);
            Assert.Equal(1, run2Res.BatchesCommitted);
            Assert.Equal(2UL, run2Res.TotalBlocksMovedThisRun); // Strictly remaining blocks only!
            Assert.Equal(4UL, run2Res.CumulativeBlocksMoved);
            Assert.True(run2Res.HostFileSizeAfterBytes < hostBeforeStage2 - 200 * miB,
                $"Expected host file truncation >= 200 MiB after Stage 2 resume; before={hostBeforeStage2:N0}, after={run2Res.HostFileSizeAfterBytes:N0}.");

            // Final verification: 0 remaining moves and all 6 retained logical blocks byte-for-byte identical!
            using (var roFinal = VhdxRawDisk.OpenReadOnly(vhdxPath))
            {
                Assert.Empty(roFinal.PlanHostCompaction().Moves);
                var verifyBuf = new byte[4 * 1024 * 1024];
                foreach (var (blk, expectedHash) in blockHashes)
                {
                    roFinal.Read((ulong)blk * blockSize, verifyBuf);
                    Assert.Equal(expectedHash, SHA256.HashData(verifyBuf));
                }
            }
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { /* ignore */ }
        }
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

    [Fact]
    public void MediumAllocShortRun_Classify_CoversStandardFlaggedPinnedAndUnknownVariants()
    {
        // Standard m12 == 0x0002 variants
        Assert.Equal(ReFsInPlaceShrinker.MediumShortRunKind.Delegated,
            ReFsInPlaceShrinker.ClassifyMediumShortRun(m10: 0, m12: 0x0002, m14: 0x0200, m16: 0xFFFF, bandCount: 5));
        Assert.Equal(ReFsInPlaceShrinker.MediumShortRunKind.AllFree,
            ReFsInPlaceShrinker.ClassifyMediumShortRun(m10: 0x4000, m12: 0x0002, m14: 0x0200, m16: 0, bandCount: 1));
        Assert.Equal(ReFsInPlaceShrinker.MediumShortRunKind.AllFree,
            ReFsInPlaceShrinker.ClassifyMediumShortRun(m10: 0xFFFF, m12: 0x0002, m14: 0x0200, m16: 0, bandCount: 10));
        Assert.Equal(ReFsInPlaceShrinker.MediumShortRunKind.FullData,
            ReFsInPlaceShrinker.ClassifyMediumShortRun(m10: 0, m12: 0x0002, m14: 0x0200, m16: 0, bandCount: 2));

        // Real Windows 11 ReFS 3.14 Band 6 variant: m12=0x0002, m10=0, m16=0x0074 (116 pinned clusters), bandCount=1
        Assert.Equal(ReFsInPlaceShrinker.MediumShortRunKind.FullPinned,
            ReFsInPlaceShrinker.ClassifyMediumShortRun(m10: 0, m12: 0x0002, m14: 0x0200, m16: 0x0074, bandCount: 1));
        // Multi-band FullPinned is rejected conservatively as Unknown so m16 is never mis-split across bands
        Assert.Equal(ReFsInPlaceShrinker.MediumShortRunKind.Unknown,
            ReFsInPlaceShrinker.ClassifyMediumShortRun(m10: 0, m12: 0x0002, m14: 0x0200, m16: 0x0074, bandCount: 2));
        // Contradictory m10 > 0 && m16 > 0 -> Unknown
        Assert.Equal(ReFsInPlaceShrinker.MediumShortRunKind.Unknown,
            ReFsInPlaceShrinker.ClassifyMediumShortRun(m10: 100, m12: 0x0002, m14: 0x0200, m16: 4, bandCount: 1));

        // Flagged short-run variants (m12 == 0x0006 / 0x000A, bit 1 set + extra ReFS flags)
        Assert.Equal(ReFsInPlaceShrinker.MediumShortRunKind.FlaggedFree,
            ReFsInPlaceShrinker.ClassifyMediumShortRun(m10: 0x4000, m12: 0x0006, m14: 0x0200, m16: 0, bandCount: 2));
        Assert.Equal(ReFsInPlaceShrinker.MediumShortRunKind.FlaggedFull,
            ReFsInPlaceShrinker.ClassifyMediumShortRun(m10: 0, m12: 0x0006, m14: 0x0200, m16: 0, bandCount: 1));
        Assert.Equal(ReFsInPlaceShrinker.MediumShortRunKind.FlaggedFull,
            ReFsInPlaceShrinker.ClassifyMediumShortRun(m10: 0, m12: 0x0006, m14: 0x0200, m16: 0xFFFF, bandCount: 3));
        Assert.Equal(ReFsInPlaceShrinker.MediumShortRunKind.FullPinned,
            ReFsInPlaceShrinker.ClassifyMediumShortRun(m10: 0, m12: 0x0006, m14: 0x0200, m16: 0x0020, bandCount: 1));
        Assert.Equal(ReFsInPlaceShrinker.MediumShortRunKind.Unknown,
            ReFsInPlaceShrinker.ClassifyMediumShortRun(m10: 10, m12: 0x0006, m14: 0x0200, m16: 0xFFFF, bandCount: 1));

        // Non-short-run m12 (bit 1 clear) or bandCount == 0 -> Unknown
        Assert.Equal(ReFsInPlaceShrinker.MediumShortRunKind.Unknown,
            ReFsInPlaceShrinker.ClassifyMediumShortRun(m10: 0, m12: 0x0000, m14: 0x0200, m16: 0, bandCount: 1));
        Assert.Equal(ReFsInPlaceShrinker.MediumShortRunKind.Unknown,
            ReFsInPlaceShrinker.ClassifyMediumShortRun(m10: 0, m12: 0x0001, m14: 0x0200, m16: 0, bandCount: 1));
        Assert.Equal(ReFsInPlaceShrinker.MediumShortRunKind.Unknown,
            ReFsInPlaceShrinker.ClassifyMediumShortRun(m10: 0, m12: 0x0002, m14: 0x0200, m16: 0, bandCount: 0));
    }

    [Fact]
    public void BuildMediumAllocatorLeafRows_PreservesFullPinnedAndFlaggedVariants_AndThrowsInsteadOfLoopingOnInvalidStates()
    {
        const uint cpc = 16384;
        var bm0 = new byte[2048];
        bm0[0] = 0xFF; // 8 allocated bits -> 16376 free
        var bmTail = new byte[2048];
        bmTail[2047] = 0xF0; // 4 allocated bits -> 16380 free

        // Layout mirrors real refs-4g-lowreclaim.vhdx including Band 6 FullPinned (m16=0x0074),
        // plus FlaggedFree (m12=0x0006), FlaggedFull (m12=0x0006, m16=0xFFFF / 0), FullData, and >3-band AllFree saturation.
        var bands = new ReFsInPlaceShrinker.MutableBandState[]
        {
            // Band 0: system bitmap (m16=172)
            new() { Band = 0, Flags14 = 0x0001, HasBitmap = true, BitmapBytes = bm0, MedRowType12 = 1, MedField14 = 0x0218, MedPinned16 = 172 },
            // Bands 1..2: Delegated short run (m16=0xFFFF)
            new() { Band = 1, Flags14 = 0x4001, HasBitmap = false, ShortRunKind = ReFsInPlaceShrinker.MediumShortRunKind.Delegated, MedRowType12 = 2, MedField14 = 0x0200, MedPinned16 = 0xFFFF },
            new() { Band = 2, Flags14 = 0x4001, HasBitmap = false, ShortRunKind = ReFsInPlaceShrinker.MediumShortRunKind.Delegated, MedRowType12 = 2, MedField14 = 0x0200, MedPinned16 = 0xFFFF },
            // Band 3: FullPinned single band (EXACT Band 6 bug trigger: m12=2, m14=0x0200, m16=0x0074!)
            new() { Band = 3, Flags14 = 0x4001, HasBitmap = false, ShortRunKind = ReFsInPlaceShrinker.MediumShortRunKind.FullPinned, MedRowType12 = 2, MedField14 = 0x0200, MedPinned16 = 0x0074 },
            // Band 4..5: FullData short run
            new() { Band = 4, Flags14 = 0x4000, HasBitmap = false, ShortRunKind = ReFsInPlaceShrinker.MediumShortRunKind.FullData, MedRowType12 = 2, MedField14 = 0x0200, MedPinned16 = 0 },
            new() { Band = 5, Flags14 = 0x4000, HasBitmap = false, ShortRunKind = ReFsInPlaceShrinker.MediumShortRunKind.FullData, MedRowType12 = 2, MedField14 = 0x0200, MedPinned16 = 0 },
            // Bands 6..7: FlaggedFree (m12=0x0006)
            new() { Band = 6, Flags14 = 0x2000, HasBitmap = false, ShortRunKind = ReFsInPlaceShrinker.MediumShortRunKind.FlaggedFree, MedRowType12 = 6, MedField14 = 0x0200, MedPinned16 = 0 },
            new() { Band = 7, Flags14 = 0x2000, HasBitmap = false, ShortRunKind = ReFsInPlaceShrinker.MediumShortRunKind.FlaggedFree, MedRowType12 = 6, MedField14 = 0x0200, MedPinned16 = 0 },
            // Band 8: FlaggedFull delegated (m12=0x0006, m16=0xFFFF)
            new() { Band = 8, Flags14 = 0x4200, HasBitmap = false, ShortRunKind = ReFsInPlaceShrinker.MediumShortRunKind.FlaggedFull, MedRowType12 = 6, MedField14 = 0x0200, MedPinned16 = 0xFFFF },
            // Band 9: FlaggedFull non-delegated (m12=0x0006, m16=0) -> MUST NOT coalesce with Band 8!
            new() { Band = 9, Flags14 = 0x4000, HasBitmap = false, ShortRunKind = ReFsInPlaceShrinker.MediumShortRunKind.FlaggedFull, MedRowType12 = 6, MedField14 = 0x0200, MedPinned16 = 0 },
            // Bands 10..14 (5 bands): AllFree -> m10 saturates at 0xFFFF
            new() { Band = 10, Flags14 = 0x2000, HasBitmap = false, ShortRunKind = ReFsInPlaceShrinker.MediumShortRunKind.AllFree, MedRowType12 = 2, MedField14 = 0x0200, MedPinned16 = 0 },
            new() { Band = 11, Flags14 = 0x2000, HasBitmap = false, ShortRunKind = ReFsInPlaceShrinker.MediumShortRunKind.AllFree, MedRowType12 = 2, MedField14 = 0x0200, MedPinned16 = 0 },
            new() { Band = 12, Flags14 = 0x2000, HasBitmap = false, ShortRunKind = ReFsInPlaceShrinker.MediumShortRunKind.AllFree, MedRowType12 = 2, MedField14 = 0x0200, MedPinned16 = 0 },
            new() { Band = 13, Flags14 = 0x2000, HasBitmap = false, ShortRunKind = ReFsInPlaceShrinker.MediumShortRunKind.AllFree, MedRowType12 = 2, MedField14 = 0x0200, MedPinned16 = 0 },
            new() { Band = 14, Flags14 = 0x2000, HasBitmap = false, ShortRunKind = ReFsInPlaceShrinker.MediumShortRunKind.AllFree, MedRowType12 = 2, MedField14 = 0x0200, MedPinned16 = 0 },
            // Band 15: Tail system bitmap (m16=4)
            new() { Band = 15, Flags14 = 0x0001, HasBitmap = true, BitmapBytes = bmTail, MedRowType12 = 1, MedField14 = 0x0218, MedPinned16 = 4 },
        };

        // Check AllocatedClusters semantics across every variant
        Assert.Equal(8UL, bands[0].AllocatedClusters);
        Assert.Equal(16384UL, bands[1].AllocatedClusters);
        Assert.Equal(16384UL, bands[3].AllocatedClusters); // FullPinned MUST report 16384 (non-empty!)
        Assert.Equal(16384UL, bands[4].AllocatedClusters);
        Assert.Equal(0UL, bands[6].AllocatedClusters);
        Assert.Equal(0UL, bands[10].AllocatedClusters);

        var rows = ReFsInPlaceShrinker.BuildMediumAllocatorLeafRows(
            bands,
            (ulong)bands.Length,
            cpc,
            out var totalFree,
            out var totalSysReserved);

        // Expect exactly 9 distinct leaf rows:
        // [0]=Band0 bitmap, [1]=Bands 1..2 Delegated, [2]=Band 3 FullPinned(0x0074), [3]=Bands 4..5 FullData,
        // [4]=Bands 6..7 FlaggedFree(m12=6), [5]=Band 8 FlaggedFull(m12=6,0xFFFF), [6]=Band 9 FlaggedFull(m12=6,0),
        // [7]=Bands 10..14 AllFree(5 bands, sat m10=0xFFFF), [8]=Band 15 tail bitmap
        Assert.Equal(9, rows.Count);

        // Verify Band 3 FullPinned row verbatim
        var pinnedRow = rows[2];
        Assert.Equal(24, pinnedRow.Value.Length);
        Assert.Equal(3UL * cpc, BinaryPrimitives.ReadUInt64LittleEndian(pinnedRow.Key.AsSpan(0, 8)));
        Assert.Equal((ulong)cpc, BinaryPrimitives.ReadUInt64LittleEndian(pinnedRow.Key.AsSpan(8, 8)));
        Assert.Equal((ushort)0, BinaryPrimitives.ReadUInt16LittleEndian(pinnedRow.Value.AsSpan(0x10, 2)));
        Assert.Equal((ushort)2, BinaryPrimitives.ReadUInt16LittleEndian(pinnedRow.Value.AsSpan(0x12, 2)));
        Assert.Equal((ushort)0x0200, BinaryPrimitives.ReadUInt16LittleEndian(pinnedRow.Value.AsSpan(0x14, 2)));
        Assert.Equal((ushort)0x0074, BinaryPrimitives.ReadUInt16LittleEndian(pinnedRow.Value.AsSpan(0x16, 2)));

        // Verify FlaggedFree (m12=6) & FlaggedFull separation
        Assert.Equal((ushort)6, BinaryPrimitives.ReadUInt16LittleEndian(rows[4].Value.AsSpan(0x12, 2)));
        Assert.Equal(2UL * cpc, BinaryPrimitives.ReadUInt64LittleEndian(rows[4].Key.AsSpan(8, 8)));
        Assert.Equal((ushort)0xFFFF, BinaryPrimitives.ReadUInt16LittleEndian(rows[5].Value.AsSpan(0x16, 2)));
        Assert.Equal((ushort)0x0000, BinaryPrimitives.ReadUInt16LittleEndian(rows[6].Value.AsSpan(0x16, 2)));

        // Verify >3-band AllFree m10 saturation at 0xFFFF
        Assert.Equal((ushort)0xFFFF, BinaryPrimitives.ReadUInt16LittleEndian(rows[7].Value.AsSpan(0x10, 2)));
        Assert.Equal(5UL * cpc, BinaryPrimitives.ReadUInt64LittleEndian(rows[7].Key.AsSpan(8, 8)));

        // Verify exact arithmetic totals:
        // Free = 16376 (Band0) + 2*16384 (FlaggedFree) + 5*16384 (AllFree) + 16380 (Band15)
        Assert.Equal(16376UL + 7UL * cpc + 16380UL, totalFree);
        // SysReserved = 172 (Band0) + 2*16384 (Delegated) + 116 (FullPinned Band3) + 1*16384 (FlaggedFull 0xFFFF Band8) + 4 (Band15)
        Assert.Equal(172UL + 2UL * cpc + 0x0074UL + cpc + 4UL, totalSysReserved);

        // Anti-infinite-loop guarantees: every invalid/unclassified state throws InvalidDataException immediately!
        Assert.Throws<InvalidDataException>(() => ReFsInPlaceShrinker.BuildMediumAllocatorLeafRows(
            [new() { Band = 0, HasBitmap = false, ShortRunKind = ReFsInPlaceShrinker.MediumShortRunKind.Unknown, MedRowType12 = 0x99 }],
            1, cpc, out _, out _));

        Assert.Throws<InvalidDataException>(() => ReFsInPlaceShrinker.BuildMediumAllocatorLeafRows(
            [new() { Band = 0, HasBitmap = false, ShortRunKind = ReFsInPlaceShrinker.MediumShortRunKind.None }],
            1, cpc, out _, out _));

        Assert.Throws<InvalidDataException>(() => ReFsInPlaceShrinker.BuildMediumAllocatorLeafRows(
            [new() { Band = 0, HasBitmap = true, BitmapBytes = new byte[1024] }],
            1, cpc, out _, out _));

        Assert.Throws<InvalidDataException>(() => ReFsInPlaceShrinker.BuildMediumAllocatorLeafRows(
            [null!],
            1, cpc, out _, out _));

        // Unknown short run conservatively reports AllocatedClusters == 16384 so it can never be mistaken for free
        var unknownState = new ReFsInPlaceShrinker.MutableBandState { HasBitmap = false, ShortRunKind = ReFsInPlaceShrinker.MediumShortRunKind.Unknown };
        Assert.Equal(16384UL, unknownState.AllocatedClusters);
    }
}
