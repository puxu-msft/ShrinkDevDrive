using System.Buffers.Binary;
using System.Text;
using ShrinkDevDrive.Core.InPlace;
using ShrinkDevDrive.Core.InPlace.Gpt;
using ShrinkDevDrive.Core.InPlace.ReFs;
using ShrinkDevDrive.Core.InPlace.Vhdx;
using ShrinkDevDrive.Core.VirtualDisk;
using ShrinkDevDrive.Core.Volume;
using ShrinkDevDrive.Core.Workflows;
using ShrinkDevDrive.Tests.Infrastructure;

namespace ShrinkDevDrive.Tests;

[Trait(TestLayers.TraitName, TestLayers.Unit)]
public sealed class ReFsScanPerformanceTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string? _prevActiveTxDir;

    public ReFsScanPerformanceTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"ShrinkDevDrive-PerfUnit-{Guid.NewGuid():N}");
        var activeTxDir = Path.Combine(_tempDir, "active-tx-index");
        Directory.CreateDirectory(_tempDir);
        Directory.CreateDirectory(activeTxDir);
        _prevActiveTxDir = FileIdentityHelper.ActiveTransactionIndexDirectoryOverrideForTest;
        FileIdentityHelper.ActiveTransactionIndexDirectoryOverrideForTest = activeTxDir;
    }

    public void Dispose()
    {
        FileIdentityHelper.ActiveTransactionIndexDirectoryOverrideForTest = _prevActiveTxDir;
        if (Directory.Exists(_tempDir))
        {
            try { Directory.Delete(_tempDir, recursive: true); } catch { /* ignore */ }
        }
    }

    [Fact]
    public void ReFsChecksums_AcceleratedCrc64AndCrc32C_MatchByteByByteReferenceAcrossAllLengthsAndChunkSplits()
    {
        var refCrc32Table = BuildReferenceCrc32Table(0x82F63B78u);
        var refCrc64NvmeTable = BuildReferenceCrc64Table(0x9A6C9329AC4BC9B5UL);
        var refCrc64EcmaTable = BuildReferenceCrc64Table(0xC96C5795D7870F42UL);

        var master = new byte[65537];
        new Random(20261206).NextBytes(master);

        int[] lengths = [0, 1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 255, 512, 4096, 16384, 65537];
        foreach (var len in lengths)
        {
            var slice = master.AsSpan(0, len);
            foreach (var zeroInit in new[] { false, true })
            {
                var expected32 = ComputeRefCrc32(slice, refCrc32Table, zeroInit);
                var actual32 = ReFsChecksums.ComputeCrc32C(slice, zeroInit);
                var sw32Init = zeroInit ? 0u : 0xFFFF_FFFFu;
                var sw32 = ReFsChecksums.UpdateCrc32CSoftwareSlicingBy8(sw32Init, slice);
                if (!zeroInit) sw32 = ~sw32;

                Assert.Equal(expected32, actual32);
                Assert.Equal(expected32, sw32);

                var expected64Nvme = ComputeRefCrc64(slice, refCrc64NvmeTable, zeroInit);
                var actual64Nvme = ReFsChecksums.ComputeCrc64Nvme(slice, zeroInit);
                Assert.Equal(expected64Nvme, actual64Nvme);

                var expected64Ecma = ComputeRefCrc64(slice, refCrc64EcmaTable, zeroInit);
                var actual64Ecma = ReFsChecksums.ComputeCrc64Ecma182(slice, zeroInit);
                Assert.Equal(expected64Ecma, actual64Ecma);
            }
        }

        // Incremental chunked updates across arbitrary non-aligned splits must match single-pass results bit-for-bit
        var page16K = master.AsSpan(0, 16384);
        int[] chunkSizes = [1, 3, 7, 13, 19, 31, 67, 257, 1009, 4093, 10884];
        uint inc32Hw = 0xFFFF_FFFFu;
        uint inc32Sw = 0xFFFF_FFFFu;
        ulong inc64Nvme = 0xFFFF_FFFF_FFFF_FFFFUL;
        ulong inc64Ecma = 0xFFFF_FFFF_FFFF_FFFFUL;
        var pos = 0;
        foreach (var sz in chunkSizes)
        {
            var take = Math.Min(sz, page16K.Length - pos);
            var seg = page16K.Slice(pos, take);
            inc32Hw = ReFsChecksums.UpdateCrc32C(inc32Hw, seg);
            inc32Sw = ReFsChecksums.UpdateCrc32CSoftwareSlicingBy8(inc32Sw, seg);
            inc64Nvme = ReFsChecksums.UpdateCrc64Nvme(inc64Nvme, seg);
            inc64Ecma = ReFsChecksums.UpdateCrc64Ecma182(inc64Ecma, seg);
            pos += take;
        }
        Assert.Equal(page16K.Length, pos);
        Assert.Equal(ReFsChecksums.ComputeCrc32C(page16K, zeroInit: false), ~inc32Hw);
        Assert.Equal(ReFsChecksums.ComputeCrc32C(page16K, zeroInit: false), ~inc32Sw);
        Assert.Equal(ReFsChecksums.ComputeCrc64Nvme(page16K, zeroInit: false), ~inc64Nvme);
        Assert.Equal(ReFsChecksums.ComputeCrc64Ecma182(page16K, zeroInit: false), ~inc64Ecma);

        // Allocation-free span overload matches byte[] overload with exclude range (both zero-fill and skip)
        Span<byte> outSpan = stackalloc byte[32];
        foreach (var algo in new[]
                 {
                     ReFsChecksumAlgorithm.Crc32CStandard,
                     ReFsChecksumAlgorithm.Crc32CZeroInit,
                     ReFsChecksumAlgorithm.Crc64NvmeStandard,
                     ReFsChecksumAlgorithm.Crc64NvmeZeroInit,
                     ReFsChecksumAlgorithm.Crc64Ecma182Standard,
                     ReFsChecksumAlgorithm.Sha256
                 })
        {
            foreach (var skip in new[] { false, true })
            {
                var arr = ReFsChecksums.ComputePageChecksum(algo, page16K, excludeOffset: 0xB8, excludeLength: 0x30, skipRangeInsteadOfZeroFill: skip);
                var len = ReFsChecksums.ComputePageChecksum(algo, page16K, outSpan, excludeOffset: 0xB8, excludeLength: 0x30, skipRangeInsteadOfZeroFill: skip);
                Assert.Equal(arr.Length, len);
                Assert.True(outSpan.Slice(0, len).SequenceEqual(arr));
            }
        }
    }

    [Fact]
    public void VhdxRawDisk_ReadCache_AcceleratesRepeatedReadsAndInvalidatesOnWriteFlushTruncateAndCompact()
    {
        var vhdxPath = Path.Combine(_tempDir, "cache-coherency.vhdx");
        var svc = new VirtualDiskService();
        svc.CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 4UL * 1024 * 1024 * 1024, Dynamic: true));

        var patternA = new byte[4096];
        var patternB = new byte[4096];
        var straddleA = new byte[8192];
        var straddleB = new byte[8192];
        var highPattern = new byte[4096];
        var rng = new Random(777);
        rng.NextBytes(patternA);
        rng.NextBytes(patternB);
        rng.NextBytes(straddleA);
        rng.NextBytes(straddleB);
        rng.NextBytes(highPattern);

        const ulong block0Offset = 0UL;
        const ulong pageInBlock0 = 64UL * 1024;
        const ulong straddleOffset = (2UL * 1024 * 1024) - 4096UL; // crosses 2 MiB cache window boundary!
        const ulong highOffset = 3UL * 1024 * 1024 * 1024;

        using (var rw = VhdxRawDisk.OpenReadWrite(vhdxPath))
        {
            rw.Write(block0Offset + pageInBlock0, patternA);
            rw.Write(block0Offset + straddleOffset, straddleA);
            rw.Write(highOffset, highPattern);
            rw.Flush();

            // 1. Warm the 2 MiB cache with first read, then verify repeated reads inside same window hit cache with 0 extra host reads
            var readBuf = new byte[4096];
            rw.Read(block0Offset + pageInBlock0, readBuf);
            Assert.Equal(patternA, readBuf);

            var hostReadsAfterWarm = rw.HostFileReadCount;
            var hitsBefore = rw.ReadCacheHitCount;
            for (var i = 0; i < 16; i++)
            {
                rw.Read(block0Offset + pageInBlock0 + (ulong)(i * 256), readBuf.AsSpan(0, 256));
            }
            Assert.Equal(hostReadsAfterWarm, rw.HostFileReadCount);
            Assert.True(rw.ReadCacheHitCount >= hitsBefore + 16);

            // 2. Write over cached offset and immediately read back BEFORE Flush -> MUST see new bytes, zero stale read!
            rw.Write(block0Offset + pageInBlock0, patternB);
            rw.Read(block0Offset + pageInBlock0, readBuf);
            Assert.Equal(patternB, readBuf);

            // Also verify ReadRawHostFile sees updated bytes immediately
            Assert.True(rw.TryGetHostFileOffset(block0Offset + pageInBlock0, out var rawHostOff));
            var rawReadBuf = new byte[4096];
            rw.ReadRawHostFile(rawHostOff, rawReadBuf);
            Assert.Equal(patternB, rawReadBuf);

            // 3. Straddle a 2 MiB cache slot boundary: warm both adjacent slots, overwrite across boundary, read back immediately
            var straddleRead = new byte[8192];
            rw.Read(block0Offset + straddleOffset, straddleRead);
            Assert.Equal(straddleA, straddleRead);

            rw.Write(block0Offset + straddleOffset, straddleB);
            rw.Read(block0Offset + straddleOffset, straddleRead);
            Assert.Equal(straddleB, straddleRead);

            // 4. Flush invalidates cache cleanly and preserves updated contents
            rw.Flush();
            rw.Read(block0Offset + pageInBlock0, readBuf);
            Assert.Equal(patternB, readBuf);
            rw.Read(block0Offset + straddleOffset, straddleRead);
            Assert.Equal(straddleB, straddleRead);

            // 5. TruncateVirtualDisk with host compaction invalidates cache and reads back exact relocated payload
            var truncRes = rw.TruncateVirtualDisk(2UL * 1024 * 1024 * 1024, compactHostFile: true);
            Assert.Equal(1UL, truncRes.FreedHighBatBlocks);
            rw.Read(block0Offset + pageInBlock0, readBuf);
            Assert.Equal(patternB, readBuf);
            rw.Read(block0Offset + straddleOffset, straddleRead);
            Assert.Equal(straddleB, straddleRead);
        }

        // 6. Stage 2 CompactHostFileCrashSafe cache coherency: create low hole + high retained block, warm cache, compact, read back!
        var compactVhdxPath = Path.Combine(_tempDir, "cache-compact-stage2.vhdx");
        svc.CreateVhdx(new VirtualDiskCreateOptions(compactVhdxPath, 4UL * 1024 * 1024 * 1024, Dynamic: true));
        var retainedPattern = new byte[4096];
        rng.NextBytes(retainedPattern);
        var miniUndoPath = compactVhdxPath + UndoJournal.CompactUndoExtension;

        using (var rw = VhdxRawDisk.OpenReadWrite(compactVhdxPath))
        {
            var blkSize = (ulong)rw.BlockSizeBytes;
            // Allocate block 0 (low, will be unmapped to create a hole) and block 2 (retained, at higher host offset)
            rw.Write(0, patternA);
            rw.Write(blkSize * 2, retainedPattern);
            rw.Flush();

            // Warm cache on block 2
            var check = new byte[4096];
            rw.Read(blkSize * 2, check);
            Assert.Equal(retainedPattern, check);

            // Logical shrink unmapping low block 0 so block 2 moves into block 0's host hole during Stage 2
            rw.CommitLogicalShrinkWithoutCompaction(2UL * 1024 * 1024 * 1024, lowPayloadBlocksToUnmap: [0UL]);
            var compRes = rw.CompactHostFileCrashSafe(miniUndoPath, batchSizeBlocks: 4);
            Assert.True(compRes.TotalBlocksMovedThisRun >= 1);

            rw.Read(blkSize * 2, check);
            Assert.Equal(retainedPattern, check);
        }
    }

    [Fact]
    public void ReFsVolumeReader_LevelSortedTraversal_ReadsLeavesInAscendingPhysicalOrderAndPreservesLogicalOrderAndChecksums()
    {
        // Build a 5-leaf Container Table tree with intentionally scrambled physical leaf LCNs
        var rows = new List<ReFsBuiltLeafRow>(400);
        for (ulong cid = 1; cid <= 400; cid++)
        {
            var key = new byte[16];
            BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(0, 8), cid);
            var val = new byte[160];
            key.CopyTo(val, 0);
            BinaryPrimitives.WriteUInt32LittleEndian(val.AsSpan(0x14, 4), 0x2000u);
            BinaryPrimitives.WriteUInt64LittleEndian(val.AsSpan(val.Length - 16, 8), (cid - 1) * 16384UL);
            BinaryPrimitives.WriteUInt64LittleEndian(val.AsSpan(val.Length - 8, 8), 16384UL);
            rows.Add(new ReFsBuiltLeafRow(key, val));
        }

        var rootDesc = new byte[0x50];
        BinaryPrimitives.WriteUInt32LittleEndian(rootDesc.AsSpan(0, 4), (uint)rootDesc.Length);

        // Allocate leaves at scrambled physical LCNs (descending/zig-zag), root last
        ulong[] scrambledLcns = [0x800, 0x200, 0x600, 0x100, 0x400, 0x900, 0x300, 0x700, 0x500, 0xA00];
        var allocIdx = 0;
        var built = ReFsBPlusTreeBuilder.Build(
            rows,
            rootDesc,
            ReFsTreeKind.ContainerTable,
            volumeSignature: 0x55AA1234u,
            virtualClock: 42UL,
            tableIdHigh: ReFsVolumeReader.ContainerTablePrimaryId,
            () =>
            {
                var lcn = scrambledLcns[allocIdx++];
                return (lcn, lcn);
            });

        Assert.True(built.AllPages.Count >= 5, $"Expected multi-leaf tree (>=5 pages), got {built.AllPages.Count}.");

        const ulong totalClusters = 0x1000;
        var rawDisk = new byte[totalClusters * 4096];
        foreach (var p in built.AllPages)
        {
            Buffer.BlockCopy(p.RawPage, 0, rawDisk, (int)(p.PhysicalLcn * 4096), p.RawPage.Length);
        }

        var vbr = MakeFakeVbr(totalClusters);
        using var baseDev = new MemoryBlockDevice((ulong)rawDisk.Length, 512, 4096);
        baseDev.Write(0, rawDisk);
        using var recordingDev = new RecordingBlockDevice(baseDev);

        var reader = new ReFsVolumeReader(recordingDev, 0, (ulong)rawDisk.Length);
        var collected = new List<ReFsBPlusPage>();
        var verified = 0;
        var failures = new List<ReFsChecksumFailure>();
        var audit = reader.TraverseTree(
            rootIndex: 7,
            built.RootPage.PageRef,
            isPhysicalAddressed: true,
            vbr,
            new Dictionary<ulong, ReFsContainerMapping>(),
            collected,
            collectPages: true,
            new HashSet<ulong>(),
            visitedNonRebuiltBands: null,
            ref verified,
            failures,
            maxPages: int.MaxValue,
            strictChecksumMode: true);

        Assert.Equal(ReFsAuditCompleteness.ValidComplete, audit.Completeness);
        Assert.Equal(built.AllPages.Count, verified);
        Assert.Empty(failures);
        Assert.Equal(built.AllPages.Count, collected.Count);

        // Every contiguous 16 KiB page must be read in ONE 16 KiB call (NOT 4 x 4 KiB)
        Assert.Equal(built.AllPages.Count, recordingDev.Reads.Count);
        Assert.All(recordingDev.Reads, r => Assert.Equal(16384, r.Length));

        // Leaf reads (all reads after the root read at index 0) must be in strictly ascending physical offset order!
        var leafReadOffsets = recordingDev.Reads.Skip(1).Select(r => r.Offset).ToList();
        for (var i = 1; i < leafReadOffsets.Count; i++)
        {
            Assert.True(leafReadOffsets[i] > leafReadOffsets[i - 1],
                $"Expected leaf reads sorted ascending, got 0x{leafReadOffsets[i - 1]:X} before 0x{leafReadOffsets[i]:X}.");
        }

        // Collected pages & leaf keys MUST remain in exact ascending logical ContainerId order despite physical sort!
        ulong prevCid = 0;
        foreach (var page in collected.Where(p => p.TreeLevel == 0))
        {
            foreach (var row in page.Rows.Where(r => !r.IsDeleted))
            {
                var cid = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(0, 8));
                Assert.True(cid > prevCid, $"Logical key order broken: CID {cid} followed {prevCid}.");
                prevCid = cid;
            }
        }
        Assert.Equal(400UL, prevCid);

        // Corrupt 1 byte in a scrambled leaf -> checksum verification MUST still fail!
        var corruptDisk = (byte[])rawDisk.Clone();
        var victimLeaf = built.AllPages.First(p => p.PhysicalLcn != built.RootPage.PhysicalLcn);
        corruptDisk[victimLeaf.PhysicalLcn * 4096 + 0x300] ^= 0x01;
        using var badDev = new MemoryBlockDevice((ulong)corruptDisk.Length, 512, 4096);
        badDev.Write(0, corruptDisk);
        var badReader = new ReFsVolumeReader(badDev, 0, (ulong)corruptDisk.Length);
        var badVerified = 0;
        var badFailures = new List<ReFsChecksumFailure>();
        var badAudit = badReader.TraverseTree(
            7, built.RootPage.PageRef, true, vbr, new Dictionary<ulong, ReFsContainerMapping>(),
            null, false, new HashSet<ulong>(), null, ref badVerified, badFailures, int.MaxValue, strictChecksumMode: true);
        Assert.Equal(ReFsAuditCompleteness.Invalid, badAudit.Completeness);
        Assert.Equal(1, badAudit.ChecksumFailed);
        Assert.Single(badFailures);
    }

    [Fact]
    public void ShrinkOrchestrator_PlanShrink_PlanOnDevice_And_DetachedShrink_EliminateDuplicateScans()
    {
        var vhdxPath = Path.Combine(_tempDir, "synthetic-refs314-2g.vhdx");
        var (partOff, ct7LeafOffsets, ct8LeafOffsets) = CreateSyntheticReFs314Vhdx(vhdxPath, totalContainers: 30);
        const ulong targetVirtualSize = 1536UL * 1024 * 1024; // 1.5 GiB (23 containers)

        // 1. ShrinkOrchestrator.PlanShrink must open VHDX ONCE and call ReadSnapshot ONCE (zero Inspect->PlanOnDevice duplicate scan!)
        var shrinkerForPlan = new ReFsInPlaceShrinker();
        var orch = new ShrinkOrchestrator(
            vhdx: new VirtualDiskService(),
            volume: new StubDetachedVolumeService(),
            lockInspector: new StubNoLockInspector(),
            freeSpaceProvider: _ => 100UL * 1024 * 1024 * 1024,
            isAdministratorProvider: () => false,
            reFsInPlaceShrinker: shrinkerForPlan);

        var shrinkPlan = orch.PlanShrink(new ShrinkWorkflowOptions(
            VhdxPath: vhdxPath,
            TargetVirtualSizeBytes: targetVirtualSize,
            Strategy: ShrinkStrategy.Auto));

        Assert.Equal(ShrinkStrategy.ReFsInPlace, shrinkPlan.SelectedStrategy);
        Assert.True(shrinkPlan.CanProceed, $"Expected CanProceed=true, blockers: {string.Join("; ", shrinkPlan.Blockers.Select(b => $"{b.Code}:{b.Message}"))}");
        Assert.NotNull(shrinkPlan.Inspection.ReFsInPlaceSummary);
        Assert.True(shrinkPlan.Inspection.ReFsInPlaceSummary!.SupportsInPlaceShrink);
        Assert.NotNull(shrinkPlan.InPlaceSummary);
        Assert.Equal(30UL, shrinkPlan.InPlaceSummary!.OldTotalContainers);
        Assert.Equal(1, shrinkPlan.InPlaceSummary.ContainersToRelocate);
        Assert.Equal(1L, shrinkerForPlan.VhdxOpenCount);
        Assert.Equal(1L, shrinkerForPlan.ReadSnapshotInvocations);

        // 2. PlanOnDevice must read each CT7 and CT8 leaf page EXACTLY ONCE (no ComputeRelocationPlan re-read!)
        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPath))
        using (var countingDev = new RecordingBlockDevice(ro))
        {
            var directPlan = new ReFsInPlaceShrinker().PlanOnDevice(
                countingDev,
                targetVirtualSize,
                reclaimExcessMetadataPools: true,
                allowLiveMountedSampling: false);
            Assert.True(directPlan.CanProceed, $"PlanOnDevice blocked: {string.Join("; ", directPlan.Blockers)}");

            foreach (var off in ct7LeafOffsets.Concat(ct8LeafOffsets))
            {
                var hits = countingDev.Reads.Count(r => r.Offset <= off && off < r.Offset + (ulong)r.Length);
                Assert.Equal(1, hits);
            }
        }

        // 3. Detached ShrinkOrchestrator.Shrink: per R3-03, cross-handle shared read-only preparedAudit MUST NOT
        //    bypass exclusive content re-audit inside ShrinkVhdx (PreWriteAuditReuseCount == 0), while direct
        //    ShrinkVhdx execution still scans ONCE under its exclusive FileShare.None handle!
        var shrinkCopyPath = Path.Combine(_tempDir, "synthetic-refs314-shrink.vhdx");
        File.Copy(vhdxPath, shrinkCopyPath);
        var shrinkerForExec = new ReFsInPlaceShrinker();
        var execOrch = new ShrinkOrchestrator(
            vhdx: new VirtualDiskService(),
            volume: new StubDetachedVolumeService(),
            lockInspector: new StubNoLockInspector(),
            freeSpaceProvider: _ => 100UL * 1024 * 1024 * 1024,
            isAdministratorProvider: () => false,
            reFsInPlaceShrinker: shrinkerForExec);

        var execResult = execOrch.Shrink(new ShrinkWorkflowOptions(
            VhdxPath: shrinkCopyPath,
            TargetVirtualSizeBytes: targetVirtualSize,
            Strategy: ShrinkStrategy.Auto));

        Assert.Equal(ShrinkStrategy.ReFsInPlace, execResult.ExecutedStrategy);
        Assert.Equal(targetVirtualSize, execResult.VirtualSizeAfterBytes);
        Assert.Equal(0L, shrinkerForExec.PreWriteAuditReuseCount);
        Assert.Equal(2L, shrinkerForExec.ReadSnapshotInvocations); // 1 shared pre-check + 1 authoritative exclusive audit inside ShrinkVhdx

        // Verify the shrunk VHDX passes strict reopened 13-tree Merkle checksum verification with 0 failures!
        using var verifyRo = VhdxRawDisk.OpenReadOnly(shrinkCopyPath);
        var verifyGpt = GptDiskParser.Parse(verifyRo);
        Assert.Empty(GptDiskParser.ValidateForWrite(verifyGpt));
        var verifyPart = verifyGpt.Partitions.First(p => p.PartitionTypeGuid == GptDiskLayout.BasicDataPartitionTypeGuid);
        var verifyReader = new ReFsVolumeReader(
            verifyRo,
            verifyPart.StartingOffsetBytes(verifyGpt.LogicalSectorSizeBytes),
            verifyPart.LengthBytes(verifyGpt.LogicalSectorSizeBytes));
        var verifySnap = verifyReader.ReadSnapshot(traverseAllTrees: true, strictChecksumMode: true);
        Assert.True(verifySnap.IsValidAndComplete);
        Assert.Equal(0, verifySnap.TotalChecksumsFailed);
        Assert.True(verifySnap.ContainerTable7.Count < 30);
        _ = partOff;
    }

    // -----------------------------------------------------------------------
    // Synthetic valid GPT + ReFS 3.14 4K dynamic VHDX builder (30 containers = 2 GiB)
    // -----------------------------------------------------------------------
    internal static (ulong PartOffset, List<ulong> Ct7LeafOffsets, List<ulong> Ct8LeafOffsets) CreateSyntheticReFs314Vhdx(
        string vhdxPath,
        ulong totalContainers)
    {
        const ulong virtualDiskBytes = 2UL * 1024 * 1024 * 1024; // 2 GiB
        const uint sectorSize = 512;
        const uint clusterSize = 4096;
        const uint cpc = 16384; // 64 MiB per container
        const ulong partStartLba = 32768UL; // 16 MiB offset
        const ulong partOffset = partStartLba * sectorSize;
        var totalDiskSectors = virtualDiskBytes / sectorSize;
        var partSectors = (totalDiskSectors - 34) - partStartLba + 1;
        var totalClusters = totalContainers * cpc;
        var totalVolumeSectors = totalClusters * (clusterSize / sectorSize);

        var svc = new VirtualDiskService();
        svc.CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, virtualDiskBytes, Dynamic: true));

        var ct7LeafOffsets = new List<ulong>();
        var ct8LeafOffsets = new List<ulong>();

        using var vhdx = VhdxRawDisk.OpenReadWrite(vhdxPath);
        WriteSyntheticGpt(vhdx, Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), totalDiskSectors);

        const uint volSigU32 = 0x7A1B2C3Du;
        var volSigGuid = new Guid("11223344-5566-7788-99AA-BBCCDDEEFF00");
        var supbGuid = new Guid("AABBCCDD-EEFF-0011-2233-445566778899");
        const ulong vClock = 100UL;

        // Band layout (0..totalContainers-1):
        // 0: SystemFixed (VBR + Primary SUPB at 0x1E)
        // 1: SmallAllocPool (CID=2, physical-addressed metadata pages: CT7, CT8, SmallAlloc #12)
        // 2: ContainerAllocPool (CID=3, virtual-addressed metadata pages: MedAlloc #1, ContAlloc #2, Integrity #11, CI #10)
        // 3: SystemFixed (CID=4, CHKP#0 at +0x20, CHKP#1 at +0x40)
        // 4..totalContainers-4: Free (0x2000)
        // totalContainers-3 (band 27): FullData (0x4000) -> high band that must relocate on shrink to 1.5 GiB!
        // totalContainers-2 (band 28): Free (0x2000)
        // totalContainers-1 (band 29): Tail SystemFixed (Backup SUPB2/SUPB1/VBR)
        var highDataBand = totalContainers - 3;
        var lastBand = totalContainers - 1;
        var chkp0Lcn = 3UL * cpc + 0x20;
        var chkp1Lcn = 3UL * cpc + 0x40;

        // 1. Build Container Table leaf rows (1-to-1 bijection CID = band + 1)
        var ctRows = new List<ReFsBuiltLeafRow>((int)totalContainers);
        for (ulong b = 0; b < totalContainers; b++)
        {
            var cid = b + 1;
            var f14 = b switch
            {
                0 or 3 => 0x0001u,
                1 => 0x4001u,
                2 => 0x4200u,
                _ when b == highDataBand => 0x4000u,
                _ when b == lastBand => 0x0001u,
                _ => 0x2000u
            };
            var key = new byte[16];
            BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(0, 8), cid);
            BinaryPrimitives.WriteUInt32LittleEndian(key.AsSpan(12, 4), 1u);

            var val = new byte[160];
            key.CopyTo(val, 0);
            BinaryPrimitives.WriteUInt32LittleEndian(val.AsSpan(0x10, 4), 1u);
            BinaryPrimitives.WriteUInt32LittleEndian(val.AsSpan(0x14, 4), f14);
            BinaryPrimitives.WriteUInt64LittleEndian(val.AsSpan(0x18, 8), cpc);
            BinaryPrimitives.WriteUInt64LittleEndian(val.AsSpan(val.Length - 16, 8), b * cpc);
            BinaryPrimitives.WriteUInt64LittleEndian(val.AsSpan(val.Length - 8, 8), cpc);
            ctRows.Add(new ReFsBuiltLeafRow(key, val));
        }

        // Write a recognizable payload marker in highDataBand
        var dataMarker = new byte[4096];
        "REFS-PERF-TEST-HIGH-BAND-PAYLOAD"u8.CopyTo(dataMarker);
        vhdx.Write(partOffset + highDataBand * cpc * clusterSize, dataMarker);

        // 2. Allocate SmallAlloc (Band 1) pages for CT7, CT8, and SmallAlloc (#12)
        var saBitmap = new byte[2048];
        var nextSaOff = 0;
        (ulong LogicalLcn, ulong PhysicalLcn) AllocSaPage()
        {
            var off = nextSaOff;
            nextSaOff += 4;
            for (var k = 0; k < 4; k++) saBitmap[(off + k) >> 3] |= (byte)(1 << ((off + k) & 7));
            var plcn = 1UL * cpc + (ulong)off;
            return (plcn, plcn);
        }

        var ctDesc = new byte[0x50];
        BinaryPrimitives.WriteUInt32LittleEndian(ctDesc.AsSpan(0, 4), (uint)ctDesc.Length);
        BinaryPrimitives.WriteUInt64LittleEndian(ctDesc.AsSpan(0x20, 8), totalContainers);
        BinaryPrimitives.WriteUInt64LittleEndian(ctDesc.AsSpan(0x28, 8), totalContainers);

        var builtCt7 = ReFsBPlusTreeBuilder.Build(ctRows, ctDesc, ReFsTreeKind.ContainerTable, volSigU32, vClock, ReFsVolumeReader.ContainerTablePrimaryId, AllocSaPage);
        var builtCt8 = ReFsBPlusTreeBuilder.Build(ctRows, ctDesc, ReFsTreeKind.ContainerTable, volSigU32, vClock, ReFsVolumeReader.ContainerTableSecondaryId, AllocSaPage);
        foreach (var p in builtCt7.AllPages)
        {
            vhdx.Write(partOffset + p.PhysicalLcn * clusterSize, p.RawPage);
            if (p.PhysicalLcn != builtCt7.RootPage.PhysicalLcn || builtCt7.AllPages.Count == 1)
                ct7LeafOffsets.Add(partOffset + p.PhysicalLcn * clusterSize);
        }
        foreach (var p in builtCt8.AllPages)
        {
            vhdx.Write(partOffset + p.PhysicalLcn * clusterSize, p.RawPage);
            if (p.PhysicalLcn != builtCt8.RootPage.PhysicalLcn || builtCt8.AllPages.Count == 1)
                ct8LeafOffsets.Add(partOffset + p.PhysicalLcn * clusterSize);
        }

        // Pre-allocate SmallAlloc #12 page itself so saBitmap covers it!
        var saPageSlot = AllocSaPage();
        var saRows = new List<ReFsBuiltLeafRow> { MakeBitmapAllocatorRow(1UL * cpc, cpc, saBitmap, rowField14: 0x0118) };
        var saDesc = MakeAllocatorRootDescriptor(cpc, cpc - (ulong)nextSaOff, 0);
        var builtSa = ReFsBPlusTreeBuilder.Build(saRows, saDesc, ReFsTreeKind.Allocator, volSigU32, vClock, ReFsVolumeReader.SmallAllocatorTableId, () => saPageSlot);
        foreach (var p in builtSa.AllPages) vhdx.Write(partOffset + p.PhysicalLcn * clusterSize, p.RawPage);

        // 3. Allocate ContainerAlloc (Band 2, CID=3) virtual pages for MedAlloc (#1), ContAlloc (#2), R11 (#11), CI (#10)
        var caBitmap = new byte[2048];
        var nextCaOff = 0;
        (ulong LogicalLcn, ulong PhysicalLcn) AllocCaPage()
        {
            var off = nextCaOff;
            nextCaOff += 4;
            for (var k = 0; k < 4; k++) caBitmap[(off + k) >> 3] |= (byte)(1 << ((off + k) & 7));
            var vlcn = (3UL << 15) | (uint)off;
            var plcn = 2UL * cpc + (ulong)off;
            return (vlcn, plcn);
        }

        // Root #0 (Object Table), Root #3 (Schema Table), Root #4 (Parent-Child Table) — required non-empty roots (SR-04)
        var minimalDesc = new byte[0x50];
        BinaryPrimitives.WriteUInt32LittleEndian(minimalDesc.AsSpan(0, 4), (uint)minimalDesc.Length);
        var builtObj = ReFsBPlusTreeBuilder.Build([], minimalDesc, ReFsTreeKind.Generic, volSigU32, vClock, 0x02, AllocCaPage);
        var builtSchema = ReFsBPlusTreeBuilder.Build([], minimalDesc, ReFsTreeKind.Generic, volSigU32, vClock, 0x01, AllocCaPage);
        var builtParentChild = ReFsBPlusTreeBuilder.Build([], minimalDesc, ReFsTreeKind.Generic, volSigU32, vClock, 0x03, AllocCaPage);
        foreach (var p in builtObj.AllPages.Concat(builtSchema.AllPages).Concat(builtParentChild.AllPages))
        {
            vhdx.Write(partOffset + p.PhysicalLcn * clusterSize, p.RawPage);
        }

        // Root #11 (Integrity State)
        var r11Key = new byte[16];
        BinaryPrimitives.WriteUInt64LittleEndian(r11Key.AsSpan(8, 8), totalClusters);
        var r11Val = new byte[24];
        r11Key.CopyTo(r11Val, 0);
        var r11Desc = new byte[0x50];
        BinaryPrimitives.WriteUInt32LittleEndian(r11Desc.AsSpan(0, 4), (uint)r11Desc.Length);
        var builtR11 = ReFsBPlusTreeBuilder.Build([new ReFsBuiltLeafRow(r11Key, r11Val)], r11Desc, ReFsTreeKind.Generic, volSigU32, vClock, 0x0F, AllocCaPage);
        foreach (var p in builtR11.AllPages) vhdx.Write(partOffset + p.PhysicalLcn * clusterSize, p.RawPage);

        // Root #10 (ContainerIndex - empty leaf => cleanly dismounted)
        var ciDesc = new byte[0x50];
        BinaryPrimitives.WriteUInt32LittleEndian(ciDesc.AsSpan(0, 4), (uint)ciDesc.Length);
        var builtCi = ReFsBPlusTreeBuilder.Build([], ciDesc, ReFsTreeKind.Generic, volSigU32, vClock, ReFsVolumeReader.ContainerIndexTableId, AllocCaPage);
        foreach (var p in builtCi.AllPages) vhdx.Write(partOffset + p.PhysicalLcn * clusterSize, p.RawPage);

        // Root #1 (MediumAlloc covering all 30 bands!)
        var band0Bm = new byte[2048];
        for (var bit = 0; bit < 0x20; bit++) band0Bm[bit >> 3] |= (byte)(1 << (bit & 7));
        var band3Bm = new byte[2048];
        for (var bit = 0x20; bit < 0x24; bit++) band3Bm[bit >> 3] |= (byte)(1 << (bit & 7));
        for (var bit = 0x40; bit < 0x44; bit++) band3Bm[bit >> 3] |= (byte)(1 << (bit & 7));
        var lastBandBm = new byte[2048];
        for (var bit = (int)cpc - 4; bit < (int)cpc; bit++) lastBandBm[bit >> 3] |= (byte)(1 << (bit & 7));

        var medRows = new List<ReFsBuiltLeafRow>
        {
            MakeBitmapAllocatorRow(0UL, cpc, band0Bm, rowField14: 0x0218, pinned16: 0x20),
            MakeShortRunAllocatorRow(1UL * cpc, 2UL * cpc, freeSat: 0, m12: 2, m14: 0x0200, m16: 0xFFFF), // Bands 1..2 delegated
            MakeBitmapAllocatorRow(3UL * cpc, cpc, band3Bm, rowField14: 0x0218, pinned16: 8),
            MakeShortRunAllocatorRow(4UL * cpc, (highDataBand - 4) * cpc, freeSat: 0xFFFF, m12: 2, m14: 0x0200, m16: 0), // Bands 4..26 free
            MakeShortRunAllocatorRow(highDataBand * cpc, cpc, freeSat: 0, m12: 2, m14: 0x0200, m16: 0), // Band 27 full data
            MakeShortRunAllocatorRow((highDataBand + 1) * cpc, cpc, freeSat: 0xFFFF, m12: 2, m14: 0x0200, m16: 0), // Band 28 free
            MakeBitmapAllocatorRow(lastBand * cpc, cpc, lastBandBm, rowField14: 0x0218, pinned16: 4)
        };
        var medDesc = MakeAllocatorRootDescriptor(totalClusters, (totalContainers - 6) * cpc, 2UL * cpc + 0x20 + 8 + 4);
        var builtMed = ReFsBPlusTreeBuilder.Build(medRows, medDesc, ReFsTreeKind.Allocator, volSigU32, vClock, ReFsVolumeReader.MediumAllocatorTableId, AllocCaPage);
        foreach (var p in builtMed.AllPages) vhdx.Write(partOffset + p.PhysicalLcn * clusterSize, p.RawPage);

        // Root #2 (ContainerAlloc)
        var caPageSlot = AllocCaPage();
        var caRows = new List<ReFsBuiltLeafRow> { MakeBitmapAllocatorRow(2UL * cpc, cpc, caBitmap, rowField14: 0x0118) };
        var caDesc = MakeAllocatorRootDescriptor(cpc, cpc - (ulong)nextCaOff, 0);
        var builtCa = ReFsBPlusTreeBuilder.Build(caRows, caDesc, ReFsTreeKind.Allocator, volSigU32, vClock, ReFsVolumeReader.ContainerAllocatorTableId, () => caPageSlot);
        foreach (var p in builtCa.AllPages) vhdx.Write(partOffset + p.PhysicalLcn * clusterSize, p.RawPage);

        // 4. Write CHKP#0 and CHKP#1 (13 root entries, valid CRC-32C self-checksum)
        var rootRefs = new Dictionary<int, ReFsPageReference>
        {
            [0] = builtObj.RootPage.PageRef,
            [1] = builtMed.RootPage.PageRef,
            [2] = builtCa.RootPage.PageRef,
            [3] = builtSchema.RootPage.PageRef,
            [4] = builtParentChild.RootPage.PageRef,
            [7] = builtCt7.RootPage.PageRef,
            [8] = builtCt8.RootPage.PageRef,
            [10] = builtCi.RootPage.PageRef,
            [11] = builtR11.RootPage.PageRef,
            [12] = builtSa.RootPage.PageRef
        };
        var chkp0Bytes = BuildValidReFsCheckpointBytes(chkp0Lcn, volSigGuid, vClock, rootRefs);
        var chkp1Bytes = BuildValidReFsCheckpointBytes(chkp1Lcn, volSigGuid, vClock + 1, rootRefs);
        vhdx.Write(partOffset + chkp0Lcn * clusterSize, chkp0Bytes);
        vhdx.Write(partOffset + chkp1Lcn * clusterSize, chkp1Bytes);

        // 5. Write Primary SUPB (0x1E), Backup SUPB1 (totalClusters - 2), Backup SUPB2 (totalClusters - 3)
        vhdx.Write(partOffset + ReFsVolumeReader.PrimarySuperblockLcn * clusterSize, BuildValidReFsSuperblockBytes(ReFsVolumeReader.PrimarySuperblockLcn, volSigGuid, supbGuid, chkp0Lcn, chkp1Lcn, volSigU32));
        vhdx.Write(partOffset + (totalClusters - 2) * clusterSize, BuildValidReFsSuperblockBytes(totalClusters - 2, volSigGuid, supbGuid, chkp0Lcn, chkp1Lcn, volSigU32));
        vhdx.Write(partOffset + (totalClusters - 3) * clusterSize, BuildValidReFsSuperblockBytes(totalClusters - 3, volSigGuid, supbGuid, chkp0Lcn, chkp1Lcn, volSigU32));

        // 6. Write Primary VBR and Backup VBR
        var vbrBytes = BuildValidReFsVbrBytes(totalVolumeSectors);
        vhdx.Write(partOffset, vbrBytes);
        vhdx.Write(partOffset + (totalVolumeSectors - 1) * sectorSize, vbrBytes);

        vhdx.Flush();
        _ = partSectors;
        return (partOffset, ct7LeafOffsets, ct8LeafOffsets);
    }

    private static ReFsBuiltLeafRow MakeBitmapAllocatorRow(ulong startCluster, ulong lenClusters, byte[] bitmap, ushort rowField14, ushort pinned16 = 0)
    {
        var key = new byte[16];
        BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(0, 8), startCluster);
        BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(8, 8), lenClusters);
        var ones = 0;
        for (var i = 0; i < bitmap.Length; i++) ones += System.Numerics.BitOperations.PopCount(bitmap[i]);
        var val = new byte[24 + 2048];
        key.CopyTo(val, 0);
        BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x10, 2), (ushort)(lenClusters - (ulong)ones));
        BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x12, 2), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x14, 2), rowField14);
        BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x16, 2), pinned16);
        bitmap.CopyTo(val, 24);
        return new ReFsBuiltLeafRow(key, val);
    }

    private static ReFsBuiltLeafRow MakeShortRunAllocatorRow(ulong startCluster, ulong lenClusters, ushort freeSat, ushort m12, ushort m14, ushort m16)
    {
        var key = new byte[16];
        BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(0, 8), startCluster);
        BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(8, 8), lenClusters);
        var val = new byte[24];
        key.CopyTo(val, 0);
        BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x10, 2), freeSat);
        BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x12, 2), m12);
        BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x14, 2), m14);
        BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x16, 2), m16);
        return new ReFsBuiltLeafRow(key, val);
    }

    private static byte[] MakeAllocatorRootDescriptor(ulong totalClusters, ulong freeClusters, ulong sysReserved)
    {
        var desc = new byte[0x88];
        BinaryPrimitives.WriteUInt32LittleEndian(desc.AsSpan(0, 4), (uint)desc.Length);
        BinaryPrimitives.WriteUInt64LittleEndian(desc.AsSpan(0x30, 8), totalClusters);
        BinaryPrimitives.WriteUInt64LittleEndian(desc.AsSpan(0x38, 8), freeClusters);
        BinaryPrimitives.WriteUInt64LittleEndian(desc.AsSpan(0x48, 8), sysReserved);
        return desc;
    }

    private static byte[] BuildValidReFsVbrBytes(ulong totalSectors)
    {
        var vbr = new byte[512];
        "ReFS"u8.CopyTo(vbr.AsSpan(3, 4));
        "FSRS"u8.CopyTo(vbr.AsSpan(16, 4));
        BinaryPrimitives.WriteUInt16LittleEndian(vbr.AsSpan(20, 2), 0x38);
        BinaryPrimitives.WriteUInt64LittleEndian(vbr.AsSpan(24, 8), totalSectors);
        BinaryPrimitives.WriteUInt32LittleEndian(vbr.AsSpan(32, 4), 512u);
        BinaryPrimitives.WriteUInt32LittleEndian(vbr.AsSpan(36, 4), 8u);
        vbr[40] = 3;
        vbr[41] = 14;
        BinaryPrimitives.WriteUInt64LittleEndian(vbr.AsSpan(0x38, 8), 0x123456789ABCDEF0UL);
        BinaryPrimitives.WriteUInt64LittleEndian(vbr.AsSpan(0x40, 8), 64UL * 1024 * 1024);
        var ck = ReFsChecksums.ComputeVbrChecksum(vbr, 0x38);
        BinaryPrimitives.WriteUInt16LittleEndian(vbr.AsSpan(22, 2), ck);
        return vbr;
    }

    private static byte[] BuildValidReFsSuperblockBytes(ulong lcn, Guid volSig, Guid supbGuid, ulong chkp0, ulong chkp1, uint volSigU32)
    {
        var page = new byte[4096];
        "SUPB"u8.CopyTo(page.AsSpan(0, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(4, 4), 2u);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(8, 8), 1UL);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x0C, 4), volSigU32);
        volSig.TryWriteBytes(page.AsSpan(0x10, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x20, 8), lcn);
        supbGuid.TryWriteBytes(page.AsSpan(0x50, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x68, 8), 100UL);
        const uint chkpOff = 0xA0;
        const uint selfOff = 0xB8;
        const uint selfLen = 0x30;
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x70, 4), chkpOff);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x74, 4), 2u);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x78, 4), selfOff);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x7C, 4), selfLen);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan((int)chkpOff, 8), chkp0);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan((int)chkpOff + 8, 8), chkp1);

        var ck = ReFsChecksums.ComputePageChecksum(ReFsChecksumAlgorithm.Crc32CStandard, page, (int)selfOff, (int)selfLen, skipRangeInsteadOfZeroFill: false);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan((int)selfOff, 8), lcn);
        page[(int)selfOff + 0x22] = 1; // CRC-32C
        page[(int)selfOff + 0x23] = 0x28;
        BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan((int)selfOff + 0x24, 2), 4);
        BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan((int)selfOff + 0x26, 2), 8);
        ck.CopyTo(page.AsSpan((int)selfOff + 0x28, 4));
        return page;
    }

    private static byte[] BuildValidReFsCheckpointBytes(ulong lcn, Guid volSig, ulong vClock, IReadOnlyDictionary<int, ReFsPageReference> rootRefs)
    {
        var page = new byte[4096];
        "CHKP"u8.CopyTo(page.AsSpan(0, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(4, 4), 2u);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(8, 8), vClock);
        volSig.TryWriteBytes(page.AsSpan(0x10, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x20, 8), lcn);
        BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(0x54, 2), 3);
        BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(0x56, 2), 14);

        const uint listCount = 13;
        const uint listOff = 0xA8;
        const uint firstRootOff = 0xE0;
        const uint rootEntrySize = 0x30;
        const uint selfOff = firstRootOff + listCount * rootEntrySize;
        const uint selfLen = 0x30;

        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x58, 4), selfOff);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x5C, 4), selfLen);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x60, 8), vClock);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x68, 8), vClock);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x90, 4), listCount);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x94, 4), listOff);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x98, 4), listCount * 4);

        for (var i = 0; i < (int)listCount; i++)
        {
            var entryOff = firstRootOff + (uint)i * rootEntrySize;
            BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan((int)listOff + i * 4, 4), entryOff);
            if (rootRefs.TryGetValue(i, out var pr))
            {
                var dst = page.AsSpan((int)entryOff, (int)rootEntrySize);
                if (pr.RawBytes.Length >= 0x28)
                {
                    pr.RawBytes.AsSpan(0, Math.Min(pr.RawBytes.Length, (int)rootEntrySize)).CopyTo(dst);
                }
                else
                {
                    BinaryPrimitives.WriteUInt64LittleEndian(dst.Slice(0x00, 8), pr.Lcn0);
                    BinaryPrimitives.WriteUInt64LittleEndian(dst.Slice(0x08, 8), pr.Lcn1);
                    BinaryPrimitives.WriteUInt64LittleEndian(dst.Slice(0x10, 8), pr.Lcn2);
                    BinaryPrimitives.WriteUInt64LittleEndian(dst.Slice(0x18, 8), pr.Lcn3);
                    BinaryPrimitives.WriteUInt16LittleEndian(dst.Slice(0x20, 2), pr.Flags);
                    dst[0x22] = pr.ChecksumType;
                    dst[0x23] = pr.ChecksumOffsetInRef;
                    BinaryPrimitives.WriteUInt16LittleEndian(dst.Slice(0x24, 2), pr.ChecksumLength);
                    BinaryPrimitives.WriteUInt16LittleEndian(dst.Slice(0x26, 2), pr.ChecksumAllocatedLength);
                    pr.StoredChecksum.CopyTo(dst.Slice(0x28));
                }
            }
        }

        var ck = ReFsChecksums.ComputePageChecksum(ReFsChecksumAlgorithm.Crc32CStandard, page, (int)selfOff, (int)selfLen, skipRangeInsteadOfZeroFill: false);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan((int)selfOff, 8), lcn);
        page[(int)selfOff + 0x22] = 1;
        page[(int)selfOff + 0x23] = 0x28;
        BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan((int)selfOff + 0x24, 2), 4);
        BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan((int)selfOff + 0x26, 2), 8);
        ck.CopyTo(page.AsSpan((int)selfOff + 0x28, 4));
        return page;
    }

    private static void WriteSyntheticGpt(IVirtualBlockDevice dev, Guid diskGuid, Guid msrGuid, Guid dataGuid, ulong totalSectors)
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
        GptDiskLayout.MicrosoftReservedPartitionTypeGuid.TryWriteBytes(array.AsSpan(0, 16));
        msrGuid.TryWriteBytes(array.AsSpan(16, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(array.AsSpan(32, 8), 34UL);
        BinaryPrimitives.WriteUInt64LittleEndian(array.AsSpan(40, 8), 32767UL);
        Encoding.Unicode.GetBytes("Microsoft reserved partition").CopyTo(array.AsSpan(56));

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

    private static void WriteGptHeader(IVirtualBlockDevice dev, ulong myLba, ulong altLba, ulong firstUsable, ulong lastUsable, Guid diskGuid, ulong entryLba, uint arrayCrc)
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

    private static ReFsVbr MakeFakeVbr(ulong totalClusters) => new(
        SectorOffsetInVolume: 0, Signature: "ReFS", FsrsSignature: "FSRS", Length: 0x38,
        StoredChecksum: 0, ComputedChecksum: 0, TotalSectors: totalClusters * 8,
        BytesPerSector: 512, SectorsPerCluster: 8, MajorVersion: 3, MinorVersion: 14,
        VolumeSerialNumber: 1, BytesPerContainer: 64UL * 1024 * 1024, RawBytes: new byte[512]);

    // Independent 1-byte reference CRC implementations for bit-exact validation
    private static uint[] BuildReferenceCrc32Table(uint poly)
    {
        var t = new uint[256];
        for (uint i = 0; i < 256; i++)
        {
            var c = i;
            for (var b = 0; b < 8; b++) c = (c & 1) != 0 ? (c >> 1) ^ poly : c >> 1;
            t[i] = c;
        }
        return t;
    }

    private static ulong[] BuildReferenceCrc64Table(ulong poly)
    {
        var t = new ulong[256];
        for (ulong i = 0; i < 256; i++)
        {
            var c = i;
            for (var b = 0; b < 8; b++) c = (c & 1) != 0 ? (c >> 1) ^ poly : c >> 1;
            t[i] = c;
        }
        return t;
    }

    private static uint ComputeRefCrc32(ReadOnlySpan<byte> data, uint[] table, bool zeroInit)
    {
        var crc = zeroInit ? 0u : 0xFFFF_FFFFu;
        for (var i = 0; i < data.Length; i++) crc = table[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
        return zeroInit ? crc : ~crc;
    }

    private static ulong ComputeRefCrc64(ReadOnlySpan<byte> data, ulong[] table, bool zeroInit)
    {
        var crc = zeroInit ? 0UL : 0xFFFF_FFFF_FFFF_FFFFUL;
        for (var i = 0; i < data.Length; i++) crc = table[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
        return zeroInit ? crc : ~crc;
    }

    private sealed class RecordingBlockDevice : IVirtualBlockDevice
    {
        private readonly IVirtualBlockDevice _inner;
        public List<(ulong Offset, int Length)> Reads { get; } = [];

        public RecordingBlockDevice(IVirtualBlockDevice inner) => _inner = inner;
        public ulong VirtualDiskSizeBytes => _inner.VirtualDiskSizeBytes;
        public uint LogicalSectorSizeBytes => _inner.LogicalSectorSizeBytes;
        public uint PhysicalSectorSizeBytes => _inner.PhysicalSectorSizeBytes;
        public bool IsReadOnly => _inner.IsReadOnly;

        public void Read(ulong virtualOffset, Span<byte> destination)
        {
            Reads.Add((virtualOffset, destination.Length));
            _inner.Read(virtualOffset, destination);
        }

        public void Write(ulong virtualOffset, ReadOnlySpan<byte> source) => _inner.Write(virtualOffset, source);
        public void Flush() => _inner.Flush();
        public void Dispose() { }
    }

    private sealed class StubDetachedVolumeService : IVolumeService
    {
        public uint ParseDiskNumber(string physicalDrivePath) => 0;
        public DiskLayoutInfo GetDiskLayout(uint diskNumber) => throw new NotSupportedException();
        public IReadOnlyList<VolumeInfo> EnumerateVolumesForDisk(uint diskNumber, bool queryDevDrive = true) => [];
        public VolumeInfo? GetVolumeInfo(string volumeGuidOrRootPath, bool queryDevDrive = true) => null;
        public DevDriveStatus QueryDevDriveStatus(string? volumePath = null) => new(false, false, false, string.Empty);
        public IReadOnlyList<AutoAttachVirtualDiskEntry> GetAutoAttachVirtualDisks() => [];
        public AutoAttachVirtualDiskEntry? FindAutoAttachEntry(string vhdxPath) => null;
        public int CleanupStaleAutoAttachEntries(string vhdxPath, Guid? activeVirtualDiskId = null) => 0;
        public VolumeInfo InitializePartitionAndFormat(FormatDiskRequest request, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public string ReTrimVolume(string volumeGuidOrDrivePath, CancellationToken cancellationToken = default) => string.Empty;
        public void FlushAndDismountVolume(string volumeGuidPath) { }
        public PartitionSupportedSizeRange GetPartitionSupportedSize(uint diskNumber, uint partitionNumber, CancellationToken cancellationToken = default) => new(0, 0);
        public void ResizePartition(uint diskNumber, uint partitionNumber, ulong newSizeBytes, CancellationToken cancellationToken = default) { }
        public void TrustDevDrive(string volumePath, bool forceDismount = false, CancellationToken cancellationToken = default) { }
        public void AddMountPoint(string mountPointPath, string volumeGuidPath) { }
        public void RemoveMountPoint(string mountPointPath) { }
    }

    private sealed class StubNoLockInspector : IVolumeLockInspector
    {
        public VolumeOccupancyReport InspectVolumeOccupancy(VolumeInfo volume) =>
            new(volume.VolumeGuidPath, VolumeLockProbeStatus.Free, [], null);
        public IReadOnlyList<OccupyingProcessInfo> GetFileLockingProcesses(IReadOnlyList<string> filePaths) => [];
    }
}
