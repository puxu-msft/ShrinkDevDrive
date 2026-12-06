using System.Buffers.Binary;
using System.Text;
using System.Text.Json;
using ShrinkDevDrive.Core.InPlace;
using ShrinkDevDrive.Core.InPlace.Gpt;
using ShrinkDevDrive.Core.InPlace.ReFs;
using ShrinkDevDrive.Core.InPlace.Vhdx;
using ShrinkDevDrive.Core.VirtualDisk;
using ShrinkDevDrive.Tests.Infrastructure;

namespace ShrinkDevDrive.Tests;

/// <summary>
/// Post-production InPlace optimization regression suite covering:
/// 1) Adaptive Stage 1 checkpoint intervals (&lt;32: 1, 32..127: 8, &gt;=128: 16) with immediate pause flush;
/// 2) Sparse 4 MiB all-zero chunk skipping into unallocated VHDX target blocks while preserving mandatory
///    zero-overwrite + WAL pre-image logging for pre-existing FullyPresent target blocks;
/// 3) Fail-closed active-tx stale index pruning (pruning only provably absent expired/deleted-temp records,
///    never deleting live, corrupt, offline-volume, or access-error records).
/// </summary>
[Collection("ActiveTxIndexSerial")]
[Trait(TestLayers.TraitName, TestLayers.Unit)]
public sealed class PostProductionInPlaceOptimizationTests : IDisposable
{
    private const ulong OneMiB = 1024UL * 1024UL;
    private readonly string _tempDir;
    private readonly string _activeTxDir;
    private readonly string? _prevActiveTxDir;

    public PostProductionInPlaceOptimizationTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"ShrinkDevDrive-PostProd-{Guid.NewGuid():N}");
        _activeTxDir = Path.Combine(_tempDir, "active-tx-index");
        Directory.CreateDirectory(_tempDir);
        Directory.CreateDirectory(_activeTxDir);
        _prevActiveTxDir = FileIdentityHelper.ActiveTransactionIndexDirectoryOverrideForTest;
        FileIdentityHelper.ActiveTransactionIndexDirectoryOverrideForTest = _activeTxDir;
        FileIdentityHelper.PathExistenceProbeOverrideForTest = null;
    }

    public void Dispose()
    {
        FileIdentityHelper.PathExistenceProbeOverrideForTest = null;
        FileIdentityHelper.ActiveTransactionIndexDirectoryOverrideForTest = _prevActiveTxDir;
        if (Directory.Exists(_tempDir))
        {
            try { Directory.Delete(_tempDir, recursive: true); } catch { /* ignore */ }
        }
    }

    // =========================================================================
    // 1. Adaptive Stage 1 Checkpoint Interval Rules
    // =========================================================================

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void ResolveStage1CheckpointInterval_MatchesAdaptiveThresholdsAndHonorsExplicitOverride()
    {
        // < 32 containers => every 1
        Assert.Equal(1, ReFsInPlaceShrinker.ResolveStage1CheckpointInterval(0));
        Assert.Equal(1, ReFsInPlaceShrinker.ResolveStage1CheckpointInterval(1));
        Assert.Equal(1, ReFsInPlaceShrinker.ResolveStage1CheckpointInterval(15));
        Assert.Equal(1, ReFsInPlaceShrinker.ResolveStage1CheckpointInterval(31));

        // 32..127 containers => every 8
        Assert.Equal(8, ReFsInPlaceShrinker.ResolveStage1CheckpointInterval(32));
        Assert.Equal(8, ReFsInPlaceShrinker.ResolveStage1CheckpointInterval(33));
        Assert.Equal(8, ReFsInPlaceShrinker.ResolveStage1CheckpointInterval(64));
        Assert.Equal(8, ReFsInPlaceShrinker.ResolveStage1CheckpointInterval(127));

        // >= 128 containers => every 16
        Assert.Equal(16, ReFsInPlaceShrinker.ResolveStage1CheckpointInterval(128));
        Assert.Equal(16, ReFsInPlaceShrinker.ResolveStage1CheckpointInterval(129));
        Assert.Equal(16, ReFsInPlaceShrinker.ResolveStage1CheckpointInterval(541));
        Assert.Equal(16, ReFsInPlaceShrinker.ResolveStage1CheckpointInterval(4096));

        // Explicit positive override always wins; zero/negative falls back to adaptive rule
        Assert.Equal(1, ReFsInPlaceShrinker.ResolveStage1CheckpointInterval(541, checkpointIntervalOverride: 1));
        Assert.Equal(4, ReFsInPlaceShrinker.ResolveStage1CheckpointInterval(541, checkpointIntervalOverride: 4));
        Assert.Equal(25, ReFsInPlaceShrinker.ResolveStage1CheckpointInterval(10, checkpointIntervalOverride: 25));
        Assert.Equal(16, ReFsInPlaceShrinker.ResolveStage1CheckpointInterval(541, checkpointIntervalOverride: 0));
        Assert.Equal(8, ReFsInPlaceShrinker.ResolveStage1CheckpointInterval(64, checkpointIntervalOverride: -3));
    }

    // =========================================================================
    // 2. Sparse Zero-Chunk Skipping: NotPresent vs Pre-existing FullyPresent
    // =========================================================================

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void CopyContainerBandWithSparseZeroSkip_SkipsAllZero4MiBChunksIntoNotPresentTarget_WithoutAllocatingHostBlock()
    {
        var vhdxPath = Path.Combine(_tempDir, "sparse-notpresent-target.vhdx");
        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 256 * OneMiB, Dynamic: true));

        const ulong bandBytes = 64 * OneMiB;
        const ulong dstOff = 0;
        const ulong srcOff = 128 * OneMiB;

        var first4MiBPattern = new byte[4 * OneMiB];
        new Random(20261207).NextBytes(first4MiBPattern);

        using (var vhdx = VhdxRawDisk.OpenReadWrite(vhdxPath))
        {
            Assert.Equal(32u * (uint)OneMiB, vhdx.BlockSizeBytes);

            // Populate source band [128..192 MiB) so BOTH source 32 MiB blocks are FullyPresent on host:
            // - Block 4 [128..160 MiB): first 4 MiB non-zero, remaining 28 MiB all zeros
            // - Block 5 [160..192 MiB): force-allocated FullyPresent, then zeroed out (all 32 MiB zero on disk!)
            vhdx.Write(srcOff, first4MiBPattern);
            var tempMarker = new byte[4096];
            Array.Fill(tempMarker, (byte)0x7E);
            vhdx.Write(srcOff + 32 * OneMiB, tempMarker);
            Array.Clear(tempMarker);
            vhdx.Write(srcOff + 32 * OneMiB, tempMarker);
            vhdx.Flush();

            Assert.Equal(VhdxBatPayloadState.FullyPresent, vhdx.GetPayloadBlockMapping(4).State);
            Assert.Equal(VhdxBatPayloadState.FullyPresent, vhdx.GetPayloadBlockMapping(5).State);
            Assert.Equal(VhdxBatPayloadState.NotPresent, vhdx.GetPayloadBlockMapping(0).State);
            Assert.Equal(VhdxBatPayloadState.NotPresent, vhdx.GetPayloadBlockMapping(1).State);

            var hostLenBefore = vhdx.HostFileSizeBytes;
            var copyBuf = new byte[ReFsInPlaceShrinker.ContainerCopyChunkBytes];
            var (logicalProcessed, skippedZeroBytes, actualWriteBytes) =
                ReFsInPlaceShrinker.CopyContainerBandWithSparseZeroSkip(
                    vhdx,
                    srcOff,
                    dstOff,
                    bandBytes,
                    copyBuf);
            vhdx.Flush();

            Assert.Equal(bandBytes, logicalProcessed);
            Assert.Equal(4 * OneMiB, actualWriteBytes);
            Assert.Equal(60 * OneMiB, skippedZeroBytes);

            // Only block 0 (containing the non-zero 4 MiB) was allocated; block 1 remained NotPresent (0 host allocation)!
            Assert.Equal(VhdxBatPayloadState.FullyPresent, vhdx.GetPayloadBlockMapping(0).State);
            Assert.Equal(VhdxBatPayloadState.NotPresent, vhdx.GetPayloadBlockMapping(1).State);
            Assert.Equal(hostLenBefore + 32 * OneMiB, vhdx.HostFileSizeBytes);

            // Verify 100% byte-for-byte identity across the entire 64 MiB destination band
            var verifyBuf = new byte[4 * OneMiB];
            vhdx.Read(dstOff, verifyBuf);
            Assert.True(verifyBuf.AsSpan().SequenceEqual(first4MiBPattern));

            for (ulong off = 4 * OneMiB; off < bandBytes; off += 4 * OneMiB)
            {
                vhdx.Read(dstOff + off, verifyBuf);
                Assert.True(verifyBuf.AsSpan().IndexOfAnyExcept((byte)0) < 0, $"Expected all-zero destination slice at offset {off}.");
            }
        }
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void CopyContainerBandWithSparseZeroSkip_PreExistingFullyPresentTarget_StillWritesZerosAndPreservesWalRollback()
    {
        var vhdxPath = Path.Combine(_tempDir, "sparse-present-target.vhdx");
        var undoPath = vhdxPath + UndoJournal.DefaultFileExtension;
        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 256 * OneMiB, Dynamic: true));

        const ulong bandBytes = 64 * OneMiB;
        const ulong dstOff = 0;
        const ulong srcOff = 128 * OneMiB;

        var staleChunk = new byte[4 * OneMiB];
        Array.Fill(staleChunk, (byte)0xCC);
        var srcFirst4MiB = new byte[4 * OneMiB];
        Array.Fill(srcFirst4MiB, (byte)0x5A);

        using (var vhdx = VhdxRawDisk.OpenReadWrite(vhdxPath))
        {
            // Fill BOTH destination 32 MiB blocks (blocks 0 and 1) with stale non-zero 0xCC bytes
            for (ulong off = 0; off < bandBytes; off += (ulong)staleChunk.Length)
            {
                vhdx.Write(dstOff + off, staleChunk);
            }
            // Source block 4 [128..160 MiB): first 4 MiB = 0x5A, remaining 28 MiB = 0x00;
            // Source block 5 [160..192 MiB): stays NotPresent (logical all-zero)
            vhdx.Write(srcOff, srcFirst4MiB);
            vhdx.Flush();
        }

        var originalHostLen = (ulong)new FileInfo(vhdxPath).Length;
        using (var vhdx = VhdxRawDisk.OpenReadWrite(vhdxPath))
        {
            Assert.Equal(VhdxBatPayloadState.FullyPresent, vhdx.GetPayloadBlockMapping(0).State);
            Assert.Equal(VhdxBatPayloadState.FullyPresent, vhdx.GetPayloadBlockMapping(1).State);
            Assert.Equal(VhdxBatPayloadState.FullyPresent, vhdx.GetPayloadBlockMapping(4).State);
            Assert.Equal(VhdxBatPayloadState.NotPresent, vhdx.GetPayloadBlockMapping(5).State);

            var preHdr = vhdx.ActiveHeader;
            var txId = Guid.NewGuid();
            var txFileGuid = Guid.NewGuid();
            var txDataGuid = Guid.NewGuid();
            using var journal = UndoJournal.Create(
                undoPath,
                originalHostLen,
                targetVhdxPath: vhdxPath,
                transactionId: txId,
                journalKind: UndoJournalKind.Stage1Undo,
                targetFileIdentity: vhdx.FileIdentity,
                preSequenceNumber: preHdr.SequenceNumber,
                preFileWriteGuid: preHdr.FileWriteGuid,
                preDataWriteGuid: preHdr.DataWriteGuid,
                preLogGuid: preHdr.LogGuid,
                expectedPostFileWriteGuid: txFileGuid,
                expectedPostDataWriteGuid: txDataGuid,
                allowedMaxSequenceNumber: preHdr.SequenceNumber + 64);

            // Pre-journal destination blocks 0 and 1 raw host bytes + header pre-write barrier before overwriting
            vhdx.EnsurePreWriteGuidBarrier(
                dataContentChanging: true,
                onBeforeRawFileOverwrite: (hostOff, orig) => journal.RecordPreImage(hostOff, orig),
                onWalBarrier: () => journal.Flush(),
                explicitFileWriteGuid: txFileGuid,
                explicitDataWriteGuid: txDataGuid);

            var preBuf = new byte[4 * OneMiB];
            for (ulong blk = 0; blk < 2; blk++)
            {
                var map = vhdx.GetPayloadBlockMapping(blk);
                for (ulong sub = 0; sub < vhdx.BlockSizeBytes; sub += (ulong)preBuf.Length)
                {
                    vhdx.ReadRawHostFile(map.HostFileOffsetBytes + sub, preBuf);
                    journal.RecordPreImage(map.HostFileOffsetBytes + sub, preBuf);
                }
            }
            journal.Flush();

            var copyBuf = new byte[ReFsInPlaceShrinker.ContainerCopyChunkBytes];
            var (logicalProcessed, skippedZeroBytes, actualWriteBytes) =
                ReFsInPlaceShrinker.CopyContainerBandWithSparseZeroSkip(
                    vhdx,
                    srcOff,
                    dstOff,
                    bandBytes,
                    copyBuf);
            vhdx.FlushWithJournal(
                onBeforeRawFileOverwrite: (hostOff, orig) => journal.RecordPreImage(hostOff, orig),
                onWalBarrier: () => journal.Flush(),
                explicitFileWriteGuid: txFileGuid,
                explicitDataWriteGuid: txDataGuid);
            journal.SealAndFlush();

            // Pre-existing FullyPresent target blocks MUST NOT skip zero writes!
            Assert.Equal(bandBytes, logicalProcessed);
            Assert.Equal(0UL, skippedZeroBytes);
            Assert.Equal(bandBytes, actualWriteBytes);

            // Verify every stale 0xCC byte in [4..64 MiB) was cleanly overwritten to 0x00
            var verifyBuf = new byte[4 * OneMiB];
            vhdx.Read(dstOff, verifyBuf);
            Assert.True(verifyBuf.AsSpan().SequenceEqual(srcFirst4MiB));
            for (ulong off = 4 * OneMiB; off < bandBytes; off += 4 * OneMiB)
            {
                vhdx.Read(dstOff + off, verifyBuf);
                Assert.True(verifyBuf.AsSpan().IndexOfAnyExcept((byte)0) < 0, $"Stale non-zero bytes remained at offset {off}!");
            }
        }

        // Roll back via WAL and prove all original 0xCC bytes in blocks 0 & 1 are restored byte-for-byte
        var replayed = UndoJournal.Rollback(undoPath, vhdxPath);
        Assert.True(replayed > 0);
        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            var checkBuf = new byte[4 * OneMiB];
            for (ulong off = 0; off < bandBytes; off += 4 * OneMiB)
            {
                ro.Read(dstOff + off, checkBuf);
                Assert.True(checkBuf.AsSpan().SequenceEqual(staleChunk), $"WAL rollback did not restore original 0xCC at offset {off}.");
            }
        }
    }

    // =========================================================================
    // 3. End-to-End Synthetic ReFS 3.14 Shrink: Adaptive Interval 8 + Pause/Resume
    //    Immediate Flush + Sparse Skip Savings + Stale Target Zeroing + WAL Budget
    // =========================================================================

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Stage1AdaptiveInterval8_PauseImmediateFlush_SparseSkip_AndWalBudget_VerifyEndToEnd()
    {
        var vhdxPath = Path.Combine(_tempDir, "adaptive-34-containers.vhdx");
        var cpPath = ShrinkResumeCheckpoint.GetDefaultPath(vhdxPath);

        const ulong totalContainers = 96; // 96 * 64 MiB + 16 MiB MSR + GPT ~= 6.2 GiB virtual dynamic VHDX
        const ulong firstHighDataBand = 58;
        const int highDataCount = 34;     // 34 relocated containers => adaptive interval 8 (32..127)
        const ulong targetVirtualBytes = 3328UL * OneMiB; // 51 usable containers (fits bands 0..50, relocates all 34 high bands)

        var layout = CreateSyntheticMultiDataReFs314Vhdx(
            vhdxPath,
            totalContainers: totalContainers,
            firstHighDataBand: firstHighDataBand,
            highDataCount: highDataCount,
            prePopulateStaleLowBand: 4);

        ulong plannedWalBytes;
        IReadOnlyList<ReFsContainerRelocationPlan> plannedRelocations;
        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            var plan = new ReFsInPlaceShrinker().PlanOnDevice(ro, targetVirtualBytes);
            Assert.True(plan.CanProceed, string.Join(" | ", plan.Blockers));
            Assert.Equal(highDataCount, plan.ContainerRelocations.Count);
            plannedWalBytes = plan.EstimatedUndoJournalBytes;
            plannedRelocations = plan.ContainerRelocations;

            // Confirm low destination band 4's VHDX block is pre-existing FullyPresent (with stale 0xEE),
            // while later destination bands (e.g. band 12) are NotPresent.
            var band4Block = (layout.PartOffset + 4UL * 64 * OneMiB) / ro.BlockSizeBytes;
            var band12Block = (layout.PartOffset + 12UL * 64 * OneMiB) / ro.BlockSizeBytes;
            Assert.Equal(VhdxBatPayloadState.FullyPresent, ro.GetPayloadBlockMapping(band4Block).State);
            Assert.Equal(VhdxBatPayloadState.NotPresent, ro.GetPayloadBlockMapping(band12Block).State);
        }

        // Phase A: Pause immediately after container #3 even though adaptive interval is 8!
        using var pauseCts = new CancellationTokenSource();
        var pauseProgress = new SyncProgress<ReFsInPlaceShrinkProgress>(p =>
        {
            if (p.Phase == ReFsInPlaceShrinkPhase.RelocatingContainers && p.ContainersRelocated == 3)
            {
                pauseCts.Cancel();
            }
        });

        var pausedEx = Assert.Throws<ShrinkPausedException>(() =>
            new ReFsInPlaceShrinker().ShrinkVhdx(new ReFsInPlaceShrinkOptions(
                VhdxPath: vhdxPath,
                TargetVirtualDiskSizeBytes: targetVirtualBytes,
                CompactHostVhdxFile: false,
                CheckpointPath: cpPath,
                PauseToken: pauseCts.Token,
                Progress: pauseProgress)));

        Assert.Equal(3, pausedEx.Checkpoint.CompletedContainerCount);
        Assert.Equal(ShrinkResumePhase.Stage1RelocatingContainers, pausedEx.Checkpoint.Phase);

        // Phase B: Resume and record every Stage 1 container checkpoint boundary hit
        var checkpointHits = new List<int>();
        var result = new ReFsInPlaceShrinker().ResumeVhdx(new ReFsInPlaceResumeOptions(
            CheckpointPath: cpPath,
            FaultInjectionHook: hook =>
            {
                const string prefix = "AfterContainerCheckpoint:";
                if (hook.StartsWith(prefix, StringComparison.Ordinal)
                    && int.TryParse(hook.AsSpan(prefix.Length), out var completed))
                {
                    checkpointHits.Add(completed);
                }
            }));

        Assert.True(result.Succeeded);
        Assert.True(result.ResumedFromCheckpoint);
        Assert.Equal(3, result.SkippedAlreadyRelocatedContainers);
        Assert.Equal(highDataCount, result.ContainersRelocated);
        Assert.Equal(0, result.PostShrinkChecksumsFailed);

        // With 34 containers and adaptive interval 8, resuming from 3 must checkpoint strictly at 8, 16, 24, 32, 34!
        Assert.Equal([8, 16, 24, 32, 34], checkpointHits);

        // PlanOnDevice WAL budget must never underestimate actual peak Stage 1 WAL size
        Assert.True(
            plannedWalBytes >= result.Stage1UndoJournalPeakBytes,
            $"Planned WAL budget ({plannedWalBytes:N0} B) underestimated actual Stage 1 peak ({result.Stage1UndoJournalPeakBytes:N0} B).");

        // Sparse zero-chunk skipping must have recorded skipped zero-write bytes in notes
        Assert.Contains(result.Notes, n => n.Contains("skipped", StringComparison.OrdinalIgnoreCase) && n.Contains("all-zero bytes", StringComparison.OrdinalIgnoreCase));

        // Verify relocated payload integrity, stale band 4 zero-overwrite, AND untouched NotPresent trailing 32 MiB halves!
        using (var finalRo = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            var sigBuf = new byte[4096];
            var tailZeroCheck = new byte[4096];
            var unallocatedDestinationSecondHalves = 0;

            foreach (var reloc in plannedRelocations)
            {
                var dstBandStart = layout.PartOffset + reloc.DestinationBand * 64 * OneMiB;

                // First 4 KiB must match the container's unique source signature
                finalRo.Read(dstBandStart, sigBuf);
                var expectedTag = Encoding.ASCII.GetBytes($"POSTPROD-BAND-{reloc.SourceBand:D3}");
                Assert.True(
                    sigBuf.AsSpan(0, expectedTag.Length).SequenceEqual(expectedTag),
                    $"Relocated container 0x{reloc.ContainerId:X} (src {reloc.SourceBand} -> dst {reloc.DestinationBand}) signature mismatch.");

                // Mid-band and tail bytes must read strictly zero (proves stale 0xEE in band 4 was completely zeroed!)
                finalRo.Read(dstBandStart + 20 * OneMiB, tailZeroCheck);
                Assert.True(tailZeroCheck.AsSpan().IndexOfAnyExcept((byte)0) < 0, $"Non-zero residual data at +20 MiB in dst band {reloc.DestinationBand}.");

                finalRo.Read(dstBandStart + 40 * OneMiB, tailZeroCheck);
                Assert.True(tailZeroCheck.AsSpan().IndexOfAnyExcept((byte)0) < 0, $"Non-zero residual data at +40 MiB in dst band {reloc.DestinationBand}.");

                // With 16 MiB partition offset and 32 MiB VHDX blocks, bytes [16 MiB..48 MiB) of each 64 MiB band
                // form a dedicated full 32 MiB VHDX block that was 100% zero in source; for NotPresent destinations
                // this middle 32 MiB VHDX block MUST remain NotPresent (zero host allocation)!
                var midDedicatedBlk = (dstBandStart + 16 * OneMiB) / finalRo.BlockSizeBytes;
                if (finalRo.GetPayloadBlockMapping(midDedicatedBlk).State == VhdxBatPayloadState.NotPresent)
                {
                    unallocatedDestinationSecondHalves++;
                }
            }

            // At least 30 of the 34 relocated bands' dedicated all-zero 32 MiB middle blocks remained unallocated!
            Assert.True(
                unallocatedDestinationSecondHalves >= 30,
                $"Expected sparse zero-chunk skip to keep >=30 all-zero 32 MiB destination blocks NotPresent, actual={unallocatedDestinationSecondHalves}.");
        }
    }

    // =========================================================================
    // 4. Fail-Closed Active-Transaction Index Pruning
    // =========================================================================

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void PruneStaleActiveTransactionRecords_PrunesOnlyProvablyAbsentExpiredOrDeletedTemp_PreservesAllLiveAndCorrupt()
    {
        var now = DateTimeOffset.UtcNow;
        var expiredTs = now - TimeSpan.FromHours(2);
        var freshTs = now - TimeSpan.FromSeconds(10);

        // Case 1: Expired (>30m) record in an EXISTING directory (so deletedTempDir == false)
        // where ALL 5 referenced files are absent => MUST PRUNE strictly via grace period!
        var existingEmptyDir = Path.Combine(_tempDir, "existing-empty");
        Directory.CreateDirectory(existingEmptyDir);
        var idExpiredStale = new FileIdentityInfo(0xAA01, 1001, 0);
        var expiredStaleIndex = WriteRawActiveTxRecord(
            idExpiredStale,
            originalVhdx: Path.Combine(existingEmptyDir, "expired.vhdx"),
            workingVhdx: Path.Combine(existingEmptyDir, "expired.shrink-inprogress.vhdx"),
            checkpoint: Path.Combine(existingEmptyDir, "expired.vhdx.shrink-resume.json"),
            undo: Path.Combine(existingEmptyDir, "expired.vhdx.shrink-undo"),
            miniUndo: Path.Combine(existingEmptyDir, "expired.vhdx.shrink-compact-undo"),
            updatedUtc: expiredTs);

        // Case 2: Fresh (10s old, within grace) record inside an explicitly deleted subdirectory under %TEMP%
        // with all 5 paths absent => MUST PRUNE strictly via deleted-temp-subdirectory rule!
        var deletedTempSubDir = Path.Combine(Path.GetTempPath(), $"ShrinkDevDrive-DeletedTempSub-{Guid.NewGuid():N}");
        Directory.CreateDirectory(deletedTempSubDir);
        Directory.Delete(deletedTempSubDir);
        var idDeletedTemp = new FileIdentityInfo(0xAA02, 1002, 0);
        var deletedTempIndex = WriteRawActiveTxRecord(
            idDeletedTemp,
            originalVhdx: Path.Combine(deletedTempSubDir, "temp-test.vhdx"),
            workingVhdx: Path.Combine(deletedTempSubDir, "temp-test.vhdx"),
            checkpoint: Path.Combine(deletedTempSubDir, "temp-test.vhdx.shrink-resume.json"),
            undo: Path.Combine(deletedTempSubDir, "temp-test.vhdx.shrink-undo"),
            miniUndo: Path.Combine(deletedTempSubDir, "temp-test.vhdx.shrink-compact-undo"),
            updatedUtc: freshTs);

        // Case 3: Fresh (10s old) record in EXISTING directory where all 5 files are absent => MUST PRESERVE (within grace period!)
        var idFreshWithinGrace = new FileIdentityInfo(0xAA03, 1003, 0);
        var freshGraceIndex = WriteRawActiveTxRecord(
            idFreshWithinGrace,
            originalVhdx: Path.Combine(existingEmptyDir, "fresh.vhdx"),
            workingVhdx: Path.Combine(existingEmptyDir, "fresh.vhdx"),
            checkpoint: Path.Combine(existingEmptyDir, "fresh.vhdx.shrink-resume.json"),
            undo: Path.Combine(existingEmptyDir, "fresh.vhdx.shrink-undo"),
            miniUndo: null,
            updatedUtc: freshTs);

        // Cases 4..8: Expired (>2h) records where ANY ONE of the 5 artifacts still exists => ALL MUST BE PRESERVED!
        var liveDir = Path.Combine(_tempDir, "live-artifacts");
        Directory.CreateDirectory(liveDir);
        var liveOrig = Path.Combine(liveDir, "orig.vhdx");
        var liveWork = Path.Combine(liveDir, "work.vhdx");
        var liveCp = Path.Combine(liveDir, "cp.json");
        var liveUndo = Path.Combine(liveDir, "undo.wal");
        var liveMini = Path.Combine(liveDir, "mini.wal");
        File.WriteAllText(liveOrig, "x");
        File.WriteAllText(liveWork, "x");
        File.WriteAllText(liveCp, "x");
        File.WriteAllText(liveUndo, "x");
        File.WriteAllText(liveMini, "x");

        var missingBase = Path.Combine(existingEmptyDir, "absent");
        var liveOrigIndex = WriteRawActiveTxRecord(new FileIdentityInfo(0xAA04, 1004, 0), liveOrig, missingBase + ".w", missingBase + ".c", missingBase + ".u", missingBase + ".m", expiredTs);
        var liveWorkIndex = WriteRawActiveTxRecord(new FileIdentityInfo(0xAA05, 1005, 0), missingBase + ".o", liveWork, missingBase + ".c", missingBase + ".u", missingBase + ".m", expiredTs);
        var liveCpIndex = WriteRawActiveTxRecord(new FileIdentityInfo(0xAA06, 1006, 0), missingBase + ".o", missingBase + ".w", liveCp, missingBase + ".u", missingBase + ".m", expiredTs);
        var liveUndoIndex = WriteRawActiveTxRecord(new FileIdentityInfo(0xAA07, 1007, 0), missingBase + ".o", missingBase + ".w", missingBase + ".c", liveUndo, missingBase + ".m", expiredTs);
        var liveMiniIndex = WriteRawActiveTxRecord(new FileIdentityInfo(0xAA08, 1008, 0), missingBase + ".o", missingBase + ".w", missingBase + ".c", missingBase + ".u", liveMini, expiredTs);

        // Case 9: Corrupt JSON and filename-mismatched record => MUST BE PRESERVED fail-closed!
        var corruptIndex = Path.Combine(_activeTxDir, "tx-deadbeef00000000000000000000000000000000000000000000000000000000.json");
        File.WriteAllText(corruptIndex, "{not valid json");
        File.SetLastWriteTimeUtc(corruptIndex, expiredTs.UtcDateTime);

        var mismatchedIndex = Path.Combine(_activeTxDir, "tx-1111111111111111111111111111111111111111111111111111111111111111.json");
        var mismatchRec = new ActiveFileTransactionRecord(
            ActiveFileTransactionRecord.CurrentVersion,
            Guid.NewGuid(),
            0xAA09,
            1009,
            0,
            Path.Combine(deletedTempSubDir, "mismatch.vhdx"),
            Path.Combine(deletedTempSubDir, "mismatch.vhdx"),
            Path.Combine(deletedTempSubDir, "mismatch.cp"),
            Path.Combine(deletedTempSubDir, "mismatch.undo"),
            null,
            expiredTs,
            expiredTs);
        File.WriteAllText(mismatchedIndex, JsonSerializer.Serialize(mismatchRec, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase }));
        File.SetLastWriteTimeUtc(mismatchedIndex, expiredTs.UtcDateTime);

        var pruned = FileIdentityHelper.PruneStaleActiveTransactionRecords(gracePeriod: TimeSpan.FromMinutes(30), nowUtc: now);

        Assert.Equal(2, pruned);
        Assert.False(File.Exists(expiredStaleIndex));
        Assert.False(File.Exists(deletedTempIndex));

        Assert.True(File.Exists(freshGraceIndex));
        Assert.True(File.Exists(liveOrigIndex));
        Assert.True(File.Exists(liveWorkIndex));
        Assert.True(File.Exists(liveCpIndex));
        Assert.True(File.Exists(liveUndoIndex));
        Assert.True(File.Exists(liveMiniIndex));
        Assert.True(File.Exists(corruptIndex));
        Assert.True(File.Exists(mismatchedIndex));
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void PruneStaleActiveTransactionRecords_NeverPrunesOnAccessErrorOrOfflineDriveRoot()
    {
        var now = DateTimeOffset.UtcNow;
        var expiredTs = now - TimeSpan.FromHours(3);

        var onlineRoot = Path.GetPathRoot(_tempDir)!;
        var deniedUndoPath = Path.Combine(_tempDir, "acl-denied", "disk.vhdx.shrink-undo");
        var notReadyOrigPath = Path.Combine(_tempDir, "not-ready", "disk.vhdx");
        var offlineDriveOrigPath = @"Q:\DetachedUsb\disk.vhdx";
        var provablyAbsentDir = Path.Combine(_tempDir, "provably-gone");

        var idxAccessDenied = WriteRawActiveTxRecord(
            new FileIdentityInfo(0xBB01, 2001, 0),
            Path.Combine(_tempDir, "acl-denied", "disk.vhdx"),
            Path.Combine(_tempDir, "acl-denied", "disk.vhdx"),
            Path.Combine(_tempDir, "acl-denied", "disk.cp"),
            deniedUndoPath,
            null,
            expiredTs);

        var idxNotReady = WriteRawActiveTxRecord(
            new FileIdentityInfo(0xBB02, 2002, 0),
            notReadyOrigPath,
            Path.Combine(_tempDir, "not-ready", "disk.work"),
            Path.Combine(_tempDir, "not-ready", "disk.cp"),
            Path.Combine(_tempDir, "not-ready", "disk.undo"),
            null,
            expiredTs);

        var idxOfflineDrive = WriteRawActiveTxRecord(
            new FileIdentityInfo(0xBB03, 2003, 0),
            offlineDriveOrigPath,
            offlineDriveOrigPath,
            offlineDriveOrigPath + ".shrink-resume.json",
            offlineDriveOrigPath + ".shrink-undo",
            null,
            expiredTs);

        var idxProvablyAbsent = WriteRawActiveTxRecord(
            new FileIdentityInfo(0xBB04, 2004, 0),
            Path.Combine(provablyAbsentDir, "gone.vhdx"),
            Path.Combine(provablyAbsentDir, "gone.vhdx"),
            Path.Combine(provablyAbsentDir, "gone.cp"),
            Path.Combine(provablyAbsentDir, "gone.undo"),
            null,
            expiredTs);

        var fullActiveTxDir = Path.GetFullPath(_activeTxDir);
        var fullDeniedUndo = Path.GetFullPath(deniedUndoPath);
        var fullNotReadyOrig = Path.GetFullPath(notReadyOrigPath);
        var fullOnlineRoot = Path.GetFullPath(onlineRoot);

        try
        {
            FileIdentityHelper.PathExistenceProbeOverrideForTest = path =>
            {
                if (string.Equals(path, fullActiveTxDir, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(path, fullOnlineRoot, StringComparison.OrdinalIgnoreCase))
                {
                    return (FileIdentityHelper.PathExistenceProbeResult.ExistsDirectory, 0);
                }
                if (path.StartsWith(fullActiveTxDir + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                {
                    return File.Exists(path)
                        ? (FileIdentityHelper.PathExistenceProbeResult.ExistsFile, 0)
                        : (FileIdentityHelper.PathExistenceProbeResult.NotFound, FileIdentityHelper.ErrorFileNotFound);
                }
                if (string.Equals(path, fullDeniedUndo, StringComparison.OrdinalIgnoreCase))
                {
                    return (FileIdentityHelper.PathExistenceProbeResult.AccessOrIoError, FileIdentityHelper.ErrorAccessDenied);
                }
                if (string.Equals(path, fullNotReadyOrig, StringComparison.OrdinalIgnoreCase))
                {
                    return (FileIdentityHelper.PathExistenceProbeResult.AccessOrIoError, 21); // ERROR_NOT_READY
                }
                if (path.StartsWith(@"Q:\", StringComparison.OrdinalIgnoreCase))
                {
                    // Simulate unmounted/offline drive Q:\ returning ERROR_PATH_NOT_FOUND for root and child paths
                    return (FileIdentityHelper.PathExistenceProbeResult.NotFound, FileIdentityHelper.ErrorPathNotFound);
                }
                return (FileIdentityHelper.PathExistenceProbeResult.NotFound, FileIdentityHelper.ErrorFileNotFound);
            };

            var pruned = FileIdentityHelper.PruneStaleActiveTransactionRecords(gracePeriod: TimeSpan.FromMinutes(30), nowUtc: now);

            Assert.Equal(1, pruned);
            Assert.True(File.Exists(idxAccessDenied));
            Assert.True(File.Exists(idxNotReady));
            Assert.True(File.Exists(idxOfflineDrive));
            Assert.False(File.Exists(idxProvablyAbsent));
        }
        finally
        {
            FileIdentityHelper.PathExistenceProbeOverrideForTest = null;
        }
    }

    // =========================================================================
    // Test Helpers
    // =========================================================================

    private string WriteRawActiveTxRecord(
        FileIdentityInfo id,
        string originalVhdx,
        string workingVhdx,
        string checkpoint,
        string undo,
        string? miniUndo,
        DateTimeOffset updatedUtc)
    {
        var rec = new ActiveFileTransactionRecord(
            Version: ActiveFileTransactionRecord.CurrentVersion,
            TransactionId: Guid.NewGuid(),
            VolumeSerialNumber: id.VolumeSerialNumber,
            FileIdLow: id.FileIdLow,
            FileIdHigh: id.FileIdHigh,
            OriginalVhdxPath: originalVhdx,
            WorkingVhdxPath: workingVhdx,
            CheckpointPath: checkpoint,
            UndoJournalPath: undo,
            MiniUndoJournalPath: miniUndo,
            CreatedUtc: updatedUtc,
            UpdatedUtc: updatedUtc);

        var path = FileIdentityHelper.GetActiveTransactionIndexPath(id);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var json = JsonSerializer.Serialize(rec, new JsonSerializerOptions
        {
            WriteIndented = true,
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase
        });
        File.WriteAllText(path, json);
        File.SetLastWriteTimeUtc(path, updatedUtc.UtcDateTime);
        return path;
    }

    private readonly record struct SyntheticLayoutInfo(ulong PartOffset, ulong PartLength);

    private static SyntheticLayoutInfo CreateSyntheticMultiDataReFs314Vhdx(
        string vhdxPath,
        ulong totalContainers,
        ulong firstHighDataBand,
        int highDataCount,
        ulong prePopulateStaleLowBand)
    {
        const uint sectorSize = 512;
        const uint clusterSize = 4096;
        const uint cpc = 16384;
        const ulong partStartLba = 32768UL; // 16 MiB standard Windows MSR offset
        const ulong partOffset = partStartLba * sectorSize;

        var virtualDiskBytes = checked(partOffset + totalContainers * 64UL * OneMiB + 64UL * OneMiB);
        var totalDiskSectors = virtualDiskBytes / sectorSize;
        var partSectors = (totalDiskSectors - 34) - partStartLba + 1;
        var partLength = partSectors * sectorSize;
        var totalClusters = totalContainers * cpc;
        var totalVolumeSectors = totalClusters * (clusterSize / sectorSize);

        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, virtualDiskBytes, Dynamic: true));
        using var vhdx = VhdxRawDisk.OpenReadWrite(vhdxPath);
        WriteSyntheticGpt(vhdx, Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), totalDiskSectors);

        const uint volSigU32 = 0x7A1B2C3Du;
        var volSigGuid = new Guid("11223344-5566-7788-99AA-BBCCDDEEFF00");
        var supbGuid = new Guid("AABBCCDD-EEFF-0011-2233-445566778899");
        const ulong vClock = 100UL;

        var lastHighDataBandExclusive = firstHighDataBand + (ulong)highDataCount;
        var lastBand = totalContainers - 1;
        var chkp0Lcn = 3UL * cpc + 0x20;
        var chkp1Lcn = 3UL * cpc + 0x40;

        var ctRows = new List<ReFsBuiltLeafRow>((int)totalContainers);
        for (ulong b = 0; b < totalContainers; b++)
        {
            var cid = b + 1;
            var f14 = b switch
            {
                0 or 3 => 0x0001u,
                1 => 0x4001u,
                2 => 0x4200u,
                _ when b >= firstHighDataBand && b < lastHighDataBandExclusive => 0x4000u,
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

        // Pre-populate a free low destination band with stale 0xEE bytes so its VHDX blocks are FullyPresent
        var stalePage = new byte[4096];
        Array.Fill(stalePage, (byte)0xEE);
        var staleBandOff = partOffset + prePopulateStaleLowBand * cpc * clusterSize;
        vhdx.Write(staleBandOff, stalePage);
        vhdx.Write(staleBandOff + 20 * OneMiB, stalePage);
        vhdx.Write(staleBandOff + 40 * OneMiB, stalePage);

        // Write a unique 4 KiB signature at offset 0 of each high data container (leaving rest of 64 MiB sparse zero)
        var marker = new byte[4096];
        for (ulong b = firstHighDataBand; b < lastHighDataBandExclusive; b++)
        {
            Array.Clear(marker);
            Encoding.ASCII.GetBytes($"POSTPROD-BAND-{b:D3}").CopyTo(marker, 0);
            vhdx.Write(partOffset + b * cpc * clusterSize, marker);
        }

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
        foreach (var p in builtCt7.AllPages.Concat(builtCt8.AllPages))
        {
            vhdx.Write(partOffset + p.PhysicalLcn * clusterSize, p.RawPage);
        }

        var saPageSlot = AllocSaPage();
        var saRows = new List<ReFsBuiltLeafRow> { MakeBitmapAllocatorRow(1UL * cpc, cpc, saBitmap, rowField14: 0x0118) };
        var saDesc = MakeAllocatorRootDescriptor(cpc, cpc - (ulong)nextSaOff, 0);
        var builtSa = ReFsBPlusTreeBuilder.Build(saRows, saDesc, ReFsTreeKind.Allocator, volSigU32, vClock, ReFsVolumeReader.SmallAllocatorTableId, () => saPageSlot);
        foreach (var p in builtSa.AllPages) vhdx.Write(partOffset + p.PhysicalLcn * clusterSize, p.RawPage);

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

        var minimalDesc = new byte[0x50];
        BinaryPrimitives.WriteUInt32LittleEndian(minimalDesc.AsSpan(0, 4), (uint)minimalDesc.Length);

        var builtObj = ReFsBPlusTreeBuilder.Build([], minimalDesc, ReFsTreeKind.Generic, volSigU32, vClock, 0x02, AllocCaPage);
        var builtSchema = ReFsBPlusTreeBuilder.Build([], minimalDesc, ReFsTreeKind.Generic, volSigU32, vClock, 0x01, AllocCaPage);
        var builtParentChild = ReFsBPlusTreeBuilder.Build([], minimalDesc, ReFsTreeKind.Generic, volSigU32, vClock, 0x03, AllocCaPage);
        foreach (var p in builtObj.AllPages.Concat(builtSchema.AllPages).Concat(builtParentChild.AllPages))
        {
            vhdx.Write(partOffset + p.PhysicalLcn * clusterSize, p.RawPage);
        }

        var r11Key = new byte[16];
        BinaryPrimitives.WriteUInt64LittleEndian(r11Key.AsSpan(8, 8), totalClusters);
        var r11Val = new byte[24];
        r11Key.CopyTo(r11Val, 0);
        var builtR11 = ReFsBPlusTreeBuilder.Build([new ReFsBuiltLeafRow(r11Key, r11Val)], minimalDesc, ReFsTreeKind.Generic, volSigU32, vClock, 0x0F, AllocCaPage);
        foreach (var p in builtR11.AllPages) vhdx.Write(partOffset + p.PhysicalLcn * clusterSize, p.RawPage);

        var builtCi = ReFsBPlusTreeBuilder.Build([], minimalDesc, ReFsTreeKind.Generic, volSigU32, vClock, ReFsVolumeReader.ContainerIndexTableId, AllocCaPage);
        foreach (var p in builtCi.AllPages) vhdx.Write(partOffset + p.PhysicalLcn * clusterSize, p.RawPage);

        var band0Bm = new byte[2048];
        for (var bit = 0; bit < 0x20; bit++) band0Bm[bit >> 3] |= (byte)(1 << (bit & 7));
        var band3Bm = new byte[2048];
        for (var bit = 0x20; bit < 0x24; bit++) band3Bm[bit >> 3] |= (byte)(1 << (bit & 7));
        for (var bit = 0x40; bit < 0x44; bit++) band3Bm[bit >> 3] |= (byte)(1 << (bit & 7));
        var lastBandBm = new byte[2048];
        for (var bit = (int)cpc - 4; bit < (int)cpc; bit++) lastBandBm[bit >> 3] |= (byte)(1 << (bit & 7));

        var freeBeforeHigh = firstHighDataBand - 4;
        var freeAfterHigh = lastBand - lastHighDataBandExclusive;
        var medRows = new List<ReFsBuiltLeafRow>
        {
            MakeBitmapAllocatorRow(0UL, cpc, band0Bm, rowField14: 0x0218, pinned16: 0x20),
            MakeShortRunAllocatorRow(1UL * cpc, 2UL * cpc, freeSat: 0, m12: 2, m14: 0x0200, m16: 0xFFFF),
            MakeBitmapAllocatorRow(3UL * cpc, cpc, band3Bm, rowField14: 0x0218, pinned16: 8),
            MakeShortRunAllocatorRow(4UL * cpc, freeBeforeHigh * cpc, freeSat: 0xFFFF, m12: 2, m14: 0x0200, m16: 0),
            MakeShortRunAllocatorRow(firstHighDataBand * cpc, (ulong)highDataCount * cpc, freeSat: 0, m12: 2, m14: 0x0200, m16: 0),
        };
        if (freeAfterHigh > 0)
        {
            medRows.Add(MakeShortRunAllocatorRow(lastHighDataBandExclusive * cpc, freeAfterHigh * cpc, freeSat: 0xFFFF, m12: 2, m14: 0x0200, m16: 0));
        }
        medRows.Add(MakeBitmapAllocatorRow(lastBand * cpc, cpc, lastBandBm, rowField14: 0x0218, pinned16: 4));

        var totalFreeClusters = (freeBeforeHigh + freeAfterHigh) * cpc
            + (cpc - 0x20)
            + (cpc - 8)
            + (cpc - 4);
        var medDesc = MakeAllocatorRootDescriptor(totalClusters, totalFreeClusters, 2UL * cpc + 0x20 + 8 + 4);
        var builtMed = ReFsBPlusTreeBuilder.Build(medRows, medDesc, ReFsTreeKind.Allocator, volSigU32, vClock, ReFsVolumeReader.MediumAllocatorTableId, AllocCaPage);
        foreach (var p in builtMed.AllPages) vhdx.Write(partOffset + p.PhysicalLcn * clusterSize, p.RawPage);

        var caPageSlot = AllocCaPage();
        var caRows = new List<ReFsBuiltLeafRow> { MakeBitmapAllocatorRow(2UL * cpc, cpc, caBitmap, rowField14: 0x0118) };
        var caDesc = MakeAllocatorRootDescriptor(cpc, cpc - (ulong)nextCaOff, 0);
        var builtCa = ReFsBPlusTreeBuilder.Build(caRows, caDesc, ReFsTreeKind.Allocator, volSigU32, vClock, ReFsVolumeReader.ContainerAllocatorTableId, () => caPageSlot);
        foreach (var p in builtCa.AllPages) vhdx.Write(partOffset + p.PhysicalLcn * clusterSize, p.RawPage);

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

        vhdx.Write(partOffset + chkp0Lcn * clusterSize, BuildValidReFsCheckpointBytes(chkp0Lcn, volSigGuid, vClock, rootRefs));
        vhdx.Write(partOffset + chkp1Lcn * clusterSize, BuildValidReFsCheckpointBytes(chkp1Lcn, volSigGuid, vClock + 1, rootRefs));

        vhdx.Write(partOffset + ReFsVolumeReader.PrimarySuperblockLcn * clusterSize, BuildValidReFsSuperblockBytes(ReFsVolumeReader.PrimarySuperblockLcn, volSigGuid, supbGuid, chkp0Lcn, chkp1Lcn, volSigU32));
        vhdx.Write(partOffset + (totalClusters - 2) * clusterSize, BuildValidReFsSuperblockBytes(totalClusters - 2, volSigGuid, supbGuid, chkp0Lcn, chkp1Lcn, volSigU32));
        vhdx.Write(partOffset + (totalClusters - 3) * clusterSize, BuildValidReFsSuperblockBytes(totalClusters - 3, volSigGuid, supbGuid, chkp0Lcn, chkp1Lcn, volSigU32));

        var vbrBytes = BuildValidReFsVbrBytes(totalVolumeSectors);
        vhdx.Write(partOffset, vbrBytes);
        vhdx.Write(partOffset + (totalVolumeSectors - 1) * sectorSize, vbrBytes);
        vhdx.Flush();

        return new SyntheticLayoutInfo(partOffset, partLength);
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

    private static byte[] BuildValidReFsCheckpointBytes(ulong physLcn, Guid volSig, ulong vClock, Dictionary<int, ReFsPageReference> rootRefs)
    {
        var page = new byte[4096];
        "CHKP"u8.CopyTo(page.AsSpan(0, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(4, 4), 2u);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(8, 8), vClock);
        volSig.TryWriteBytes(page.AsSpan(0x10, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x20, 8), physLcn);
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
            if (rootRefs.TryGetValue(i, out var pr) && pr.RawBytes.Length >= 0x30)
            {
                pr.RawBytes.AsSpan(0, 0x30).CopyTo(page.AsSpan((int)entryOff, 0x30));
            }
        }

        page.AsSpan((int)selfOff, (int)selfLen).Clear();
        var crc = ReFsChecksums.ComputeCrc32C(page, zeroInit: false);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan((int)selfOff, 8), physLcn);
        page[(int)selfOff + 0x22] = 1;
        page[(int)selfOff + 0x23] = 0x28;
        BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan((int)selfOff + 0x24, 2), 4);
        BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan((int)selfOff + 0x26, 2), 8);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan((int)selfOff + 0x28, 4), crc);
        return page;
    }

    private static byte[] BuildValidReFsSuperblockBytes(ulong physLcn, Guid volSig, Guid supbGuid, ulong chkp0Lcn, ulong chkp1Lcn, uint volSigU32)
    {
        var page = new byte[4096];
        "SUPB"u8.CopyTo(page.AsSpan(0, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(4, 4), 2u);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x0C, 4), volSigU32);
        volSig.TryWriteBytes(page.AsSpan(0x10, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x20, 8), physLcn);
        supbGuid.TryWriteBytes(page.AsSpan(0x50, 16));
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x70, 4), 0x80u);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x74, 4), 2u);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x78, 4), 0xA0u);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x7C, 4), 0x30u);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x80, 8), chkp0Lcn);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x88, 8), chkp1Lcn);

        page.AsSpan(0xA0, 0x30).Clear();
        var crc = ReFsChecksums.ComputeCrc32C(page, zeroInit: false);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0xA0, 8), physLcn);
        page[0xA0 + 0x22] = 1;
        page[0xA0 + 0x23] = 8;
        BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(0xA0 + 0x24, 2), 4);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0xA0 + 0x28, 4), crc);
        return page;
    }

    private static byte[] BuildValidReFsVbrBytes(ulong totalVolumeSectors)
    {
        var vbr = new byte[512];
        "ReFS"u8.CopyTo(vbr.AsSpan(3, 4));
        "FSRS"u8.CopyTo(vbr.AsSpan(0x10, 4));
        BinaryPrimitives.WriteUInt16LittleEndian(vbr.AsSpan(0x14, 2), 512);
        BinaryPrimitives.WriteUInt64LittleEndian(vbr.AsSpan(0x18, 8), totalVolumeSectors);
        BinaryPrimitives.WriteUInt32LittleEndian(vbr.AsSpan(0x20, 4), 512);
        BinaryPrimitives.WriteUInt32LittleEndian(vbr.AsSpan(0x24, 4), 8);
        vbr[0x28] = 3;
        vbr[0x29] = 14;
        BinaryPrimitives.WriteUInt64LittleEndian(vbr.AsSpan(0x38, 8), 0x1122334455667788UL);
        BinaryPrimitives.WriteUInt64LittleEndian(vbr.AsSpan(0x40, 8), 64UL * 1024 * 1024);
        vbr[510] = 0x55;
        vbr[511] = 0xAA;
        var ck = ReFsChecksums.ComputeVbrChecksum(vbr, 512);
        BinaryPrimitives.WriteUInt16LittleEndian(vbr.AsSpan(0x16, 2), ck);
        return vbr;
    }

    private static void WriteSyntheticGpt(VhdxRawDisk vhdx, Guid diskGuid, Guid partGuid, Guid msrGuid, ulong totalSectors)
    {
        const int sectorSize = 512;
        var mbr = new byte[sectorSize];
        mbr[446 + 4] = 0xEE;
        BinaryPrimitives.WriteUInt32LittleEndian(mbr.AsSpan(446 + 8, 4), 1u);
        BinaryPrimitives.WriteUInt32LittleEndian(mbr.AsSpan(446 + 12, 4), (uint)Math.Min(0xFFFF_FFFFUL, totalSectors - 1));
        mbr[510] = 0x55;
        mbr[511] = 0xAA;
        vhdx.Write(0, mbr);

        var array = new byte[128 * 128];
        new Guid("E3C9E316-0B5C-4DB8-817D-F92DF00215AE").TryWriteBytes(array.AsSpan(0, 16));
        msrGuid.TryWriteBytes(array.AsSpan(16, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(array.AsSpan(32, 8), 34UL);
        BinaryPrimitives.WriteUInt64LittleEndian(array.AsSpan(40, 8), 32767UL);

        GptDiskLayout.BasicDataPartitionTypeGuid.TryWriteBytes(array.AsSpan(128, 16));
        partGuid.TryWriteBytes(array.AsSpan(128 + 16, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(array.AsSpan(128 + 32, 8), 32768UL);
        BinaryPrimitives.WriteUInt64LittleEndian(array.AsSpan(128 + 40, 8), totalSectors - 34);

        var arrayCrc = GptDiskParser.ComputeIeeeCrc32(array);
        vhdx.Write(2UL * sectorSize, array);
        vhdx.Write((totalSectors - 33) * sectorSize, array);

        byte[] BuildHdr(ulong myLba, ulong altLba, ulong arrayLba)
        {
            var h = new byte[sectorSize];
            "EFI PART"u8.CopyTo(h.AsSpan(0, 8));
            BinaryPrimitives.WriteUInt32LittleEndian(h.AsSpan(8, 4), 0x00010000u);
            BinaryPrimitives.WriteUInt32LittleEndian(h.AsSpan(12, 4), 92u);
            BinaryPrimitives.WriteUInt64LittleEndian(h.AsSpan(24, 8), myLba);
            BinaryPrimitives.WriteUInt64LittleEndian(h.AsSpan(32, 8), altLba);
            BinaryPrimitives.WriteUInt64LittleEndian(h.AsSpan(40, 8), 34UL);
            BinaryPrimitives.WriteUInt64LittleEndian(h.AsSpan(48, 8), totalSectors - 34);
            diskGuid.TryWriteBytes(h.AsSpan(56, 16));
            BinaryPrimitives.WriteUInt64LittleEndian(h.AsSpan(72, 8), arrayLba);
            BinaryPrimitives.WriteUInt32LittleEndian(h.AsSpan(80, 4), 128u);
            BinaryPrimitives.WriteUInt32LittleEndian(h.AsSpan(84, 4), 128u);
            BinaryPrimitives.WriteUInt32LittleEndian(h.AsSpan(88, 4), arrayCrc);
            var crc = GptDiskParser.ComputeGptHeaderCrc32(h, 92);
            BinaryPrimitives.WriteUInt32LittleEndian(h.AsSpan(16, 4), crc);
            return h;
        }

        vhdx.Write(1UL * sectorSize, BuildHdr(1, totalSectors - 1, 2));
        vhdx.Write((totalSectors - 1) * sectorSize, BuildHdr(totalSectors - 1, 1, totalSectors - 33));
    }

    private sealed class SyncProgress<T>(Action<T> handler) : IProgress<T>
    {
        public void Report(T value) => handler(value);
    }
}
