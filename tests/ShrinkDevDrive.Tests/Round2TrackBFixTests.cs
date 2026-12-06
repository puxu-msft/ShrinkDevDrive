using System.Buffers.Binary;
using System.Security.Cryptography;
using ShrinkDevDrive.Core.Discovery;
using ShrinkDevDrive.Core.InPlace;
using ShrinkDevDrive.Core.InPlace.Gpt;
using ShrinkDevDrive.Core.InPlace.ReFs;
using ShrinkDevDrive.Core.InPlace.Vhdx;
using ShrinkDevDrive.Core.VirtualDisk;
using ShrinkDevDrive.Core.Volume;
using ShrinkDevDrive.Core.Workflows;
using ShrinkDevDrive.Tests.Infrastructure;
using Xunit;

namespace ShrinkDevDrive.Tests;

/// <summary>
/// Comprehensive Round-2 Track B hardening test suite covering all 5 InPlace P0 blockers
/// (SR-02, SR-04, SR-05, SR-07, SR-08) and all related P1/P2 items
/// (SR-01, SR-03, SR-06, SR-09, SR-10, SR-11, SR-12, SR-13, SR-22, SR-25, R2-01, R2-02, R2-06).
/// </summary>
public sealed class Round2TrackBFixTests : IDisposable
{
    private const ulong OneMiB = 1024UL * 1024UL;
    private readonly string _tempDir;
    private readonly string? _prevActiveTxDir;

    public Round2TrackBFixTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"ShrinkDevDrive-R2B-{Guid.NewGuid():N}");
        var activeTxDir = Path.Combine(_tempDir, "active-tx-index");
        Directory.CreateDirectory(_tempDir);
        Directory.CreateDirectory(activeTxDir);
        _prevActiveTxDir = FileIdentityHelper.ActiveTransactionIndexDirectoryOverrideForTest;
        FileIdentityHelper.ActiveTransactionIndexDirectoryOverrideForTest = activeTxDir;
    }

    public void Dispose()
    {
        FileIdentityHelper.ActiveTransactionIndexDirectoryOverrideForTest = _prevActiveTxDir;
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch
        {
        }
    }

    // -------------------------------------------------------------------------
    // SR-08: Dual Header Single-Slot Independent Flush Barriers, Circular Ring
    //        Redo Log Replay (Wrap + Tail + Zero Descriptors + Length Constraints),
    //        and Standalone Tail-Truncate Header Barrier
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr08_DualHeaders_FlushInactiveSlotFirstIndependently_AndSurviveSecondSlotTear()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr08-dual-header-barrier.vhdx");
        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 128 * OneMiB, Dynamic: true));

        var flushEvents = new List<(int Slot, ulong Seq, Guid FileGuid, Guid LogGuid)>();
        int initialActiveSlot;
        ulong initialSeq;

        using (var rw = VhdxRawDisk.OpenReadWrite(vhdxPath))
        {
            initialActiveSlot = rw.ActiveHeader.SlotIndex;
            initialSeq = rw.ActiveHeader.SequenceNumber;
            rw.OnHeaderSlotFlushedForTest = (slot, seq, fg, _, lg) => flushEvents.Add((slot, seq, fg, lg));

            // Write 1 sector (triggers EnsurePreWriteGuidBarrier + CommitSectorsThroughVhdxLog on Flush)
            var payload = new byte[4096];
            payload[0] = 0xAB;
            rw.Write(0, payload);
            rw.Flush();
        }

        // 3 WriteDualHeaders calls: PreWriteBarrier (2 flushes) + LogActivate (2 flushes) + LogRetire (2 flushes) = 6 single-slot flushes!
        Assert.Equal(6, flushEvents.Count);
        var expectedInactive = initialActiveSlot == 1 ? 2 : 1;

        // Pair 0: Pre-write GUID barrier (inactive slot seq+1 flushed FIRST, then former active slot seq+2)
        Assert.Equal(expectedInactive, flushEvents[0].Slot);
        Assert.Equal(initialSeq + 1, flushEvents[0].Seq);
        Assert.Equal(Guid.Empty, flushEvents[0].LogGuid);
        Assert.Equal(initialActiveSlot, flushEvents[1].Slot);
        Assert.Equal(initialSeq + 2, flushEvents[1].Seq);
        Assert.Equal(Guid.Empty, flushEvents[1].LogGuid);

        // Pair 1: Log activation (LogGuid != Empty), inactive slot flushed BEFORE old active slot
        Assert.NotEqual(Guid.Empty, flushEvents[2].LogGuid);
        Assert.Equal(flushEvents[2].LogGuid, flushEvents[3].LogGuid);
        Assert.Equal(flushEvents[2].Seq + 1, flushEvents[3].Seq);
        Assert.NotEqual(flushEvents[2].Slot, flushEvents[3].Slot);

        // Pair 2: Log retirement (LogGuid == Empty), inactive slot flushed BEFORE old active slot
        Assert.Equal(Guid.Empty, flushEvents[4].LogGuid);
        Assert.Equal(Guid.Empty, flushEvents[5].LogGuid);
        Assert.Equal(flushEvents[4].Seq + 1, flushEvents[5].Seq);
        Assert.NotEqual(flushEvents[4].Slot, flushEvents[5].Slot);

        // Simulate power loss right after slot 1 flushed (corrupting slot 2 mid-write) -> disk MUST still open cleanly using slot 1!
        var tornPath = Path.Combine(_tempDir, "sr08-torn-second-slot.vhdx");
        File.Copy(vhdxPath, tornPath);
        int survivedSlot = 0;
        ulong survivedSeq = 0;
        using (var rw = VhdxRawDisk.OpenReadWrite(tornPath))
        {
            rw.OnHeaderSlotFlushedForTest = (slot, seq, _, _, _) =>
            {
                if (survivedSlot == 0)
                {
                    survivedSlot = slot;
                    survivedSeq = seq;
                }
            };
            Assert.Throws<SimulatedProcessCrashException>(() =>
                rw.EnsurePreWriteGuidBarrier(
                    dataContentChanging: true,
                    faultInjectionHook: h =>
                    {
                        if (h == "AfterFirstHeaderSlotFlushed")
                            throw new SimulatedProcessCrashException("Simulated power loss between header slot 1 and slot 2");
                    }));
        }

        // Corrupt the former active slot (the slot that would have been written second!)
        var tornSlotOffset = survivedSlot == 1 ? (long)VhdxRawDisk.Header2Offset : (long)VhdxRawDisk.Header1Offset;
        using (var fs = new FileStream(tornPath, FileMode.Open, FileAccess.ReadWrite))
        {
            fs.Seek(tornSlotOffset + 128, SeekOrigin.Begin);
            fs.WriteByte(0xFF);
            fs.Flush(true);
        }

        using (var ro = VhdxRawDisk.OpenReadOnly(tornPath))
        {
            Assert.Equal(survivedSlot, ro.ActiveHeader.SlotIndex);
            Assert.Equal(survivedSeq, ro.ActiveHeader.SequenceNumber);
            Assert.True(ro.ActiveHeader.IsChecksumValid);
        }
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr08_CircularRingRedoLog_SupportsWrapAround_TailSelection_ZeroDescriptor_AndRejectsTruncatedFile()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr08-ring-log.vhdx");
        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 128 * OneMiB, Dynamic: true));

        ulong logOffset;
        uint logLength;
        ulong targetSectorOff;
        ulong zeroRangeOff;
        ulong hostLen;

        // Allocate 1 payload block so we have valid offsets >= 1 MiB to replay into
        var initData = new byte[8192];
        Array.Fill(initData, (byte)0xCC);
        using (var rw = VhdxRawDisk.OpenReadWrite(vhdxPath))
        {
            rw.Write(0, initData);
            rw.Flush();
            logOffset = rw.ActiveHeader.LogOffset;
            logLength = rw.ActiveHeader.LogLength;
            var m0 = rw.GetPayloadBlockMapping(0);
            targetSectorOff = m0.HostFileOffsetBytes;
            zeroRangeOff = m0.HostFileOffsetBytes + 4096;
            hostLen = rw.HostFileSizeBytes;
        }

        // Construct a 2-entry wrapped active sequence starting at tailOffset = logLength - 4096:
        // Entry 1 (seq=10, 2 sectors = 8192 B): starts at logLength - 4096 and WRAPS to offset 0! Writes a Data Descriptor.
        // Entry 2 (seq=11, 1 sector = 4096 B): starts at offset 4096, Tail = logLength - 4096. Applies a Zero Descriptor!
        // Plus an older stale entry (seq=5) at offset 16384 with same LogGuid -> Tail selection must pick seq=10..11!
        var activeLogGuid = Guid.NewGuid();
        var tailOff = logLength - 4096u;

        var newSector = new byte[4096];
        Array.Fill(newSector, (byte)0x5A);
        BinaryPrimitives.WriteUInt64LittleEndian(newSector.AsSpan(0, 8), 0x1122334455667788UL);
        BinaryPrimitives.WriteUInt32LittleEndian(newSector.AsSpan(4092, 4), 0xDEADBEEFu);

        var entry1 = VhdxRawDisk.BuildVhdxLogEntry(
            activeLogGuid,
            logSequenceNumber: 10,
            flushedFileOffset: hostLen,
            lastFileOffset: hostLen,
            sectors: [new VhdxLogSectorUpdate(targetSectorOff, newSector)],
            zeroRanges: null,
            tailOffsetInLogRegion: tailOff);

        var entry2 = VhdxRawDisk.BuildVhdxLogEntry(
            activeLogGuid,
            logSequenceNumber: 11,
            flushedFileOffset: hostLen,
            lastFileOffset: hostLen,
            sectors: null,
            zeroRanges: [new VhdxLogZeroRange(zeroRangeOff, 4096)],
            tailOffsetInLogRegion: tailOff);

        var staleSector = new byte[4096];
        Array.Fill(staleSector, (byte)0xEE);
        var staleEntry = VhdxRawDisk.BuildVhdxLogEntry(
            activeLogGuid,
            logSequenceNumber: 5,
            flushedFileOffset: hostLen,
            lastFileOffset: hostLen,
            sectors: [new VhdxLogSectorUpdate(targetSectorOff, staleSector)],
            zeroRanges: null,
            tailOffsetInLogRegion: 16384u);

        // Write wrapped ring log entries and activate activeLogGuid in Header 1 & Header 2
        using (var fs = new FileStream(vhdxPath, FileMode.Open, FileAccess.ReadWrite))
        {
            var ring = new byte[logLength];
            WriteWrapped(ring, (int)tailOff, entry1);
            WriteWrapped(ring, (int)((tailOff + (uint)entry1.Length) % logLength), entry2);
            WriteWrapped(ring, 16384, staleEntry);
            fs.Seek((long)logOffset, SeekOrigin.Begin);
            fs.Write(ring);

            ActivateLogGuidInBothHeadersRaw(fs, activeLogGuid);
            fs.Flush(true);
        }

        // Verify ParsePendingLogEntries picks ONLY the active wrapped sequence [seq=10, seq=11] (not stale seq=5!)
        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            Assert.True(ro.HasPendingLog);
            var parsed = ro.ParsePendingLogEntries();
            Assert.Equal(2, parsed.Count);
            Assert.Equal(10UL, parsed[0].SequenceNumber);
            Assert.Equal(tailOff, parsed[0].LogRegionOffset);
            Assert.Single(parsed[0].Sectors);
            Assert.Equal(11UL, parsed[1].SequenceNumber);
            Assert.Equal(4096UL, parsed[1].LogRegionOffset);
            Assert.Single(parsed[1].ZeroRanges!);
        }

        // Test FlushedFileOffset length constraint on a copy whose log demands FlushedFileOffset > HostFileSizeBytes -> MUST throw!
        var badLenPath = Path.Combine(_tempDir, "sr08-bad-flushed-off.vhdx");
        File.Copy(vhdxPath, badLenPath);
        using (var fs = new FileStream(badLenPath, FileMode.Open, FileAccess.ReadWrite))
        {
            var badEntry = VhdxRawDisk.BuildVhdxLogEntry(
                activeLogGuid,
                logSequenceNumber: 20,
                flushedFileOffset: hostLen + 2 * OneMiB,
                lastFileOffset: hostLen + 2 * OneMiB,
                sectors: [new VhdxLogSectorUpdate(targetSectorOff, newSector)],
                zeroRanges: null,
                tailOffsetInLogRegion: 0u);
            var ring = new byte[logLength];
            badEntry.CopyTo(ring, 0);
            fs.Seek((long)logOffset, SeekOrigin.Begin);
            fs.Write(ring);
            fs.Flush(true);
        }
        Assert.Throws<InvalidDataException>(() => VhdxRawDisk.ReplayPendingVhdxLog(badLenPath));

        // Replay the valid wrapped ring log -> Data sector updated to 0x5A, Zero sector zeroed, LogGuid retired to Empty!
        var replayed = VhdxRawDisk.ReplayPendingVhdxLog(vhdxPath);
        Assert.Equal(2, replayed);

        using (var roAfter = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            Assert.False(roAfter.HasPendingLog);
            var readBackData = new byte[4096];
            var readBackZero = new byte[4096];
            roAfter.ReadRawHostFile(targetSectorOff, readBackData);
            roAfter.ReadRawHostFile(zeroRangeOff, readBackZero);
            Assert.Equal(newSector, readBackData);
            Assert.All(readBackZero, b => Assert.Equal(0, b));
        }
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr08_StandaloneTailTruncate_RotatesHeaderWithIndependentSlotFlushesBeforeSetLength()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr08-standalone-tail.vhdx");
        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 256 * OneMiB, Dynamic: true));

        // Allocate block 0 and block 4, then clear block 4 in BAT leaving an unreferenced host tail!
        ulong seqBefore;
        Guid fileGuidBefore;
        ulong targetTruncLen;
        var marker = new byte[4096];
        marker[0] = 0x42;
        using (var rw = VhdxRawDisk.OpenReadWrite(vhdxPath))
        {
            rw.Write(0, marker);
            rw.Write(4UL * rw.BlockSizeBytes, marker);
            rw.Flush();
            rw.CommitLogicalShrinkWithoutCompaction(128 * OneMiB);
            seqBefore = rw.ActiveHeader.SequenceNumber;
            fileGuidBefore = rw.ActiveHeader.FileWriteGuid;
            targetTruncLen = rw.GetPayloadBlockMapping(0).HostFileOffsetBytes + rw.BlockSizeBytes;
        }

        // Open a FRESH writable handle solely to perform tail truncation -> MUST rotate FileWriteGuid via 2 single-slot flushes!
        var slotFlushes = new List<(int Slot, ulong Seq, Guid Fg)>();
        bool beforeRotateCalled = false;
        bool afterRotateCalled = false;
        using (var rwTail = VhdxRawDisk.OpenReadWrite(vhdxPath))
        {
            Assert.True(rwTail.HostFileSizeBytes > targetTruncLen);
            rwTail.OnHeaderSlotFlushedForTest = (slot, seq, fg, _, _) => slotFlushes.Add((slot, seq, fg));
            rwTail.TruncateHostFileTail(
                targetTruncLen,
                onBeforePreWriteHeaderRotate: (pendingGuid, pendingSeq) =>
                {
                    beforeRotateCalled = true;
                    Assert.NotEqual(Guid.Empty, pendingGuid);
                    Assert.Equal(seqBefore + 2, pendingSeq);
                },
                onAfterPreWriteHeaderRotate: hdr =>
                {
                    afterRotateCalled = true;
                    Assert.Equal(seqBefore + 2, hdr.SequenceNumber);
                });
        }

        Assert.True(beforeRotateCalled);
        Assert.True(afterRotateCalled);
        Assert.Equal(2, slotFlushes.Count);
        Assert.Equal(seqBefore + 1, slotFlushes[0].Seq);
        Assert.Equal(seqBefore + 2, slotFlushes[1].Seq);
        Assert.NotEqual(slotFlushes[0].Slot, slotFlushes[1].Slot);

        using var ro = VhdxRawDisk.OpenReadOnly(vhdxPath);
        Assert.Equal(targetTruncLen, ro.HostFileSizeBytes);
        Assert.Equal(seqBefore + 2, ro.ActiveHeader.SequenceNumber);
        Assert.NotEqual(fileGuidBefore, ro.ActiveHeader.FileWriteGuid);
    }

    // -------------------------------------------------------------------------
    // SR-01, R2-01, R2-02, SR-03, SR-02, SR-22:
    // Full-Hash Cross-Process Lease, Anchor-Before-Rename Recovery,
    // Stage 2 First-Batch Header Rotation Interrupt Resume, Missing Identity Rejection,
    // Pure-Physical FileWriteGuid Guard, and SDDEND Whole-Frame Truncation Detection
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr01_FullSha256CrossProcessLease_BlocksConcurrentAliasAndRejectsInvalidIdentity()
    {
        var fileA = Path.Combine(_tempDir, "lease-target.vhdx");
        var hardLinkAlias = Path.Combine(_tempDir, "lease-alias.vhdx");
        File.WriteAllBytes(fileA, new byte[4096]);
        Assert.True(ShrinkDevDrive.Core.Native.Kernel32Native.CreateHardLinkW(hardLinkAlias, fileA, nint.Zero));

        // Invalid identity MUST fail closed!
        Assert.Throws<InvalidOperationException>(() =>
            FileIdentityHelper.AcquireCrossProcessTransactionLease(default, fileA));

        var idA = FileIdentityHelper.GetRequiredFromPath(fileA);
        var idAlias = FileIdentityHelper.GetRequiredFromPath(hardLinkAlias);
        Assert.True(idA.Matches(idAlias));

        var fullHash = FileIdentityHelper.ComputeFullIdentityHash(idA);
        Assert.Equal(64, fullHash.Length); // Full 256-bit SHA-256, zero 32-bit truncation!

        // Hold lease from a separate thread (Windows Mutex is re-entrant on the SAME thread; separate thread tests cross-actor contention!)
        using var leaseHeldEvent = new ManualResetEventSlim(false);
        using var releaseEvent = new ManualResetEventSlim(false);
        Exception? bgEx = null;
        var holderThread = new Thread(() =>
        {
            try
            {
                using var lease = FileIdentityHelper.AcquireCrossProcessTransactionLease(idA, fileA);
                leaseHeldEvent.Set();
                releaseEvent.Wait(TimeSpan.FromSeconds(10));
            }
            catch (Exception ex)
            {
                bgEx = ex;
                leaseHeldEvent.Set();
            }
        });
        holderThread.Start();
        Assert.True(leaseHeldEvent.Wait(TimeSpan.FromSeconds(5)));
        Assert.Null(bgEx);

        try
        {
            // Acquiring via the hardlink alias on another thread MUST fail immediately!
            var ex = Assert.Throws<InvalidOperationException>(() =>
                FileIdentityHelper.AcquireCrossProcessTransactionLease(idAlias, hardLinkAlias));
            Assert.Contains("lease", ex.Message, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            releaseEvent.Set();
            holderThread.Join(TimeSpan.FromSeconds(5));
        }

        // After holder releases, acquisition succeeds cleanly!
        using var reacquired = FileIdentityHelper.AcquireCrossProcessTransactionLease(idAlias, hardLinkAlias);
        Assert.True(reacquired.FileIdentity.Matches(idA));
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr02_Sr22_RejectsMissingIdentity_RejectsPurePhysicalFileWriteGuidChange_AndCatchesWholeFrameTruncation()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr02-sr22.vhdx");
        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 128 * OneMiB, Dynamic: true));
        var origBytes = File.ReadAllBytes(vhdxPath);
        var origHash = Sha256Hex(origBytes);

        // 1. SR-02: Journal with MISSING TargetFileIdentity (e.g. targetVhdxPath: null) MUST refuse automatic rollback!
        var noIdWal = Path.Combine(_tempDir, "no-id.shrink-undo");
        using (var j = UndoJournal.Create(noIdWal, (ulong)origBytes.Length, targetVhdxPath: null, targetFileIdentity: default))
        {
            j.RecordPreImage(0, origBytes.AsSpan(0, 4096));
            j.Flush();
        }
        var noIdEx = Assert.Throws<InvalidOperationException>(() =>
            UndoJournal.Rollback(noIdWal, vhdxPath, allowManualIdentityOverride: false));
        Assert.Contains("identity", noIdEx.Message, StringComparison.OrdinalIgnoreCase);

        // 2. SR-02: Stage 2 mini-WAL bound to ExpectedPostFileWriteGuid MUST reject pure-physical external edit
        //    even when DataWriteGuid is UNCHANGED and SequenceNumber is within [pre..pre+8]!
        ulong preSeq;
        Guid preFileGuid, preDataGuid, preLogGuid;
        var fileId = FileIdentityHelper.GetRequiredFromPath(vhdxPath);
        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            preSeq = ro.ActiveHeader.SequenceNumber;
            preFileGuid = ro.ActiveHeader.FileWriteGuid;
            preDataGuid = ro.ActiveHeader.DataWriteGuid;
            preLogGuid = ro.ActiveHeader.LogGuid;
        }

        var expectedBatchFileGuid = Guid.NewGuid();
        var expectedBatchLogGuid = Guid.NewGuid();
        var miniWalPath = Path.Combine(_tempDir, "bound.shrink-compact-undo");
        using (var mj = UndoJournal.Create(
            miniWalPath,
            (ulong)origBytes.Length,
            targetVhdxPath: vhdxPath,
            transactionId: Guid.NewGuid(),
            journalKind: UndoJournalKind.Stage2MiniBatUndo,
            batchNumber: 1,
            targetFileIdentity: fileId,
            preSequenceNumber: preSeq,
            preFileWriteGuid: preFileGuid,
            preDataWriteGuid: preDataGuid,
            overwriteExisting: false,
            originalVhdxPath: vhdxPath,
            preLogGuid: preLogGuid,
            expectedPostFileWriteGuid: expectedBatchFileGuid,
            expectedBatchLogGuid: expectedBatchLogGuid,
            requireCompletionSeal: true))
        {
            mj.RecordPreImage(0x10000, origBytes.AsSpan(0x10000, 4096));
            mj.SealAndFlush();
        }

        // Perform an external pure-physical header update (dataContentChanging: false => DataWriteGuid PRESERVED, seq += 2!)
        using (var rw = VhdxRawDisk.OpenReadWrite(vhdxPath))
        {
            rw.EnsurePreWriteGuidBarrier(dataContentChanging: false);
            Assert.Equal(preDataGuid, rw.ActiveHeader.DataWriteGuid);
            Assert.Equal(preSeq + 2, rw.ActiveHeader.SequenceNumber);
        }
        var postPhysHash = Sha256Hex(File.ReadAllBytes(vhdxPath));

        var physEx = Assert.Throws<InvalidOperationException>(() =>
            UndoJournal.Rollback(miniWalPath, vhdxPath, allowManualIdentityOverride: false));
        Assert.Contains("FileWriteGuid", physEx.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(postPhysHash, Sha256Hex(File.ReadAllBytes(vhdxPath)));

        // 3. SR-22: Whole-frame tail truncation on a sealed mini-WAL MUST be detected as TruncatedTail / IsSealed=false!
        var sealedWalPath = Path.Combine(_tempDir, "sealed-trunc.shrink-compact-undo");
        long lenAfterFrame1;
        using (var sj = UndoJournal.Create(
            sealedWalPath,
            (ulong)origBytes.Length,
            targetVhdxPath: vhdxPath,
            transactionId: Guid.NewGuid(),
            journalKind: UndoJournalKind.Stage2MiniBatUndo,
            batchNumber: 1,
            targetFileIdentity: fileId,
            requireCompletionSeal: true))
        {
            sj.RecordPreImage(0x10000, origBytes.AsSpan(0x10000, 4096));
            sj.Flush();
            lenAfterFrame1 = sj.CurrentValidLengthBytes;
            sj.RecordPreImage(0x20000, origBytes.AsSpan(0x20000, 4096));
            sj.SealAndFlush();
        }

        var sealedInfo = UndoJournal.Inspect(sealedWalPath);
        Assert.True(sealedInfo.IsSealed);
        Assert.True(sealedInfo.IsComplete);
        Assert.Equal(UndoJournalIntegrityStatus.Valid, sealedInfo.IntegrityStatus);
        Assert.Equal(2, sealedInfo.ValidEntryCount);

        // Truncate EXACTLY at the end of Frame 1 (removing ALL of Frame 2 + SDDEND seal!)
        using (var fs = new FileStream(sealedWalPath, FileMode.Open, FileAccess.ReadWrite))
        {
            fs.SetLength(lenAfterFrame1);
            fs.Flush(true);
        }

        var truncInfo = UndoJournal.Inspect(sealedWalPath);
        Assert.False(truncInfo.IsSealed);
        Assert.False(truncInfo.IsComplete);
        Assert.Equal(UndoJournalIntegrityStatus.TruncatedTail, truncInfo.IntegrityStatus);
        Assert.Throws<InvalidDataException>(() => UndoJournal.Rollback(sealedWalPath, vhdxPath));
        _ = origHash;
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void R2_02_Stage1AnchorPersistedBeforeIsolationRename_RecoversCleanlyBeforeAndAfterRenameBeforeWal()
    {
        // Case 1: Crash right AFTER Stage1IsolatingTarget anchor saved, BEFORE in-handle rename!
        var vhdx1 = Path.Combine(_tempDir, "r202-before-rename.vhdx");
        CreateMinimalValidReFs314Vhdx(vhdx1, totalContainers: 30);
        var cp1 = vhdx1 + ShrinkResumeCheckpoint.DefaultFileExtension;
        var undo1 = vhdx1 + UndoJournal.DefaultFileExtension;
        const ulong targetSize = 1536 * OneMiB;

        var shrinker = new ReFsInPlaceShrinker();
        Assert.Throws<SimulatedProcessCrashException>(() =>
            shrinker.ShrinkVhdx(new ReFsInPlaceShrinkOptions(
                VhdxPath: vhdx1,
                TargetVirtualDiskSizeBytes: targetSize,
                FaultInjectionHook: h =>
                {
                    if (h == "Stage1AfterAnchorBeforeRename")
                        throw new SimulatedProcessCrashException("Simulated crash after anchor before rename");
                })));

        Assert.True(File.Exists(cp1), "Anchor checkpoint MUST exist before rename.");
        Assert.True(File.Exists(vhdx1), "Original VHDX MUST still exist when crashing before rename.");
        Assert.False(File.Exists(undo1));
        var anchor1 = ShrinkResumeCheckpoint.Load(cp1);
        Assert.Equal(ShrinkResumePhase.Stage1IsolatingTarget, anchor1.Phase);
        Assert.Equal(Path.GetFullPath(vhdx1), anchor1.VhdxPath);
        Assert.False(string.IsNullOrWhiteSpace(anchor1.IsolatedWorkingVhdxPath));
        Assert.True(anchor1.TargetFileIdentity.IsValid);

        // Resume completes full Stage 1 + Stage 2 shrink cleanly!
        var res1 = shrinker.ResumeVhdx(new ReFsInPlaceResumeOptions(cp1));
        Assert.True(res1.Succeeded);
        Assert.Equal(targetSize, res1.NewVirtualDiskSizeBytes);
        Assert.True(File.Exists(vhdx1));
        Assert.False(File.Exists(cp1));

        // Case 2: Crash right AFTER in-handle isolation rename, BEFORE UndoJournal creation!
        var vhdx2 = Path.Combine(_tempDir, "r202-after-rename-no-wal.vhdx");
        CreateMinimalValidReFs314Vhdx(vhdx2, totalContainers: 30);
        var cp2 = vhdx2 + ShrinkResumeCheckpoint.DefaultFileExtension;
        var undo2 = vhdx2 + UndoJournal.DefaultFileExtension;

        Assert.Throws<SimulatedProcessCrashException>(() =>
            shrinker.ShrinkVhdx(new ReFsInPlaceShrinkOptions(
                VhdxPath: vhdx2,
                TargetVirtualDiskSizeBytes: targetSize,
                FaultInjectionHook: h =>
                {
                    if (h == "Stage1AfterRenameBeforeWalCreate")
                        throw new SimulatedProcessCrashException("Simulated crash after rename before WAL");
                })));

        Assert.True(File.Exists(cp2), "Anchor checkpoint MUST link isolated working file to original path.");
        Assert.False(File.Exists(vhdx2));
        Assert.False(File.Exists(undo2));
        var anchor2 = ShrinkResumeCheckpoint.Load(cp2);
        Assert.Equal(ShrinkResumePhase.Stage1IsolatingTarget, anchor2.Phase);
        Assert.True(File.Exists(anchor2.IsolatedWorkingVhdxPath!), "Isolated working VHDX must exist and be tracked by anchor.");

        // Resume recovers the isolated VHDX cleanly and finishes full shrink!
        var res2 = shrinker.ResumeVhdx(new ReFsInPlaceResumeOptions(cp2));
        Assert.True(res2.Succeeded);
        Assert.Equal(targetSize, res2.NewVirtualDiskSizeBytes);
        Assert.True(File.Exists(vhdx2));
        Assert.False(File.Exists(anchor2.IsolatedWorkingVhdxPath!));
        Assert.False(File.Exists(cp2));
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void R2_01_Sr03_Stage2FirstBatchHeaderRotationInterrupt_AndStage1ToStage2CheckpointFirstHandoff_ResumeCleanly()
    {
        var vhdxPath = Path.Combine(_tempDir, "r201-stage2-rotate.vhdx");
        CreateMinimalValidReFs314Vhdx(vhdxPath, totalContainers: 30);
        var cpPath = vhdxPath + ShrinkResumeCheckpoint.DefaultFileExtension;
        const ulong targetSize = 1536 * OneMiB;
        var shrinker = new ReFsInPlaceShrinker();

        // 1. Crash right AFTER Stage 2 checkpoint persisted, BEFORE isolated file renamed back (SR-03 handoff)
        Assert.Throws<SimulatedProcessCrashException>(() =>
            shrinker.ShrinkVhdx(new ReFsInPlaceShrinkOptions(
                VhdxPath: vhdxPath,
                TargetVirtualDiskSizeBytes: targetSize,
                Stage2CompactionBatchSizeBlocks: 1,
                FaultInjectionHook: h =>
                {
                    if (h == "Stage1AfterStage2CheckpointBeforeRenameBack")
                        throw new SimulatedProcessCrashException("Simulated crash before rename-back");
                })));

        var handoffCp = ShrinkResumeCheckpoint.Load(cpPath);
        Assert.Equal(ShrinkResumePhase.Stage2CompactingHost, handoffCp.Phase);
        Assert.False(string.IsNullOrWhiteSpace(handoffCp.IsolatedWorkingVhdxPath));
        Assert.True(File.Exists(handoffCp.IsolatedWorkingVhdxPath!));

        // 2. Resume -> restores original name, deletes superseded Stage 1 WAL, then crashes RIGHT AFTER
        //    Stage 2 initial FileWriteGuid header rotation BEFORE checkpoint transitions out of Stage2RotatingHeader (R2-01)!
        Assert.Throws<SimulatedProcessCrashException>(() =>
            shrinker.ResumeVhdx(new ReFsInPlaceResumeOptions(
                CheckpointPath: cpPath,
                Stage2CompactionBatchSizeBlocks: 1,
                FaultInjectionHook: h =>
                {
                    if (h == "Stage2AfterInitialHeaderRotateBeforeCheckpoint")
                        throw new SimulatedProcessCrashException("Simulated crash during Stage 2 batch 1 initial header rotation");
                })));

        Assert.True(File.Exists(vhdxPath));
        var rotatingCp = ShrinkResumeCheckpoint.Load(cpPath);
        Assert.Equal(ShrinkResumePhase.Stage2RotatingHeader, rotatingCp.Phase);
        Assert.NotEqual(Guid.Empty, rotatingCp.PendingFileWriteGuid);
        Assert.Equal(rotatingCp.ExpectedSequenceNumber + 2, rotatingCp.PendingSequenceNumber);

        // Verify live VHDX matches the anchored Stage2RotatingHeader checkpoint (NOT ResumeFingerprintMismatchException!)
        using (var roMid = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            Assert.Equal(rotatingCp.PendingFileWriteGuid, roMid.ActiveHeader.FileWriteGuid);
            Assert.True(rotatingCp.IsFingerprintMatch(roMid, out var diff), $"Expected fingerprint match during Stage2RotatingHeader, got: {diff}");
        }

        // 3. Resume again -> pauses mid-batch 1 during block copy (R2-01: headers ALREADY rotated & anchored!)
        using var pauseCts = new CancellationTokenSource();
        var pausedEx = Assert.Throws<ShrinkPausedException>(() =>
            shrinker.ResumeVhdx(new ReFsInPlaceResumeOptions(
                CheckpointPath: cpPath,
                Stage2CompactionBatchSizeBlocks: 1,
                PauseToken: pauseCts.Token,
                FaultInjectionHook: h =>
                {
                    if (h == "Stage2DuringBlockCopy")
                        pauseCts.Cancel();
                })));
        Assert.Equal(ShrinkResumePhase.Stage2CompactingHost, pausedEx.Checkpoint.Phase);

        // 4. Final resume finishes Stage 2 compaction & passes strict 13-tree verification!
        var finalRes = shrinker.ResumeVhdx(new ReFsInPlaceResumeOptions(
            CheckpointPath: cpPath,
            Stage2CompactionBatchSizeBlocks: 1));
        Assert.True(finalRes.Succeeded);
        Assert.False(File.Exists(cpPath));
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr03_Stage2NonPauseFailure_ThrowsStage2CompactionFailed_AndOrchestratorDoesNotBlindlyRemount()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr03-stage2-fail.vhdx");
        CreateMinimalValidReFs314Vhdx(vhdxPath, totalContainers: 30);
        var cpPath = vhdxPath + ShrinkResumeCheckpoint.DefaultFileExtension;
        const ulong targetSize = 1536 * OneMiB;

        var fakeVhdx = new TrackingFakeVhdxService(vhdxPath, initiallyAttached: true);
        var fakeVol = new TrackingFakeVolumeService(isReFs: true, partitionLengthBytes: targetSize);
        var orch = new ShrinkOrchestrator(
            vhdx: fakeVhdx,
            volume: fakeVol,
            lockInspector: new StubPassiveNoLockInspector(),
            freeSpaceProvider: _ => 100UL * 1024 * OneMiB,
            isAdministratorProvider: () => true);

        var ex = Assert.Throws<Stage2CompactionFailedException>(() =>
            orch.Shrink(new ShrinkWorkflowOptions(
                VhdxPath: vhdxPath,
                TargetVirtualSizeBytes: targetSize,
                Strategy: ShrinkStrategy.ReFsInPlace,
                Stage2CompactionBatchSizeBlocks: 1,
                InPlaceFaultInjectionHook: h =>
                {
                    if (h == "Stage2BeforeTruncate")
                        throw new IOException("Simulated Stage 2 I/O failure");
                })));

        Assert.True(ex.Stage1AlreadyCommitted);
        Assert.True(File.Exists(cpPath), "Stage 2 checkpoint MUST be preserved on disk after Stage 2 failure.");
        Assert.Equal(0, fakeVhdx.ReadWriteReattachCount);
    }

    // -------------------------------------------------------------------------
    // SR-04 & SR-13: Required vs Nullable 13-Tree Roots, Standby CHKP Audit,
    //                Root #10 Non-Empty Rejection, 0-Live-Child Internal Page,
    //                and Strict B+ Row Bounds / Overlapping Cells
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void Sr04_Sr13_BlocksZeroLiveChildInternalPage_OverlappingRows_RowExceedingDataArea_AndMissingRequiredRoots()
    {
        // 1. SR-04: Internal page (TreeLevel = 1) with ONLY a deleted row (0 live children) -> MUST be Invalid!
        var zeroChildPage = BuildManualBPlusPage(
            lcn0: 0x100,
            treeLevel: 1,
            tableDescLen: 0x40,
            rows: [(new byte[16], new byte[48], RowFlags: 0x0004)]); // 0x0004 = IsDeleted!
        var zeroChildRef = ReFsBPlusTreeBuilder.BuildPageReferenceWithChecksum(0x100, zeroChildPage);
        var buf = new byte[0x200 * 4096];
        Buffer.BlockCopy(zeroChildPage, 0, buf, 0x100 * 4096, 16384);
        var fakeVbr = MakeFakeVbr(0x200);

        using (var dev = new MemoryBlockDevice((ulong)buf.Length, 512, 4096))
        {
            dev.Write(0, buf);
            var reader = new ReFsVolumeReader(dev, 0, (ulong)buf.Length);
            var verified = 0;
            var audit = reader.TraverseTree(
                0, zeroChildRef, isPhysicalAddressed: true, fakeVbr, new Dictionary<ulong, ReFsContainerMapping>(),
                collectedPages: null, collectPages: false, new HashSet<ulong>(), null, ref verified,
                new List<ReFsChecksumFailure>(), maxPages: int.MaxValue, strictChecksumMode: true);
            Assert.Equal(ReFsAuditCompleteness.Invalid, audit.Completeness);
            Assert.Contains(audit.Errors, e => e.Contains("zero live child", StringComparison.OrdinalIgnoreCase));
        }

        // 2. SR-13: Overlapping row cells inside DataArea -> caught by BOTH ReadBPlusPage and streaming TraverseTree!
        var overlapPage = BuildManualBPlusPage(
            lcn0: 0x100,
            treeLevel: 0,
            tableDescLen: 0x40,
            rows: [(new byte[16], new byte[32], RowFlags: 0), (new byte[16], new byte[32], RowFlags: 0)]);
        // Force row 1's RowOffset entry to overlap row 0's cell ([0x28..0x68) vs [0x38..0x78)) with a valid row header at 0x38!
        var nodeBase = 0x50 + 0x40;
        var rowOffStart = BinaryPrimitives.ReadUInt32LittleEndian(overlapPage.AsSpan(nodeBase + 0x10, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(overlapPage.AsSpan(nodeBase + 0x38 + 0, 4), 0x40u); // rowLen = 0x40
        BinaryPrimitives.WriteUInt16LittleEndian(overlapPage.AsSpan(nodeBase + 0x38 + 4, 2), 16);
        BinaryPrimitives.WriteUInt16LittleEndian(overlapPage.AsSpan(nodeBase + 0x38 + 6, 2), 8);
        BinaryPrimitives.WriteUInt16LittleEndian(overlapPage.AsSpan(nodeBase + 0x38 + 10, 2), 24);
        BinaryPrimitives.WriteUInt16LittleEndian(overlapPage.AsSpan(nodeBase + 0x38 + 12, 2), 8);
        BinaryPrimitives.WriteUInt32LittleEndian(overlapPage.AsSpan(nodeBase + (int)rowOffStart + 4, 4), 0xFFFF_0038u);
        var overlapRef = ReFsBPlusTreeBuilder.BuildPageReferenceWithChecksum(0x100, overlapPage);
        Buffer.BlockCopy(overlapPage, 0, buf, 0x100 * 4096, 16384);

        using (var dev = new MemoryBlockDevice((ulong)buf.Length, 512, 4096))
        {
            dev.Write(0, buf);
            var reader = new ReFsVolumeReader(dev, 0, (ulong)buf.Length);
            var parsed = reader.ReadBPlusPage(overlapRef, true, fakeVbr, new Dictionary<ulong, ReFsContainerMapping>(), out _, strictChecksumMode: true);
            Assert.Contains(parsed.StructuralErrors ?? [], e => e.Contains("Overlapping", StringComparison.OrdinalIgnoreCase));

            var verified = 0;
            var audit = reader.TraverseTree(
                0, overlapRef, true, fakeVbr, new Dictionary<ulong, ReFsContainerMapping>(),
                null, false, new HashSet<ulong>(), null, ref verified, new List<ReFsChecksumFailure>(), int.MaxValue, strictChecksumMode: true);
            Assert.Equal(ReFsAuditCompleteness.Invalid, audit.Completeness);
        }

        // 3. SR-13: Row cell exceeding DataAreaEnd -> rejected!
        var oobDataPage = BuildManualBPlusPage(
            lcn0: 0x100,
            treeLevel: 0,
            tableDescLen: 0x40,
            rows: [(new byte[16], new byte[32], RowFlags: 0)]);
        // Shrink DataAreaEnd by 16 bytes so row 0 extends past DataAreaEnd!
        var origDataEnd = BinaryPrimitives.ReadUInt32LittleEndian(oobDataPage.AsSpan(nodeBase + 0x04, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(oobDataPage.AsSpan(nodeBase + 0x04, 4), origDataEnd - 16);
        var oobRef = ReFsBPlusTreeBuilder.BuildPageReferenceWithChecksum(0x100, oobDataPage);
        Buffer.BlockCopy(oobDataPage, 0, buf, 0x100 * 4096, 16384);

        using (var dev = new MemoryBlockDevice((ulong)buf.Length, 512, 4096))
        {
            dev.Write(0, buf);
            var reader = new ReFsVolumeReader(dev, 0, (ulong)buf.Length);
            var parsed = reader.ReadBPlusPage(oobRef, true, fakeVbr, new Dictionary<ulong, ReFsContainerMapping>(), out _, strictChecksumMode: true);
            Assert.Contains(parsed.StructuralErrors ?? [], e => e.Contains("DataAreaEnd", StringComparison.OrdinalIgnoreCase));
        }

        // 4. SR-06: Zero-component LCN (Lcn1 == 0) rejected in strictChecksumMode!
        var zeroCompRef = overlapRef with { Lcn1 = 0 };
        using (var dev = new MemoryBlockDevice((ulong)buf.Length, 512, 4096))
        {
            dev.Write(0, buf);
            var reader = new ReFsVolumeReader(dev, 0, (ulong)buf.Length);
            Assert.Throws<InvalidDataException>(() =>
                reader.ReadBPlusPage(zeroCompRef, true, fakeVbr, new Dictionary<ulong, ReFsContainerMapping>(), out _, strictChecksumMode: true));
        }
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr04_StandbyCheckpointMissingRequiredRoot_AndNonEmptyRoot10_AreBlockedInOfflinePlan()
    {
        // Case A: Non-empty Root #10 (Container Index has 1 live row) -> MUST block offline PlanOnDevice!
        var dirtyCiPath = Path.Combine(_tempDir, "sr04-dirty-ci.vhdx");
        CreateMinimalValidReFs314Vhdx(dirtyCiPath, totalContainers: 30, injectDirtyContainerIndexRow: true);
        using (var ro = VhdxRawDisk.OpenReadOnly(dirtyCiPath))
        {
            var plan = new ReFsInPlaceShrinker().PlanOnDevice(ro, 1536 * OneMiB, allowLiveMountedSampling: false);
            Assert.False(plan.CanProceed);
            Assert.Contains(plan.Blockers, b => b.Contains("Root #10", StringComparison.OrdinalIgnoreCase));
        }

        // Case B: Standby CHKP missing required Root #0 (while Active CHKP has all required roots!) -> MUST mark Invalid & block!
        var badStandbyPath = Path.Combine(_tempDir, "sr04-bad-standby-chkp.vhdx");
        CreateMinimalValidReFs314Vhdx(badStandbyPath, totalContainers: 30, clearRequiredRoot0InStandbyChkp: true);
        using (var ro = VhdxRawDisk.OpenReadOnly(badStandbyPath))
        {
            var plan = new ReFsInPlaceShrinker().PlanOnDevice(ro, 1536 * OneMiB, allowLiveMountedSampling: false);
            Assert.False(plan.CanProceed);
            Assert.Contains(plan.Blockers, b => b.Contains("Checkpoint", StringComparison.OrdinalIgnoreCase) || b.Contains("CHKP", StringComparison.OrdinalIgnoreCase));
        }
    }

    // -------------------------------------------------------------------------
    // SR-05, SR-06, SR-07, SR-12: Non-Bitmap Old Tail Band Protection,
    // Sub-Allocator Duplicate Keys / CA-SA Overlap, Oversized MediumAlloc Bitmap / m14==0
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void Sr05_Sr07_Sr12_BlocksNonBitmapOldTailBand_DuplicateCaSaKeys_CaSaOverlap_AndInvalidMediumBitmap()
    {
        // 1. SR-05: Old tail band has non-bitmap FullData short-run (HasBitmap=false) -> MUST block, never collapse/drop!
        {
            var (dev, reader, vbr, snap) = BuildSyntheticVolume(oldLastBandAsFullDataShortRun: true);
            using (dev)
            {
                ReFsInPlaceShrinker.ComputeRelocationPlan(reader, snap, vbr, targetContainers: 6, reclaimExcessMetadataPools: true, out var blockers);
                Assert.Contains(blockers, b => b.Contains("Old tail band", StringComparison.OrdinalIgnoreCase) && b.Contains("non-bitmap", StringComparison.OrdinalIgnoreCase));
            }
        }

        // 2. SR-05: Overlapping 4-cluster CHKP reservation (CHKP#0=5*cpc+0x20, CHKP#1=5*cpc+0x22) -> MUST block!
        {
            var (dev, reader, vbr, snap) = BuildSyntheticVolume(chkp1OffsetOverride: 0x22);
            using (dev)
            {
                ReFsInPlaceShrinker.ComputeRelocationPlan(reader, snap, vbr, targetContainers: 6, reclaimExcessMetadataPools: true, out var blockers);
                Assert.Contains(blockers, b => b.Contains("overlapping 4-cluster Checkpoint", StringComparison.OrdinalIgnoreCase));
            }
        }

        // 3. SR-07: Duplicate key in ContainerAlloc (Root #2) -> MUST block (no silent overwrite)!
        {
            var (dev, reader, vbr, snap) = BuildSyntheticVolume(duplicateCaKey: true);
            using (dev)
            {
                ReFsInPlaceShrinker.ComputeRelocationPlan(reader, snap, vbr, targetContainers: 6, reclaimExcessMetadataPools: true, out var blockers);
                Assert.Contains(blockers, b => b.Contains("Duplicate ContainerAlloc", StringComparison.OrdinalIgnoreCase));
            }
        }

        // 4. SR-07: Same band claimed by BOTH ContainerAlloc and SmallAlloc -> MUST block!
        {
            var (dev, reader, vbr, snap) = BuildSyntheticVolume(overlapCaAndSaOnBand4: true);
            using (dev)
            {
                ReFsInPlaceShrinker.ComputeRelocationPlan(reader, snap, vbr, targetContainers: 6, reclaimExcessMetadataPools: true, out var blockers);
                Assert.Contains(blockers, b => b.Contains("BOTH ContainerAlloc", StringComparison.OrdinalIgnoreCase) || b.Contains("ContainerAlloc (Root #2) claims band", StringComparison.OrdinalIgnoreCase));
            }
        }

        // 5. SR-12: MediumAlloc bitmap > 2072 B (extra trailing bytes) -> MUST block (no silent truncation)!
        {
            var (dev, reader, vbr, snap) = BuildSyntheticVolume(mediumBitmapExtraBytes: 8);
            using (dev)
            {
                ReFsInPlaceShrinker.ComputeRelocationPlan(reader, snap, vbr, targetContainers: 6, reclaimExcessMetadataPools: true, out var blockers);
                Assert.Contains(blockers, b => b.Contains("SR-12", StringComparison.OrdinalIgnoreCase) && b.Contains("length", StringComparison.OrdinalIgnoreCase));
            }
        }

        // 6. SR-12: MediumAlloc bitmap with m14 == 0 -> MUST block in plan AND throw in BuildMediumAllocatorLeafRows!
        {
            var (dev, reader, vbr, snap) = BuildSyntheticVolume(mediumBitmapM14Override: 0);
            using (dev)
            {
                ReFsInPlaceShrinker.ComputeRelocationPlan(reader, snap, vbr, targetContainers: 6, reclaimExcessMetadataPools: true, out var blockers);
                Assert.Contains(blockers, b => b.Contains("SR-12", StringComparison.OrdinalIgnoreCase) && b.Contains("m14", StringComparison.OrdinalIgnoreCase));
            }

            var badBands = new[]
            {
                new ReFsInPlaceShrinker.MutableBandState
                {
                    Band = 0,
                    HasBitmap = true,
                    BitmapBytes = new byte[2048],
                    MedRowType12 = 1,
                    MedField14 = 0, // Must NOT silently rewrite to 0x0218!
                    MedPinned16 = 0
                }
            };
            Assert.Throws<InvalidDataException>(() =>
                ReFsInPlaceShrinker.BuildMediumAllocatorLeafRows(badBands, 1, 16384, out _, out _));
        }
    }

    // -------------------------------------------------------------------------
    // SR-09: Strict Standard Protective MBR Validation (Reject Hybrid MBR,
    //        Duplicate 0xEE, Truncated SizeInLba, Active BootIndicator, Stray Slots)
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void Sr09_GptValidateForWrite_RejectsHybridMbr_Duplicate0xEE_TruncatedSize_AndActiveBootFlag()
    {
        const ulong totalSectors = 131072;
        var partGuid = Guid.NewGuid();
        var validBuf = BuildValidGptBuffer(totalSectors, partGuid);

        // Baseline standard PMBR (SizeInLba == totalSectors - 1) passes
        using (var dev = new MemoryBlockDevice((ulong)validBuf.Length, 512, 4096))
        {
            dev.Write(0, validBuf);
            Assert.Empty(GptDiskParser.ValidateForWrite(GptDiskParser.Parse(dev)));
        }

        // SR-09: Windows partmgr.sys / Initialize-Disk writes 0xFFFFFFFF even on < 2 TiB GPT disks -> accepted,
        // while arbitrary out-of-range non-sentinel values (e.g. totalSectors + 100 or 0xFFFFFFFE) MUST be rejected!
        var maxSizeBuf = (byte[])validBuf.Clone();
        BinaryPrimitives.WriteUInt32LittleEndian(maxSizeBuf.AsSpan(446 + 12, 4), 0xFFFF_FFFFu);
        using (var dev = new MemoryBlockDevice((ulong)maxSizeBuf.Length, 512, 4096))
        {
            dev.Write(0, maxSizeBuf);
            Assert.Empty(GptDiskParser.ValidateForWrite(GptDiskParser.Parse(dev)));
        }

        var bogusSizeBuf = (byte[])validBuf.Clone();
        BinaryPrimitives.WriteUInt32LittleEndian(bogusSizeBuf.AsSpan(446 + 12, 4), (uint)totalSectors + 100u);
        using (var dev = new MemoryBlockDevice((ulong)bogusSizeBuf.Length, 512, 4096))
        {
            dev.Write(0, bogusSizeBuf);
            var errs = GptDiskParser.ValidateForWrite(GptDiskParser.Parse(dev));
            Assert.Contains(errs, e => e.Contains("SizeInLba", StringComparison.OrdinalIgnoreCase));
        }

        // 1. Hybrid MBR: additional 0x07 NTFS entry in MBR slot 1 -> REJECTED!
        var hybridBuf = (byte[])validBuf.Clone();
        hybridBuf[446 + 16 + 4] = 0x07;
        BinaryPrimitives.WriteUInt32LittleEndian(hybridBuf.AsSpan(446 + 16 + 8, 4), 2048u);
        BinaryPrimitives.WriteUInt32LittleEndian(hybridBuf.AsSpan(446 + 16 + 12, 4), 4096u);
        using (var dev = new MemoryBlockDevice((ulong)hybridBuf.Length, 512, 4096))
        {
            dev.Write(0, hybridBuf);
            var errs = GptDiskParser.ValidateForWrite(GptDiskParser.Parse(dev));
            Assert.Contains(errs, e => e.Contains("Hybrid", StringComparison.OrdinalIgnoreCase));
        }

        // 2. Duplicate 0xEE entry in slot 1 -> REJECTED!
        var dupEeBuf = (byte[])validBuf.Clone();
        Array.Copy(validBuf, 446, dupEeBuf, 446 + 16, 16);
        using (var dev = new MemoryBlockDevice((ulong)dupEeBuf.Length, 512, 4096))
        {
            dev.Write(0, dupEeBuf);
            var errs = GptDiskParser.ValidateForWrite(GptDiskParser.Parse(dev));
            Assert.Contains(errs, e => e.Contains("0xEE", StringComparison.OrdinalIgnoreCase));
        }

        // 3. Truncated SizeInLba (e.g. 5000 < totalSectors - 1) -> REJECTED!
        var truncSizeBuf = (byte[])validBuf.Clone();
        BinaryPrimitives.WriteUInt32LittleEndian(truncSizeBuf.AsSpan(446 + 12, 4), 5000u);
        using (var dev = new MemoryBlockDevice((ulong)truncSizeBuf.Length, 512, 4096))
        {
            dev.Write(0, truncSizeBuf);
            var errs = GptDiskParser.ValidateForWrite(GptDiskParser.Parse(dev));
            Assert.Contains(errs, e => e.Contains("SizeInLba", StringComparison.OrdinalIgnoreCase));
        }

        // 4. Active BootIndicator (0x80) on 0xEE -> REJECTED!
        var activeFlagBuf = (byte[])validBuf.Clone();
        activeFlagBuf[446] = 0x80;
        using (var dev = new MemoryBlockDevice((ulong)activeFlagBuf.Length, 512, 4096))
        {
            dev.Write(0, activeFlagBuf);
            var errs = GptDiskParser.ValidateForWrite(GptDiskParser.Parse(dev));
            Assert.Contains(errs, e => e.Contains("BootIndicator", StringComparison.OrdinalIgnoreCase));
        }
    }

    // -------------------------------------------------------------------------
    // SR-10: Strict VHDX Metadata Table Entry Audit (Overlaps, Duplicates,
    //        Zero-Length Offset Rule, Exact Required Lengths, 1 MiB Host Alignment)
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr10_VhdxValidateGeometry_RejectsOverlappingMetadata_DuplicateGuid_BadZeroLength_WrongLength_AndUnalignedHost()
    {
        var baseVhdx = Path.Combine(_tempDir, "sr10-meta-base.vhdx");
        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(baseVhdx, 128 * OneMiB, Dynamic: true));
        ulong metaOff;
        using (var ro = VhdxRawDisk.OpenReadOnly(baseVhdx))
        {
            metaOff = ro.MetadataRegionOffset;
            Assert.Empty(ro.ValidateGeometryForWrite());
        }

        // 1. Overlapping metadata items: append an optional item whose range overlaps VirtualDiskSize!
        var overlapPath = Path.Combine(_tempDir, "sr10-meta-overlap.vhdx");
        File.Copy(baseVhdx, overlapPath);
        MutateMetadataTable(overlapPath, metaOff, (table, count) =>
        {
            var vdsOff = FindMetadataEntryRelativeOffset(table, count, VhdxRawDisk.VirtualDiskSizeGuid);
            var slot = 32 + count * 32;
            Guid.NewGuid().TryWriteBytes(table.AsSpan(slot, 16));
            BinaryPrimitives.WriteUInt32LittleEndian(table.AsSpan(slot + 16, 4), vdsOff + 4); // Overlaps VDS [vdsOff..vdsOff+8)!
            BinaryPrimitives.WriteUInt32LittleEndian(table.AsSpan(slot + 20, 4), 16u);
            BinaryPrimitives.WriteUInt32LittleEndian(table.AsSpan(slot + 24, 4), 0u); // optional
            BinaryPrimitives.WriteUInt16LittleEndian(table.AsSpan(10, 2), (ushort)(count + 1));
        });
        var ovEx = Assert.Throws<InvalidDataException>(() => VhdxRawDisk.OpenReadWrite(overlapPath));
        Assert.Contains("overlap", ovEx.Message, StringComparison.OrdinalIgnoreCase);

        // 2. Duplicate Metadata ItemId GUID -> REJECTED!
        var dupGuidPath = Path.Combine(_tempDir, "sr10-meta-dup.vhdx");
        File.Copy(baseVhdx, dupGuidPath);
        MutateMetadataTable(dupGuidPath, metaOff, (table, count) =>
        {
            var slot = 32 + count * 32;
            VhdxRawDisk.Page83DataGuid.TryWriteBytes(table.AsSpan(slot, 16));
            BinaryPrimitives.WriteUInt32LittleEndian(table.AsSpan(slot + 16, 4), 0x80000u);
            BinaryPrimitives.WriteUInt32LittleEndian(table.AsSpan(slot + 20, 4), 16u);
            BinaryPrimitives.WriteUInt32LittleEndian(table.AsSpan(slot + 24, 4), 0u);
            BinaryPrimitives.WriteUInt16LittleEndian(table.AsSpan(10, 2), (ushort)(count + 1));
        });
        var dupEx = Assert.Throws<InvalidDataException>(() => VhdxRawDisk.OpenReadWrite(dupGuidPath));
        Assert.Contains("duplicate", dupEx.Message, StringComparison.OrdinalIgnoreCase);

        // 3. Zero-length Metadata item with non-zero RelativeOffset -> REJECTED!
        var badZeroPath = Path.Combine(_tempDir, "sr10-meta-zero.vhdx");
        File.Copy(baseVhdx, badZeroPath);
        MutateMetadataTable(badZeroPath, metaOff, (table, count) =>
        {
            var slot = 32 + count * 32;
            Guid.NewGuid().TryWriteBytes(table.AsSpan(slot, 16));
            BinaryPrimitives.WriteUInt32LittleEndian(table.AsSpan(slot + 16, 4), 0x70000u); // non-zero offset with length 0!
            BinaryPrimitives.WriteUInt32LittleEndian(table.AsSpan(slot + 20, 4), 0u);
            BinaryPrimitives.WriteUInt32LittleEndian(table.AsSpan(slot + 24, 4), 0u);
            BinaryPrimitives.WriteUInt16LittleEndian(table.AsSpan(10, 2), (ushort)(count + 1));
        });
        var zEx = Assert.Throws<InvalidDataException>(() => VhdxRawDisk.OpenReadWrite(badZeroPath));
        Assert.Contains("zero-length", zEx.Message, StringComparison.OrdinalIgnoreCase);

        // 4. Required VirtualDiskSize length != 8 (e.g. 12) -> REJECTED!
        var badLenPath = Path.Combine(_tempDir, "sr10-meta-badlen.vhdx");
        File.Copy(baseVhdx, badLenPath);
        MutateMetadataTable(badLenPath, metaOff, (table, count) =>
        {
            for (var i = 0; i < count; i++)
            {
                var off = 32 + i * 32;
                if (new Guid(table.AsSpan(off, 16)) == VhdxRawDisk.VirtualDiskSizeGuid)
                {
                    BinaryPrimitives.WriteUInt32LittleEndian(table.AsSpan(off + 20, 4), 12u);
                    break;
                }
            }
        });
        var lenEx = Assert.Throws<InvalidDataException>(() => VhdxRawDisk.OpenReadWrite(badLenPath));
        Assert.Contains("VirtualDiskSize", lenEx.Message, StringComparison.OrdinalIgnoreCase);

        // 5. Non-1-MiB-aligned host file size -> REJECTED (SR-08 precondition)!
        var unalignedPath = Path.Combine(_tempDir, "sr08-unaligned-host.vhdx");
        File.Copy(baseVhdx, unalignedPath);
        using (var fs = new FileStream(unalignedPath, FileMode.Open, FileAccess.ReadWrite))
        {
            fs.SetLength(fs.Length + 4096);
            fs.Flush(true);
        }
        var alignEx = Assert.Throws<InvalidDataException>(() => VhdxRawDisk.OpenReadWrite(unalignedPath));
        Assert.Contains("1 MiB", alignEx.Message, StringComparison.OrdinalIgnoreCase);
    }

    // -------------------------------------------------------------------------
    // SR-11: Incremental Stage 2 Compaction (No Per-Batch Full-BAT Rescan)
    //        & Handle-Based Volume Identity Check
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr11_Stage2Compaction_PlansOnceIncrementallyAcrossBatches_AndVolumeCheckUsesHandleIdentity()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr11-incremental.vhdx");
        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 512 * OneMiB, Dynamic: true));

        var pattern = new byte[4096];
        using (var rw = VhdxRawDisk.OpenReadWrite(vhdxPath))
        {
            // Allocate 6 payload blocks (0..5), then free low blocks 0, 1, 2 so blocks 3, 4, 5 move down in 3 batches of 1!
            for (ulong blk = 0; blk < 6; blk++)
            {
                Array.Fill(pattern, (byte)(0x10 + blk));
                rw.Write(blk * rw.BlockSizeBytes, pattern);
            }
            rw.Flush();
            rw.CommitLogicalShrinkWithoutCompaction(512 * OneMiB, lowPayloadBlocksToUnmap: [0UL, 1UL, 2UL]);
        }

        var miniWal = vhdxPath + UndoJournal.CompactUndoExtension;
        using (var rw = VhdxRawDisk.OpenReadWrite(vhdxPath))
        {
            var res = rw.CompactHostFileCrashSafe(miniWal, batchSizeBlocks: 1);
            Assert.Equal(3, res.BatchesCommitted);
            Assert.Equal(3UL, res.TotalBlocksMovedThisRun);
            Assert.True(res.TruncatedHostTail);
            // Must plan ONCE up front — NOT once per batch + once at the end!
            Assert.Equal(1L, rw.PlanHostCompactionCallCount);
        }

        // Verify all 3 retained blocks (3, 4, 5) read back byte-identical!
        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            var verifyBuf = new byte[4096];
            for (ulong blk = 3; blk < 6; blk++)
            {
                ro.Read(blk * ro.BlockSizeBytes, verifyBuf);
                Assert.All(verifyBuf, b => Assert.Equal((byte)(0x10 + blk), b));
            }
        }

        // Verify FileIdentityHelper.AreSameVolumeByHandle matches same-volume subdirs & resolves real volume identity
        var subA = Path.Combine(_tempDir, "subA");
        var subB = Path.Combine(_tempDir, "subB");
        Directory.CreateDirectory(subA);
        Directory.CreateDirectory(subB);
        Assert.True(FileIdentityHelper.TryGetUnderlyingVolumeIdentity(subA, out var volGuid, out var volSerial));
        Assert.True(!string.IsNullOrEmpty(volGuid) || volSerial != 0);
        Assert.True(FileIdentityHelper.AreSameVolumeByHandle(subA, subB));
    }

    // -------------------------------------------------------------------------
    // R2-06: Non-Converging Wide-Key B+ Tree Packing Immediately Throws
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void R2_06_WideKeyNonConvergingBPlusTree_ImmediatelyThrowsInsteadOfLoopingOrExhaustingPool()
    {
        // Exact R2-06 static geometry from Round-2 review report:
        // 552 B root table descriptor, two Generic leaf rows each with a 15,584 B key + 8 B value.
        // Each row occupies its own leaf; root budget = 15,696 B, while 2 children need 15,652 + 68 = 15,720 B > 15,696 B;
        // non-root internal node can only hold 1 child at a time -> fan-out never converges!
        var key1 = new byte[15_584];
        var key2 = new byte[15_584];
        key1[0] = 1;
        key2[0] = 2;
        var rows = new[]
        {
            new ReFsBuiltLeafRow(key1, new byte[8]),
            new ReFsBuiltLeafRow(key2, new byte[8])
        };

        var rootDesc = new byte[552];
        BinaryPrimitives.WriteUInt32LittleEndian(rootDesc.AsSpan(0, 4), 552u);

        var estEx = Assert.Throws<InvalidOperationException>(() =>
            ReFsBPlusTreeBuilder.EstimateTotalPages(rows, rootDesc.Length, ReFsTreeKind.Generic));
        Assert.Contains("converge", estEx.Message, StringComparison.OrdinalIgnoreCase);

        var allocCount = 0;
        var buildEx = Assert.Throws<InvalidOperationException>(() =>
            ReFsBPlusTreeBuilder.Build(
                rows,
                rootDesc,
                ReFsTreeKind.Generic,
                volumeSignature: 0x1234,
                virtualClock: 1,
                tableIdHigh: 0x0F,
                allocatePage: () => { allocCount++; return (0x100UL, 0x100UL); }));
        Assert.Contains("converge", buildEx.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(0, allocCount); // Shared PlanTreeStructure rejects BEFORE allocating a single page!
    }

    // -------------------------------------------------------------------------
    // SR-25: NTFS ResizePartition Pre-Intent + Live Read-Back Without Fallback
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void Sr25_NtfsResizePartitionCancelOrError_ReadsBackLiveState_AndNeverFallsBackToRebuild()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr25-ntfs.vhdx");
        File.WriteAllBytes(vhdxPath, new byte[4096]);

        // Case 1: ResizePartition mutates partition behind the scenes, then throws OperationCanceledException!
        var fakeVhdx = new TrackingFakeVhdxService(vhdxPath, initiallyAttached: true, virtualSizeBytes: 20UL * 1024 * OneMiB);
        var fakeVol = new TrackingFakeVolumeService(
            isReFs: false,
            partitionLengthBytes: 19UL * 1024 * OneMiB,
            onResizePartition: (vol, desiredBytes) =>
            {
                // Provider actually committed the resize before cancellation surfaced!
                vol.CurrentPartitionLengthBytes = desiredBytes;
                throw new OperationCanceledException("Simulated cancel right after storage provider committed ResizePartition");
            });

        var orch = new ShrinkOrchestrator(
            vhdx: fakeVhdx,
            volume: fakeVol,
            lockInspector: new StubPassiveNoLockInspector(),
            freeSpaceProvider: _ => 100UL * 1024 * OneMiB,
            isAdministratorProvider: () => true);

        var cancelEx = Assert.Throws<OperationCanceledException>(() =>
            orch.Shrink(new ShrinkWorkflowOptions(
                VhdxPath: vhdxPath,
                TargetVirtualSizeBytes: 10UL * 1024 * OneMiB,
                Strategy: ShrinkStrategy.NativeNtfsInPlace,
                AllowRebuildFallbackForNtfs: true)));

        Assert.Contains("committed", cancelEx.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Refusing automatic RebuildAndMigrate fallback", cancelEx.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(0, fakeVhdx.CreateVhdxCount);

        // Case 2: ResizePartition throws non-zero provider error (even with AllowRebuildFallbackForNtfs=true) -> NO fallback!
        var fakeVhdx2 = new TrackingFakeVhdxService(vhdxPath, initiallyAttached: true, virtualSizeBytes: 20UL * 1024 * OneMiB);
        var fakeVol2 = new TrackingFakeVolumeService(
            isReFs: false,
            partitionLengthBytes: 19UL * 1024 * OneMiB,
            onResizePartition: (_, _) => throw new InvalidOperationException("Storage provider exited with code 1"));

        var orch2 = new ShrinkOrchestrator(
            vhdx: fakeVhdx2,
            volume: fakeVol2,
            lockInspector: new StubPassiveNoLockInspector(),
            freeSpaceProvider: _ => 100UL * 1024 * OneMiB,
            isAdministratorProvider: () => true);

        var errEx = Assert.Throws<InvalidOperationException>(() =>
            orch2.Shrink(new ShrinkWorkflowOptions(
                VhdxPath: vhdxPath,
                TargetVirtualSizeBytes: 10UL * 1024 * OneMiB,
                Strategy: ShrinkStrategy.NativeNtfsInPlace,
                AllowRebuildFallbackForNtfs: true)));

        Assert.Contains("Refusing automatic RebuildAndMigrate fallback", errEx.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(0, fakeVhdx2.CreateVhdxCount);
    }

    // -------------------------------------------------------------------------
    // Test Helpers
    // -------------------------------------------------------------------------

    private static string Sha256Hex(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes));

    private static void WriteWrapped(byte[] ring, int startOffset, byte[] data)
    {
        for (var i = 0; i < data.Length; i++)
        {
            ring[(startOffset + i) % ring.Length] = data[i];
        }
    }

    private static void ActivateLogGuidInBothHeadersRaw(FileStream fs, Guid logGuid)
    {
        var h1 = new byte[VhdxRawDisk.HeaderChecksummedSize];
        fs.Seek((long)VhdxRawDisk.Header1Offset, SeekOrigin.Begin);
        fs.ReadExactly(h1);
        var seq1 = BinaryPrimitives.ReadUInt64LittleEndian(h1.AsSpan(8, 8));

        var h2 = new byte[VhdxRawDisk.HeaderChecksummedSize];
        fs.Seek((long)VhdxRawDisk.Header2Offset, SeekOrigin.Begin);
        fs.ReadExactly(h2);
        var seq2 = BinaryPrimitives.ReadUInt64LittleEndian(h2.AsSpan(8, 8));

        var baseHdr = seq2 > seq1 ? h2 : h1;
        var baseSeq = Math.Max(seq1, seq2);

        foreach (var (off, newSeq) in new[] { (VhdxRawDisk.Header1Offset, baseSeq + 1), (VhdxRawDisk.Header2Offset, baseSeq + 2) })
        {
            var copy = (byte[])baseHdr.Clone();
            BinaryPrimitives.WriteUInt32LittleEndian(copy.AsSpan(4, 4), 0u);
            BinaryPrimitives.WriteUInt64LittleEndian(copy.AsSpan(8, 8), newSeq);
            logGuid.TryWriteBytes(copy.AsSpan(48, 16));
            var crc = VhdxChecksums.ComputeStructureChecksum(copy);
            BinaryPrimitives.WriteUInt32LittleEndian(copy.AsSpan(4, 4), crc);
            fs.Seek((long)off, SeekOrigin.Begin);
            fs.Write(copy);
        }
    }

    private static void MutateMetadataTable(string vhdxPath, ulong metaOff, Action<byte[], ushort> mutator)
    {
        using var fs = new FileStream(vhdxPath, FileMode.Open, FileAccess.ReadWrite);
        var table = new byte[65536];
        fs.Seek((long)metaOff, SeekOrigin.Begin);
        fs.ReadExactly(table);
        var count = BinaryPrimitives.ReadUInt16LittleEndian(table.AsSpan(10, 2));
        mutator(table, count);
        fs.Seek((long)metaOff, SeekOrigin.Begin);
        fs.Write(table);
        fs.Flush(true);
    }

    private static uint FindMetadataEntryRelativeOffset(byte[] table, ushort count, Guid itemId)
    {
        for (var i = 0; i < count; i++)
        {
            var off = 32 + i * 32;
            if (new Guid(table.AsSpan(off, 16)) == itemId)
            {
                return BinaryPrimitives.ReadUInt32LittleEndian(table.AsSpan(off + 16, 4));
            }
        }
        throw new KeyNotFoundException($"Metadata item {itemId} not found.");
    }

    private static byte[] BuildManualBPlusPage(
        ulong lcn0,
        byte treeLevel,
        int tableDescLen,
        IReadOnlyList<(byte[] Key, byte[] Value, ushort RowFlags)> rows)
    {
        var page = new byte[16384];
        "MSB+"u8.CopyTo(page.AsSpan(0, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(4, 4), 2u);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x20, 8), lcn0);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x28, 8), lcn0 + 1);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x30, 8), lcn0 + 2);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x38, 8), lcn0 + 3);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x50, 4), (uint)tableDescLen);

        var nodeBase = 0x50 + tableDescLen;
        var nodeEnd = 16384 - nodeBase;
        var cursor = 0x28;
        var rowOffs = new uint[rows.Count];
        for (var i = 0; i < rows.Count; i++)
        {
            var (k, v, flags) = rows[i];
            var rowLen = ((16 + k.Length + v.Length) + 7) & ~7;
            var abs = nodeBase + cursor;
            BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(abs + 0, 4), (uint)rowLen);
            BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(abs + 4, 2), 16);
            BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(abs + 6, 2), (ushort)k.Length);
            BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(abs + 8, 2), flags);
            BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(abs + 10, 2), (ushort)(16 + k.Length));
            BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(abs + 12, 2), (ushort)v.Length);
            k.CopyTo(page.AsSpan(abs + 16));
            v.CopyTo(page.AsSpan(abs + 16 + k.Length));
            rowOffs[i] = 0xFFFF_0000u | (uint)cursor;
            cursor += rowLen;
        }

        var rowOffStart = nodeEnd - rows.Count * 4;
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(nodeBase + 0x00, 4), 0x28u);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(nodeBase + 0x04, 4), (uint)cursor);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(nodeBase + 0x08, 4), (uint)(rowOffStart - cursor));
        page[nodeBase + 0x0C] = treeLevel;
        page[nodeBase + 0x0D] = (byte)(treeLevel > 0 ? 0x03 : 0x02);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(nodeBase + 0x10, 4), (uint)rowOffStart);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(nodeBase + 0x14, 4), (uint)rows.Count);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(nodeBase + 0x20, 4), (uint)nodeEnd);
        for (var i = 0; i < rows.Count; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(nodeBase + rowOffStart + i * 4, 4), rowOffs[i]);
        }
        return page;
    }

    private static byte[] BuildValidGptBuffer(ulong totalSectors, Guid partGuid)
    {
        const uint sectorSize = 512;
        var buf = new byte[totalSectors * sectorSize];
        buf[446 + 4] = 0xEE;
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(446 + 8, 4), 1u);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(446 + 12, 4), (uint)Math.Min(totalSectors - 1, uint.MaxValue));
        buf[510] = 0x55;
        buf[511] = 0xAA;

        var arr = new byte[128 * 128];
        GptDiskLayout.BasicDataPartitionTypeGuid.TryWriteBytes(arr.AsSpan(0, 16));
        partGuid.TryWriteBytes(arr.AsSpan(16, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(arr.AsSpan(32, 8), 2048UL);
        BinaryPrimitives.WriteUInt64LittleEndian(arr.AsSpan(40, 8), totalSectors - 64);

        var backupArrayLba = totalSectors - 33;
        Buffer.BlockCopy(arr, 0, buf, (int)(2 * sectorSize), arr.Length);
        Buffer.BlockCopy(arr, 0, buf, (int)(backupArrayLba * sectorSize), arr.Length);

        var arrCrc = GptDiskParser.ComputeIeeeCrc32(arr);
        var diskGuid = Guid.NewGuid();
        WriteGptHeader(buf, 1, totalSectors - 1, 34, backupArrayLba - 1, diskGuid, 2, arrCrc);
        WriteGptHeader(buf, totalSectors - 1, 1, 34, backupArrayLba - 1, diskGuid, backupArrayLba, arrCrc);
        return buf;
    }

    private static void WriteGptHeader(byte[] buf, ulong myLba, ulong altLba, ulong firstUsable, ulong lastUsable, Guid diskGuid, ulong entryLba, uint arrCrc)
    {
        var h = buf.AsSpan((int)(myLba * 512), 512);
        "EFI PART"u8.CopyTo(h.Slice(0, 8));
        BinaryPrimitives.WriteUInt32LittleEndian(h.Slice(8, 4), 0x00010000u);
        BinaryPrimitives.WriteUInt32LittleEndian(h.Slice(12, 4), 92u);
        BinaryPrimitives.WriteUInt64LittleEndian(h.Slice(24, 8), myLba);
        BinaryPrimitives.WriteUInt64LittleEndian(h.Slice(32, 8), altLba);
        BinaryPrimitives.WriteUInt64LittleEndian(h.Slice(40, 8), firstUsable);
        BinaryPrimitives.WriteUInt64LittleEndian(h.Slice(48, 8), lastUsable);
        diskGuid.TryWriteBytes(h.Slice(56, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(h.Slice(72, 8), entryLba);
        BinaryPrimitives.WriteUInt32LittleEndian(h.Slice(80, 4), 128u);
        BinaryPrimitives.WriteUInt32LittleEndian(h.Slice(84, 4), 128u);
        BinaryPrimitives.WriteUInt32LittleEndian(h.Slice(88, 4), arrCrc);
        var crc = GptDiskParser.ComputeGptHeaderCrc32(h, 92u);
        BinaryPrimitives.WriteUInt32LittleEndian(h.Slice(16, 4), crc);
    }

    private static ReFsVbr MakeFakeVbr(ulong totalClusters) => new(
        0, "ReFS", "FSRS", 0x38, 0, 0, totalClusters * 8, 512, 8, 3, 14, 0x7777, 64 * OneMiB, []);

    private static (MemoryBlockDevice Dev, ReFsVolumeReader Reader, ReFsVbr Vbr, ReFsVolumeSnapshot Snap) BuildSyntheticVolume(
        bool oldLastBandAsFullDataShortRun = false,
        int? chkp1OffsetOverride = null,
        bool duplicateCaKey = false,
        bool overlapCaAndSaOnBand4 = false,
        int mediumBitmapExtraBytes = 0,
        ushort? mediumBitmapM14Override = null)
    {
        const ulong cpc = 0x4000;
        const ulong oldContainers = 8;
        var totalClusters = oldContainers * cpc;
        var dev = new MemoryBlockDevice(0x1800UL * 4096, 512, 4096);
        var nextLcn = 0x100UL;
        (ulong LogicalLcn, ulong PhysicalLcn) AllocPage() { var l = nextLcn; nextLcn += 4; return (l, l); }
        (ulong LogicalLcn, ulong PhysicalLcn) AllocVirtualPage() { var l = nextLcn; nextLcn += 4; return ((0x10UL << 15) | l, l); }

        var ctEntries = new List<ReFsContainerMapping>();
        var ctRows = new List<ReFsBuiltLeafRow>();
        for (ulong b = 0; b < oldContainers; b++)
        {
            uint f14 = b switch
            {
                0 => 0x0001u,
                1 or 2 or 3 => 0x2000u,
                4 => 0x4001u,
                5 => 0x0001u,
                6 => 0x4200u,
                _ => oldLastBandAsFullDataShortRun ? 0x4000u : 0x0001u
            };
            var key = new byte[16];
            BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(0, 8), (b + 1) * 0x10);
            var val = new byte[0x68];
            BinaryPrimitives.WriteUInt64LittleEndian(val.AsSpan(0, 8), b * cpc);
            BinaryPrimitives.WriteUInt64LittleEndian(val.AsSpan(8, 8), cpc);
            BinaryPrimitives.WriteUInt32LittleEndian(val.AsSpan(0x14, 4), f14);
            ctEntries.Add(new ReFsContainerMapping((b + 1) * 0x10, b * cpc, cpc, 0, (uint)val.Length, key, val));
            ctRows.Add(new ReFsBuiltLeafRow(key, val));
        }

        var chkp0Lcn = 5 * cpc + 0x20;
        var chkp1Lcn = 5 * cpc + (ulong)(chkp1OffsetOverride ?? 0x60);

        var medRows = new List<ReFsBuiltLeafRow>();
        for (ulong b = 0; b < oldContainers; b++)
        {
            var key = new byte[16];
            BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(0, 8), b * cpc);
            BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(8, 8), cpc);

            if (b is 1 or 2 or 3)
            {
                var val = new byte[24];
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x10, 2), 0x4000);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x12, 2), 0x0002);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x14, 2), 0x0200);
                medRows.Add(new ReFsBuiltLeafRow(key, val));
            }
            else if (b is 4 or 6)
            {
                var val = new byte[24];
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x12, 2), 0x0002);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x14, 2), 0x0200);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x16, 2), 0xFFFF);
                medRows.Add(new ReFsBuiltLeafRow(key, val));
            }
            else if (b == oldContainers - 1 && oldLastBandAsFullDataShortRun)
            {
                var val = new byte[24];
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x12, 2), 0x0002);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x14, 2), 0x0200);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x16, 2), 0x0000); // FullData short run!
                medRows.Add(new ReFsBuiltLeafRow(key, val));
            }
            else
            {
                var extra = b == 0 ? mediumBitmapExtraBytes : 0;
                var val = new byte[24 + 2048 + extra];
                var bm = val.AsSpan(24, 2048);
                int setCount = 0;
                if (b == 0)
                {
                    for (var i = 0; i < 64; i++) { bm[i >> 3] |= (byte)(1 << (i & 7)); setCount++; }
                }
                else if (b == 5)
                {
                    var off0 = (int)(chkp0Lcn % cpc);
                    var off1 = (int)(chkp1Lcn % cpc);
                    for (var i = 0; i < 4; i++) { bm[(off0 + i) >> 3] |= (byte)(1 << ((off0 + i) & 7)); setCount++; }
                    for (var i = 0; i < 4; i++) { bm[(off1 + i) >> 3] |= (byte)(1 << ((off1 + i) & 7)); setCount++; }
                }
                else if (b == oldContainers - 1)
                {
                    for (var i = (int)cpc - 4; i < (int)cpc; i++) { bm[i >> 3] |= (byte)(1 << (i & 7)); setCount++; }
                }
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x10, 2), (ushort)(cpc - (ulong)setCount));
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x12, 2), 0x0001);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x14, 2), (b == 0 && mediumBitmapM14Override.HasValue) ? mediumBitmapM14Override.Value : (ushort)0x0218);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x16, 2), (ushort)setCount);
                medRows.Add(new ReFsBuiltLeafRow(key, val));
            }
        }

        var caVal = new byte[24 + 2048];
        BinaryPrimitives.WriteUInt16LittleEndian(caVal.AsSpan(0x10, 2), (ushort)cpc);
        BinaryPrimitives.WriteUInt16LittleEndian(caVal.AsSpan(0x12, 2), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(caVal.AsSpan(0x14, 2), 0x0118);

        var caKey6 = new byte[16];
        BinaryPrimitives.WriteUInt64LittleEndian(caKey6.AsSpan(0, 8), 6 * cpc);
        BinaryPrimitives.WriteUInt64LittleEndian(caKey6.AsSpan(8, 8), cpc);

        var saKey4 = new byte[16];
        BinaryPrimitives.WriteUInt64LittleEndian(saKey4.AsSpan(0, 8), 4 * cpc);
        BinaryPrimitives.WriteUInt64LittleEndian(saKey4.AsSpan(8, 8), cpc);

        var caRows = new List<ReFsBuiltLeafRow> { new(caKey6, caVal) };
        if (duplicateCaKey) caRows.Add(new(caKey6, (byte[])caVal.Clone()));
        if (overlapCaAndSaOnBand4) caRows.Insert(0, new(saKey4, (byte[])caVal.Clone()));

        var desc = new byte[0x88];
        BinaryPrimitives.WriteUInt32LittleEndian(desc.AsSpan(0, 4), (uint)desc.Length);

        var medBuilt = ReFsBPlusTreeBuilder.Build(medRows, desc, ReFsTreeKind.Allocator, 0x7777, 1, 1, AllocVirtualPage);
        var caBuilt = ReFsBPlusTreeBuilder.Build(caRows, desc, ReFsTreeKind.Allocator, 0x7777, 1, 2, AllocVirtualPage);
        var ct7Built = ReFsBPlusTreeBuilder.Build(ctRows, desc, ReFsTreeKind.ContainerTable, 0x7777, 1, 7, AllocPage);
        var ct8Built = ReFsBPlusTreeBuilder.Build(ctRows, desc, ReFsTreeKind.ContainerTable, 0x7777, 1, 8, AllocPage);
        var r11Built = ReFsBPlusTreeBuilder.Build([new ReFsBuiltLeafRow(new byte[16], new byte[24])], desc, ReFsTreeKind.Allocator, 0x7777, 1, 11, AllocVirtualPage);
        var saBuilt = ReFsBPlusTreeBuilder.Build([new ReFsBuiltLeafRow(saKey4, (byte[])caVal.Clone())], desc, ReFsTreeKind.Allocator, 0x7777, 1, 12, AllocPage);

        foreach (var p in medBuilt.AllPages.Concat(caBuilt.AllPages).Concat(ct7Built.AllPages).Concat(ct8Built.AllPages).Concat(r11Built.AllPages).Concat(saBuilt.AllPages))
        {
            dev.Write(p.PhysicalLcn * 4096, p.RawPage);
        }

        var emptyRef = new ReFsPageReference(0, 0, 0, 0, 0, 0, 0, 0, 0, [], []);
        var roots = new List<ReFsCheckpointRootEntry>(13);
        for (var i = 0; i < 13; i++)
        {
            var pref = i switch
            {
                1 => medBuilt.RootPage.PageRef,
                2 => caBuilt.RootPage.PageRef,
                7 => ct7Built.RootPage.PageRef,
                8 => ct8Built.RootPage.PageRef,
                11 => r11Built.RootPage.PageRef,
                12 => saBuilt.RootPage.PageRef,
                _ => emptyRef
            };
            roots.Add(new ReFsCheckpointRootEntry(i, 0, 0x30, pref));
        }

        var vbr = MakeFakeVbr(totalClusters);
        var hdrSupb = new ReFsPageHeader("SUPB", 0, 1, Guid.NewGuid(), 0x1E, 0, 0, 0, 0, 0);
        var hdrChkp = new ReFsPageHeader("CHKP", 0, 1, hdrSupb.VolumeSignature, chkp0Lcn, 0, 0, 0, 0, 0);
        var supb = new ReFsSuperblock("Primary", 0x1E, 4096, hdrSupb, Guid.NewGuid(), 0, 1, 0, 2, 0, 0x30, [chkp0Lcn, chkp1Lcn], emptyRef, true, ReFsChecksumAlgorithm.Crc32CStandard, false, []);
        var chkp = new ReFsCheckpoint(0, chkp0Lcn, 4096, hdrChkp, 3, 14, 0, 0x30, 1, 1, emptyRef, true, ReFsChecksumAlgorithm.Crc32CStandard, false, roots, []);
        var snap = new ReFsVolumeSnapshot(
            0, totalClusters * 4096, vbr, vbr, supb, supb, supb, [chkp, chkp], chkp, [], ctEntries, ctEntries,
            true, 6, 0, [], [], new HashSet<ulong> { 0, oldContainers - 1 }, ReFsAuditCompleteness.ValidComplete,
            new HashSet<ulong> { 0, oldContainers - 1 }, true);

        return (dev, new ReFsVolumeReader(dev, 0, totalClusters * 4096), vbr, snap);
    }

    private static void CreateMinimalValidReFs314Vhdx(
        string vhdxPath,
        ulong totalContainers,
        bool injectDirtyContainerIndexRow = false,
        bool clearRequiredRoot0InStandbyChkp = false)
    {
        const ulong virtualDiskBytes = 2UL * 1024 * OneMiB;
        const uint sectorSize = 512;
        const uint clusterSize = 4096;
        const uint cpc = 16384;
        const ulong partStartLba = 32768UL;
        const ulong partOffset = partStartLba * sectorSize;
        var totalDiskSectors = virtualDiskBytes / sectorSize;
        var totalClusters = totalContainers * cpc;
        var totalVolumeSectors = totalClusters * (clusterSize / sectorSize);

        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, virtualDiskBytes, Dynamic: true));
        using var vhdx = VhdxRawDisk.OpenReadWrite(vhdxPath);

        // Write valid UEFI GPT + standard PMBR (512-byte sector, no 2 GiB buffer allocation!)
        var partGuid = Guid.NewGuid();
        var pmbr = new byte[512];
        pmbr[446 + 4] = 0xEE;
        BinaryPrimitives.WriteUInt32LittleEndian(pmbr.AsSpan(446 + 8, 4), 1u);
        BinaryPrimitives.WriteUInt32LittleEndian(pmbr.AsSpan(446 + 12, 4), (uint)Math.Min(totalDiskSectors - 1, uint.MaxValue));
        pmbr[510] = 0x55;
        pmbr[511] = 0xAA;

        var arr = new byte[128 * 128];
        GptDiskLayout.BasicDataPartitionTypeGuid.TryWriteBytes(arr.AsSpan(0, 16));
        partGuid.TryWriteBytes(arr.AsSpan(16, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(arr.AsSpan(32, 8), partStartLba);
        BinaryPrimitives.WriteUInt64LittleEndian(arr.AsSpan(40, 8), totalDiskSectors - 34);
        var arrCrc = GptDiskParser.ComputeIeeeCrc32(arr);
        var diskGuid = Guid.NewGuid();
        var backupArrayLba = totalDiskSectors - 33;
        vhdx.Write(0, pmbr);
        vhdx.Write(2 * sectorSize, arr);
        vhdx.Write(backupArrayLba * sectorSize, arr);
        var pHdr = new byte[512];
        var bHdr = new byte[512];
        WriteGptHeaderSingleSector(pHdr, 1, totalDiskSectors - 1, 34, backupArrayLba - 1, diskGuid, 2, arrCrc);
        WriteGptHeaderSingleSector(bHdr, totalDiskSectors - 1, 1, 34, backupArrayLba - 1, diskGuid, backupArrayLba, arrCrc);
        vhdx.Write(1 * sectorSize, pHdr);
        vhdx.Write((totalDiskSectors - 1) * sectorSize, bHdr);

        const uint volSigU32 = 0x7A1B2C3Du;
        var volSigGuid = new Guid("11223344-5566-7788-99AA-BBCCDDEEFF00");
        var supbGuid = new Guid("AABBCCDD-EEFF-0011-2233-445566778899");
        const ulong vClock = 100UL;

        var highDataBand = totalContainers - 3;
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

        // Allocate extra low-region blocks so Stage 2 actually has multiple host blocks to compact!
        var marker = new byte[4096];
        "ROUND2-TRACKB-PAYLOAD"u8.CopyTo(marker);
        vhdx.Write(partOffset + highDataBand * cpc * clusterSize, marker);
        vhdx.Write(partOffset + 6UL * cpc * clusterSize, marker);
        vhdx.Write(partOffset + 10UL * cpc * clusterSize, marker);
        vhdx.Write(partOffset + 14UL * cpc * clusterSize, marker);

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
        foreach (var p in builtCt7.AllPages.Concat(builtCt8.AllPages)) vhdx.Write(partOffset + p.PhysicalLcn * clusterSize, p.RawPage);

        var saPageSlot = AllocSaPage();
        var saRows = new List<ReFsBuiltLeafRow> { MakeBitmapRow(1UL * cpc, cpc, saBitmap, 0x0118) };
        var saDesc = MakeAllocRootDesc(cpc, cpc - (ulong)nextSaOff, 0);
        var builtSa = ReFsBPlusTreeBuilder.Build(saRows, saDesc, ReFsTreeKind.Allocator, volSigU32, vClock, ReFsVolumeReader.SmallAllocatorTableId, () => saPageSlot);
        foreach (var p in builtSa.AllPages) vhdx.Write(partOffset + p.PhysicalLcn * clusterSize, p.RawPage);

        var caBitmap = new byte[2048];
        var nextCaOff = 0;
        (ulong LogicalLcn, ulong PhysicalLcn) AllocCaPage()
        {
            var off = nextCaOff;
            nextCaOff += 4;
            for (var k = 0; k < 4; k++) caBitmap[(off + k) >> 3] |= (byte)(1 << ((off + k) & 7));
            return ((3UL << 15) | (uint)off, 2UL * cpc + (ulong)off);
        }

        var minDesc = new byte[0x50];
        BinaryPrimitives.WriteUInt32LittleEndian(minDesc.AsSpan(0, 4), (uint)minDesc.Length);
        var builtObj = ReFsBPlusTreeBuilder.Build([], minDesc, ReFsTreeKind.Generic, volSigU32, vClock, 0x02, AllocCaPage);
        var builtSchema = ReFsBPlusTreeBuilder.Build([], minDesc, ReFsTreeKind.Generic, volSigU32, vClock, 0x01, AllocCaPage);
        var builtPc = ReFsBPlusTreeBuilder.Build([], minDesc, ReFsTreeKind.Generic, volSigU32, vClock, 0x03, AllocCaPage);

        var r11Key = new byte[16];
        BinaryPrimitives.WriteUInt64LittleEndian(r11Key.AsSpan(8, 8), totalClusters);
        var r11Val = new byte[24];
        r11Key.CopyTo(r11Val, 0);
        var builtR11 = ReFsBPlusTreeBuilder.Build([new ReFsBuiltLeafRow(r11Key, r11Val)], minDesc, ReFsTreeKind.Generic, volSigU32, vClock, 0x0F, AllocCaPage);

        var ciRows = injectDirtyContainerIndexRow
            ? new List<ReFsBuiltLeafRow> { new(new byte[16], new byte[24]) }
            : new List<ReFsBuiltLeafRow>();
        var builtCi = ReFsBPlusTreeBuilder.Build(ciRows, minDesc, ReFsTreeKind.Generic, volSigU32, vClock, ReFsVolumeReader.ContainerIndexTableId, AllocCaPage);

        foreach (var p in builtObj.AllPages.Concat(builtSchema.AllPages).Concat(builtPc.AllPages).Concat(builtR11.AllPages).Concat(builtCi.AllPages))
        {
            vhdx.Write(partOffset + p.PhysicalLcn * clusterSize, p.RawPage);
        }

        var band0Bm = new byte[2048];
        for (var bit = 0; bit < 0x20; bit++) band0Bm[bit >> 3] |= (byte)(1 << (bit & 7));
        var band3Bm = new byte[2048];
        for (var bit = 0x20; bit < 0x24; bit++) band3Bm[bit >> 3] |= (byte)(1 << (bit & 7));
        for (var bit = 0x40; bit < 0x44; bit++) band3Bm[bit >> 3] |= (byte)(1 << (bit & 7));
        var lastBm = new byte[2048];
        for (var bit = (int)cpc - 4; bit < (int)cpc; bit++) lastBm[bit >> 3] |= (byte)(1 << (bit & 7));

        var medRows = new List<ReFsBuiltLeafRow>
        {
            MakeBitmapRow(0UL, cpc, band0Bm, 0x0218, 0x20),
            MakeShortRow(1UL * cpc, 2UL * cpc, 0, 2, 0x0200, 0xFFFF),
            MakeBitmapRow(3UL * cpc, cpc, band3Bm, 0x0218, 8),
            MakeShortRow(4UL * cpc, (highDataBand - 4) * cpc, 0xFFFF, 2, 0x0200, 0),
            MakeShortRow(highDataBand * cpc, cpc, 0, 2, 0x0200, 0),
            MakeShortRow((highDataBand + 1) * cpc, cpc, 0xFFFF, 2, 0x0200, 0),
            MakeBitmapRow(lastBand * cpc, cpc, lastBm, 0x0218, 4)
        };
        var medDesc = MakeAllocRootDesc(totalClusters, (totalContainers - 6) * cpc, 2UL * cpc + 0x20 + 8 + 4);
        var builtMed = ReFsBPlusTreeBuilder.Build(medRows, medDesc, ReFsTreeKind.Allocator, volSigU32, vClock, ReFsVolumeReader.MediumAllocatorTableId, AllocCaPage);
        foreach (var p in builtMed.AllPages) vhdx.Write(partOffset + p.PhysicalLcn * clusterSize, p.RawPage);

        var caSlot = AllocCaPage();
        var caRows = new List<ReFsBuiltLeafRow> { MakeBitmapRow(2UL * cpc, cpc, caBitmap, 0x0118) };
        var caDesc = MakeAllocRootDesc(cpc, cpc - (ulong)nextCaOff, 0);
        var builtCa = ReFsBPlusTreeBuilder.Build(caRows, caDesc, ReFsTreeKind.Allocator, volSigU32, vClock, ReFsVolumeReader.ContainerAllocatorTableId, () => caSlot);
        foreach (var p in builtCa.AllPages) vhdx.Write(partOffset + p.PhysicalLcn * clusterSize, p.RawPage);

        var activeRoots = new Dictionary<int, ReFsPageReference>
        {
            [0] = builtObj.RootPage.PageRef,
            [1] = builtMed.RootPage.PageRef,
            [2] = builtCa.RootPage.PageRef,
            [3] = builtSchema.RootPage.PageRef,
            [4] = builtPc.RootPage.PageRef,
            [7] = builtCt7.RootPage.PageRef,
            [8] = builtCt8.RootPage.PageRef,
            [10] = builtCi.RootPage.PageRef,
            [11] = builtR11.RootPage.PageRef,
            [12] = builtSa.RootPage.PageRef
        };
        var standbyRoots = new Dictionary<int, ReFsPageReference>(activeRoots);
        if (clearRequiredRoot0InStandbyChkp)
        {
            standbyRoots.Remove(0);
        }

        vhdx.Write(partOffset + chkp0Lcn * clusterSize, BuildChkpBytes(chkp0Lcn, volSigGuid, vClock, standbyRoots));
        vhdx.Write(partOffset + chkp1Lcn * clusterSize, BuildChkpBytes(chkp1Lcn, volSigGuid, vClock + 1, activeRoots));

        vhdx.Write(partOffset + ReFsVolumeReader.PrimarySuperblockLcn * clusterSize, BuildSupbBytes(ReFsVolumeReader.PrimarySuperblockLcn, volSigGuid, supbGuid, chkp0Lcn, chkp1Lcn, volSigU32));
        vhdx.Write(partOffset + (totalClusters - 2) * clusterSize, BuildSupbBytes(totalClusters - 2, volSigGuid, supbGuid, chkp0Lcn, chkp1Lcn, volSigU32));
        vhdx.Write(partOffset + (totalClusters - 3) * clusterSize, BuildSupbBytes(totalClusters - 3, volSigGuid, supbGuid, chkp0Lcn, chkp1Lcn, volSigU32));

        var vbrBytes = BuildVbrBytes(totalVolumeSectors);
        vhdx.Write(partOffset, vbrBytes);
        vhdx.Write(partOffset + (totalVolumeSectors - 1) * sectorSize, vbrBytes);
        vhdx.Flush();
    }

    private static void WriteGptHeaderSingleSector(byte[] h, ulong myLba, ulong altLba, ulong firstUsable, ulong lastUsable, Guid diskGuid, ulong entryLba, uint arrCrc)
    {
        "EFI PART"u8.CopyTo(h.AsSpan(0, 8));
        BinaryPrimitives.WriteUInt32LittleEndian(h.AsSpan(8, 4), 0x00010000u);
        BinaryPrimitives.WriteUInt32LittleEndian(h.AsSpan(12, 4), 92u);
        BinaryPrimitives.WriteUInt64LittleEndian(h.AsSpan(24, 8), myLba);
        BinaryPrimitives.WriteUInt64LittleEndian(h.AsSpan(32, 8), altLba);
        BinaryPrimitives.WriteUInt64LittleEndian(h.AsSpan(40, 8), firstUsable);
        BinaryPrimitives.WriteUInt64LittleEndian(h.AsSpan(48, 8), lastUsable);
        diskGuid.TryWriteBytes(h.AsSpan(56, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(h.AsSpan(72, 8), entryLba);
        BinaryPrimitives.WriteUInt32LittleEndian(h.AsSpan(80, 4), 128u);
        BinaryPrimitives.WriteUInt32LittleEndian(h.AsSpan(84, 4), 128u);
        BinaryPrimitives.WriteUInt32LittleEndian(h.AsSpan(88, 4), arrCrc);
        var crc = GptDiskParser.ComputeGptHeaderCrc32(h, 92u);
        BinaryPrimitives.WriteUInt32LittleEndian(h.AsSpan(16, 4), crc);
    }

    private static ReFsBuiltLeafRow MakeBitmapRow(ulong st, ulong ln, byte[] bm, ushort m14, ushort pinned16 = 0)
    {
        var key = new byte[16];
        BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(0, 8), st);
        BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(8, 8), ln);
        var ones = 0;
        for (var i = 0; i < bm.Length; i++) ones += System.Numerics.BitOperations.PopCount(bm[i]);
        var val = new byte[24 + 2048];
        key.CopyTo(val, 0);
        BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x10, 2), (ushort)(ln - (ulong)ones));
        BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x12, 2), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x14, 2), m14);
        BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x16, 2), pinned16);
        bm.CopyTo(val, 24);
        return new ReFsBuiltLeafRow(key, val);
    }

    private static ReFsBuiltLeafRow MakeShortRow(ulong st, ulong ln, ushort freeSat, ushort m12, ushort m14, ushort m16)
    {
        var key = new byte[16];
        BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(0, 8), st);
        BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(8, 8), ln);
        var val = new byte[24];
        key.CopyTo(val, 0);
        BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x10, 2), freeSat);
        BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x12, 2), m12);
        BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x14, 2), m14);
        BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x16, 2), m16);
        return new ReFsBuiltLeafRow(key, val);
    }

    private static byte[] MakeAllocRootDesc(ulong totalClusters, ulong freeClusters, ulong sysReserved)
    {
        var desc = new byte[0x88];
        BinaryPrimitives.WriteUInt32LittleEndian(desc.AsSpan(0, 4), (uint)desc.Length);
        BinaryPrimitives.WriteUInt64LittleEndian(desc.AsSpan(0x30, 8), totalClusters);
        BinaryPrimitives.WriteUInt64LittleEndian(desc.AsSpan(0x38, 8), freeClusters);
        BinaryPrimitives.WriteUInt64LittleEndian(desc.AsSpan(0x48, 8), sysReserved);
        return desc;
    }

    private static byte[] BuildVbrBytes(ulong totalSectors)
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
        BinaryPrimitives.WriteUInt64LittleEndian(vbr.AsSpan(0x40, 8), 64 * OneMiB);
        BinaryPrimitives.WriteUInt16LittleEndian(vbr.AsSpan(22, 2), ReFsChecksums.ComputeVbrChecksum(vbr, 0x38));
        return vbr;
    }

    private static byte[] BuildSupbBytes(ulong lcn, Guid volSig, Guid supbGuid, ulong chkp0, ulong chkp1, uint volSigU32)
    {
        var page = new byte[4096];
        "SUPB"u8.CopyTo(page.AsSpan(0, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(4, 4), 2u);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x0C, 4), volSigU32);
        volSig.TryWriteBytes(page.AsSpan(0x10, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x20, 8), lcn);
        supbGuid.TryWriteBytes(page.AsSpan(0x50, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x68, 8), 100UL);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x70, 4), 0xA0u);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x74, 4), 2u);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x78, 4), 0xB8u);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x7C, 4), 0x30u);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0xA0, 8), chkp0);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0xA8, 8), chkp1);
        var crc = ReFsChecksums.ComputeCrc32C(page, zeroInit: false);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0xB8, 8), lcn);
        page[0xB8 + 0x22] = 1;
        page[0xB8 + 0x23] = 8;
        BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(0xB8 + 0x24, 2), 4);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0xB8 + 0x28, 4), crc);
        return page;
    }

    private static byte[] BuildChkpBytes(ulong lcn, Guid volSig, ulong vClock, Dictionary<int, ReFsPageReference> roots)
    {
        var page = new byte[4096];
        "CHKP"u8.CopyTo(page.AsSpan(0, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(4, 4), 2u);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x10, 8), vClock);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x20, 8), lcn);
        BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(0x54, 2), 3);
        BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(0x56, 2), 14);
        const uint selfOff = 0x360u;
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x58, 4), selfOff);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x5C, 4), 0x30u);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x60, 8), vClock);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x68, 8), vClock);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x90, 4), 13u);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x94, 4), 0xA8u);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x98, 4), 52u);

        const int firstEntryOff = 0xE0;
        for (var i = 0; i < 13; i++)
        {
            var entryOff = firstEntryOff + i * 0x30;
            BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0xA8 + i * 4, 4), (uint)entryOff);
            if (roots.TryGetValue(i, out var pr) && pr.RawBytes.Length >= 0x30)
            {
                pr.RawBytes.AsSpan(0, 0x30).CopyTo(page.AsSpan(entryOff, 0x30));
            }
        }

        page.AsSpan((int)selfOff, 0x30).Clear();
        var crc = ReFsChecksums.ComputeCrc32C(page, zeroInit: false);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan((int)selfOff, 8), lcn);
        page[(int)selfOff + 0x22] = 1;
        page[(int)selfOff + 0x23] = 8;
        BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan((int)selfOff + 0x24, 2), 4);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan((int)selfOff + 0x28, 4), crc);
        _ = volSig;
        return page;
    }

    // Minimal fakes for ShrinkOrchestrator SR-03 & SR-25 unit tests
    private sealed class TrackingFakeVhdxService : IVirtualDiskService
    {
        private bool _attached;
        private readonly ulong _virtualSize;
        public int ReadWriteReattachCount { get; private set; }
        public int CreateVhdxCount { get; private set; }

        public TrackingFakeVhdxService(string path, bool initiallyAttached, ulong virtualSizeBytes = 2UL * 1024 * OneMiB)
        {
            _ = path;
            _attached = initiallyAttached;
            _virtualSize = virtualSizeBytes;
        }

        public VirtualDiskInfo GetInfo(string vhdxPath)
        {
            var full = Path.GetFullPath(vhdxPath);
            var hostLen = File.Exists(full) ? (ulong)new FileInfo(full).Length : 4096UL;
            return new VirtualDiskInfo(
                Path: full,
                Format: VirtualDiskFormat.Vhdx,
                AllocationType: VirtualDiskAllocationType.Dynamic,
                VirtualSizeBytes: _virtualSize,
                PhysicalSizeBytes: hostLen,
                HostFileSizeBytes: hostLen,
                BlockSizeBytes: 32 * 1024 * 1024,
                LogicalSectorSizeBytes: 512,
                PhysicalSectorSizeBytes: 4096,
                Identifier: Guid.NewGuid(),
                VirtualDiskId: Guid.NewGuid(),
                Is4kAligned: true,
                IsLoaded: _attached,
                FragmentationPercentage: 0,
                SmallestSafeVirtualSizeBytes: null);
        }

        public string? TryGetPhysicalPath(string vhdxPath) => _attached ? @"\\.\PhysicalDrive99" : null;

        public string Attach(string vhdxPath, VirtualDiskAttachOptions? options = null)
        {
            options ??= new VirtualDiskAttachOptions();
            _attached = true;
            if (!options.ReadOnly) ReadWriteReattachCount++;
            return @"\\.\PhysicalDrive99";
        }

        public void Detach(string vhdxPath) => _attached = false;

        public void CreateVhdx(VirtualDiskCreateOptions options) => CreateVhdxCount++;

        public VirtualDiskResizeResult Resize(string vhdxPath, ulong? newVirtualSizeBytes, bool resizeToSmallestSafe = false, bool allowUnsafeVirtualSize = false) =>
            new(vhdxPath, _virtualSize, newVirtualSizeBytes ?? _virtualSize, 4096, 4096, TimeSpan.Zero);

        public VirtualDiskCompactResult Compact(string vhdxPath, bool zeroScan = true) =>
            new(vhdxPath, 4096, 4096, 4096, 4096, TimeSpan.Zero);
    }

    private sealed class TrackingFakeVolumeService : IVolumeService
    {
        private readonly bool _isReFs;
        private readonly Action<TrackingFakeVolumeService, ulong>? _onResizePartition;
        public ulong CurrentPartitionLengthBytes { get; set; }

        public TrackingFakeVolumeService(bool isReFs, ulong partitionLengthBytes, Action<TrackingFakeVolumeService, ulong>? onResizePartition = null)
        {
            _isReFs = isReFs;
            CurrentPartitionLengthBytes = partitionLengthBytes;
            _onResizePartition = onResizePartition;
        }

        public uint ParseDiskNumber(string physicalDrivePath) => 99u;

        public DiskLayoutInfo GetDiskLayout(uint diskNumber) =>
            new(diskNumber, $@"\\.\PhysicalDrive{diskNumber}", PartitionTableStyle.Gpt, Guid.NewGuid(), 16L * 1024 * 1024, (long)CurrentPartitionLengthBytes,
                [new PartitionInfo(1, PartitionTableStyle.Gpt, 16L * 1024 * 1024, (long)CurrentPartitionLengthBytes, GptDiskLayout.BasicDataPartitionTypeGuid, Guid.NewGuid(), "Basic data partition")]);

        public IReadOnlyList<VolumeInfo> EnumerateVolumesForDisk(uint diskNumber, bool queryDevDrive = true) =>
            [new VolumeInfo(
                VolumeGuidPath: @"\\?\Volume{11111111-1111-1111-1111-111111111111}\",
                MountPaths: ["Z:\\"],
                DiskNumber: diskNumber,
                DiskExtentStartOffsetBytes: 16L * 1024 * 1024,
                DiskExtentLengthBytes: (long)CurrentPartitionLengthBytes,
                FileSystem: _isReFs ? "ReFS" : "NTFS",
                Label: "TestVol",
                VolumeSerialNumber: 0x1234,
                ClusterSizeBytes: 4096,
                TotalBytes: CurrentPartitionLengthBytes,
                FreeBytes: CurrentPartitionLengthBytes / 2,
                DevDrive: _isReFs ? new DevDriveStatus(true, false, false, "mock") : null)];

        public VolumeInfo? GetVolumeInfo(string volumeOrRootPath, bool queryDevDrive = true) => null;
        public DevDriveStatus QueryDevDriveStatus(string? volumePath = null) => new(true, false, false, "mock");
        public IReadOnlyList<AutoAttachVirtualDiskEntry> GetAutoAttachVirtualDisks() => Array.Empty<AutoAttachVirtualDiskEntry>();
        public AutoAttachVirtualDiskEntry? FindAutoAttachEntry(string vhdxPath) => null;
        public int CleanupStaleAutoAttachEntries(string vhdxPath, Guid? activeVirtualDiskId = null) => 0;
        public VolumeInfo InitializePartitionAndFormat(FormatDiskRequest request, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public string ReTrimVolume(string volumeGuidOrDrivePath, CancellationToken cancellationToken = default) => "ok";
        public PartitionSupportedSizeRange GetPartitionSupportedSize(uint diskNumber, uint partitionNumber, CancellationToken cancellationToken = default) =>
            new(1024UL * OneMiB, CurrentPartitionLengthBytes);
        public void ResizePartition(uint diskNumber, uint partitionNumber, ulong newSizeBytes, CancellationToken cancellationToken = default)
        {
            if (_onResizePartition is not null)
            {
                _onResizePartition(this, newSizeBytes);
            }
            else
            {
                CurrentPartitionLengthBytes = newSizeBytes;
            }
        }
        public void TrustDevDrive(string volumePath, bool forceDismount = false, CancellationToken cancellationToken = default) { }
        public void AddMountPoint(string mountPointPath, string volumeGuidPath) { }
        public void RemoveMountPoint(string mountPointPath) { }
        public void FlushAndDismountVolume(string volumeGuidPath) { }
        public void FlushAndDismountVolume(string volumeGuidPath, bool forceDismount) { }
        public void EnsureDiskVolumesOnline(uint diskNumber) { }
    }

    private sealed class StubPassiveNoLockInspector : IVolumeLockInspector
    {
        public VolumeOccupancyReport InspectVolumeOccupancy(VolumeInfo volume) =>
            new(volume.PrimaryDriveLetter ?? volume.VolumeGuidPath, VolumeLockProbeStatus.Free, Array.Empty<OccupyingProcessInfo>(), null,
                VolumeGuidPath: volume.VolumeGuidPath, MountPaths: volume.MountPaths, CanForceDismount: true, ForceDismountSafetyBlockers: Array.Empty<string>());

        public IReadOnlyList<OccupyingProcessInfo> GetFileLockingProcesses(IReadOnlyList<string> filePaths) => Array.Empty<OccupyingProcessInfo>();
    }
}
