using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using ShrinkDevDrive.Core.InPlace;
using ShrinkDevDrive.Core.InPlace.Gpt;
using ShrinkDevDrive.Core.InPlace.ReFs;
using ShrinkDevDrive.Core.InPlace.Vhdx;
using ShrinkDevDrive.Core.Ipc;
using ShrinkDevDrive.Core.VirtualDisk;
using ShrinkDevDrive.Tests.Infrastructure;

namespace ShrinkDevDrive.Tests;

/// <summary>
/// Comprehensive Round 3 InPlace storage hardening verification suite covering all 6 storage P0s
/// (R3-03, SR-02, SR-04, SR-05, SR-07, SR-08) and all 14 related P1/P2 findings
/// (SR-01, SR-03, SR-06, SR-09, SR-10, SR-11, SR-12, SR-13, SR-22, R2-02, R2-09, R3-01, R3-02, R3-07).
/// </summary>
[Collection("ActiveTxIndexSerial")]
[Trait(TestLayers.TraitName, TestLayers.Unit)]
public sealed class Round3InPlaceHardeningTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _activeTxDir;
    private readonly string? _prevActiveTxDir;

    public Round3InPlaceHardeningTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"ShrinkDevDrive-R3-{Guid.NewGuid():N}");
        _activeTxDir = Path.Combine(_tempDir, "active-tx-index");
        Directory.CreateDirectory(_tempDir);
        Directory.CreateDirectory(_activeTxDir);
        _prevActiveTxDir = FileIdentityHelper.ActiveTransactionIndexDirectoryOverrideForTest;
        FileIdentityHelper.ActiveTransactionIndexDirectoryOverrideForTest = _activeTxDir;
        FileIdentityHelper.DirectoryFlushOverrideForTest = null;
    }

    public void Dispose()
    {
        FileIdentityHelper.DirectoryFlushOverrideForTest = null;
        FileIdentityHelper.ActiveTransactionIndexDirectoryOverrideForTest = _prevActiveTxDir;
        if (Directory.Exists(_tempDir))
        {
            try { Directory.Delete(_tempDir, recursive: true); } catch { /* ignore */ }
        }
    }

    // =========================================================================
    // 1. R3-03 (P0): Shared read-only snapshot MUST NEVER skip exclusive audit!
    // =========================================================================

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void R3_03_SharedReadOnlyPreparedAudit_NeverBypassesExclusiveReAudit_AndCatchesPayloadTampering()
    {
        var vhdxPath = Path.Combine(_tempDir, "r303-toctou.vhdx");
        var layout = CreateSyntheticReFs314Vhdx(vhdxPath, totalContainers: 30);
        const ulong targetVirtualSize = 1536UL * 1024 * 1024;

        var shrinker = new ReFsInPlaceShrinker();
        ReFsInPlaceShrinker.PreparedOfflineShrinkAudit sharedAudit;
        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            sharedAudit = shrinker.PrepareOfflineShrinkAudit(
                ro,
                targetVirtualSize,
                reclaimExcessMetadataPools: true,
                reclaimFreeLowRegionVhdxBlocks: true);
        }

        Assert.True(sharedAudit.Plan.CanProceed);
        Assert.Null(sharedAudit.CapturedExclusiveDisk);

        // Even with identical FileId + ActiveHeader + HostFileSizeBytes, MatchesExclusiveHandle MUST return false
        // for any PreparedOfflineShrinkAudit captured on a shared read-only handle!
        using (var rwProbe = VhdxRawDisk.OpenReadWrite(vhdxPath))
        {
            Assert.False(sharedAudit.MatchesExclusiveHandle(rwProbe, targetVirtualSize, reclaimExcessMetadataPools: true));
        }

        // Simulate a concurrent shared writer mutating an on-disk ReFS metadata page WITHOUT changing FileId,
        // VHDX ActiveHeader, or HostFileSizeBytes (exact R3-03 TOCTOU attack vector!).
        var hostOffsetOfCt7Root = ResolveHostOffset(vhdxPath, layout.PartOffset + layout.Ct7RootPhysicalLcn * 4096UL);
        using (var rawFs = new FileStream(vhdxPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            rawFs.Seek((long)(hostOffsetOfCt7Root + 0x200), SeekOrigin.Begin);
            var b = rawFs.ReadByte();
            rawFs.Seek((long)(hostOffsetOfCt7Root + 0x200), SeekOrigin.Begin);
            rawFs.WriteByte((byte)(b ^ 0xFF));
            rawFs.Flush(true);
        }

        // ShrinkVhdx receiving the stale sharedAudit MUST NOT skip exclusive content re-audit!
        var ex = Assert.Throws<InvalidOperationException>(() =>
            shrinker.ShrinkVhdx(
                new ReFsInPlaceShrinkOptions(
                    VhdxPath: vhdxPath,
                    TargetVirtualDiskSizeBytes: targetVirtualSize,
                    CompactHostVhdxFile: false),
                sharedAudit));

        Assert.Equal(0L, shrinker.PreWriteAuditReuseCount);
        Assert.Contains("checksum", ex.Message, StringComparison.OrdinalIgnoreCase);

        // Direct ShrinkVhdx on a clean copy performs EXACTLY ONE strict audit under its exclusive handle!
        var cleanPath = Path.Combine(_tempDir, "r303-clean.vhdx");
        CreateSyntheticReFs314Vhdx(cleanPath, totalContainers: 30);
        var directShrinker = new ReFsInPlaceShrinker();
        var res = directShrinker.ShrinkVhdx(new ReFsInPlaceShrinkOptions(
            VhdxPath: cleanPath,
            TargetVirtualDiskSizeBytes: targetVirtualSize,
            CompactHostVhdxFile: false));

        Assert.True(res.Succeeded);
        Assert.Equal(1L, directShrinker.ReadSnapshotInvocations);
        Assert.Equal(0L, directShrinker.PreWriteAuditReuseCount);
    }

    // =========================================================================
    // 2. SR-02 (P0): Strict Stage 1 & Stage 2 generation whitelist (no liveSeq > preSeq bypass!)
    // =========================================================================

    [Fact]
    public void Sr02_Stage1UndoJournal_RejectsExternalSubsequentGeneration_AndAcceptsWhitelistedTxGeneration()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr02-stage1.vhdx");
        var svc = new VirtualDiskService();
        svc.CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 512UL * 1024 * 1024, Dynamic: true));

        var txId = Guid.NewGuid();
        var allowedFileGuid = Guid.NewGuid();
        var allowedDataGuid = Guid.NewGuid();
        ulong preSeq;
        Guid preFileGuid;
        Guid preDataGuid;
        Guid preLogGuid;
        ulong origLen;
        FileIdentityInfo fid;

        using (var rw = VhdxRawDisk.OpenReadWrite(vhdxPath))
        {
            rw.Write(0, new byte[4096]);
            rw.Flush();
            preSeq = rw.ActiveHeader.SequenceNumber;
            preFileGuid = rw.ActiveHeader.FileWriteGuid;
            preDataGuid = rw.ActiveHeader.DataWriteGuid;
            preLogGuid = rw.ActiveHeader.LogGuid;
            origLen = rw.HostFileSizeBytes;
            fid = rw.FileIdentity;
        }

        var originalDiskBytes = File.ReadAllBytes(vhdxPath);
        var journalPath = vhdxPath + UndoJournal.DefaultFileExtension;
        using (var j = UndoJournal.Create(
            journalPath: journalPath,
            originalTargetFileLength: origLen,
            targetVhdxPath: vhdxPath,
            transactionId: txId,
            journalKind: UndoJournalKind.Stage1Undo,
            targetFileIdentity: fid,
            preSequenceNumber: preSeq,
            preFileWriteGuid: preFileGuid,
            preDataWriteGuid: preDataGuid,
            preLogGuid: preLogGuid,
            expectedPostFileWriteGuid: allowedFileGuid,
            expectedPostDataWriteGuid: allowedDataGuid,
            allowedMaxSequenceNumber: preSeq + 64))
        {
            j.RecordPreImage(VhdxRawDisk.Header1Offset, originalDiskBytes.AsSpan((int)VhdxRawDisk.Header1Offset, VhdxRawDisk.HeaderChecksummedSize));
            j.RecordPreImage(VhdxRawDisk.Header2Offset, originalDiskBytes.AsSpan((int)VhdxRawDisk.Header2Offset, VhdxRawDisk.HeaderChecksummedSize));
            j.Flush();
        }

        var info = UndoJournal.Inspect(journalPath);
        Assert.Equal(allowedFileGuid, info.ExpectedPostFileWriteGuid);
        Assert.Equal(allowedDataGuid, info.ExpectedPostDataWriteGuid);
        Assert.Equal(preSeq + 64, info.AllowedMaxSequenceNumber);

        // Case 1: External subsequent open advances liveSeq > preSeq with an UNRELATED FileWriteGuid (same FileId, same length!)
        // Old SR-02 bug bypassed GUID verification whenever liveSeq > preSeq; now MUST be hard-rejected!
        using (var extRw = VhdxRawDisk.OpenReadWrite(vhdxPath))
        {
            extRw.EnsurePreWriteGuidBarrier(dataContentChanging: true);
        }
        var extHash = Sha256Hex(File.ReadAllBytes(vhdxPath));

        Assert.False(UndoJournal.TryVerifyTargetGenerationReadOnly(info, vhdxPath, out var roReason));
        Assert.Contains("whitelisted", roReason, StringComparison.OrdinalIgnoreCase);

        var rbEx = Assert.Throws<InvalidOperationException>(() => UndoJournal.Rollback(journalPath, vhdxPath));
        Assert.Contains("whitelisted", rbEx.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(extHash, Sha256Hex(File.ReadAllBytes(vhdxPath))); // zero bytes overwritten!

        // Case 2: Restore to pre-state and apply THIS transaction's whitelisted (allowedFileGuid, allowedDataGuid)
        File.WriteAllBytes(vhdxPath, originalDiskBytes);
        var fidRestored = FileIdentityHelper.GetRequiredFromPath(vhdxPath);
        // Re-create journal bound to restored file's FileId (File.WriteAllBytes preserves FileId on NTFS)
        Assert.True(fid.Matches(fidRestored));

        using (var txRw = VhdxRawDisk.OpenReadWrite(vhdxPath))
        {
            txRw.EnsurePreWriteGuidBarrier(
                dataContentChanging: true,
                explicitFileWriteGuid: allowedFileGuid,
                explicitDataWriteGuid: allowedDataGuid);
        }

        Assert.True(UndoJournal.TryVerifyTargetGenerationReadOnly(info, vhdxPath, out var okReason), okReason);
        var replayed = UndoJournal.Rollback(journalPath, vhdxPath);
        Assert.Equal(2, replayed);
        Assert.Equal(Sha256Hex(originalDiskBytes), Sha256Hex(File.ReadAllBytes(vhdxPath)));

        // Case 3: Legacy/unbound Stage 1 WAL without ExpectedPostFileWriteGuid MUST ALSO refuse liveSeq > preSeq!
        var unboundPath = Path.Combine(_tempDir, "unbound.vhdx" + UndoJournal.DefaultFileExtension);
        using (var jUnbound = UndoJournal.Create(
            unboundPath,
            origLen,
            targetVhdxPath: vhdxPath,
            transactionId: Guid.NewGuid(),
            journalKind: UndoJournalKind.Stage1Undo,
            targetFileIdentity: fid,
            preSequenceNumber: preSeq,
            preFileWriteGuid: preFileGuid,
            preDataWriteGuid: preDataGuid,
            preLogGuid: preLogGuid))
        {
            jUnbound.RecordPreImage(VhdxRawDisk.Header1Offset, originalDiskBytes.AsSpan((int)VhdxRawDisk.Header1Offset, VhdxRawDisk.HeaderChecksummedSize));
            jUnbound.Flush();
        }
        using (var extRw2 = VhdxRawDisk.OpenReadWrite(vhdxPath))
        {
            extRw2.EnsurePreWriteGuidBarrier(dataContentChanging: true);
        }
        Assert.Throws<InvalidOperationException>(() => UndoJournal.Rollback(unboundPath, vhdxPath));
    }

    [Fact]
    public void Sr02_Stage2MiniWal_EnforcesCoupledStateTransitionTable_AndCheckpointNextBatchBinding()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr02-stage2-coupled.vhdx");
        var svc = new VirtualDiskService();
        svc.CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 512UL * 1024 * 1024, Dynamic: true));

        ulong preSeq;
        Guid preFileGuid;
        Guid preDataGuid;
        ulong origLen;
        FileIdentityInfo fid;
        using (var rw = VhdxRawDisk.OpenReadWrite(vhdxPath))
        {
            rw.Write(0, new byte[4096]);
            rw.Flush();
            preSeq = rw.ActiveHeader.SequenceNumber;
            preFileGuid = rw.ActiveHeader.FileWriteGuid;
            preDataGuid = rw.ActiveHeader.DataWriteGuid;
            origLen = rw.HostFileSizeBytes;
            fid = rw.FileIdentity;
        }

        var postFileGuid = Guid.NewGuid();
        var batchLogGuid = Guid.NewGuid();
        var miniPath = vhdxPath + UndoJournal.CompactUndoExtension;
        var origBytes = File.ReadAllBytes(vhdxPath);

        using (var mj = UndoJournal.Create(
            journalPath: miniPath,
            originalTargetFileLength: origLen,
            targetVhdxPath: vhdxPath,
            transactionId: Guid.NewGuid(),
            journalKind: UndoJournalKind.Stage2MiniBatUndo,
            batchNumber: 1,
            targetFileIdentity: fid,
            preSequenceNumber: preSeq,
            preFileWriteGuid: preFileGuid,
            preDataWriteGuid: preDataGuid,
            preLogGuid: Guid.Empty,
            expectedPostFileWriteGuid: postFileGuid,
            expectedBatchLogGuid: batchLogGuid,
            requireCompletionSeal: true,
            expectedPostDataWriteGuid: preDataGuid,
            allowedMaxSequenceNumber: preSeq + 4))
        {
            mj.RecordPreImage(VhdxRawDisk.Header1Offset, origBytes.AsSpan((int)VhdxRawDisk.Header1Offset, VhdxRawDisk.HeaderChecksummedSize));
            mj.SealAndFlush();
        }

        // Illegal decoupled state: liveSeq == preSeq + 4 (retired seq!) paired with NON-EMPTY batchLogGuid!
        // Previously independent GUID/window checks allowed this illegal tuple; now MUST be hard-rejected!
        RewriteActiveHeaderRaw(vhdxPath, preSeq + 4, postFileGuid, preDataGuid, batchLogGuid);
        var exRetiredWithLog = Assert.Throws<InvalidOperationException>(() => UndoJournal.Rollback(miniPath, vhdxPath));
        Assert.Contains("coupled state", exRetiredWithLog.Message, StringComparison.OrdinalIgnoreCase);

        // Illegal decoupled state: liveSeq == preSeq + 1 (activated seq!) paired with preFileGuid instead of postFileGuid!
        RewriteActiveHeaderRaw(vhdxPath, preSeq + 1, preFileGuid, preDataGuid, batchLogGuid);
        Assert.Throws<InvalidOperationException>(() => UndoJournal.Rollback(miniPath, vhdxPath));

        // Legal coupled state S1: liveSeq == preSeq + 2, postFileGuid, preDataGuid, batchLogGuid -> ACCEPTED!
        RewriteActiveHeaderRaw(vhdxPath, preSeq + 2, postFileGuid, preDataGuid, batchLogGuid);
        var info = UndoJournal.Inspect(miniPath);
        Assert.True(UndoJournal.TryVerifyTargetGenerationReadOnly(info, vhdxPath, out var okErr), okErr);

        // Legal coupled state S2: liveSeq == preSeq + 4, postFileGuid, preDataGuid, Guid.Empty -> ACCEPTED!
        RewriteActiveHeaderRaw(vhdxPath, preSeq + 4, postFileGuid, preDataGuid, Guid.Empty);
        Assert.True(UndoJournal.TryVerifyTargetGenerationReadOnly(info, vhdxPath, out okErr), okErr);

        // Stage 2 Resume Case B MUST strictly bind mini-WAL to checkpoint's EXACT next batch (Stage2CommittedBatchNumber + 1)
        // and exact PreSequenceNumber / PreFileWriteGuid before replaying!
        var stage2Path = Path.Combine(_tempDir, "sr02-stage2-nextbatch-bind.vhdx");
        CreateSyntheticReFs314Vhdx(stage2Path, totalContainers: 30);
        var cpPath = stage2Path + ShrinkResumeCheckpoint.DefaultFileExtension;
        var miniResumePath = stage2Path + UndoJournal.CompactUndoExtension;
        var txId = Guid.NewGuid();

        ulong s2Seq;
        Guid s2FileGuid;
        Guid s2DataGuid;
        ulong s2HostLen;
        FileIdentityInfo s2Fid;
        using (var ro = VhdxRawDisk.OpenReadOnly(stage2Path))
        {
            s2Seq = ro.ActiveHeader.SequenceNumber;
            s2FileGuid = ro.ActiveHeader.FileWriteGuid;
            s2DataGuid = ro.ActiveHeader.DataWriteGuid;
            s2HostLen = ro.HostFileSizeBytes;
            s2Fid = ro.FileIdentity;
        }

        // Checkpoint says committed batch = 1 (so ONLY batch #2 with exact pre-generation is eligible for replay!)
        var cp = new ShrinkResumeCheckpoint(
            Version: ShrinkResumeCheckpoint.CurrentVersion,
            VhdxPath: stage2Path,
            TargetVirtualDiskSizeBytes: 1536UL * 1024 * 1024,
            ReclaimExcessMetadataPools: true,
            ReclaimFreeLowRegionVhdxBlocks: true,
            CompactHostVhdxFile: true,
            UndoJournalPath: string.Empty,
            UndoJournalValidLengthBytes: 0,
            Phase: ShrinkResumePhase.Stage2CompactingHost,
            ExpectedSequenceNumber: s2Seq,
            ExpectedFileWriteGuid: s2FileGuid,
            ExpectedDataWriteGuid: s2DataGuid,
            ExpectedHostFileLength: s2HostLen,
            RelocationPlan: [],
            CompletedContainerCount: 1,
            Stage2TotalBlocksToMove: 4,
            Stage2CompletedBlocksMoved: 1,
            WasAlreadyAttached: false,
            OriginalMountPaths: [],
            WasAutoAttach: false,
            WasTrustedDevDrive: false,
            OriginalVirtualDiskSizeBytes: 2048UL * 1024 * 1024,
            OriginalHostFileSizeBytes: s2HostLen,
            CreatedUtc: DateTimeOffset.UtcNow,
            UpdatedUtc: DateTimeOffset.UtcNow,
            TransactionId: txId,
            TargetVolumeSerial: s2Fid.VolumeSerialNumber,
            TargetFileIdLow: s2Fid.FileIdLow,
            TargetFileIdHigh: s2Fid.FileIdHigh,
            Stage2CommittedBatchNumber: 1);
        ShrinkResumeCheckpoint.SaveAtomic(cpPath, cp);

        // Create a valid sealed mini-WAL with WRONG BatchNumber = 3 (expected 2!)
        var stage2Bytes = File.ReadAllBytes(stage2Path);
        using (var wrongBatchWal = UndoJournal.Create(
            journalPath: miniResumePath,
            originalTargetFileLength: s2HostLen,
            targetVhdxPath: stage2Path,
            transactionId: txId,
            journalKind: UndoJournalKind.Stage2MiniBatUndo,
            batchNumber: 3, // mismatch: checkpoint expects next batch #2!
            targetFileIdentity: s2Fid,
            preSequenceNumber: s2Seq,
            preFileWriteGuid: s2FileGuid,
            preDataWriteGuid: s2DataGuid,
            preLogGuid: Guid.Empty,
            expectedPostFileWriteGuid: Guid.NewGuid(),
            expectedBatchLogGuid: Guid.NewGuid(),
            requireCompletionSeal: true,
            expectedPostDataWriteGuid: s2DataGuid,
            allowedMaxSequenceNumber: s2Seq + 4))
        {
            wrongBatchWal.RecordPreImage(VhdxRawDisk.Header1Offset, stage2Bytes.AsSpan((int)VhdxRawDisk.Header1Offset, VhdxRawDisk.HeaderChecksummedSize));
            wrongBatchWal.SealAndFlush();
        }

        // Advance VHDX header slightly so Case A (already matches checkpoint) doesn't trigger and Case B must evaluate!
        RewriteActiveHeaderRaw(stage2Path, s2Seq + 2, Guid.NewGuid(), s2DataGuid, Guid.Empty);
        var mismatchEx = Assert.Throws<InvalidDataException>(() =>
            new ReFsInPlaceShrinker().ResumeVhdx(new ReFsInPlaceResumeOptions(cpPath)));
        Assert.Contains("next batch #2", mismatchEx.Message, StringComparison.OrdinalIgnoreCase);
    }

    // =========================================================================
    // 3. SR-22 (P1): Per-barrier WAL watermark & full CRC+seal check before cleanup
    // =========================================================================

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr22_PerWriteWalWatermarkCatchesWholeFrameTruncation_AndCleanupRejectsCorruptCommittedMiniWal()
    {
        // Part A: Whole-frame tail truncation in Stage 1 WAL caught via per-barrier persisted RequiredUndoJournalLengthBytes!
        var vhdxPath = Path.Combine(_tempDir, "sr22-watermark.vhdx");
        CreateSyntheticReFs314Vhdx(vhdxPath, totalContainers: 30);
        const ulong targetVirtualSize = 1536UL * 1024 * 1024;
        var cpPath = vhdxPath + ShrinkResumeCheckpoint.DefaultFileExtension;
        var undoPath = vhdxPath + UndoJournal.DefaultFileExtension;

        var shrinker = new ReFsInPlaceShrinker();
        Assert.Throws<SimulatedProcessCrashException>(() =>
            shrinker.ShrinkVhdx(new ReFsInPlaceShrinkOptions(
                VhdxPath: vhdxPath,
                TargetVirtualDiskSizeBytes: targetVirtualSize,
                CompactHostVhdxFile: false,
                UndoJournalPath: undoPath,
                CheckpointPath: cpPath,
                FaultInjectionHook: stage =>
                {
                    if (stage == "AfterContainerRelocation")
                    {
                        throw new SimulatedProcessCrashException("Crash right after container relocation write.");
                    }
                })));

        var cp = ShrinkResumeCheckpoint.Load(cpPath);
        Assert.True(cp.RequiredUndoJournalLengthBytes > 0, "Per-barrier WAL watermark must be persisted in checkpoint.");
        var undoInfo = UndoJournal.Inspect(undoPath);
        Assert.True(undoInfo.LastValidOffset >= cp.RequiredUndoJournalLengthBytes);
        Assert.True(undoInfo.ValidEntryCount >= 2);

        // Truncate the WAL cleanly at an EXACT prior frame boundary (dropping the last complete frame!)
        // Every remaining frame has a valid CRC, yet length < RequiredUndoJournalLengthBytes!
        var truncatedBoundary = FindPreviousCompleteFrameOffset(undoPath);
        Assert.True(truncatedBoundary > 0 && truncatedBoundary < cp.RequiredUndoJournalLengthBytes);
        using (var fs = new FileStream(undoPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            fs.SetLength(truncatedBoundary);
            fs.Flush(true);
        }

        var truncInfo = UndoJournal.Inspect(undoPath);
        Assert.Equal(UndoJournalIntegrityStatus.Valid, truncInfo.IntegrityStatus); // looks valid on its own!

        // ResumeVhdx MUST refuse because WAL valid length < persisted RequiredUndoJournalLengthBytes!
        var truncEx = Assert.Throws<InvalidOperationException>(() =>
            shrinker.ResumeVhdx(new ReFsInPlaceResumeOptions(cpPath)));
        Assert.IsType<InvalidDataException>(truncEx.InnerException);
        Assert.Contains("before checkpoint valid length", truncEx.InnerException!.Message, StringComparison.OrdinalIgnoreCase);

        // Part B: Stage 2 Case A (committed batch cleanup) MUST verify full CRC + SDDEND seal before deleting mini-WAL!
        var stage2Path = Path.Combine(_tempDir, "sr22-stage2-cleanup.vhdx");
        CreateSyntheticReFs314Vhdx(stage2Path, totalContainers: 30);
        var stage2CpPath = stage2Path + ShrinkResumeCheckpoint.DefaultFileExtension;
        var stage2MiniPath = stage2Path + UndoJournal.CompactUndoExtension;

        // Crash right after Stage 2 batch 1 committed + checkpoint saved, BEFORE mini-WAL deletion!
        var hitHook = false;
        try
        {
            new ReFsInPlaceShrinker().ShrinkVhdx(new ReFsInPlaceShrinkOptions(
                VhdxPath: stage2Path,
                TargetVirtualDiskSizeBytes: targetVirtualSize,
                CompactHostVhdxFile: true,
                CheckpointPath: stage2CpPath,
                Stage2CompactionBatchSizeBlocks: 1,
                FaultInjectionHook: stage =>
                {
                    if (stage == "Stage2BeforeMiniJournalDelete" && !hitHook)
                    {
                        hitHook = true;
                        throw new SimulatedProcessCrashException("Crash after batch checkpoint before mini-WAL delete.");
                    }
                }));
        }
        catch (SimulatedProcessCrashException)
        {
            // expected
        }

        Assert.True(hitHook, "Expected Stage2BeforeMiniJournalDelete fault hook to fire.");
        Assert.True(File.Exists(stage2MiniPath));

        // Corrupt the SDDEND seal / tail byte of the committed mini-WAL while keeping its header/FileId/TxId/BatchNumber intact!
        var miniBytes = File.ReadAllBytes(stage2MiniPath);
        miniBytes[^1] ^= 0xFF;
        File.WriteAllBytes(stage2MiniPath, miniBytes);

        // ResumeVhdx MUST NOT delete the corrupted mini-WAL solely on matching identity/batch!
        var corruptEx = Assert.Throws<InvalidDataException>(() =>
            new ReFsInPlaceShrinker().ResumeVhdx(new ReFsInPlaceResumeOptions(stage2CpPath)));
        Assert.Contains("integrity", corruptEx.Message, StringComparison.OrdinalIgnoreCase);
        Assert.True(File.Exists(stage2MiniPath));
    }

    // =========================================================================
    // 4. SR-01 (P1): Cross-staging persistent FileId active transaction index
    // =========================================================================

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr01_PersistentFileIdActiveTxIndex_BlocksReentryFromDifferentStagingDirectory()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr01-cross-staging.vhdx");
        CreateSyntheticReFs314Vhdx(vhdxPath, totalContainers: 30);
        const ulong targetVirtualSize = 1536UL * 1024 * 1024;

        var stagingA = Path.Combine(_tempDir, "staging-A");
        var stagingB = Path.Combine(_tempDir, "staging-B");
        Directory.CreateDirectory(stagingA);
        Directory.CreateDirectory(stagingB);

        var undoA = FileIdentityHelper.GetDisambiguatedSidecarPath(vhdxPath, UndoJournal.DefaultFileExtension, stagingA);
        var cpA = ShrinkResumeCheckpoint.GetDefaultPath(vhdxPath, stagingA);
        var undoB = FileIdentityHelper.GetDisambiguatedSidecarPath(vhdxPath, UndoJournal.DefaultFileExtension, stagingB);
        var cpB = ShrinkResumeCheckpoint.GetDefaultPath(vhdxPath, stagingB);

        // Start shrink using Staging A (without isolation rename so original path still exists for re-entry attempt) and crash mid-way!
        Assert.Throws<SimulatedProcessCrashException>(() =>
            new ReFsInPlaceShrinker().ShrinkVhdx(new ReFsInPlaceShrinkOptions(
                VhdxPath: vhdxPath,
                TargetVirtualDiskSizeBytes: targetVirtualSize,
                CompactHostVhdxFile: false,
                UndoJournalPath: undoA,
                CheckpointPath: cpA,
                UsePersistentStage1Isolation: false,
                FaultInjectionHook: stage =>
                {
                    if (stage == "AfterContainerRelocation")
                    {
                        throw new SimulatedProcessCrashException("Simulated crash leaving active tx in staging-A.");
                    }
                })));

        // Starting a NEW shrink on the same VHDX using a COMPLETELY DIFFERENT StagingDirectory (staging-B) MUST be hard-blocked!
        var blockEx = Assert.Throws<InvalidOperationException>(() =>
            new ReFsInPlaceShrinker().ShrinkVhdx(new ReFsInPlaceShrinkOptions(
                VhdxPath: vhdxPath,
                TargetVirtualDiskSizeBytes: targetVirtualSize,
                CompactHostVhdxFile: false,
                UndoJournalPath: undoB,
                CheckpointPath: cpB,
                UsePersistentStage1Isolation: false)));
        Assert.Contains("persistent FileId index", blockEx.Message, StringComparison.OrdinalIgnoreCase);

        // Resuming the original transaction via cpA completes cleanly and unregisters the active-tx index!
        var res = new ReFsInPlaceShrinker().ResumeVhdx(new ReFsInPlaceResumeOptions(cpA));
        Assert.True(res.Succeeded);
        var fid = FileIdentityHelper.GetRequiredFromPath(vhdxPath);
        Assert.False(FileIdentityHelper.TryGetActiveTransaction(fid, out _, out _));
    }

    // =========================================================================
    // 5. R2-02 + SR-03 + R2-09 (P1): Rename before artifact delete, dir FlushFileBuffers propagation, verified RolledBack
    // =========================================================================

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void R2_02_Sr03_R2_09_RollbackRestoresNameBeforeDeletingAnchorAndWal_AndPropagatesDirFlushFailure()
    {
        // SR-03: ShrinkResumeCheckpoint.SaveAtomic MUST propagate parent directory FlushFileBuffers failure!
        var cpTestPath = Path.Combine(_tempDir, "sr03-dirflush.shrink-resume.json");
        var dummyCp = new ShrinkResumeCheckpoint(
            Version: ShrinkResumeCheckpoint.CurrentVersion,
            VhdxPath: Path.Combine(_tempDir, "dummy.vhdx"),
            TargetVirtualDiskSizeBytes: 1024UL * 1024 * 1024,
            ReclaimExcessMetadataPools: true,
            ReclaimFreeLowRegionVhdxBlocks: true,
            CompactHostVhdxFile: false,
            UndoJournalPath: string.Empty,
            UndoJournalValidLengthBytes: 0,
            Phase: ShrinkResumePhase.Stage1IsolatingTarget,
            ExpectedSequenceNumber: 1,
            ExpectedFileWriteGuid: Guid.NewGuid(),
            ExpectedDataWriteGuid: Guid.NewGuid(),
            ExpectedHostFileLength: 4096,
            RelocationPlan: [],
            CompletedContainerCount: 0,
            Stage2TotalBlocksToMove: 0,
            Stage2CompletedBlocksMoved: 0,
            WasAlreadyAttached: false,
            OriginalMountPaths: [],
            WasAutoAttach: false,
            WasTrustedDevDrive: false,
            OriginalVirtualDiskSizeBytes: 2048UL * 1024 * 1024,
            OriginalHostFileSizeBytes: 4096,
            CreatedUtc: DateTimeOffset.UtcNow,
            UpdatedUtc: DateTimeOffset.UtcNow);

        FileIdentityHelper.DirectoryFlushOverrideForTest = _ => false;
        try
        {
            var flushEx = Assert.Throws<IOException>(() => ShrinkResumeCheckpoint.SaveAtomic(cpTestPath, dummyCp));
            Assert.Contains("FlushFileBuffers", flushEx.Message, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            FileIdentityHelper.DirectoryFlushOverrideForTest = null;
        }

        // R2-02 & R2-09: During Stage 1 automatic rollback, original filename MUST be restored & identity-verified
        // BEFORE UndoJournal and Checkpoint anchor are deleted, producing verified WorkerTerminalState.RolledBack!
        var vhdxPath = Path.Combine(_tempDir, "r202-order.vhdx");
        CreateSyntheticReFs314Vhdx(vhdxPath, totalContainers: 30);
        var origFid = FileIdentityHelper.GetRequiredFromPath(vhdxPath);
        var origHash = Sha256Hex(File.ReadAllBytes(vhdxPath));
        var undoPath = vhdxPath + UndoJournal.DefaultFileExtension;
        var cpPath = vhdxPath + ShrinkResumeCheckpoint.DefaultFileExtension;

        var observedOriginalBeforeDelete = false;
        var observedArtifactsStillPresentAtRestorePoint = false;

        var ex = Assert.Throws<InvalidOperationException>(() =>
            new ReFsInPlaceShrinker().ShrinkVhdx(new ReFsInPlaceShrinkOptions(
                VhdxPath: vhdxPath,
                TargetVirtualDiskSizeBytes: 1536UL * 1024 * 1024,
                CompactHostVhdxFile: false,
                UndoJournalPath: undoPath,
                CheckpointPath: cpPath,
                UsePersistentStage1Isolation: true,
                FaultInjectionHook: stage =>
                {
                    if (stage == "AfterReFsMetadataWrite")
                    {
                        throw new IOException("Injected Stage 1B failure to trigger automatic rollback.");
                    }
                    if (stage == "Stage1RollbackAfterNameRestoreBeforeArtifactDelete")
                    {
                        // CRITICAL R2-02 INVARIANT: At this exact point, original filename MUST ALREADY exist with exact FileId,
                        // AND WAL + checkpoint anchor MUST STILL exist (deleted ONLY AFTER name restore is durable)!
                        observedOriginalBeforeDelete = File.Exists(vhdxPath)
                            && FileIdentityHelper.GetRequiredFromPath(vhdxPath).Matches(origFid);
                        observedArtifactsStillPresentAtRestorePoint = File.Exists(undoPath) && File.Exists(cpPath);
                    }
                })));

        Assert.True(observedOriginalBeforeDelete, "Original VHDX filename was not restored before artifact deletion (R2-02).");
        Assert.True(observedArtifactsStillPresentAtRestorePoint, "WAL/checkpoint were deleted prematurely before name restoration (R2-02).");
        Assert.True(TerminalStateMetadata.TryGet(ex, out var termState, out _));
        Assert.Equal(WorkerTerminalState.RolledBack, termState);
        Assert.False(File.Exists(undoPath));
        Assert.False(File.Exists(cpPath));
        Assert.Equal(origHash, Sha256Hex(File.ReadAllBytes(vhdxPath)));

        // R2-09 negative case: If rollback cannot durably flush directory during name restoration,
        // MUST emit WorkerTerminalState.RecoveryRequired and preserve WAL + anchor!
        var vhdxPath2 = Path.Combine(_tempDir, "r209-recovery-req.vhdx");
        CreateSyntheticReFs314Vhdx(vhdxPath2, totalContainers: 30);
        var undoPath2 = vhdxPath2 + UndoJournal.DefaultFileExtension;
        var cpPath2 = vhdxPath2 + ShrinkResumeCheckpoint.DefaultFileExtension;

        try
        {
            var exRec = Assert.Throws<InvalidOperationException>(() =>
                new ReFsInPlaceShrinker().ShrinkVhdx(new ReFsInPlaceShrinkOptions(
                    VhdxPath: vhdxPath2,
                    TargetVirtualDiskSizeBytes: 1536UL * 1024 * 1024,
                    CompactHostVhdxFile: false,
                    UndoJournalPath: undoPath2,
                    CheckpointPath: cpPath2,
                    UsePersistentStage1Isolation: true,
                    FaultInjectionHook: stage =>
                    {
                        if (stage == "AfterReFsMetadataWrite")
                        {
                            // Cause rollback's directory flush to fail!
                            FileIdentityHelper.DirectoryFlushOverrideForTest = _ => false;
                            throw new IOException("Injected failure with dir flush failure during rollback.");
                        }
                    })));

            Assert.True(TerminalStateMetadata.TryGet(exRec, out var recState, out _));
            Assert.Equal(WorkerTerminalState.RecoveryRequired, recState);
            Assert.True(File.Exists(undoPath2), "WAL must be preserved when rollback cannot verify durability.");
            Assert.True(File.Exists(cpPath2), "Checkpoint anchor must be preserved when rollback cannot verify durability.");
        }
        finally
        {
            FileIdentityHelper.DirectoryFlushOverrideForTest = null;
        }
    }

    // =========================================================================
    // 6. SR-08 (P0) + R3-01 (P1) + R3-02 (P1) + SR-10 (P1)
    // =========================================================================

    [Fact]
    public void Sr08_RingLogAdvancesNonOverlappingSlotsAcrossConsecutiveCommits_AndRejectsWriteWhenLogActive()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr08-ring-advance.vhdx");
        var svc = new VirtualDiskService();
        svc.CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 512UL * 1024 * 1024, Dynamic: true));

        var writtenRingSlots = new List<(uint Offset, uint Length, ulong Seq, Guid LogGuid)>();
        using (var rw = VhdxRawDisk.OpenReadWrite(vhdxPath))
        {
            rw.OnLogEntryWrittenForTest = (off, len, seq, guid) => writtenRingSlots.Add((off, len, seq, guid));

            // 3 consecutive dirty-BAT commits (non-zero payload to allocate new dynamic blocks!) MUST advance
            // circular ring write offset instead of overwriting offset 0!
            var nonZeroSector = new byte[4096];
            Array.Fill(nonZeroSector, (byte)0x5A);

            rw.Write(0, nonZeroSector);
            rw.Flush();

            rw.Write(rw.BlockSizeBytes, nonZeroSector);
            rw.Flush();

            rw.Write((ulong)rw.BlockSizeBytes * 2, nonZeroSector);
            rw.Flush();
        }

        Assert.Equal(3, writtenRingSlots.Count);
        Assert.Equal(0u, writtenRingSlots[0].Offset);
        Assert.True(writtenRingSlots[1].Offset >= writtenRingSlots[0].Offset + writtenRingSlots[0].Length,
            $"Second log entry must not overwrite slot 0: slot0=[{writtenRingSlots[0].Offset}+{writtenRingSlots[0].Length}], slot1={writtenRingSlots[1].Offset}.");
        Assert.True(writtenRingSlots[2].Offset >= writtenRingSlots[1].Offset + writtenRingSlots[1].Length,
            $"Third log entry must advance past slot 1: slot1=[{writtenRingSlots[1].Offset}+{writtenRingSlots[1].Length}], slot2={writtenRingSlots[2].Offset}.");
        Assert.Equal(3, writtenRingSlots.Select(x => x.LogGuid).Distinct().Count());

        // Attempting to open for write or commit while ActiveHeader.LogGuid != Guid.Empty MUST be hard-rejected!
        var activeLogGuid = Guid.NewGuid();
        ulong lastSeq;
        Guid lastFileGuid;
        Guid lastDataGuid;
        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            lastSeq = ro.ActiveHeader.SequenceNumber;
            lastFileGuid = ro.ActiveHeader.FileWriteGuid;
            lastDataGuid = ro.ActiveHeader.DataWriteGuid;
        }
        RewriteActiveHeaderRaw(vhdxPath, lastSeq + 2, lastFileGuid, lastDataGuid, activeLogGuid);
        var activeLogEx = Assert.Throws<InvalidOperationException>(() => VhdxRawDisk.OpenReadWrite(vhdxPath));
        Assert.Contains("LogGuid", activeLogEx.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void R3_01_OrderedMixedDataZeroDescriptorsReplayInOrder_AndOverlappingDescriptorsAreRejectedBeforeWrite()
    {
        var vhdxPath = Path.Combine(_tempDir, "r301-ordered.vhdx");
        var svc = new VirtualDiskService();
        svc.CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 512UL * 1024 * 1024, Dynamic: true));

        ulong logOff;
        uint logLen;
        ulong baseTargetOff;
        ulong hostLen;
        using (var rw = VhdxRawDisk.OpenReadWrite(vhdxPath))
        {
            var seed = new byte[16384];
            Array.Fill(seed, (byte)0xAA);
            rw.Write(0, seed);
            rw.Flush();
            logOff = rw.ActiveHeader.LogOffset;
            logLen = rw.ActiveHeader.LogLength;
            baseTargetOff = rw.GetPayloadBlockMapping(0).HostFileOffsetBytes;
            hostLen = rw.HostFileSizeBytes;
        }

        // Part A: Interleaved [Zero(off+0), Data(off+4096), Zero(off+8192)] preserves exact descriptor order!
        var dataSector = new byte[4096];
        Array.Fill(dataSector, (byte)0x5B);
        var logGuid = Guid.NewGuid();
        var orderedEntry = VhdxRawDisk.BuildVhdxLogEntry(
            logGuid,
            logSequenceNumber: 1,
            flushedFileOffset: hostLen,
            lastFileOffset: hostLen,
            orderedDescriptors:
            [
                new VhdxLogDescriptor(VhdxLogDescriptorKind.Zero, baseTargetOff, 4096),
                new VhdxLogDescriptor(VhdxLogDescriptorKind.Data, baseTargetOff + 4096, 4096, dataSector),
                new VhdxLogDescriptor(VhdxLogDescriptorKind.Zero, baseTargetOff + 8192, 4096)
            ]);

        WriteSingleLogEntryAndActivate(vhdxPath, logOff, logLen, orderedEntry, logGuid);

        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            var parsed = Assert.Single(ro.ParsePendingLogEntries());
            Assert.NotNull(parsed.Descriptors);
            Assert.Equal(3, parsed.Descriptors!.Count);
            Assert.Equal(VhdxLogDescriptorKind.Zero, parsed.Descriptors[0].Kind);
            Assert.Equal(VhdxLogDescriptorKind.Data, parsed.Descriptors[1].Kind);
            Assert.Equal(VhdxLogDescriptorKind.Zero, parsed.Descriptors[2].Kind);
        }

        var ops = VhdxRawDisk.ReplayPendingVhdxLog(vhdxPath);
        Assert.Equal(3, ops);

        using (var roAfter = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            Assert.False(roAfter.HasPendingLog);
            var verifyBuf = new byte[12288];
            roAfter.ReadRawHostFile(baseTargetOff, verifyBuf);
            Assert.All(verifyBuf.AsSpan(0, 4096).ToArray(), b => Assert.Equal((byte)0x00, b));
            Assert.All(verifyBuf.AsSpan(4096, 4096).ToArray(), b => Assert.Equal((byte)0x5B, b));
            Assert.All(verifyBuf.AsSpan(8192, 4096).ToArray(), b => Assert.Equal((byte)0x00, b));
        }

        // Part B: Overlapping descriptors within one entry ([Zero(off, 8192), Data(off + 4096, 4096)]) MUST be rejected BEFORE any write!
        var overlapGuid = Guid.NewGuid();
        var overlapData = new byte[4096];
        Array.Fill(overlapData, (byte)0xEE);
        var overlapEntry = VhdxRawDisk.BuildVhdxLogEntry(
            overlapGuid,
            logSequenceNumber: 2,
            flushedFileOffset: hostLen,
            lastFileOffset: hostLen,
            orderedDescriptors:
            [
                new VhdxLogDescriptor(VhdxLogDescriptorKind.Zero, baseTargetOff, 8192),
                new VhdxLogDescriptor(VhdxLogDescriptorKind.Data, baseTargetOff + 4096, 4096, overlapData)
            ]);
        WriteSingleLogEntryAndActivate(vhdxPath, logOff, logLen, overlapEntry, overlapGuid);

        var beforeOverlapSector1 = new byte[4096];
        using (var roBefore = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            roBefore.ReadRawHostFile(baseTargetOff + 4096, beforeOverlapSector1);
        }

        var overlapEx = Assert.Throws<InvalidDataException>(() => VhdxRawDisk.ReplayPendingVhdxLog(vhdxPath));
        Assert.Contains("overlapping", overlapEx.Message, StringComparison.OrdinalIgnoreCase);

        // Verify zero bytes were mutated on disk!
        using (var roStill = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            Assert.True(roStill.HasPendingLog);
            var afterOverlapSector1 = new byte[4096];
            roStill.ReadRawHostFile(baseTargetOff + 4096, afterOverlapSector1);
            Assert.Equal(beforeOverlapSector1, afterOverlapSector1);
        }
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void R3_02_OversizedStage2BatchAutomaticallySplitsWithinLogSectorCapacity_ZeroSealedMiniWalCollision()
    {
        // Create a sparse 64 TiB dynamic VHDX with 1 MiB block size? Wait: default dynamic VHDX has 32 MiB blocks,
        // so 512 entries per 4 KiB BAT sector; to span > 253 distinct 4 KiB BAT sectors with minimal host size,
        // create a 16 TiB dynamic VHDX with 1 MiB BlockSize (1 MiB block => 512 blocks = 512 MiB per BAT sector;
        // 260 blocks spaced 512 blocks apart = 260 distinct BAT sectors with only 260 MiB host footprint! Wait:
        // even smaller: test BOTH ComputeMaxDataSectorsForLogLength + direct ApplyCompactionBatAndHeaders single-tx
        // rejection AND CompactHostFileCrashSafe pre-batching across >250 distinct BAT sectors using 1 MiB blocks!)
        // Check: 260 blocks * 1 MiB = 260 MiB, fast on NVMe (~0.4s)! Even better: 255 blocks spaced 513 blocks apart
        // on a 512 GiB VHDX with 1 MiB BlockSize (ChunkRatio=8388608, 1 MiB blocks, 1 block per BAT sector = 255 MiB!).
        var vhdxPath = Path.Combine(_tempDir, "r302-oversized-stage2.vhdx");
        var svc = new VirtualDiskService();
        // 256 GiB virtual size with 1 MiB blocks => 262,144 payload blocks => 512 BAT sectors!
        svc.CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 256UL * 1024 * 1024 * 1024, Dynamic: true, BlockSizeBytes: 1024u * 1024u));

        var holeBlocks = new List<ulong>(260);
        using (var rw = VhdxRawDisk.OpenReadWrite(vhdxPath))
        {
            var blkSize = (ulong)rw.BlockSizeBytes;
            var marker = new byte[4096];
            // Allocate 260 low hole blocks (0..259) with non-zero bytes so dynamic VHDX allocates them,
            // then 260 retained blocks each in a DISTINCT 4 KiB BAT sector (stride 512)!
            for (ulong i = 0; i < 260; i++)
            {
                BinaryPrimitives.WriteUInt64LittleEndian(marker, 0xAAAA_0000UL + i);
                rw.Write(i * blkSize, marker);
                holeBlocks.Add(i);
            }
            for (ulong i = 0; i < 260; i++)
            {
                var blkIdx = (i + 1) * 512UL; // strictly distinct 4 KiB BAT sector per block!
                BinaryPrimitives.WriteUInt64LittleEndian(marker, 0xCAFE_0000UL + i);
                rw.Write(blkIdx * blkSize, marker);
            }
            rw.Flush();

            // Unmap the 260 low hole blocks so all 260 retained blocks (spanning 260 distinct BAT sectors > 253 cap!) must compact!
            rw.CommitLogicalShrinkWithoutCompaction(200UL * 1024 * 1024 * 1024, lowPayloadBlocksToUnmap: holeBlocks);

            // Request a HUGE batchSizeBlocks = 10000 (which previously tried to put all 260 distinct BAT sectors into 1 mini-WAL
            // and crashed on the 2nd log sub-transaction colliding with the already-sealed mini-WAL!)
            var miniPath = vhdxPath + UndoJournal.CompactUndoExtension;
            var res = rw.CompactHostFileCrashSafe(miniPath, batchSizeBlocks: 10_000);

            Assert.Equal(260UL, res.TotalBlocksMovedThisRun);
            Assert.True(res.BatchesCommitted >= 2, $"Expected automatic pre-batch split into >= 2 batches, got {res.BatchesCommitted}.");
            Assert.True(res.TruncatedHostTail);
            Assert.False(File.Exists(miniPath));

            // Spot-check relocated payloads
            var check = new byte[4096];
            for (ulong i = 0; i < 260; i += 37)
            {
                rw.Read(((i + 1) * 512UL) * blkSize, check);
                Assert.Equal(0xCAFE_0000UL + i, BinaryPrimitives.ReadUInt64LittleEndian(check));
            }
        }
    }

    [Fact]
    public void Sr10_VhdxValidateGeometryForWrite_RejectsNonZeroMetadataEntryAndHeaderReservedBits()
    {
        var basePath = Path.Combine(_tempDir, "sr10-base.vhdx");
        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(basePath, 512UL * 1024 * 1024, Dynamic: true));

        ulong metaOffset;
        using (var ro = VhdxRawDisk.OpenReadOnly(basePath))
        {
            Assert.Empty(ro.ValidateGeometryForWrite());
            metaOffset = ro.MetadataRegionOffset;
        }

        // 1. Non-zero Metadata Table Entry Flags reserved bit (bit 3 = 0x08 at entry + 24)
        var badFlagsPath = Path.Combine(_tempDir, "sr10-bad-flags.vhdx");
        File.Copy(basePath, badFlagsPath);
        using (var fs = new FileStream(badFlagsPath, FileMode.Open, FileAccess.ReadWrite))
        {
            fs.Seek((long)(metaOffset + 32 + 24), SeekOrigin.Begin);
            var orig = fs.ReadByte();
            fs.Seek((long)(metaOffset + 32 + 24), SeekOrigin.Begin);
            fs.WriteByte((byte)(orig | 0x08));
            fs.Flush(true);
        }
        using (var ro = VhdxRawDisk.OpenReadOnly(badFlagsPath))
        {
            var errs = ro.ValidateGeometryForWrite();
            Assert.Contains(errs, e => e.Contains("reserved", StringComparison.OrdinalIgnoreCase) && e.Contains("SR-10", StringComparison.OrdinalIgnoreCase));
        }

        // 2. Non-zero Metadata Table Entry Reserved2 field (bytes 28..31)
        var badRes2Path = Path.Combine(_tempDir, "sr10-bad-res2.vhdx");
        File.Copy(basePath, badRes2Path);
        using (var fs = new FileStream(badRes2Path, FileMode.Open, FileAccess.ReadWrite))
        {
            fs.Seek((long)(metaOffset + 32 + 28), SeekOrigin.Begin);
            fs.WriteByte(0x01);
            fs.Flush(true);
        }
        using (var ro = VhdxRawDisk.OpenReadOnly(badRes2Path))
        {
            var errs = ro.ValidateGeometryForWrite();
            Assert.Contains(errs, e => e.Contains("Reserved2", StringComparison.OrdinalIgnoreCase));
        }

        // 3. Non-zero Metadata Table Header reserved bytes (offset 12..31)
        var badHdrResPath = Path.Combine(_tempDir, "sr10-bad-hdr-res.vhdx");
        File.Copy(basePath, badHdrResPath);
        using (var fs = new FileStream(badHdrResPath, FileMode.Open, FileAccess.ReadWrite))
        {
            fs.Seek((long)(metaOffset + 12), SeekOrigin.Begin);
            fs.WriteByte(0x42);
            fs.Flush(true);
        }
        using (var ro = VhdxRawDisk.OpenReadOnly(badHdrResPath))
        {
            var errs = ro.ValidateGeometryForWrite();
            Assert.Contains(errs, e => e.Contains("metadata table header", StringComparison.OrdinalIgnoreCase));
        }
    }

    // =========================================================================
    // 7. SR-04 (P0) + SR-05 (P0) + SR-06 (P1) + SR-07 (P0)
    // =========================================================================

    [Fact]
    public void Sr04_StandbyUniqueCorruptPageDetected_AndSparseBitsetCatchesAliasesPast65536AndFailsClosedOnBudget()
    {
        // Part A: SparsePhysicalClusterBitset catches aliases well beyond the old 65,536 cap!
        var bitset = new SparsePhysicalClusterBitset();
        for (ulong i = 0; i < 70_000; i++)
        {
            Assert.Equal(SparseBitsetAddResult.Added, bitset.TryAdd(i * 4));
        }
        Assert.Equal(SparseBitsetAddResult.AlreadyPresent, bitset.TryAdd(68_123UL * 4));
        Assert.False(bitset.BudgetExceeded);

        // Part B: Budget exhaustion returns BudgetExceeded -> ReFsVolumeReader returns Incomplete (NEVER ValidComplete!)
        var vhdxBudget = Path.Combine(_tempDir, "sr04-budget.vhdx");
        var budgetLayout = CreateSyntheticReFs314Vhdx(vhdxBudget, totalContainers: 30);
        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxBudget))
        {
            var reader = new ReFsVolumeReader(ro, budgetLayout.PartOffset, budgetLayout.PartLength)
            {
                MaxAliasTrackingEntriesForTest = 1 // force exact alias tracking budget exhaustion on multi-cluster page!
            };
            var snap = reader.ReadSnapshot(traverseAllTrees: true, strictChecksumMode: true);
            Assert.Equal(ReFsAuditCompleteness.Incomplete, snap.Completeness);
            Assert.False(snap.IsValidAndComplete);
        }

        // Part C: Standby CHKP has a UNIQUE corrupted Root #1 page while Active CHKP is 100% intact!
        var vhdxStandby = Path.Combine(_tempDir, "sr04-standby-corrupt.vhdx");
        var sbLayout = CreateSyntheticReFs314Vhdx(vhdxStandby, totalContainers: 30, corruptStandbyRoot1: true);
        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxStandby))
        {
            var reader = new ReFsVolumeReader(ro, sbLayout.PartOffset, sbLayout.PartLength);
            var snap = reader.ReadSnapshot(traverseAllTrees: true, strictChecksumMode: true);
            Assert.NotNull(snap.StandbyTrees);
            Assert.Contains(snap.StandbyTrees!, t => t.RootIndex == 1 && t.Completeness == ReFsAuditCompleteness.Invalid);
            Assert.Equal(ReFsAuditCompleteness.Invalid, snap.Completeness);
            Assert.False(snap.IsValidAndComplete);

            var plan = new ReFsInPlaceShrinker().PlanOnDevice(ro, 1536UL * 1024 * 1024);
            Assert.False(plan.CanProceed);
        }
    }

    [Fact]
    public void Sr05_OldTailBandContainingNonRebuiltTreePage_IsRejectedEvenIfMediumAllocOmitsBit()
    {
        // Place Root #3 (non-rebuilt Schema tree) physically inside oldLastBand WITHOUT setting its MediumAlloc bit!
        // Previously SR-05 only checked MediumAlloc bits [0..cpc-4) and missed unflagged non-rebuilt pages in oldLastBand.
        var vhdxPath = Path.Combine(_tempDir, "sr05-tail-nonrebuilt.vhdx");
        CreateSyntheticReFs314Vhdx(vhdxPath, totalContainers: 30, placeNonRebuiltRoot3InOldLastBandWithoutMaBit: true);

        using var ro = VhdxRawDisk.OpenReadOnly(vhdxPath);
        var plan = new ReFsInPlaceShrinker().PlanOnDevice(ro, 1536UL * 1024 * 1024);
        Assert.False(plan.CanProceed);
        Assert.Contains(plan.Blockers, b =>
            b.Contains("Old tail band", StringComparison.OrdinalIgnoreCase)
            || b.Contains("Allocator contradiction", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Sr07_Sr06_SharedCt7Ct8PhysicalPage_AndNonTreeExtentOnFreeBand_AreHardBlocked()
    {
        // Part A: CT #7 and CT #8 point to the EXACT SAME valid physical page (checksums pass, rows match 100%!)
        // Previously only Add() ignored duplicates; global ReFsPhysicalClusterOwnerMap MUST block!
        var vhdxSharedCt = Path.Combine(_tempDir, "sr07-shared-ct7-ct8.vhdx");
        CreateSyntheticReFs314Vhdx(vhdxSharedCt, totalContainers: 30, shareCt7AndCt8PhysicalPage: true);

        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxSharedCt))
        {
            var plan = new ReFsInPlaceShrinker().PlanOnDevice(ro, 1536UL * 1024 * 1024);
            Assert.False(plan.CanProceed);
            Assert.Contains(plan.Blockers, b =>
                b.Contains("ownership conflict", StringComparison.OrdinalIgnoreCase)
                || b.Contains("CT #7", StringComparison.OrdinalIgnoreCase));
        }

        // Part B: Root #0 contains a decoded 0x40 24B file extent pointing to a band marked Free (0x2000) in CT/MA!
        var vhdxBadExt = Path.Combine(_tempDir, "sr07-extent-free-band.vhdx");
        CreateSyntheticReFs314Vhdx(vhdxBadExt, totalContainers: 30, injectObjectTableExtentPointingToFreeBand: true);

        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxBadExt))
        {
            var plan = new ReFsInPlaceShrinker().PlanOnDevice(ro, 1536UL * 1024 * 1024);
            Assert.False(plan.CanProceed);
            Assert.Contains(plan.Blockers, b => b.Contains("Non-tree extent contradiction", StringComparison.OrdinalIgnoreCase));
        }

        // Part C: ReFsPhysicalClusterOwnerMap.IsRebuiltClusterExclusiveForClearing rejects any cluster shared with Standby non-rebuilt tree or fixed zone
        var map = new ReFsPhysicalClusterOwnerMap(totalContainers: 32, clustersPerContainer: 16384, totalClusters: 32UL * 16384);
        map.ClaimFixedSystemCluster(0x1E, ReFsClusterOwnerKind.FixedVbrSupb);
        Assert.False(map.IsRebuiltClusterExclusiveForClearing(0x1E, isSmallAllocPool: true, out var fixedErr));
        Assert.Contains("FixedVbrSupb", fixedErr, StringComparison.OrdinalIgnoreCase);

        map.ClaimActiveTreeCluster(16384 + 8, rootIndex: 7);
        Assert.True(map.IsRebuiltClusterExclusiveForClearing(16384 + 8, isSmallAllocPool: true, out _));
        Assert.False(map.IsRebuiltClusterExclusiveForClearing(16384 + 8, isSmallAllocPool: false, out _));
    }

    // =========================================================================
    // 8. SR-09 (P1) + SR-11 (P1) + SR-12 (P2) + SR-13 (P2) + R3-07 (P2)
    // =========================================================================

    [Fact]
    public void Sr09_GptPmbrSizeInLba_AcceptsExactAndWindowsSentinel_RejectsInvalidValues()
    {
        // Small disk (64 MiB): accepts exact LastLba and Windows partmgr.sys 0xFFFFFFFF sentinel,
        // but rejects truncated/zero/arbitrary non-sentinel values (e.g., 0xFFFFFFFE or LastLba + 1)!
        const ulong smallTotalSectors = 131_072UL;
        var smallBuf = BuildValidGptBuffer(smallTotalSectors, Guid.NewGuid());
        BinaryPrimitives.WriteUInt32LittleEndian(smallBuf.AsSpan(446 + 12, 4), 0xFFFF_FFFFu);
        using (var dev = new MemoryBlockDevice((ulong)smallBuf.Length, 512, 4096))
        {
            dev.Write(0, smallBuf);
            Assert.Empty(GptDiskParser.ValidateForWrite(GptDiskParser.Parse(dev)));
        }

        foreach (var invalidSize in new uint[] { 0u, 1024u, (uint)smallTotalSectors, 0xFFFF_FFFEu })
        {
            var badBuf = (byte[])smallBuf.Clone();
            BinaryPrimitives.WriteUInt32LittleEndian(badBuf.AsSpan(446 + 12, 4), invalidSize);
            using var dev = new MemoryBlockDevice((ulong)badBuf.Length, 512, 4096);
            dev.Write(0, badBuf);
            var errs = GptDiskParser.ValidateForWrite(GptDiskParser.Parse(dev));
            Assert.Contains(errs, e => e.Contains("SizeInLba", StringComparison.OrdinalIgnoreCase) && e.Contains("SR-09", StringComparison.OrdinalIgnoreCase));
        }

        // Large disk (> 2 TiB, TotalSectors = 0x1_0000_0000UL + 1024): accepts 0xFFFFFFFF and rejects 0xFFFFFFFE!
        const ulong largeTotalSectors = 0x1_0000_0000UL + 1024UL; // > uint.MaxValue + 1
        var largeDiskGuid = Guid.NewGuid();
        var largeLayout = new GptDiskLayout(
            LogicalSectorSizeBytes: 512,
            TotalSectors: largeTotalSectors,
            ProtectiveMbr: new ProtectiveMbrInfo(
                HasBootSignature: true,
                HasGptProtectivePartition: true,
                PartitionType: 0xEE,
                StartingLba: 1,
                SizeInLba: 0xFFFF_FFFFu,
                ProtectivePartitionCount: 1,
                NonEmptyNonProtectivePartitionCount: 0,
                HasNonZeroOtherMbrSlots: false,
                ProtectiveBootIndicator: 0x00),
            PrimaryHeader: new GptHeader(1, 0x00010000u, 92, 0, 0, 1, largeTotalSectors - 1, 34, largeTotalSectors - 34, largeDiskGuid, 2, 128, 128, 0, 0, true),
            BackupHeader: new GptHeader(largeTotalSectors - 1, 0x00010000u, 92, 0, 0, largeTotalSectors - 1, 1, 34, largeTotalSectors - 34, largeDiskGuid, largeTotalSectors - 33, 128, 128, 0, 0, true),
            Partitions: [],
            BackupPartitionArrayMatchesPrimary: true);
        Assert.Empty(GptDiskParser.ValidateForWrite(largeLayout));

        var badLargeLayout = largeLayout with
        {
            ProtectiveMbr = largeLayout.ProtectiveMbr with { SizeInLba = 0xFFFF_FFFEu }
        };
        var largeErrs = GptDiskParser.ValidateForWrite(badLargeLayout);
        Assert.Contains(largeErrs, e => e.Contains("SizeInLba", StringComparison.OrdinalIgnoreCase) && e.Contains("SR-09", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Sr11_AreSameVolumeByHandle_FailsClosedWithoutPathRootGuess_AndPerBatchWalBudgetAccountsRepeatedSectors()
    {
        // Non-existent / unresolvable volume drive MUST NOT fall back to Path.GetPathRoot string match!
        var ghostPathA = @"Z:\__nonexistent_volume_sdd_test__\a";
        var ghostPathB = @"Z:\__nonexistent_volume_sdd_test__\b";
        if (!Directory.Exists(@"Z:\"))
        {
            Assert.False(FileIdentityHelper.TryAreSameVolumeByHandle(ghostPathA, ghostPathB, out _, out var err));
            Assert.NotNull(err);
            Assert.Throws<IOException>(() => FileIdentityHelper.AreSameVolumeByHandle(ghostPathA, ghostPathB));
        }

        // Real existing directories on the same volume resolve accurately via OS handles
        var dirA = Path.Combine(_tempDir, "vol-a");
        var dirB = Path.Combine(_tempDir, "vol-b");
        Directory.CreateDirectory(dirA);
        Directory.CreateDirectory(dirB);
        Assert.True(FileIdentityHelper.TryAreSameVolumeByHandle(dirA, dirB, out var same, out var okErr));
        Assert.Null(okErr);
        Assert.True(same);

        // Verify per-batch Stage 1A WAL budget on a synthetic VHDX covers actual WAL size produced during execution!
        var vhdxPath = Path.Combine(_tempDir, "sr11-wal-budget.vhdx");
        CreateSyntheticReFs314Vhdx(vhdxPath, totalContainers: 30);
        const ulong targetSize = 1536UL * 1024 * 1024;
        ulong plannedWalBytes;
        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            var plan = new ReFsInPlaceShrinker().PlanOnDevice(ro, targetSize);
            Assert.True(plan.CanProceed);
            plannedWalBytes = plan.EstimatedUndoJournalBytes;
            Assert.True(plannedWalBytes > 32UL * 1024 * 1024);
        }
        var shrinkRes = new ReFsInPlaceShrinker().ShrinkVhdx(new ReFsInPlaceShrinkOptions(
            VhdxPath: vhdxPath,
            TargetVirtualDiskSizeBytes: targetSize,
            CompactHostVhdxFile: false));
        Assert.True(shrinkRes.Succeeded);
        Assert.True(plannedWalBytes >= shrinkRes.Stage1UndoJournalPeakBytes,
            $"Planned WAL budget ({plannedWalBytes:N0} B) must cover actual Stage 1 WAL peak ({shrinkRes.Stage1UndoJournalPeakBytes:N0} B).");
    }

    [Fact]
    public void Sr12_MediumAllocKeyLongerThan16Bytes_IsRejected()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr12-long-ma-key.vhdx");
        CreateSyntheticReFs314Vhdx(vhdxPath, totalContainers: 30, use24ByteMediumAllocKey: true);

        using var ro = VhdxRawDisk.OpenReadOnly(vhdxPath);
        var plan = new ReFsInPlaceShrinker().PlanOnDevice(ro, 1536UL * 1024 * 1024);
        Assert.False(plan.CanProceed);
        Assert.Contains(plan.Blockers, b => b.Contains("keyLen=24", StringComparison.OrdinalIgnoreCase) && b.Contains("SR-12", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Sr13_BPlusRowCell_RejectsOverlappingKeyValue_AndWraparoundRowLength_WhileAcceptingEmbeddedPrefix()
    {
        const int pageSize = 16384;
        var vbr = MakeMinimalVbr(0x1000);

        // Helper to build a single-row leaf page with custom (rowLen, kOff, kLen, vOff, vLen)
        ReFsBPlusPage ParseCustomRow(uint rowLen, ushort kOff, ushort kLen, ushort vOff, ushort vLen)
        {
            var page = new byte[pageSize];
            "MSB+"u8.CopyTo(page.AsSpan(0, 4));
            BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x50, 4), 0x50u); // headerDataOffset
            const int nodeBase = 0xA0;
            const int dataStart = 0x28;
            const int rowStart = dataStart;
            const int rowAbs = nodeBase + rowStart;
            const int dataEnd = 0x128;
            const int rowOffsetsStart = pageSize - nodeBase - 4;
            const int rowOffsetsEnd = pageSize - nodeBase;

            BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(nodeBase + 0x00, 4), dataStart);
            BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(nodeBase + 0x04, 4), dataEnd);
            page[nodeBase + 0x0C] = 0; // TreeLevel = 0 (leaf)
            BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(nodeBase + 0x10, 4), (uint)rowOffsetsStart);
            BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(nodeBase + 0x14, 4), 1u);
            BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(nodeBase + 0x20, 4), (uint)rowOffsetsEnd);
            BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(nodeBase + rowOffsetsStart, 4), 0xFFFF_0000u | (uint)rowStart);

            BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(rowAbs + 0x00, 4), rowLen);
            BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(rowAbs + 0x04, 2), kOff);
            BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(rowAbs + 0x06, 2), kLen);
            BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(rowAbs + 0x08, 2), 0);
            BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(rowAbs + 0x0A, 2), vOff);
            BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(rowAbs + 0x0C, 2), vLen);

            var crc = ReFsChecksums.ComputeCrc64Nvme(page, zeroInit: false);
            var prBytes = new byte[0x30];
            BinaryPrimitives.WriteUInt64LittleEndian(prBytes.AsSpan(0, 8), 0x100);
            BinaryPrimitives.WriteUInt64LittleEndian(prBytes.AsSpan(8, 8), 0x101);
            BinaryPrimitives.WriteUInt64LittleEndian(prBytes.AsSpan(16, 8), 0x102);
            BinaryPrimitives.WriteUInt64LittleEndian(prBytes.AsSpan(24, 8), 0x103);
            prBytes[0x22] = 2;
            prBytes[0x23] = 8;
            BinaryPrimitives.WriteUInt16LittleEndian(prBytes.AsSpan(0x24, 2), 8);
            BinaryPrimitives.WriteUInt16LittleEndian(prBytes.AsSpan(0x26, 2), 8);
            BinaryPrimitives.WriteUInt64LittleEndian(prBytes.AsSpan(0x28, 8), crc);
            var pr = ReFsVolumeReader.ParsePageReference(prBytes, 0, prBytes.Length);

            using var dev = new MemoryBlockDevice(0x1000UL * 4096UL, 512, 4096);
            dev.Write(0x100UL * 4096UL, page);
            var reader = new ReFsVolumeReader(dev, 0, dev.VirtualDiskSizeBytes);
            return reader.ReadBPlusPage(pr, isPhysicalAddressed: true, vbr, new Dictionary<ulong, ReFsContainerMapping>(), out _);
        }

        // 1. Partial/misaligned key/value overlap ([0x10..0x24) overlaps [0x18..0x38)) -> REJECTED!
        var overlapPage = ParseCustomRow(rowLen: 0x40, kOff: 0x10, kLen: 0x14, vOff: 0x18, vLen: 0x20);
        Assert.NotNull(overlapPage.StructuralErrors);
        Assert.Contains(overlapPage.StructuralErrors!, e => e.Contains("overlaps", StringComparison.OrdinalIgnoreCase) && e.Contains("SR-13", StringComparison.OrdinalIgnoreCase));
        Assert.Empty(overlapPage.Rows);

        // 2. Integer wraparound rowLen = 0xFFFF_FFF0 (previously (uint)rowRelOffset + rowLen wrapped around!) -> REJECTED!
        var wrapPage = ParseCustomRow(rowLen: 0xFFFF_FFF0u, kOff: 0x10, kLen: 0x10, vOff: 0x20, vLen: 0x10);
        Assert.NotNull(wrapPage.StructuralErrors);
        Assert.NotEmpty(wrapPage.StructuralErrors!);
        Assert.Empty(wrapPage.Rows);

        // 3. Canonical ReFS 3.14 embedded-key-prefix (kOff == vOff == 0x10, kLen == 0x10 <= vLen == 0x30) -> ACCEPTED!
        var embeddedPage = ParseCustomRow(rowLen: 0x40, kOff: 0x10, kLen: 0x10, vOff: 0x10, vLen: 0x30);
        Assert.Empty(embeddedPage.StructuralErrors ?? []);
        Assert.Single(embeddedPage.Rows);
    }

    [Fact]
    public void R3_07_Checksums_OverflowSafeExcludeRangeAndBoundaryLengths()
    {
        var data = new byte[4096];
        new Random(307).NextBytes(data);

        // Exclude range with integer-overflowing exOff + excludeLength MUST throw ArgumentOutOfRangeException (never wrap!)
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            ReFsChecksums.ComputePageChecksum(
                ReFsChecksumAlgorithm.Crc64NvmeStandard,
                data,
                excludeOffset: int.MaxValue - 4,
                excludeLength: 16));

        // Verify software and hardware CRC-32C / VhdxChecksums remain bit-exact across boundary lengths
        foreach (var len in new[] { 0, 1, 3, 4, 7, 8, 15, 16, 31, 32, 33, 63, 64, 4096 })
        {
            var slice = data.AsSpan(0, len);
            Assert.Equal(
                ReFsChecksums.ComputeCrc32C(slice, zeroInit: false),
                VhdxChecksums.ComputeCrc32C(slice));
        }
    }

    // =========================================================================
    // Test helpers (synthetic valid GPT + ReFS 3.14 VHDX with targeted fault switches)
    // =========================================================================

    private readonly record struct SyntheticLayoutInfo(
        ulong PartOffset,
        ulong PartLength,
        ulong Ct7RootPhysicalLcn);

    private static SyntheticLayoutInfo CreateSyntheticReFs314Vhdx(
        string vhdxPath,
        ulong totalContainers,
        bool corruptStandbyRoot1 = false,
        bool placeNonRebuiltRoot3InOldLastBandWithoutMaBit = false,
        bool shareCt7AndCt8PhysicalPage = false,
        bool injectObjectTableExtentPointingToFreeBand = false,
        bool use24ByteMediumAllocKey = false)
    {
        const ulong virtualDiskBytes = 2UL * 1024 * 1024 * 1024;
        const uint sectorSize = 512;
        const uint clusterSize = 4096;
        const uint cpc = 16384;
        const ulong partStartLba = 32768UL;
        const ulong partOffset = partStartLba * sectorSize;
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

        var marker = new byte[4096];
        "R3-HIGH-BAND-DATA"u8.CopyTo(marker);
        vhdx.Write(partOffset + highDataBand * cpc * clusterSize, marker);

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
        var builtCt8 = shareCt7AndCt8PhysicalPage
            ? builtCt7
            : ReFsBPlusTreeBuilder.Build(ctRows, ctDesc, ReFsTreeKind.ContainerTable, volSigU32, vClock, ReFsVolumeReader.ContainerTableSecondaryId, AllocSaPage);

        foreach (var p in builtCt7.AllPages) vhdx.Write(partOffset + p.PhysicalLcn * clusterSize, p.RawPage);
        if (!shareCt7AndCt8PhysicalPage)
        {
            foreach (var p in builtCt8.AllPages) vhdx.Write(partOffset + p.PhysicalLcn * clusterSize, p.RawPage);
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

        var objRows = new List<ReFsBuiltLeafRow>();
        if (injectObjectTableExtentPointingToFreeBand)
        {
            // Band 10 (CID = 11) is marked Free (0x2000) in CT & MA; inject a 0x40 24B file extent pointing to Band 10!
            var extKey = new byte[16];
            extKey[0] = 0x40;
            var extVal = new byte[24];
            BinaryPrimitives.WriteUInt64LittleEndian(extVal.AsSpan(0, 8), 0UL);
            BinaryPrimitives.WriteUInt64LittleEndian(extVal.AsSpan(8, 8), (11UL << 15) | 0x10UL); // CID 11 => Band 10!
            BinaryPrimitives.WriteUInt64LittleEndian(extVal.AsSpan(16, 8), 4UL);
            objRows.Add(new ReFsBuiltLeafRow(extKey, extVal));
        }

        var builtObj = ReFsBPlusTreeBuilder.Build(objRows, minimalDesc, ReFsTreeKind.Generic, volSigU32, vClock, 0x02, AllocCaPage);
        var builtSchema = placeNonRebuiltRoot3InOldLastBandWithoutMaBit
            ? ReFsBPlusTreeBuilder.Build([], minimalDesc, ReFsTreeKind.Generic, volSigU32, vClock, 0x01, () =>
            {
                // CID of oldLastBand = lastBand + 1; place page at +0x100 inside oldLastBand!
                var vlcn = ((lastBand + 1) << 15) | 0x100UL;
                var plcn = lastBand * cpc + 0x100UL;
                return (vlcn, plcn);
            })
            : ReFsBPlusTreeBuilder.Build([], minimalDesc, ReFsTreeKind.Generic, volSigU32, vClock, 0x01, AllocCaPage);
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

        var medRow0 = MakeBitmapAllocatorRow(0UL, cpc, band0Bm, rowField14: 0x0218, pinned16: 0x20);
        if (use24ByteMediumAllocKey)
        {
            var longKey = new byte[24];
            medRow0.Key.CopyTo(longKey, 0);
            medRow0 = new ReFsBuiltLeafRow(longKey, medRow0.Value);
        }

        var medRows = new List<ReFsBuiltLeafRow>
        {
            medRow0,
            MakeShortRunAllocatorRow(1UL * cpc, 2UL * cpc, freeSat: 0, m12: 2, m14: 0x0200, m16: 0xFFFF),
            MakeBitmapAllocatorRow(3UL * cpc, cpc, band3Bm, rowField14: 0x0218, pinned16: 8),
            MakeShortRunAllocatorRow(4UL * cpc, (highDataBand - 4) * cpc, freeSat: 0xFFFF, m12: 2, m14: 0x0200, m16: 0),
            MakeShortRunAllocatorRow(highDataBand * cpc, cpc, freeSat: 0, m12: 2, m14: 0x0200, m16: 0),
            MakeShortRunAllocatorRow((highDataBand + 1) * cpc, cpc, freeSat: 0xFFFF, m12: 2, m14: 0x0200, m16: 0),
            MakeBitmapAllocatorRow(lastBand * cpc, cpc, lastBandBm, rowField14: 0x0218, pinned16: 4)
        };
        var medDesc = MakeAllocatorRootDescriptor(totalClusters, (totalContainers - 6) * cpc, 2UL * cpc + 0x20 + 8 + 4);
        var builtMed = ReFsBPlusTreeBuilder.Build(medRows, medDesc, ReFsTreeKind.Allocator, volSigU32, vClock, ReFsVolumeReader.MediumAllocatorTableId, AllocCaPage);
        foreach (var p in builtMed.AllPages) vhdx.Write(partOffset + p.PhysicalLcn * clusterSize, p.RawPage);

        // Optional Standby-only Root #1 page with corrupted checksum
        ReFsPageReference standbyRoot1Ref = builtMed.RootPage.PageRef;
        if (corruptStandbyRoot1)
        {
            var builtStandbyMed = ReFsBPlusTreeBuilder.Build(medRows, medDesc, ReFsTreeKind.Allocator, volSigU32, vClock - 1, ReFsVolumeReader.MediumAllocatorTableId, AllocCaPage);
            var badRaw = (byte[])builtStandbyMed.RootPage.RawPage.Clone();
            badRaw[0x200] ^= 0xFF; // corrupt page payload so Standby-unique page fails CRC-64!
            vhdx.Write(partOffset + builtStandbyMed.RootPage.PhysicalLcn * clusterSize, badRaw);
            standbyRoot1Ref = builtStandbyMed.RootPage.PageRef;
        }

        var caPageSlot = AllocCaPage();
        var caRows = new List<ReFsBuiltLeafRow> { MakeBitmapAllocatorRow(2UL * cpc, cpc, caBitmap, rowField14: 0x0118) };
        var caDesc = MakeAllocatorRootDescriptor(cpc, cpc - (ulong)nextCaOff, 0);
        var builtCa = ReFsBPlusTreeBuilder.Build(caRows, caDesc, ReFsTreeKind.Allocator, volSigU32, vClock, ReFsVolumeReader.ContainerAllocatorTableId, () => caPageSlot);
        foreach (var p in builtCa.AllPages) vhdx.Write(partOffset + p.PhysicalLcn * clusterSize, p.RawPage);

        var activeRootRefs = new Dictionary<int, ReFsPageReference>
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
        var standbyRootRefs = new Dictionary<int, ReFsPageReference>(activeRootRefs)
        {
            [1] = standbyRoot1Ref
        };

        // CHKP#0 = Standby (vClock), CHKP#1 = Active (vClock + 1)
        vhdx.Write(partOffset + chkp0Lcn * clusterSize, BuildValidReFsCheckpointBytes(chkp0Lcn, volSigGuid, vClock, standbyRootRefs));
        vhdx.Write(partOffset + chkp1Lcn * clusterSize, BuildValidReFsCheckpointBytes(chkp1Lcn, volSigGuid, vClock + 1, activeRootRefs));

        vhdx.Write(partOffset + ReFsVolumeReader.PrimarySuperblockLcn * clusterSize, BuildValidReFsSuperblockBytes(ReFsVolumeReader.PrimarySuperblockLcn, volSigGuid, supbGuid, chkp0Lcn, chkp1Lcn, volSigU32));
        vhdx.Write(partOffset + (totalClusters - 2) * clusterSize, BuildValidReFsSuperblockBytes(totalClusters - 2, volSigGuid, supbGuid, chkp0Lcn, chkp1Lcn, volSigU32));
        vhdx.Write(partOffset + (totalClusters - 3) * clusterSize, BuildValidReFsSuperblockBytes(totalClusters - 3, volSigGuid, supbGuid, chkp0Lcn, chkp1Lcn, volSigU32));

        var vbrBytes = BuildValidReFsVbrBytes(totalVolumeSectors);
        vhdx.Write(partOffset, vbrBytes);
        vhdx.Write(partOffset + (totalVolumeSectors - 1) * sectorSize, vbrBytes);
        vhdx.Flush();

        return new SyntheticLayoutInfo(partOffset, partLength, builtCt7.RootPage.PhysicalLcn);
    }

    private static ulong ResolveHostOffset(string vhdxPath, ulong virtualOffset)
    {
        using var ro = VhdxRawDisk.OpenReadOnly(vhdxPath);
        Assert.True(ro.TryGetHostFileOffset(virtualOffset, out var hostOff));
        return hostOff;
    }

    private static long FindPreviousCompleteFrameOffset(string journalPath)
    {
        using var fs = new FileStream(journalPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        // Header v5 starts with SDDUNDO5
        var magic = new byte[8];
        fs.ReadExactly(magic);
        Assert.Equal("SDDUNDO5", Encoding.ASCII.GetString(magic));
        fs.Seek(188, SeekOrigin.Begin);
        var lenBuf = new byte[8];
        fs.ReadExactly(lenBuf);
        var pLen = BinaryPrimitives.ReadUInt32LittleEndian(lenBuf.AsSpan(0, 4));
        var opLen = BinaryPrimitives.ReadUInt32LittleEndian(lenBuf.AsSpan(4, 4));
        var pos = 196L + pLen + opLen + 4L;
        var prevStart = pos;
        var lastStart = pos;
        Span<byte> prefix = stackalloc byte[16];
        while (pos < fs.Length)
        {
            fs.Seek(pos, SeekOrigin.Begin);
            if (fs.Length - pos < 16) break;
            fs.ReadExactly(prefix);
            var frameLen = BinaryPrimitives.ReadUInt32LittleEndian(prefix.Slice(8, 4));
            if (frameLen == 0) break;
            prevStart = lastStart;
            lastStart = pos;
            pos += 16L + frameLen;
        }
        return lastStart > prevStart ? lastStart : prevStart;
    }

    private static void RewriteActiveHeaderRaw(string vhdxPath, ulong seq, Guid fileGuid, Guid dataGuid, Guid logGuid)
    {
        using var fs = new FileStream(vhdxPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        var h = new byte[VhdxRawDisk.HeaderChecksummedSize];
        fs.Seek((long)VhdxRawDisk.Header1Offset, SeekOrigin.Begin);
        fs.ReadExactly(h);
        BinaryPrimitives.WriteUInt64LittleEndian(h.AsSpan(8, 8), seq);
        fileGuid.TryWriteBytes(h.AsSpan(16, 16));
        dataGuid.TryWriteBytes(h.AsSpan(32, 16));
        logGuid.TryWriteBytes(h.AsSpan(48, 16));
        var crc1 = VhdxChecksums.ComputeStructureChecksum(h);
        BinaryPrimitives.WriteUInt32LittleEndian(h.AsSpan(4, 4), crc1);
        fs.Seek((long)VhdxRawDisk.Header1Offset, SeekOrigin.Begin);
        fs.Write(h);

        BinaryPrimitives.WriteUInt64LittleEndian(h.AsSpan(8, 8), seq);
        var crc2 = VhdxChecksums.ComputeStructureChecksum(h);
        BinaryPrimitives.WriteUInt32LittleEndian(h.AsSpan(4, 4), crc2);
        fs.Seek((long)VhdxRawDisk.Header2Offset, SeekOrigin.Begin);
        fs.Write(h);
        fs.Flush(true);
    }

    private static void WriteSingleLogEntryAndActivate(string vhdxPath, ulong logOffset, uint logLength, byte[] entryBytes, Guid logGuid)
    {
        using var fs = new FileStream(vhdxPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        var ring = new byte[logLength];
        entryBytes.CopyTo(ring, 0);
        fs.Seek((long)logOffset, SeekOrigin.Begin);
        fs.Write(ring);

        var h1 = new byte[VhdxRawDisk.HeaderChecksummedSize];
        fs.Seek((long)VhdxRawDisk.Header1Offset, SeekOrigin.Begin);
        fs.ReadExactly(h1);
        var curSeq = BinaryPrimitives.ReadUInt64LittleEndian(h1.AsSpan(8, 8));
        var h2 = new byte[VhdxRawDisk.HeaderChecksummedSize];
        fs.Seek((long)VhdxRawDisk.Header2Offset, SeekOrigin.Begin);
        fs.ReadExactly(h2);
        var seq2 = BinaryPrimitives.ReadUInt64LittleEndian(h2.AsSpan(8, 8));
        var nextSeq = Math.Max(curSeq, seq2) + 2;

        BinaryPrimitives.WriteUInt64LittleEndian(h1.AsSpan(8, 8), nextSeq);
        logGuid.TryWriteBytes(h1.AsSpan(48, 16));
        BinaryPrimitives.WriteUInt32LittleEndian(h1.AsSpan(4, 4), VhdxChecksums.ComputeStructureChecksum(h1));
        fs.Seek((long)VhdxRawDisk.Header1Offset, SeekOrigin.Begin);
        fs.Write(h1);
        fs.Seek((long)VhdxRawDisk.Header2Offset, SeekOrigin.Begin);
        fs.Write(h1);
        fs.Flush(true);
    }

    private static string Sha256Hex(byte[] data) => Convert.ToHexString(SHA256.HashData(data));

    private static ReFsVbr MakeMinimalVbr(ulong totalClusters)
    {
        var raw = BuildValidReFsVbrBytes(totalClusters * 8);
        return new ReFsVbr(0, "ReFS", "FSRS", 512, 0, 0, totalClusters * 8, 512, 8, 3, 14, 0x1122334455667788UL, 64UL * 1024 * 1024, raw);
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
        // Slot 0: MSR [34..32767]
        new Guid("E3C9E316-0B5C-4DB8-817D-F92DF00215AE").TryWriteBytes(array.AsSpan(0, 16));
        msrGuid.TryWriteBytes(array.AsSpan(16, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(array.AsSpan(32, 8), 34UL);
        BinaryPrimitives.WriteUInt64LittleEndian(array.AsSpan(40, 8), 32767UL);

        // Slot 1: Basic Data [32768..totalSectors - 34]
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

    private static byte[] BuildValidGptBuffer(ulong totalSectors, Guid partGuid)
    {
        const int sectorSize = 512;
        var buf = new byte[totalSectors * sectorSize];
        buf[446 + 4] = 0xEE;
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(446 + 8, 4), 1u);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(446 + 12, 4), (uint)Math.Min(0xFFFF_FFFFUL, totalSectors - 1));
        buf[510] = 0x55;
        buf[511] = 0xAA;

        var array = new byte[128 * 128];
        GptDiskLayout.BasicDataPartitionTypeGuid.TryWriteBytes(array.AsSpan(0, 16));
        partGuid.TryWriteBytes(array.AsSpan(16, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(array.AsSpan(32, 8), 2048UL);
        BinaryPrimitives.WriteUInt64LittleEndian(array.AsSpan(40, 8), totalSectors - 34);
        var arrayCrc = GptDiskParser.ComputeIeeeCrc32(array);
        array.CopyTo(buf, 2 * sectorSize);
        array.CopyTo(buf, (int)((totalSectors - 33) * sectorSize));

        var diskGuid = Guid.NewGuid();
        void WriteHdr(ulong myLba, ulong altLba, ulong arrLba)
        {
            var off = (int)(myLba * sectorSize);
            "EFI PART"u8.CopyTo(buf.AsSpan(off, 8));
            BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(off + 8, 4), 0x00010000u);
            BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(off + 12, 4), 92u);
            BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(off + 24, 8), myLba);
            BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(off + 32, 8), altLba);
            BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(off + 40, 8), 34UL);
            BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(off + 48, 8), totalSectors - 34);
            diskGuid.TryWriteBytes(buf.AsSpan(off + 56, 16));
            BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(off + 72, 8), arrLba);
            BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(off + 80, 4), 128u);
            BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(off + 84, 4), 128u);
            BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(off + 88, 4), arrayCrc);
            var crc = GptDiskParser.ComputeGptHeaderCrc32(buf.AsSpan(off, sectorSize), 92);
            BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(off + 16, 4), crc);
        }

        WriteHdr(1, totalSectors - 1, 2);
        WriteHdr(totalSectors - 1, 1, totalSectors - 33);
        return buf;
    }
}
