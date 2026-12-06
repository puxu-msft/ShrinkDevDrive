using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using ShrinkDevDrive.App.Bridge;
using ShrinkDevDrive.Core.Discovery;
using ShrinkDevDrive.Core.InPlace;
using ShrinkDevDrive.Core.InPlace.ReFs;
using ShrinkDevDrive.Core.InPlace.Vhdx;
using ShrinkDevDrive.Core.Ipc;
using ShrinkDevDrive.Core.Migration;
using ShrinkDevDrive.Core.Native;
using ShrinkDevDrive.Core.VirtualDisk;
using ShrinkDevDrive.Core.Volume;
using ShrinkDevDrive.Core.Workflows;
using ShrinkDevDrive.Tests.Infrastructure;

namespace ShrinkDevDrive.Tests;

/// <summary>
/// Round 4 closing verification suite covering all remaining P1/P2 system seams across
/// Ipc/, App/, Migration/, Volume/, and Workflows/ShrinkOrchestrator.cs:
/// R4-02, SR-24, SR-18, SR-02, SR-03, SR-17, SR-22, R2-02, R2-03, SR-19,
/// SR-21, R2-07, SR-14, SR-15, SR-20, SR-25, SR-27, and R3-08.
/// </summary>
public sealed class Round4SystemSeamsClosingTests : IDisposable
{
    private readonly string _tempDir;

    public Round4SystemSeamsClosingTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"ShrinkDevDrive-R4Seams-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            try { Directory.Delete(_tempDir, recursive: true); } catch { /* best effort */ }
        }
    }

    // -------------------------------------------------------------------------
    // R4-02 & SR-24: Persistent ACL-protected .unknown-state.json barrier blocks
    //                third-party cut-in even after late-exiting worker releases OS lock!
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public async Task R4_02_Sr24_LateExitingWorker_PersistentUnknownBarrierBlocksThirdPartyCutInAfterOsLockRelease()
    {
        var lockDir = Path.Combine(_tempDir, "locks-r402");
        Directory.CreateDirectory(lockDir);
        var vhdxPath = Path.Combine(_tempDir, "r402-target.vhdx");
        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 64UL * 1024 * 1024, Dynamic: true));
        var keys = CrossProcessTargetLease.ExpandLeaseKeys(vhdxPath);
        Assert.Single(keys);
        var targetKey = keys[0];

        var prevLockOverride = CrossProcessTargetLease.LockDirectoryOverrideForTest;
        CrossProcessTargetLease.LockDirectoryOverrideForTest = lockDir;

        CrossProcessTargetLease.CrossProcessTargetLeaseHandle? workerHeldOsLock = null;
        AppBridgeDispatcher? dispatcher = null;
        try
        {
            var outbound = new ConcurrentQueue<BridgeOutboundMessage>();
            dispatcher = new AppBridgeDispatcher(
                postMessageJson: json => outbound.Enqueue(JsonSerializer.Deserialize<BridgeOutboundMessage>(json, IpcFrameCodec.JsonOptions)!),
                nativeServices: new NoOpNativeServices(),
                workerExecutablePath: null,
                orchestrator: new PassiveStubOrchestrator(vhdxPath),
                vhdxService: new DetachedVhdxStub(),
                volumeService: null,
                recoveryService: null,
                discoveryService: null,
                workerClient: null,
                privilegeProvider: null,
                tokenDirectory: null,
                workerExecutorOverride: (_, _, _, _, _) =>
                {
                    // Simulate a REAL worker acquiring & STILL holding the OS exclusive .lock file
                    // when App detects WorkerStillRunning (so App's immediate TryAcquire FAILS!).
                    Assert.True(CrossProcessTargetLease.TryAcquire(keys, out workerHeldOsLock, out _, lockDir));
                    return Task.FromResult(new WorkerExecutionOutcome(
                        Success: false,
                        ExitCode: 1,
                        ErrorCode: "WORKER_STILL_RUNNING",
                        ErrorMessage: "Simulated worker still running past exit verification deadline.",
                        Result: null,
                        OccupyingProcesses: null,
                        WorkerPrivileges: null,
                        ProgressHistory: [],
                        Logs: [],
                        TerminalState: WorkerTerminalState.WorkerStillRunning,
                        WorkerProcessExited: false,
                        WorkerProcessId: 42424));
                });

            // 1. Issue confirmation snapshot and invoke compact
            await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
                new BridgeRequest("p-r402", "planCompact", IpcFrameCodec.SerializePayloadToElement(
                    new BridgeCompactPayload(vhdxPath, ReTrimBeforeCompact: false))),
                IpcFrameCodec.JsonOptions));
            var snapId = Assert.Single(outbound, m => m.RequestId == "p-r402").Data!.Value
                .GetProperty("confirmationSnapshot").GetProperty("snapshotId").GetString()!;

            await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
                new BridgeRequest("c-r402", "compact", IpcFrameCodec.SerializePayloadToElement(
                    new BridgeCompactPayload(vhdxPath, ReTrimBeforeCompact: false, ConfirmationSnapshotId: snapId))),
                IpcFrameCodec.JsonOptions));
            var resp = Assert.Single(outbound, m => m.RequestId == "c-r402");
            Assert.False(resp.Ok);
            Assert.Equal(WorkerTerminalState.WorkerStillRunning, resp.TerminalState);
            Assert.True(dispatcher.HasUnsettledOrRunningWorkers);

            // 2. Verify ACL-protected .unknown-state.json barrier was written IMMEDIATELY even though workerHeldOsLock was held!
            var unknownBarrierPath = CrossProcessTargetLease.ComputeUnknownStateFilePath(targetKey, lockDir);
            Assert.True(File.Exists(unknownBarrierPath), "R4-02: .unknown-state.json MUST be persisted while worker still holds OS lock!");
            Assert.True(CrossProcessTargetLease.TryGetPersistentUnknownState(targetKey, out var barrierRec, lockDir));
            Assert.NotNull(barrierRec);
            Assert.Equal(targetKey, barrierRec!.CanonicalKey);
            Assert.Equal("WorkerStillRunning", barrierRec.TerminalState);
            Assert.Equal(42424, barrierRec.WorkerProcessId);
            Assert.Equal("compact", barrierRec.Action);

            var acl = new FileInfo(unknownBarrierPath).GetAccessControl();
            Assert.True(acl.AreAccessRulesProtected);
            var rules = acl.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToList();
            var curSid = WindowsIdentity.GetCurrent().User!;
            var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            Assert.All(rules, r => Assert.True(r.IdentityReference.Equals(curSid) || r.IdentityReference.Equals(adminSid)));

            // 3. App tears down (Dispose) AND late-exiting worker FINALLY releases its OS .lock file!
            dispatcher.Dispose();
            workerHeldOsLock!.Dispose();
            workerHeldOsLock = null;

            // 4. Third-party actor (new App/CLI/Worker) trying to acquire write lock MUST STILL BE BLOCKED by .unknown-state.json!
            Assert.True(CrossProcessTargetLease.IsAnyKeyCurrentlyContended(keys, lockDir));
            Assert.False(
                CrossProcessTargetLease.TryAcquire(keys, out var cutInLease, out var conflictKey, lockDir),
                "R4-02: No other process may acquire the write lease after late-exiting worker releases OS lock while .unknown-state.json exists!");
            Assert.Null(cutInLease);
            Assert.Equal(targetKey, conflictKey);

            // Verify a brand-new AppBridgeDispatcher instance ALSO rejects mutating commands with UNKNOWN_STATE_BARRIER!
            var outbound2 = new ConcurrentQueue<BridgeOutboundMessage>();
            using var dispatcher2 = new AppBridgeDispatcher(
                postMessageJson: json => outbound2.Enqueue(JsonSerializer.Deserialize<BridgeOutboundMessage>(json, IpcFrameCodec.JsonOptions)!),
                nativeServices: new NoOpNativeServices(),
                orchestrator: new PassiveStubOrchestrator(vhdxPath),
                vhdxService: new DetachedVhdxStub());

            await dispatcher2.HandleRawMessageAsync(JsonSerializer.Serialize(
                new BridgeRequest("p2-r402", "planCompact", IpcFrameCodec.SerializePayloadToElement(
                    new BridgeCompactPayload(vhdxPath, ReTrimBeforeCompact: false))),
                IpcFrameCodec.JsonOptions));
            var snapId2 = Assert.Single(outbound2, m => m.RequestId == "p2-r402").Data!.Value
                .GetProperty("confirmationSnapshot").GetProperty("snapshotId").GetString()!;

            await dispatcher2.HandleRawMessageAsync(JsonSerializer.Serialize(
                new BridgeRequest("c2-r402", "compact", IpcFrameCodec.SerializePayloadToElement(
                    new BridgeCompactPayload(vhdxPath, ReTrimBeforeCompact: false, ConfirmationSnapshotId: snapId2))),
                IpcFrameCodec.JsonOptions));
            var blockedResp = Assert.Single(outbound2, m => m.RequestId == "c2-r402");
            Assert.False(blockedResp.Ok);
            Assert.Equal("TARGET_OPERATION_IN_PROGRESS", blockedResp.ErrorCode);
            Assert.Contains("UNKNOWN_STATE_BARRIER", blockedResp.ErrorMessage, StringComparison.OrdinalIgnoreCase);

            // 5. Corrupted .unknown-state.json MUST also fail closed!
            File.WriteAllText(unknownBarrierPath, "{ not-valid-json");
            Assert.False(CrossProcessTargetLease.TryAcquire(keys, out var corruptCutIn, out _, lockDir));
            Assert.Null(corruptCutIn);

            // 6. Only explicit operator/recovery clearance allows subsequent lease acquisition!
            Assert.Equal(1, CrossProcessTargetLease.ClearPersistentUnknownState(keys, lockDir));
            Assert.False(File.Exists(unknownBarrierPath));
            Assert.True(CrossProcessTargetLease.TryAcquire(keys, out var clearedLease, out _, lockDir));
            clearedLease?.Dispose();
        }
        finally
        {
            workerHeldOsLock?.Dispose();
            dispatcher?.ReleaseRetainedLeasesForTestCleanup();
            CrossProcessTargetLease.ClearPersistentUnknownState(keys, lockDir);
            CrossProcessTargetLease.LockDirectoryOverrideForTest = prevLockOverride;
        }
    }

    // -------------------------------------------------------------------------
    // SR-18: Storage provider post-cancel state verification (subprocess exit != untouched disk)
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr18_StorageProviderCancel_RequiresPostStateReadBackAndMarksRecoveryRequired()
    {
        // 1. VolumeService.RunProcess with requiresStoragePostStateVerificationOnCancel=true MUST terminate
        //    the child subprocess AND throw OperationCanceledException tagged RecoveryRequired / post-state verification!
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(250));
        var cancelEx = Assert.Throws<OperationCanceledException>(() =>
            VolumeService.RunProcess(
                Path.Combine(Environment.SystemDirectory, "cmd.exe"),
                ["/c", "ping -n 30 127.0.0.1 >nul"],
                throwOnError: true,
                environmentOverrides: null,
                cancellationToken: cts.Token,
                killWaitTimeoutMs: 3000,
                requiresStoragePostStateVerificationOnCancel: true,
                storageOperationName: "Format-Volume(disk 9)"));

        Assert.Contains("STORAGE_PROVIDER_POST_STATE_VERIFICATION_REQUIRED", cancelEx.Message, StringComparison.Ordinal);
        Assert.Contains("does NOT prove", cancelEx.Message, StringComparison.OrdinalIgnoreCase);
        Assert.True(TerminalStateMetadata.TryGet(cancelEx, out var state, out var code));
        Assert.Equal(WorkerTerminalState.RecoveryRequired, state);
        Assert.Equal("STORAGE_PROVIDER_POST_STATE_VERIFICATION_REQUIRED", code);

        // 2. ShrinkOrchestrator.ObservePostCancelStorageDiskState reads back live disk layout & volumes
        //    rather than assuming child exit == unmodified disk!
        var layoutRead = false;
        var volsRead = false;
        var volStub = new PostCancelReadbackVolumeService(
            onGetLayout: disk =>
            {
                layoutRead = true;
                return new DiskLayoutInfo(disk, $@"\\.\PhysicalDrive{disk}", PartitionTableStyle.Gpt, Guid.NewGuid(), 0, 64L * 1024 * 1024,
                    [new PartitionInfo(1, PartitionTableStyle.Gpt, 1048576, 60L * 1024 * 1024, Guid.Parse("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"), Guid.NewGuid(), "BasicData")]);
            },
            onEnumVolumes: disk =>
            {
                volsRead = true;
                return [MakeVolume(@"\\?\Volume{88888888-8888-8888-8888-888888888888}\", null, disk, "ReFS")];
            });
        var orch = new ShrinkOrchestrator(new DetachedVhdxStub(), volStub, new CleanLockInspector(), isAdministratorProvider: () => true);

        var summary = orch.ObservePostCancelStorageDiskState(9, "InitializePartitionAndFormat");
        Assert.True(layoutRead);
        Assert.True(volsRead);
        Assert.Contains("partitionCount=1", summary, StringComparison.Ordinal);
        Assert.Contains("mountedVolumes=1", summary, StringComparison.Ordinal);
        Assert.Contains("does not confirm unmodified disk state", summary, StringComparison.OrdinalIgnoreCase);
    }

    // -------------------------------------------------------------------------
    // SR-02, SR-03, SR-17, SR-22, R2-02: RecoveryService hardening gates
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr02_RecoveryService_HardRejectsStandaloneStage2MiniWalReplay()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr02-mini.vhdx");
        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 64UL * 1024 * 1024, Dynamic: true));
        var origBytes = File.ReadAllBytes(vhdxPath);
        var fileId = FileIdentityHelper.GetRequiredFromPath(vhdxPath);
        var miniWalPath = vhdxPath + UndoJournal.CompactUndoExtension;

        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            using var mj = UndoJournal.Create(
                miniWalPath,
                (ulong)origBytes.Length,
                targetVhdxPath: vhdxPath,
                transactionId: Guid.NewGuid(),
                journalKind: UndoJournalKind.Stage2MiniBatUndo,
                batchNumber: 1,
                targetFileIdentity: fileId,
                preSequenceNumber: ro.ActiveHeader.SequenceNumber,
                preFileWriteGuid: ro.ActiveHeader.FileWriteGuid,
                preDataWriteGuid: ro.ActiveHeader.DataWriteGuid,
                preLogGuid: ro.ActiveHeader.LogGuid,
                requireCompletionSeal: true);
            mj.RecordPreImage(4096, origBytes.AsSpan(4096, 512));
            mj.SealAndFlush();
        }

        var pinnedVhdx = new PinnedTrackingVhdxService(vhdxPath);
        var recovery = new RecoveryService(pinnedVhdx);

        var ex = Assert.Throws<InvalidOperationException>(() => recovery.RollbackUndoJournal(miniWalPath));
        Assert.Contains("STAGE2_MINI_WAL_STANDALONE_FORBIDDEN", ex.Message, StringComparison.Ordinal);
        Assert.Equal(0, pinnedVhdx.PinnedDetachCount);
        Assert.Equal(0, pinnedVhdx.RawDetachCount);
        Assert.True(File.Exists(miniWalPath), "Mini-WAL must remain preserved on rejection.");
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr03_RecoveryService_Stage2CheckpointSupersedesOldStage1WalEvenWhenFingerprintMismatchesOrReadFails()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr03-dominance.vhdx");
        var undoPath = vhdxPath + UndoJournal.DefaultFileExtension;
        var cpPath = ShrinkResumeCheckpoint.GetDefaultPath(vhdxPath);

        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 64UL * 1024 * 1024, Dynamic: true));
        var origBytes = File.ReadAllBytes(vhdxPath);
        var fileId = FileIdentityHelper.GetRequiredFromPath(vhdxPath);
        var txId = Guid.NewGuid();

        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            using (var j = UndoJournal.Create(
                undoPath,
                (ulong)origBytes.Length,
                targetVhdxPath: vhdxPath,
                transactionId: txId,
                targetFileIdentity: fileId,
                preSequenceNumber: ro.ActiveHeader.SequenceNumber,
                preFileWriteGuid: ro.ActiveHeader.FileWriteGuid,
                preDataWriteGuid: ro.ActiveHeader.DataWriteGuid,
                preLogGuid: ro.ActiveHeader.LogGuid))
            {
                j.RecordPreImage(4096, origBytes.AsSpan(4096, 512));
                j.Flush();
            }

            // Stage 2 checkpoint has a MISMATCHED ExpectedSequenceNumber / ExpectedFileWriteGuid (e.g. disk mutated after Stage 1 commit)
            ShrinkResumeCheckpoint.SaveAtomic(cpPath, MakeStageCheckpoint(
                vhdxPath,
                undoPath: string.Empty,
                validLen: 0,
                phase: ShrinkResumePhase.Stage2CompactingHost,
                seq: ro.ActiveHeader.SequenceNumber + 42,
                fileGuid: Guid.NewGuid(),
                dataGuid: Guid.NewGuid(),
                hostLen: ro.HostFileSizeBytes,
                txId: txId,
                targetId: fileId));
        }

        var pinnedVhdx = new PinnedTrackingVhdxService(vhdxPath);
        var recovery = new RecoveryService(pinnedVhdx);

        // Case A: Live fingerprint MISMATCH on Stage 2 checkpoint -> old Stage 1 WAL MUST STAY BLOCKED (NeedsManualReview=true, NeedsRollback=false)!
        var scanMismatch = recovery.Scan(_tempDir);
        var undoItemA = Assert.Single(scanMismatch.UndoJournalsOrEmpty);
        Assert.False(undoItemA.NeedsRollback, "SR-03: Fingerprint mismatch on Stage 2 checkpoint MUST NEVER restore Stage 1 WAL rollback eligibility!");
        Assert.True(undoItemA.NeedsManualReview);
        Assert.Contains("Superseded Stage 1", undoItemA.RecommendedAction, StringComparison.OrdinalIgnoreCase);

        var exA = Assert.Throws<InvalidOperationException>(() => recovery.RollbackUndoJournal(undoPath));
        Assert.Contains("superseded Stage 1", exA.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(0, pinnedVhdx.PinnedDetachCount);

        // Case B: Target VHDX cannot be opened read-only (exclusive lock held) -> old Stage 1 WAL MUST STILL STAY BLOCKED!
        using (var lockStream = new FileStream(vhdxPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            var scanLocked = recovery.Scan(_tempDir);
            var undoItemB = Assert.Single(scanLocked.UndoJournalsOrEmpty);
            Assert.False(undoItemB.NeedsRollback, "SR-03: Read failure on VHDX with Stage 2 checkpoint MUST NEVER restore Stage 1 WAL rollback eligibility!");
            Assert.True(undoItemB.NeedsManualReview);
        }
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr22_RecoveryService_ValidatesCheckpointTxIdIdentityAndWatermark_RejectsCorruptOrMismatched()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr22-watermark.vhdx");
        var undoPath = vhdxPath + UndoJournal.DefaultFileExtension;
        var cpPath = ShrinkResumeCheckpoint.GetDefaultPath(vhdxPath);

        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 64UL * 1024 * 1024, Dynamic: true));
        var origBytes = File.ReadAllBytes(vhdxPath);
        var fileId = FileIdentityHelper.GetRequiredFromPath(vhdxPath);
        var txId = Guid.NewGuid();
        long walValidLen;
        ulong seq;
        Guid fileGuid, dataGuid;

        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            seq = ro.ActiveHeader.SequenceNumber;
            fileGuid = ro.ActiveHeader.FileWriteGuid;
            dataGuid = ro.ActiveHeader.DataWriteGuid;
            using var j = UndoJournal.Create(
                undoPath,
                (ulong)origBytes.Length,
                targetVhdxPath: vhdxPath,
                transactionId: txId,
                targetFileIdentity: fileId,
                preSequenceNumber: seq,
                preFileWriteGuid: fileGuid,
                preDataWriteGuid: dataGuid,
                preLogGuid: ro.ActiveHeader.LogGuid);
            j.RecordPreImage(4096, origBytes.AsSpan(4096, 512));
            j.Flush();
            walValidLen = j.CurrentValidLengthBytes;
        }

        var recovery = new RecoveryService(new DetachedVhdxStub());

        // 1. Mismatched TransactionId in associated checkpoint -> NeedsManualReview=true, RollbackUndoJournal throws & preserves artifacts!
        ShrinkResumeCheckpoint.SaveAtomic(cpPath, MakeStageCheckpoint(
            vhdxPath, undoPath, walValidLen, ShrinkResumePhase.Stage1RelocatingContainers,
            seq, fileGuid, dataGuid, (ulong)origBytes.Length, txId: Guid.NewGuid(), targetId: fileId));
        var scanTxMismatch = recovery.Scan(undoPath);
        var uTxMismatch = Assert.Single(scanTxMismatch.UndoJournalsOrEmpty);
        Assert.True(uTxMismatch.NeedsManualReview);
        Assert.False(uTxMismatch.NeedsRollback);
        var exTx = Assert.Throws<InvalidOperationException>(() => recovery.RollbackUndoJournal(undoPath));
        Assert.Contains("CHECKPOINT_WATERMARK_UNVERIFIED", exTx.Message, StringComparison.Ordinal);
        Assert.True(File.Exists(undoPath));
        Assert.True(File.Exists(cpPath));

        // 2. Mismatched TargetFileIdentity in associated checkpoint -> NeedsManualReview=true, RollbackUndoJournal throws!
        var foreignId = new FileIdentityInfo(fileId.VolumeSerialNumber + 1, fileId.FileIdLow + 99, fileId.FileIdHigh);
        ShrinkResumeCheckpoint.SaveAtomic(cpPath, MakeStageCheckpoint(
            vhdxPath, undoPath, walValidLen, ShrinkResumePhase.Stage1RelocatingContainers,
            seq, fileGuid, dataGuid, (ulong)origBytes.Length, txId: txId, targetId: foreignId));
        var scanIdMismatch = recovery.Scan(undoPath);
        var uIdMismatch = Assert.Single(scanIdMismatch.UndoJournalsOrEmpty);
        Assert.True(uIdMismatch.NeedsManualReview);
        Assert.False(uIdMismatch.NeedsRollback);
        Assert.Throws<InvalidOperationException>(() => recovery.RollbackUndoJournal(undoPath));

        // 3. Corrupted/unparseable checkpoint file -> NEVER fall back to null watermark!
        File.WriteAllText(cpPath, "{ corrupted-checkpoint-json");
        var scanCorrupt = recovery.Scan(undoPath);
        var uCorrupt = Assert.Single(scanCorrupt.UndoJournalsOrEmpty);
        Assert.True(uCorrupt.NeedsManualReview);
        Assert.False(uCorrupt.NeedsRollback);
        var exCorrupt = Assert.Throws<InvalidOperationException>(() => recovery.RollbackUndoJournal(undoPath));
        Assert.Contains("CHECKPOINT_WATERMARK_UNVERIFIED", exCorrupt.Message, StringComparison.Ordinal);
        Assert.True(File.Exists(undoPath));
        Assert.True(File.Exists(cpPath));

        // 4. Watermark higher than WAL LastValidOffset (missing trailing frames) -> rejected!
        ShrinkResumeCheckpoint.SaveAtomic(cpPath, MakeStageCheckpoint(
            vhdxPath, undoPath, walValidLen + 4096, ShrinkResumePhase.Stage1RelocatingContainers,
            seq, fileGuid, dataGuid, (ulong)origBytes.Length, txId: txId, targetId: fileId));
        var scanShort = recovery.Scan(undoPath);
        var uShort = Assert.Single(scanShort.UndoJournalsOrEmpty);
        Assert.True(uShort.NeedsManualReview);
        Assert.False(uShort.NeedsRollback);
        Assert.Throws<InvalidOperationException>(() => recovery.RollbackUndoJournal(undoPath));

        // 5. Strict requireVerifiedCheckpointWatermark=true rejects missing checkpoint on unsealed WAL!
        File.Delete(cpPath);
        var exMissing = Assert.Throws<InvalidOperationException>(() =>
            recovery.RollbackUndoJournal(undoPath, deleteJournalAfterRollback: true, allowDifferentFileIdentityOverride: false, requireVerifiedCheckpointWatermark: true));
        Assert.Contains("CHECKPOINT_WATERMARK_UNVERIFIED", exMissing.Message, StringComparison.Ordinal);
        Assert.True(File.Exists(undoPath));
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void R2_02_Sr17_RecoveryService_PreservesWalAndAnchorOnOccupiedTargetOrFlushFailure_AndUsesPinnedDetach()
    {
        var originalVhdx = Path.Combine(_tempDir, "r202-orig.vhdx");
        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(originalVhdx, 64UL * 1024 * 1024, Dynamic: true));
        var txId = Guid.NewGuid();
        var isolatedVhdx = FileIdentityHelper.GetIsolatedWorkingPath(originalVhdx, txId);
        var undoPath = originalVhdx + UndoJournal.DefaultFileExtension;
        var cpPath = ShrinkResumeCheckpoint.GetDefaultPath(originalVhdx);

        File.Move(originalVhdx, isolatedVhdx, overwrite: false);
        var origBytes = File.ReadAllBytes(isolatedVhdx);
        var isoId = FileIdentityHelper.GetRequiredFromPath(isolatedVhdx);
        long walValidLen;
        ulong seq;
        Guid fileGuid, dataGuid;
        using (var ro = VhdxRawDisk.OpenReadOnly(isolatedVhdx))
        {
            seq = ro.ActiveHeader.SequenceNumber;
            fileGuid = ro.ActiveHeader.FileWriteGuid;
            dataGuid = ro.ActiveHeader.DataWriteGuid;
            using var j = UndoJournal.Create(
                undoPath,
                (ulong)origBytes.Length,
                targetVhdxPath: isolatedVhdx,
                transactionId: txId,
                targetFileIdentity: isoId,
                preSequenceNumber: seq,
                preFileWriteGuid: fileGuid,
                preDataWriteGuid: dataGuid,
                originalVhdxPath: originalVhdx,
                preLogGuid: ro.ActiveHeader.LogGuid);
            j.RecordPreImage(4096, origBytes.AsSpan(4096, 512));
            j.Flush();
            walValidLen = j.CurrentValidLengthBytes;
        }

        ShrinkResumeCheckpoint.SaveAtomic(cpPath, MakeStageCheckpoint(
            originalVhdx, undoPath, walValidLen, ShrinkResumePhase.Stage1RelocatingContainers,
            seq, fileGuid, dataGuid, (ulong)origBytes.Length, txId: txId, targetId: isoId, isolatedPath: isolatedVhdx));

        // Mutate bytes at offset 4096 on isolated file
        using (var fs = new FileStream(isolatedVhdx, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            fs.Seek(4096, SeekOrigin.Begin);
            fs.Write(new byte[512]);
            fs.Flush(true);
        }

        // Case A: Original path is OCCUPIED by another file!
        // RollbackUndoJournal MUST detach via pinned handle (SR-17), replay, throw ISOLATED_RESTORE_TARGET_OCCUPIED,
        // AND PRESERVE BOTH WAL AND CHECKPOINT (R2-02)!
        File.WriteAllText(originalVhdx, "OCCUPYING-FOREIGN-FILE");
        var pinnedVhdx = new PinnedTrackingVhdxService(isolatedVhdx);
        var recovery = new RecoveryService(pinnedVhdx);

        var occEx = Assert.Throws<OperationTerminalStateException>(() => recovery.RollbackUndoJournal(undoPath, deleteJournalAfterRollback: true));
        Assert.Equal("ISOLATED_RESTORE_TARGET_OCCUPIED", occEx.StructuredErrorCode);
        Assert.Equal(WorkerTerminalState.RecoveryRequired, occEx.TerminalState);
        Assert.Equal(1, pinnedVhdx.PinnedDetachCount);
        Assert.Equal(0, pinnedVhdx.RawDetachCount);
        Assert.True(File.Exists(undoPath), "R2-02: WAL MUST NOT be deleted when original path is occupied!");
        Assert.True(File.Exists(cpPath), "R2-02: Checkpoint/anchor MUST NOT be deleted when original path is occupied!");
        Assert.True(File.Exists(isolatedVhdx), "Isolated VHDX remains intact at working path.");
        Assert.Equal("OCCUPYING-FOREIGN-FILE", File.ReadAllText(originalVhdx));
        Assert.Equal(origBytes, File.ReadAllBytes(isolatedVhdx));

        // Case B: Remove occupying file, inject parent directory flush failure -> WAL & checkpoint MUST STILL be preserved!
        File.Delete(originalVhdx);
        var prevFlushOverride = FileIdentityHelper.DirectoryFlushOverrideForTest;
        FileIdentityHelper.DirectoryFlushOverrideForTest = _ => false;
        try
        {
            Assert.Throws<IOException>(() => recovery.RollbackUndoJournal(undoPath, deleteJournalAfterRollback: true));
            Assert.True(File.Exists(originalVhdx), "Rename executed before flush failed.");
            Assert.True(File.Exists(undoPath), "R2-02: WAL MUST NOT be deleted when directory flush fails!");
            Assert.True(File.Exists(cpPath), "R2-02: Checkpoint/anchor MUST NOT be deleted when directory flush fails!");
        }
        finally
        {
            FileIdentityHelper.DirectoryFlushOverrideForTest = prevFlushOverride;
        }
    }

    // -------------------------------------------------------------------------
    // R2-03 & SR-19: Persistent partial registration gate + strict post-publish identity + dir flush
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void R2_03_Sr19_MoveFileSafe_PreservesUnregisteredPartial_VerifiesPublishedIdentity_AndFlushesDir()
    {
        // 1. R2-03: Cross-volume copy where SwapJournal registration callback THROWS ->
        //    MUST preserve transaction-scoped .partial untouched and report PARTIAL_REGISTRATION_NOT_PERSISTED!
        var src1 = Path.Combine(_tempDir, "r203-src1.vhdx");
        var dst1 = Path.Combine(_tempDir, "r203-dst1.vhdx");
        var tx1 = Guid.NewGuid();
        File.WriteAllText(src1, "SOURCE-1-DATA");
        string? observedPartial1 = null;

        var regFailEx = Assert.Throws<IOException>(() =>
            TransactionalSwapManager.MoveFileSafe(
                src1,
                dst1,
                transactionId: tx1,
                onCrossVolumePartialCreated: (pPath, _) =>
                {
                    observedPartial1 = pPath;
                    throw new IOException("Simulated SwapJournal disk-full registration failure");
                },
                forceCrossVolumeCopy: true));
        Assert.Contains("PARTIAL_REGISTRATION_NOT_PERSISTED", regFailEx.Message, StringComparison.Ordinal);
        Assert.NotNull(observedPartial1);
        Assert.True(File.Exists(observedPartial1!), "R2-03: Unregistered transaction-scoped .partial MUST NOT be auto-deleted!");
        Assert.True(File.Exists(src1));

        // 2. R2-03: Cross-volume copy with NULL registration callback that fails mid-copy ->
        //    MUST also preserve transaction-scoped .partial untouched!
        var src2 = Path.Combine(_tempDir, "r203-src2.vhdx");
        var dst2 = Path.Combine(_tempDir, "r203-dst2.vhdx");
        var tx2 = Guid.NewGuid();
        File.WriteAllText(src2, "SOURCE-2-DATA");
        string? observedPartial2 = null;

        var nullCbEx = Assert.Throws<IOException>(() =>
            TransactionalSwapManager.MoveFileSafe(
                src2,
                dst2,
                transactionId: tx2,
                onCrossVolumePartialCreated: null,
                forceCrossVolumeCopy: true,
                afterPartialCreatedHook: pPath =>
                {
                    observedPartial2 = pPath;
                    throw new IOException("Simulated copy failure without persistent registration");
                }));
        Assert.Contains("PARTIAL_REGISTRATION_NOT_PERSISTED", nullCbEx.Message, StringComparison.Ordinal);
        Assert.NotNull(observedPartial2);
        Assert.True(File.Exists(observedPartial2!), "R2-03: .partial created without registration callback MUST NOT be auto-deleted!");

        // 3. SR-19: Cross-volume publish where destination file is swapped to a foreign FileIdentity before source delete ->
        //    MUST detect mismatch, throw IOException, and REFUSE to delete source!
        var src3 = Path.Combine(_tempDir, "sr19-src3.vhdx");
        var dst3 = Path.Combine(_tempDir, "sr19-dst3.vhdx");
        File.WriteAllText(src3, "ORIGINAL-SOURCE-3");

        var swapEx = Assert.Throws<IOException>(() =>
            TransactionalSwapManager.MoveFileSafe(
                src3,
                dst3,
                transactionId: Guid.NewGuid(),
                onCrossVolumePartialCreated: (_, _) => { },
                forceCrossVolumeCopy: true,
                afterPublishedBeforeSourceDeleteHook: publishedPath =>
                {
                    // Swap publishedPath with a brand-new foreign file (different FileIdentity)
                    File.Delete(publishedPath);
                    var foreign = Path.Combine(_tempDir, "foreign-swap-in.tmp");
                    File.WriteAllText(foreign, "FOREIGN-INTRUDER");
                    File.Move(foreign, publishedPath);
                }));
        Assert.Contains("refusing to delete source", swapEx.Message, StringComparison.OrdinalIgnoreCase);
        Assert.True(File.Exists(src3), "SR-19: Source file MUST NOT be deleted when published destination FileIdentity drifted!");
        Assert.Equal("ORIGINAL-SOURCE-3", File.ReadAllText(src3));

        // 4. SR-19: WriteJournalAtomic MUST enforce strict parent directory metadata flush!
        var jPath = Path.Combine(_tempDir, "sr19-flush.shrink-journal.json");
        var prevFlush = FileIdentityHelper.DirectoryFlushOverrideForTest;
        FileIdentityHelper.DirectoryFlushOverrideForTest = _ => false;
        try
        {
            Assert.Throws<IOException>(() =>
                TransactionalSwapManager.WriteJournalAtomic(jPath, new SwapJournal(
                    OriginalPath: src3,
                    NewPath: dst3,
                    BackupPath: src3 + ".bak",
                    State: SwapTransactionState.Prepared,
                    UpdatedUtc: DateTimeOffset.UtcNow,
                    TransactionId: Guid.NewGuid())));
        }
        finally
        {
            FileIdentityHelper.DirectoryFlushOverrideForTest = prevFlush;
        }
    }

    // -------------------------------------------------------------------------
    // SR-21 & R2-07: Approved staging cleanup keeps ApprovedFileIdentity all the way
    //                to locked same-handle Detach/Delete (identity drift refuses delete!)
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr21_R2_07_ApprovedStagingCleanup_RefusesDeletionOnIdentityDriftAndHoldsFullLeaseDuringCriticalSection()
    {
        var origVhdx = Path.Combine(_tempDir, "devdrive.vhdx");
        var stagingVhdx = Path.Combine(_tempDir, "devdrive.shrink-staging-drift.vhdx");
        File.WriteAllText(origVhdx, "SOURCE-VHDX");
        File.WriteAllText(stagingVhdx, "APPROVED-STAGING");

        var pinnedVhdx = new PinnedTrackingVhdxService(stagingVhdx);
        var recovery = new RecoveryService(pinnedVhdx);
        var scan = recovery.Scan(_tempDir);
        var stagingItem = Assert.Single(scan.OrphanStagingFiles);
        var manifest = RecoveryService.BuildApprovalManifest(scan, rollback: false, cleanupStaging: true);

        var sourceKeys = CrossProcessTargetLease.ExpandLeaseKeys(origVhdx);
        var sourceLeaseHeldInsideCriticalSection = false;

        // Inject a path/file swap right before final detach & FileDispositionInfo delete,
        // AND prove on an independent thread that the source VHDX cross-process lease IS HELD during the critical section!
        recovery.BeforeFinalStagingDeleteHookForTest = path =>
        {
            using (ExecutionContext.SuppressFlow())
            {
                var t = new Thread(() =>
                {
                    sourceLeaseHeldInsideCriticalSection = !CrossProcessTargetLease.TryAcquire(sourceKeys, out var probe, out _);
                    probe?.Dispose();
                });
                t.Start();
                t.Join(5000);
            }

            // Replace staging file with a foreign file (new OS FileIdentity) right before detach/delete!
            File.Delete(path);
            var intruder = Path.Combine(_tempDir, "intruder-staging.tmp");
            File.WriteAllText(intruder, "INTRUDER-FILE-MUST-SURVIVE");
            File.Move(intruder, path);
        };

        var result = recovery.ApplyApprovedManifest(manifest);
        Assert.True(sourceLeaseHeldInsideCriticalSection, "R2-07: Full source+staging lease MUST be held during final re-verification/detach/delete!");
        Assert.Empty(result.CleanedStagingFiles);
        Assert.Equal(0, pinnedVhdx.PinnedDetachCount);
        Assert.Equal(0, pinnedVhdx.RawDetachCount);
        Assert.Contains(result.Notes, n => n.Contains("DRIFT_REJECTED", StringComparison.OrdinalIgnoreCase));
        Assert.True(File.Exists(stagingVhdx), "SR-21: Intruder file with drifted FileIdentity MUST NOT be deleted!");
        Assert.Equal("INTRUDER-FILE-MUST-SURVIVE", File.ReadAllText(stagingVhdx));
    }

    // -------------------------------------------------------------------------
    // SR-14: Empty expected volume set rejected BEFORE first IOCTL_VOLUME_ONLINE!
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void Sr14_EmptyExpectedVolumeSet_HardRejectedBeforeFirstIoctlVolumeOnline()
    {
        const string vol1 = @"\\?\Volume{11111111-1111-1111-1111-111111111111}\";
        var onlineCalls = 0;
        var enumCalls = 0;

        // 1. VolumeService.EnsureDiskVolumesOnlineCore with requireExpectedVolumeGuids=true rejects null & empty BEFORE enumeration or ONLINE!
        foreach (var emptySet in new IReadOnlyCollection<string>?[] { null, Array.Empty<string>(), ["  ", ""] })
        {
            var outcomes = VolumeService.EnsureDiskVolumesOnlineCore(
                diskNumber: 7,
                enumerateSystemVolumes: () => { enumCalls++; return [vol1]; },
                queryExtents: _ => new VolumeService.VolumeExtentQueryOutcome(true, [new Kernel32Native.DiskExtent { DiskNumber = 7 }]),
                setVolumeOnline: g => { onlineCalls++; return new VolumeOnlineOutcome(g, true); },
                expectedVolumeGuids: emptySet,
                requireAtLeastOneVolume: true,
                requireExpectedVolumeGuids: true);

            var fail = Assert.Single(outcomes);
            Assert.False(fail.OnlineSucceeded);
            Assert.Contains("EXPECTED_VOLUMES_REQUIRED", fail.Diagnostic, StringComparison.Ordinal);
        }
        Assert.Equal(0, onlineCalls);
        Assert.Equal(0, enumCalls);

        // 2. Public VolumeService.EnsureDiskVolumesOnlineChecked also refuses empty set immediately!
        var pubOutcomes = new VolumeService().EnsureDiskVolumesOnlineChecked(diskNumber: 99, expectedVolumeGuids: Array.Empty<string>());
        var pubFail = Assert.Single(pubOutcomes);
        Assert.False(pubFail.OnlineSucceeded);
        Assert.Contains("EXPECTED_VOLUMES_REQUIRED", pubFail.Diagnostic, StringComparison.Ordinal);

        // 3. ShrinkOrchestrator.EnsureDiskVolumesOnlineVerified throws BEFORE calling IVolumeService!
        var volServiceCalled = false;
        var spyVol = new SpyOnlineVolumeService(() => volServiceCalled = true);
        var orch = new ShrinkOrchestrator(new DetachedVhdxStub(), spyVol, new CleanLockInspector(), isAdministratorProvider: () => true);

        var ex = Assert.Throws<ArgumentException>(() => orch.EnsureDiskVolumesOnlineVerified(7, Array.Empty<string>()));
        Assert.Contains("EXPECTED_VOLUMES_REQUIRED", ex.Message, StringComparison.Ordinal);
        Assert.False(volServiceCalled, "SR-14: ShrinkOrchestrator MUST reject empty expectedVolumeGuids before invoking IVolumeService!");
    }

    // -------------------------------------------------------------------------
    // SR-15: Standalone TerminateOccupyingProcess hard-rejects empty BoundVolumeGuidPaths!
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr15_StandaloneTerminateOccupyingProcess_HardRejectsEmptyBoundVolumeGuidPaths()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr15-standalone.vhdx");
        File.WriteAllBytes(vhdxPath, new byte[4096]);
        var currentSid = ProcessSafetyGuard.TryGetCurrentUserOwnerSid();
        var currentSession = ProcessSafetyGuard.TryGetCurrentProcessSessionId();

        using var child = Process.Start(new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.SystemDirectory, "cmd.exe"),
            Arguments = "/c ping -n 30 127.0.0.1 >nul",
            UseShellExecute = false,
            CreateNoWindow = true
        })!;

        try
        {
            Thread.Sleep(200);
            var creationFt = ProcessSafetyGuard.TryGetProcessCreationTimeFileTime(child.Id)!.Value;
            var volA = @"\\?\Volume{aaaaaaaa-2222-2222-2222-222222222222}\";
            var occ = new OccupyingProcessInfo(
                child.Id, "cmd", "cmd.exe", null, "KernelHandleTable",
                IsSystemOrCritical: false, HandleCount: 1, TotalMatchedHandles: 1,
                CreationTimeFileTime: creationFt);

            var orch = new ShrinkOrchestrator(
                vhdx: new PinnedTrackingVhdxService(vhdxPath),
                volume: new FixedVolumesService([MakeVolume(volA, @"E:\", 7, "ReFS")]),
                lockInspector: new FixedLockInspector(volA, [occ]),
                isAdministratorProvider: () => true);

            // Empty BoundVolumeGuidPaths MUST fail closed with BOUND_VOLUME_GUIDS_REQUIRED and NEVER kill child!
            var outcome = orch.TerminateOccupyingProcess(
                vhdxPath,
                new TerminateProcessTarget(
                    child.Id,
                    creationFt,
                    "cmd",
                    RequestorOwnerSid: currentSid,
                    RequestorSessionId: currentSession,
                    BoundVolumeGuidPaths: Array.Empty<string>()));

            Assert.False(outcome.Terminated);
            Assert.Contains("BOUND_VOLUME_GUIDS_REQUIRED", outcome.StatusMessage, StringComparison.Ordinal);
            Assert.False(child.HasExited, "SR-15: Standalone TerminateOccupyingProcess MUST NOT terminate process when BoundVolumeGuidPaths is empty!");
        }
        finally
        {
            try { if (!child.HasExited) child.Kill(entireProcessTree: true); child.WaitForExit(2000); } catch { }
        }
    }

    // -------------------------------------------------------------------------
    // SR-20: Standalone terminate confirmation snapshot hash includes StagingDirectory!
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public async Task Sr20_StandaloneTerminateSnapshot_BindsStagingDirectoryAndRejectsDrift()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr20-term.vhdx");
        var stagingA = Path.Combine(_tempDir, "staging-a");
        var stagingB = Path.Combine(_tempDir, "staging-b");
        Directory.CreateDirectory(stagingA);
        Directory.CreateDirectory(stagingB);
        File.WriteAllBytes(vhdxPath, new byte[4096]);

        const string fileTimeText = "133812345678901237";
        var outbound = new ConcurrentQueue<BridgeOutboundMessage>();
        var terminateCalled = false;
        using var dispatcher = new AppBridgeDispatcher(
            postMessageJson: json => outbound.Enqueue(JsonSerializer.Deserialize<BridgeOutboundMessage>(json, IpcFrameCodec.JsonOptions)!),
            nativeServices: new NoOpNativeServices(),
            orchestrator: new TerminateSpyOrchestrator(vhdxPath, 7777, long.Parse(fileTimeText), () => terminateCalled = true),
            vhdxService: new DetachedVhdxStub());

        // 1. InspectLocks with StagingDirectory = stagingA -> issues terminate snapshot bound to stagingA
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("locks-term-1", "inspectLocks", IpcFrameCodec.SerializePayloadToElement(
                new BridgeInspectLocksPayload(vhdxPath, StagingDirectory: stagingA))),
            IpcFrameCodec.JsonOptions));
        var snapId1 = Assert.Single(outbound, m => m.RequestId == "locks-term-1").Data!.Value
            .GetProperty("terminateConfirmationSnapshots").GetProperty($"7777:{fileTimeText}").GetProperty("snapshotId").GetString()!;

        // Mutating StagingDirectory to stagingB MUST be rejected with CONFIRMATION_SNAPSHOT_DRIFT!
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("term-drift", "terminateProcess", IpcFrameCodec.SerializePayloadToElement(
                new BridgeTerminateProcessPayload(vhdxPath, 7777, fileTimeText, "pwsh", StagingDirectory: stagingB, ConfirmationSnapshotId: snapId1))),
            IpcFrameCodec.JsonOptions));
        var driftResp = Assert.Single(outbound, m => m.RequestId == "term-drift");
        Assert.False(driftResp.Ok);
        Assert.Equal("CONFIRMATION_SNAPSHOT_DRIFT", driftResp.ErrorCode);
        Assert.False(terminateCalled);

        // 2. Fresh snapshot with StagingDirectory = stagingA -> exact matching StagingDirectory succeeds!
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("locks-term-2", "inspectLocks", IpcFrameCodec.SerializePayloadToElement(
                new BridgeInspectLocksPayload(vhdxPath, StagingDirectory: stagingA))),
            IpcFrameCodec.JsonOptions));
        var snapId2 = Assert.Single(outbound, m => m.RequestId == "locks-term-2").Data!.Value
            .GetProperty("terminateConfirmationSnapshots").GetProperty($"7777:{fileTimeText}").GetProperty("snapshotId").GetString()!;

        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("term-ok", "terminateProcess", IpcFrameCodec.SerializePayloadToElement(
                new BridgeTerminateProcessPayload(vhdxPath, 7777, fileTimeText, "pwsh", StagingDirectory: stagingA, ConfirmationSnapshotId: snapId2))),
            IpcFrameCodec.JsonOptions));
        var okResp = Assert.Single(outbound, m => m.RequestId == "term-ok");
        Assert.True(okResp.Ok, okResp.ErrorMessage);
        Assert.True(terminateCalled);
    }

    // -------------------------------------------------------------------------
    // SR-25: NTFS post-failure verification reports Unknown when both read-back VHDX IDs are empty!
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void Sr25_NtfsPostFailureCheck_ReportsUnknownWhenExpectedVhdxIdWasNonEmptyAndBothReadBackIdsAreEmpty()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr25-empty-id.vhdx");
        File.WriteAllBytes(vhdxPath, new byte[4096]);

        var diskId = Guid.NewGuid();
        var partId = Guid.NewGuid();
        var expectedVhdxId = Guid.NewGuid();
        var ntfsVol = MakeVolume(@"\\?\Volume{44444444-4444-4444-4444-444444444444}\", @"N:\", 9, "NTFS", 20UL * 1024 * 1024 * 1024);

        var vhdxStub = new EmptyPostFailureIdVhdxService(expectedVhdxId, 20UL * 1024 * 1024 * 1024);
        var volStub = new NtfsFailOnResizeVolumeService(
            ntfsVol,
            new DiskLayoutInfo(9, @"\\.\PhysicalDrive9", PartitionTableStyle.Gpt, diskId, 0, 20L * 1024 * 1024 * 1024,
                [new PartitionInfo(1, PartitionTableStyle.Gpt, 16L * 1024 * 1024, 20L * 1024 * 1024 * 1024, Guid.Parse("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"), partId, "BasicData")]),
            onResize: () => vhdxStub.SwitchToEmptyPostFailureIds());

        var orch = new ShrinkOrchestrator(vhdxStub, volStub, new CleanLockInspector(), isAdministratorProvider: () => true);

        var ex = Assert.Throws<InvalidOperationException>(() =>
            orch.Shrink(new ShrinkWorkflowOptions(
                VhdxPath: vhdxPath,
                TargetVirtualSizeBytes: 10UL * 1024 * 1024 * 1024,
                Strategy: ShrinkStrategy.NativeNtfsInPlace,
                AllowRebuildFallbackForNtfs: true)));

        Assert.True(TerminalStateMetadata.TryGet(ex, out var state, out var code));
        Assert.Equal(WorkerTerminalState.RecoveryRequired, state);
        Assert.Equal("NTFS_INPLACE_INTERRUPTED", code);
        Assert.Contains("VHDX capacity: unknown (VHDX identity unverified", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("VHDX capacity: unchanged at", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("VHDX capacity: committed", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    // -------------------------------------------------------------------------
    // SR-27: AppBridgeDispatcher local non-elevated branch blocks side-effecting probes!
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public async Task Sr27_AppBridgeDispatcher_LocalNonElevatedBranchRefusesSideEffectingProbes()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr27-local.vhdx");
        File.WriteAllBytes(vhdxPath, new byte[4096]);

        var outbound = new ConcurrentQueue<BridgeOutboundMessage>();
        var orchCalls = 0;
        var workerCalls = new List<IpcCommand>();
        using var dispatcher = new AppBridgeDispatcher(
            postMessageJson: json => outbound.Enqueue(JsonSerializer.Deserialize<BridgeOutboundMessage>(json, IpcFrameCodec.JsonOptions)!),
            nativeServices: new NoOpNativeServices(),
            workerExecutablePath: null,
            orchestrator: new CountingOrchestrator(vhdxPath, () => Interlocked.Increment(ref orchCalls)),
            vhdxService: new DetachedVhdxStub(),
            volumeService: null,
            recoveryService: null,
            discoveryService: null,
            workerClient: null,
            privilegeProvider: null,
            tokenDirectory: null,
            workerExecutorOverride: (cmd, _, elevated, _, _) =>
            {
                Assert.True(elevated);
                workerCalls.Add(cmd);
                return Task.FromResult(new WorkerExecutionOutcome(true, 0, null, null, null, null, null, [], [], WorkerTerminalState.Completed, true));
            });

        // 1. Direct guard check for AttachReadOnly=true on local path
        var attachEx = Assert.Throws<ElevationRequiredException>(() =>
            AppBridgeDispatcher.EnsureNoSideEffectLocalPassThrough("inspect", attachReadOnly: true));
        Assert.Contains("SIDE_EFFECT_PROBE_REQUIRES_HARDENED_WORKER", attachEx.Message, StringComparison.Ordinal);

        // 2. inspectLocks(UseElevatedWorker=false, ProbeActiveVolumeLock=true) -> REJECTED without touching local orchestrator!
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("sr27-locks", "inspectLocks", IpcFrameCodec.SerializePayloadToElement(
                new BridgeInspectLocksPayload(vhdxPath, UseElevatedWorker: false, ProbeActiveVolumeLock: true))),
            IpcFrameCodec.JsonOptions));
        var r1 = Assert.Single(outbound, m => m.RequestId == "sr27-locks");
        Assert.False(r1.Ok);
        Assert.Equal("ELEVATION_REQUIRED", r1.ErrorCode);
        Assert.Contains("SIDE_EFFECT_PROBE_REQUIRES_HARDENED_WORKER", r1.ErrorMessage, StringComparison.Ordinal);

        // 3. planCompact(UseElevatedWorker=false, ProbeActiveVolumeLock=true) -> REJECTED!
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("sr27-plancompact", "planCompact", IpcFrameCodec.SerializePayloadToElement(
                new BridgeCompactPayload(vhdxPath, UseElevatedWorker: false, ProbeActiveVolumeLock: true))),
            IpcFrameCodec.JsonOptions));
        var r2 = Assert.Single(outbound, m => m.RequestId == "sr27-plancompact");
        Assert.False(r2.Ok);
        Assert.Equal("ELEVATION_REQUIRED", r2.ErrorCode);

        // 4. planShrink(UseElevatedWorker=false, ProbeActiveVolumeLock=true) -> REJECTED!
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("sr27-planshrink", "planShrink", IpcFrameCodec.SerializePayloadToElement(
                new BridgeShrinkPayload(vhdxPath, TargetSizeInput: "32MiB", UseElevatedWorker: false, ProbeActiveVolumeLock: true))),
            IpcFrameCodec.JsonOptions));
        var r3 = Assert.Single(outbound, m => m.RequestId == "sr27-planshrink");
        Assert.False(r3.Ok);
        Assert.Equal("ELEVATION_REQUIRED", r3.ErrorCode);

        Assert.Equal(0, Volatile.Read(ref orchCalls));

        // 5. Passive inspectLocks(UseElevatedWorker=false, ProbeActiveVolumeLock=false) still succeeds locally!
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("sr27-passive", "inspectLocks", IpcFrameCodec.SerializePayloadToElement(
                new BridgeInspectLocksPayload(vhdxPath, UseElevatedWorker: false, ProbeActiveVolumeLock: false))),
            IpcFrameCodec.JsonOptions));
        Assert.True(Assert.Single(outbound, m => m.RequestId == "sr27-passive").Ok);
        Assert.Equal(1, Volatile.Read(ref orchCalls));

        // 6. inspectLocks(UseElevatedWorker=true, ProbeActiveVolumeLock=true) routes to elevated Worker!
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("sr27-elevated", "inspectLocks", IpcFrameCodec.SerializePayloadToElement(
                new BridgeInspectLocksPayload(vhdxPath, UseElevatedWorker: true, ProbeActiveVolumeLock: true))),
            IpcFrameCodec.JsonOptions));
        Assert.True(Assert.Single(outbound, m => m.RequestId == "sr27-elevated").Ok);
        Assert.Contains(IpcCommand.InspectLocks, workerCalls);
    }

    // -------------------------------------------------------------------------
    // R3-08: Unopenable processes, missing PROCESS_VM_READ, and module path read failures
    //        propagate to ModuleScanResult.IsIncomplete -> VolumeOccupancyReport.IsScanIncomplete!
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void R3_08_ParallelModuleScan_OpenFailureMissingVmReadAndModulePathFailurePropagateToIsScanIncomplete()
    {
        // 1. OpenProcess ACCESS_DENIED (5) -> Uncovered=true
        var openDenied = VolumeLockInspector.EvaluateProcessOpenCoverageGap(
            pid: 2001, openedHandle: false, lastOpenWin32Error: 5, hasVmRead: false, vmReadWin32Error: 5, isProcessExited: false);
        Assert.True(openDenied.Uncovered);
        Assert.Contains("OpenProcess failed", openDenied.Diagnostic, StringComparison.OrdinalIgnoreCase);

        // 2. OpenProcess ERROR_INVALID_PARAMETER (87, already exited) -> benign (Uncovered=false)
        var openExited = VolumeLockInspector.EvaluateProcessOpenCoverageGap(
            pid: 2002, openedHandle: false, lastOpenWin32Error: 87, hasVmRead: false, vmReadWin32Error: 87, isProcessExited: false);
        Assert.False(openExited.Uncovered);

        // 3. Opened with PROCESS_QUERY_LIMITED_INFORMATION only (missing PROCESS_VM_READ) on alive process -> Uncovered=true!
        var noVmReadAlive = VolumeLockInspector.EvaluateProcessOpenCoverageGap(
            pid: 2003, openedHandle: true, lastOpenWin32Error: 0, hasVmRead: false, vmReadWin32Error: 5, isProcessExited: false, processName: "ProtectedSvc");
        Assert.True(noVmReadAlive.Uncovered);
        Assert.Contains("lacked PROCESS_VM_READ", noVmReadAlive.Diagnostic, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("ProtectedSvc", noVmReadAlive.Diagnostic, StringComparison.Ordinal);

        // 4. Missing PROCESS_VM_READ on already-exited process -> benign (Uncovered=false)
        var noVmReadExited = VolumeLockInspector.EvaluateProcessOpenCoverageGap(
            pid: 2004, openedHandle: true, lastOpenWin32Error: 0, hasVmRead: false, vmReadWin32Error: 5, isProcessExited: true);
        Assert.False(noVmReadExited.Uncovered);

        // 5. K32GetModuleFileNameExW failure on alive process -> Uncovered=true; on exited process -> benign!
        var modPathFail = VolumeLockInspector.EvaluateModulePathReadGap(pid: 2005, failedModulePathCount: 2, firstFailedWin32Error: 299, isProcessExited: false);
        Assert.True(modPathFail.Uncovered);
        Assert.Contains("K32GetModuleFileNameExW failed for 2 module(s)", modPathFail.Diagnostic, StringComparison.OrdinalIgnoreCase);

        var modPathExited = VolumeLockInspector.EvaluateModulePathReadGap(pid: 2006, failedModulePathCount: 2, firstFailedWin32Error: 299, isProcessExited: true);
        Assert.False(modPathExited.Uncovered);

        // 6. Verify propagation into VolumeOccupancyReport.IsScanIncomplete & MODULE_SCAN_INCOMPLETE reason!
        var sysDriveRoot = Path.GetPathRoot(Environment.SystemDirectory)!;
        var volInfo = new VolumeService().GetVolumeInfo(sysDriveRoot, queryDevDrive: false)! with { MountPaths = [] };
        var inspector = new VolumeLockInspector(
            mountedVirtualDisksProvider: () => [],
            activePagefilePathsProvider: () => [],
            activeServicesProvider: () => new Dictionary<int, IReadOnlyList<string>>(),
            isAdministratorProvider: () => true,
            useIsolatedHelperProcess: false,
            isolatedScanProvider: (_, _) => new IsolatedHandleScanResult([], [], IsIncomplete: false, IncompleteReason: null),
            rootPagefileExclusiveProber: null,
            volumeLockProber: null,
            moduleScanProvider: _ => new VolumeLockInspector.ModuleScanResult(
                Hits: [],
                FailedProcessCount: 3,
                TruncatedProcessCount: 0,
                Diagnostics: [openDenied.Diagnostic!, noVmReadAlive.Diagnostic!, modPathFail.Diagnostic!]),
            restartManagerProvider: null);

        var report = inspector.InspectVolumeOccupancy(volInfo);
        Assert.True(report.IsScanIncomplete);
        Assert.Contains("failedProcesses=3", report.ScanIncompleteReason, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(report.Reasons!, r => r.Code == "MODULE_SCAN_INCOMPLETE");
    }

    // -------------------------------------------------------------------------
    // Helpers & Minimal Stubs
    // -------------------------------------------------------------------------

    private static ShrinkResumeCheckpoint MakeStageCheckpoint(
        string vhdxPath,
        string undoPath,
        long validLen,
        ShrinkResumePhase phase,
        ulong seq,
        Guid fileGuid,
        Guid dataGuid,
        ulong hostLen,
        Guid txId,
        FileIdentityInfo targetId,
        string? isolatedPath = null) =>
        new(
            Version: ShrinkResumeCheckpoint.CurrentVersion,
            VhdxPath: vhdxPath,
            TargetVirtualDiskSizeBytes: 32UL * 1024 * 1024,
            ReclaimExcessMetadataPools: true,
            ReclaimFreeLowRegionVhdxBlocks: true,
            CompactHostVhdxFile: true,
            UndoJournalPath: undoPath,
            UndoJournalValidLengthBytes: validLen,
            Phase: phase,
            ExpectedSequenceNumber: seq,
            ExpectedFileWriteGuid: fileGuid,
            ExpectedDataWriteGuid: dataGuid,
            ExpectedHostFileLength: hostLen,
            RelocationPlan: [],
            CompletedContainerCount: 0,
            Stage2TotalBlocksToMove: 4,
            Stage2CompletedBlocksMoved: 1,
            WasAlreadyAttached: false,
            OriginalMountPaths: [],
            WasAutoAttach: false,
            WasTrustedDevDrive: false,
            OriginalVirtualDiskSizeBytes: 64UL * 1024 * 1024,
            OriginalHostFileSizeBytes: hostLen,
            CreatedUtc: DateTimeOffset.UtcNow,
            UpdatedUtc: DateTimeOffset.UtcNow,
            TransactionId: txId,
            TargetVolumeSerial: targetId.VolumeSerialNumber,
            TargetFileIdLow: targetId.FileIdLow,
            TargetFileIdHigh: targetId.FileIdHigh,
            IsolatedWorkingVhdxPath: isolatedPath,
            RequiredUndoJournalLengthBytes: validLen);

    private static VolumeInfo MakeVolume(string guid, string? driveLetter, uint diskNumber, string fs, ulong totalBytes = 64UL * 1024 * 1024) =>
        new(
            VolumeGuidPath: guid,
            MountPaths: driveLetter is not null ? [driveLetter] : [],
            DiskNumber: diskNumber,
            DiskExtentStartOffsetBytes: 16L * 1024 * 1024,
            DiskExtentLengthBytes: (long)totalBytes,
            FileSystem: fs,
            Label: "TestVol",
            VolumeSerialNumber: 1,
            ClusterSizeBytes: 4096,
            TotalBytes: totalBytes,
            FreeBytes: totalBytes / 2,
            DevDrive: null);

    private sealed class NoOpNativeServices : IAppNativeServices
    {
        public Task<string?> PickVhdxFileAsync(string? initialDirectory = null) => Task.FromResult<string?>(null);
        public Task<string?> PickDirectoryAsync(string? initialDirectory = null) => Task.FromResult<string?>(null);
        public void RevealInExplorer(string path) { }
        public string GetSystemTheme() => "light";
        public void ApplyTitleBarTheme(string theme) { }
    }

    private sealed class DetachedVhdxStub : IVirtualDiskService
    {
        public VirtualDiskInfo GetInfo(string vhdxPath) => new(
            vhdxPath, VirtualDiskFormat.Vhdx, VirtualDiskAllocationType.Dynamic,
            64UL * 1024 * 1024, 4UL * 1024 * 1024, 4UL * 1024 * 1024, 32 * 1024 * 1024, 512, 4096,
            Guid.NewGuid(), Guid.NewGuid(), true, false, 0, null);
        public void CreateVhdx(VirtualDiskCreateOptions options) => throw new NotSupportedException();
        public string Attach(string vhdxPath, VirtualDiskAttachOptions? options = null) => @"\\.\PhysicalDrive9";
        public void Detach(string vhdxPath) { }
        public string? TryGetPhysicalPath(string vhdxPath) => null;
        public VirtualDiskCompactResult Compact(string vhdxPath, bool zeroScan = true) => throw new NotSupportedException();
        public VirtualDiskResizeResult Resize(string vhdxPath, ulong? newVirtualSizeBytes, bool resizeToSmallestSafe = false, bool allowUnsafeVirtualSize = false) => throw new NotSupportedException();
    }

    private sealed class PinnedTrackingVhdxService(string attachedPath) : IVirtualDiskService
    {
        public int PinnedDetachCount { get; private set; }
        public int RawDetachCount { get; private set; }
        private bool _attached = true;

        private bool IsTarget(string p) => _attached && string.Equals(Path.GetFullPath(p), Path.GetFullPath(attachedPath), StringComparison.OrdinalIgnoreCase);

        public VirtualDiskInfo GetInfo(string vhdxPath) => new(
            vhdxPath, VirtualDiskFormat.Vhdx, VirtualDiskAllocationType.Dynamic,
            64UL * 1024 * 1024, 4UL * 1024 * 1024, 4UL * 1024 * 1024, 32 * 1024 * 1024, 512, 4096,
            Guid.NewGuid(), Guid.NewGuid(), true, IsTarget(vhdxPath), 0, null);
        public void CreateVhdx(VirtualDiskCreateOptions options) => throw new NotSupportedException();
        public string Attach(string vhdxPath, VirtualDiskAttachOptions? options = null) { _attached = true; return @"\\.\PhysicalDrive7"; }
        public void Detach(string vhdxPath) { RawDetachCount++; _attached = false; }
        public string? TryGetPhysicalPath(string vhdxPath) => IsTarget(vhdxPath) ? @"\\.\PhysicalDrive7" : null;
        public VirtualDiskAttachStatus GetAttachStatus(string vhdxPath) => IsTarget(vhdxPath)
            ? new VirtualDiskAttachStatus(VirtualDiskAttachQueryState.Attached, @"\\.\PhysicalDrive7")
            : new VirtualDiskAttachStatus(VirtualDiskAttachQueryState.Detached, null);
        public IVerifiedVirtualDiskHandle? OpenVerifiedAttachedHandle(string vhdxPath) =>
            IsTarget(vhdxPath) ? new TrackedHandle(this, vhdxPath) : null;
        public VirtualDiskCompactResult Compact(string vhdxPath, bool zeroScan = true) => throw new NotSupportedException();
        public VirtualDiskResizeResult Resize(string vhdxPath, ulong? newVirtualSizeBytes, bool resizeToSmallestSafe = false, bool allowUnsafeVirtualSize = false) => throw new NotSupportedException();

        private sealed class TrackedHandle(PinnedTrackingVhdxService owner, string path) : IVerifiedVirtualDiskHandle
        {
            public string VhdxPath => path;
            public string PhysicalPath => @"\\.\PhysicalDrive7";
            public Guid VirtualDiskId => Guid.Empty;
            public Guid Identifier => Guid.Empty;
            public void Detach() { owner.PinnedDetachCount++; owner._attached = false; }
            public VirtualDiskAttachStatus GetAttachStatus() => owner.GetAttachStatus(path);
            public void Dispose() { }
        }
    }

    private sealed class EmptyPostFailureIdVhdxService(Guid initialId, ulong virtualSizeBytes) : IVirtualDiskService
    {
        private bool _postFailure;
        public void SwitchToEmptyPostFailureIds() => _postFailure = true;

        public VirtualDiskInfo GetInfo(string vhdxPath) => new(
            vhdxPath, VirtualDiskFormat.Vhdx, VirtualDiskAllocationType.Dynamic,
            virtualSizeBytes, virtualSizeBytes / 2, virtualSizeBytes / 2, 32 * 1024 * 1024, 512, 4096,
            Identifier: Guid.Empty,
            VirtualDiskId: _postFailure ? Guid.Empty : initialId,
            Is4kAligned: true, IsLoaded: true, FragmentationPercentage: 0, SmallestSafeVirtualSizeBytes: null);
        public void CreateVhdx(VirtualDiskCreateOptions options) => throw new NotSupportedException();
        public string Attach(string vhdxPath, VirtualDiskAttachOptions? options = null) => @"\\.\PhysicalDrive9";
        public void Detach(string vhdxPath) { }
        public string? TryGetPhysicalPath(string vhdxPath) => @"\\.\PhysicalDrive9";
        public VirtualDiskAttachStatus GetAttachStatus(string vhdxPath) => new(VirtualDiskAttachQueryState.Attached, @"\\.\PhysicalDrive9");
        public VirtualDiskCompactResult Compact(string vhdxPath, bool zeroScan = true) => throw new NotSupportedException();
        public VirtualDiskResizeResult Resize(string vhdxPath, ulong? newVirtualSizeBytes, bool resizeToSmallestSafe = false, bool allowUnsafeVirtualSize = false) => throw new NotSupportedException();
    }

    private sealed class NtfsFailOnResizeVolumeService(VolumeInfo vol, DiskLayoutInfo layout, Action onResize) : IVolumeService
    {
        public uint ParseDiskNumber(string physicalDrivePath) => 9;
        public DiskLayoutInfo GetDiskLayout(uint diskNumber) => layout;
        public IReadOnlyList<VolumeInfo> EnumerateVolumesForDisk(uint diskNumber, bool queryDevDrive = true) => [vol];
        public VolumeInfo? GetVolumeInfo(string volumeOrRootPath, bool queryDevDrive = true) => vol;
        public DevDriveStatus QueryDevDriveStatus(string? volumePath = null) => new(false, false, false, "ntfs");
        public IReadOnlyList<AutoAttachVirtualDiskEntry> GetAutoAttachVirtualDisks() => [];
        public AutoAttachVirtualDiskEntry? FindAutoAttachEntry(string vhdxPath) => null;
        public int CleanupStaleAutoAttachEntries(string vhdxPath, Guid? activeVirtualDiskId = null) => 0;
        public VolumeInfo InitializePartitionAndFormat(FormatDiskRequest request, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public string ReTrimVolume(string volumeGuidOrDrivePath, CancellationToken cancellationToken = default) => string.Empty;
        public void FlushAndDismountVolume(string volumeGuidPath) { }
        public PartitionSupportedSizeRange GetPartitionSupportedSize(uint diskNumber, uint partitionNumber, CancellationToken cancellationToken = default) =>
            new(1UL * 1024 * 1024 * 1024, 20UL * 1024 * 1024 * 1024);
        public void ResizePartition(uint diskNumber, uint partitionNumber, ulong newSizeBytes, CancellationToken cancellationToken = default)
        {
            onResize();
            throw new IOException("Simulated ResizePartition storage provider failure");
        }
        public void TrustDevDrive(string volumePath, bool forceDismount = false, CancellationToken cancellationToken = default) { }
        public void AddMountPoint(string mountPointPath, string volumeGuidPath) { }
        public void RemoveMountPoint(string mountPointPath) { }
    }

    private sealed class PostCancelReadbackVolumeService(Func<uint, DiskLayoutInfo> onGetLayout, Func<uint, IReadOnlyList<VolumeInfo>> onEnumVolumes) : IVolumeService
    {
        public uint ParseDiskNumber(string physicalDrivePath) => 9;
        public DiskLayoutInfo GetDiskLayout(uint diskNumber) => onGetLayout(diskNumber);
        public IReadOnlyList<VolumeInfo> EnumerateVolumesForDisk(uint diskNumber, bool queryDevDrive = true) => onEnumVolumes(diskNumber);
        public VolumeInfo? GetVolumeInfo(string volumeOrRootPath, bool queryDevDrive = true) => null;
        public DevDriveStatus QueryDevDriveStatus(string? volumePath = null) => new(false, false, false, "");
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

    private sealed class SpyOnlineVolumeService(Action onOnlineCalled) : IVolumeService
    {
        public uint ParseDiskNumber(string physicalDrivePath) => 7;
        public DiskLayoutInfo GetDiskLayout(uint diskNumber) => new(diskNumber, @"\\.\PhysicalDrive7", PartitionTableStyle.Gpt, Guid.Empty, 0, 0, []);
        public IReadOnlyList<VolumeInfo> EnumerateVolumesForDisk(uint diskNumber, bool queryDevDrive = true) => [];
        public VolumeInfo? GetVolumeInfo(string volumeOrRootPath, bool queryDevDrive = true) => null;
        public DevDriveStatus QueryDevDriveStatus(string? volumePath = null) => new(false, false, false, "");
        public IReadOnlyList<AutoAttachVirtualDiskEntry> GetAutoAttachVirtualDisks() => [];
        public AutoAttachVirtualDiskEntry? FindAutoAttachEntry(string vhdxPath) => null;
        public int CleanupStaleAutoAttachEntries(string vhdxPath, Guid? activeVirtualDiskId = null) => 0;
        public VolumeInfo InitializePartitionAndFormat(FormatDiskRequest request, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public string ReTrimVolume(string volumeGuidOrDrivePath, CancellationToken cancellationToken = default) => string.Empty;
        public void FlushAndDismountVolume(string volumeGuidPath) { }
        public IReadOnlyList<VolumeOnlineOutcome> EnsureDiskVolumesOnlineChecked(uint diskNumber, IReadOnlyCollection<string>? expectedVolumeGuids, bool requireAtLeastOneVolume, IReadOnlyCollection<string>? expectedMountPaths)
        {
            onOnlineCalled();
            return [];
        }
        public PartitionSupportedSizeRange GetPartitionSupportedSize(uint diskNumber, uint partitionNumber, CancellationToken cancellationToken = default) => new(0, 0);
        public void ResizePartition(uint diskNumber, uint partitionNumber, ulong newSizeBytes, CancellationToken cancellationToken = default) { }
        public void TrustDevDrive(string volumePath, bool forceDismount = false, CancellationToken cancellationToken = default) { }
        public void AddMountPoint(string mountPointPath, string volumeGuidPath) { }
        public void RemoveMountPoint(string mountPointPath) { }
    }

    private sealed class FixedVolumesService(IReadOnlyList<VolumeInfo> vols) : IVolumeService
    {
        public uint ParseDiskNumber(string physicalDrivePath) => 7;
        public DiskLayoutInfo GetDiskLayout(uint diskNumber) => new(diskNumber, @"\\.\PhysicalDrive7", PartitionTableStyle.Gpt, Guid.NewGuid(), 0, 64L * 1024 * 1024, []);
        public IReadOnlyList<VolumeInfo> EnumerateVolumesForDisk(uint diskNumber, bool queryDevDrive = true) => vols;
        public VolumeInfo? GetVolumeInfo(string volumeOrRootPath, bool queryDevDrive = true) => vols.FirstOrDefault();
        public DevDriveStatus QueryDevDriveStatus(string? volumePath = null) => new(false, false, false, "");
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

    private sealed class CleanLockInspector : IVolumeLockInspector
    {
        public VolumeOccupancyReport InspectVolumeOccupancy(VolumeInfo volume) =>
            new(volume.VolumeGuidPath, VolumeLockProbeStatus.Free, [], null);
        public IReadOnlyList<OccupyingProcessInfo> GetFileLockingProcesses(IReadOnlyList<string> filePaths) => [];
    }

    private sealed class FixedLockInspector(string volGuid, IReadOnlyList<OccupyingProcessInfo> procs) : IVolumeLockInspector
    {
        public VolumeOccupancyReport InspectVolumeOccupancy(VolumeInfo volume) =>
            new(volGuid, VolumeLockProbeStatus.InUse, procs, null, VolumeGuidPath: volGuid, IsScanIncomplete: false);
        public IReadOnlyList<OccupyingProcessInfo> GetFileLockingProcesses(IReadOnlyList<string> filePaths) => [];
    }

    private sealed class PassiveStubOrchestrator(string vhdxPath) : IShrinkOrchestrator
    {
        public VhdxInspectionReport Inspect(string path, bool attachReadOnlyIfDetached = false) =>
            new(new VirtualDiskInfo(path, VirtualDiskFormat.Vhdx, VirtualDiskAllocationType.Dynamic,
                    64UL * 1024 * 1024, 4UL * 1024 * 1024, 4UL * 1024 * 1024, 32 * 1024 * 1024, 512, 4096,
                    Guid.NewGuid(), Guid.NewGuid(), true, false, 0, null),
                false, null, null, [], null);
        public VhdxLockInspectionReport InspectLocks(string path, string? stagingDirectory = null) =>
            new(path, vhdxPath, false, null, false, false, [], [], [], 0, [], false, false, true, []);
        public DetachWorkflowResult DetachVhdx(DetachWorkflowOptions options, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public CompactPlan PlanCompact(CompactWorkflowOptions options, CancellationToken cancellationToken = default) =>
            new(options.VhdxPath, Inspect(options.VhdxPath), options.ReTrimBeforeCompact, options.ZeroScan, false, [], [], [], [], options.ForceDismount);
        public CompactWorkflowResult Compact(CompactWorkflowOptions options, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public ShrinkPlan PlanShrink(ShrinkWorkflowOptions options, CancellationToken cancellationToken = default) =>
            new(options.VhdxPath, Inspect(options.VhdxPath), options.Strategy, options.Strategy,
                64UL * 1024 * 1024, 4UL * 1024 * 1024, options.TargetVirtualSizeBytes, 0, 1UL * 1024 * 1024,
                false, false, false, false, false, Path.GetDirectoryName(options.VhdxPath)!, Path.GetDirectoryName(options.VhdxPath)!,
                null, [], [], [], []);
        public ShrinkWorkflowResult Shrink(ShrinkWorkflowOptions options, IProgress<MigrationProgress>? progress = null, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public ShrinkWorkflowResult ResumeShrink(ResumeWorkflowOptions options, IProgress<MigrationProgress>? progress = null, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    private sealed class CountingOrchestrator(string vhdxPath, Action onCall) : IShrinkOrchestrator
    {
        private readonly PassiveStubOrchestrator _inner = new(vhdxPath);
        public VhdxInspectionReport Inspect(string path, bool attachReadOnlyIfDetached = false) { onCall(); return _inner.Inspect(path, attachReadOnlyIfDetached); }
        public VhdxLockInspectionReport InspectLocks(string path, string? stagingDirectory = null) { onCall(); return _inner.InspectLocks(path, stagingDirectory); }
        public DetachWorkflowResult DetachVhdx(DetachWorkflowOptions options, CancellationToken cancellationToken = default) { onCall(); return _inner.DetachVhdx(options, cancellationToken); }
        public CompactPlan PlanCompact(CompactWorkflowOptions options, CancellationToken cancellationToken = default) { onCall(); return _inner.PlanCompact(options, cancellationToken); }
        public CompactWorkflowResult Compact(CompactWorkflowOptions options, CancellationToken cancellationToken = default) { onCall(); return _inner.Compact(options, cancellationToken); }
        public ShrinkPlan PlanShrink(ShrinkWorkflowOptions options, CancellationToken cancellationToken = default) { onCall(); return _inner.PlanShrink(options, cancellationToken); }
        public ShrinkWorkflowResult Shrink(ShrinkWorkflowOptions options, IProgress<MigrationProgress>? progress = null, CancellationToken cancellationToken = default) { onCall(); return _inner.Shrink(options, progress, cancellationToken); }
        public ShrinkWorkflowResult ResumeShrink(ResumeWorkflowOptions options, IProgress<MigrationProgress>? progress = null, CancellationToken cancellationToken = default) { onCall(); return _inner.ResumeShrink(options, progress, cancellationToken); }
    }

    private sealed class TerminateSpyOrchestrator(string vhdxPath, int pid, long creationFt, Action onTerminate) : IShrinkOrchestrator
    {
        private readonly PassiveStubOrchestrator _inner = new(vhdxPath);
        public VhdxInspectionReport Inspect(string path, bool attachReadOnlyIfDetached = false) => _inner.Inspect(path, attachReadOnlyIfDetached);
        public VhdxLockInspectionReport InspectLocks(string path, string? stagingDirectory = null)
        {
            var proc = new OccupyingProcessInfo(pid, "pwsh", "pwsh.exe", null, "KernelHandleTable", IsSystemOrCritical: false, HandleCount: 1, TotalMatchedHandles: 1, CreationTimeFileTime: creationFt);
            var vol = new VolumeOccupancyReport(@"\\?\Volume{aaaaaaaa-3333-3333-3333-333333333333}\", VolumeLockProbeStatus.InUse, [proc], null);
            return new VhdxLockInspectionReport(path, vhdxPath, true, @"\\.\PhysicalDrive7", true, true, [vol], [proc], [], 0, [], false, true, true, []);
        }
        public TerminatedProcessOutcome TerminateOccupyingProcess(string targetVhdxOrVolumePath, TerminateProcessTarget target, string? stagingDirectory = null, CancellationToken cancellationToken = default)
        {
            onTerminate();
            return new TerminatedProcessOutcome(target.ProcessId, target.ExpectedProcessName ?? "pwsh", true, "Terminated in stub.");
        }
        public DetachWorkflowResult DetachVhdx(DetachWorkflowOptions options, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public CompactPlan PlanCompact(CompactWorkflowOptions options, CancellationToken cancellationToken = default) => _inner.PlanCompact(options, cancellationToken);
        public CompactWorkflowResult Compact(CompactWorkflowOptions options, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public ShrinkPlan PlanShrink(ShrinkWorkflowOptions options, CancellationToken cancellationToken = default) => _inner.PlanShrink(options, cancellationToken);
        public ShrinkWorkflowResult Shrink(ShrinkWorkflowOptions options, IProgress<MigrationProgress>? progress = null, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public ShrinkWorkflowResult ResumeShrink(ResumeWorkflowOptions options, IProgress<MigrationProgress>? progress = null, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }
}
