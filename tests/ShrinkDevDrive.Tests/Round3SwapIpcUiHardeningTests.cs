using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using ShrinkDevDrive.App.Bridge;
using ShrinkDevDrive.Cli;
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
/// Round-3 Track-2 hardening verification suite covering:
/// R2-03 (P0), SR-19 (P1), SR-20 (P1), SR-21 (P1), R2-07 (P1), SR-03 recovery gate (P1),
/// SR-18 (P1), SR-24 (P1), SR-26 (P2), SR-27 IPC parameter gate (P2), and restoreIsolationAnchor seam.
/// </summary>
public sealed class Round3SwapIpcUiHardeningTests : IDisposable
{
    private readonly string _tempDir;

    public Round3SwapIpcUiHardeningTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"ShrinkDevDrive-R3Track2-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            try { Directory.Delete(_tempDir, recursive: true); } catch { /* ignore */ }
        }
    }

    // -------------------------------------------------------------------------
    // R2-03 (P0): Transaction-unique CreateNew .partial + persisted FileIdentity
    //             NEVER deletes unrelated fixed `<path>.partial` or identity-mismatched files!
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void R2_03_CrossVolumeSwapFailureAndRollback_PreservesUnrelatedFixedPartialAndForeignIdentityPartials()
    {
        var orig = Path.Combine(_tempDir, "disk.vhdx");
        var replacement = Path.Combine(_tempDir, "disk.shrink-staging-1.vhdx");
        var backup = Path.Combine(_tempDir, "disk.shrink-backup-1.vhdx");
        var fixedOrigPartial = orig + ".partial";
        var fixedBackupPartial = backup + ".partial";

        File.WriteAllText(orig, "ORIGINAL-VHDX-CONTENT");
        File.WriteAllText(replacement, "NEW-VHDX-CONTENT");
        File.WriteAllText(fixedOrigPartial, "UNRELATED-USER-ORIG-PARTIAL");
        File.WriteAllText(fixedBackupPartial, "UNRELATED-USER-BACKUP-PARTIAL");

        var mgr = new TransactionalSwapManager();
        var observedPartials = new List<string>();

        // 1. Cross-volume swap fails mid-copy right after CreateNew + journal persistence of PartialFileIdentity
        Assert.Throws<IOException>(() =>
            mgr.ExecuteSwap(
                orig,
                replacement,
                explicitBackupPath: backup,
                postSwapValidator: null,
                preRollbackCleanup: null,
                deleteBackupOnCommit: false,
                postCommitCleanupHook: null,
                forceCrossVolumeCopy: true,
                afterPartialCreatedHook: p =>
                {
                    observedPartials.Add(p);
                    throw new IOException("Simulated cross-volume copy failure");
                }));

        // Fixed `<dest>.partial` files MUST remain 100% untouched!
        Assert.True(File.Exists(fixedOrigPartial), "Unrelated fixed OriginalPath.partial MUST NEVER be deleted!");
        Assert.Equal("UNRELATED-USER-ORIG-PARTIAL", File.ReadAllText(fixedOrigPartial));
        Assert.True(File.Exists(fixedBackupPartial), "Unrelated fixed BackupPath.partial MUST NEVER be deleted!");
        Assert.Equal("UNRELATED-USER-BACKUP-PARTIAL", File.ReadAllText(fixedBackupPartial));

        // Transaction-unique partial path used `.shrink-tx-<txId>.partial` and WAS cleanly removed because its FileId matched!
        var txPartial = Assert.Single(observedPartials);
        Assert.Contains(".shrink-tx-", Path.GetFileName(txPartial), StringComparison.OrdinalIgnoreCase);
        Assert.EndsWith(".partial", txPartial, StringComparison.OrdinalIgnoreCase);
        Assert.False(File.Exists(txPartial), "Owned transaction-unique partial should be cleaned up on failure.");
        Assert.Equal("ORIGINAL-VHDX-CONTENT", File.ReadAllText(orig));

        // 2. Direct MoveFileSafe with pre-existing tx-scoped partial MUST refuse via FileMode.CreateNew without deleting it!
        var txId = Guid.NewGuid();
        var src2 = Path.Combine(_tempDir, "src2.vhdx");
        var dst2 = Path.Combine(_tempDir, "dst2.vhdx");
        File.WriteAllText(src2, "SRC2");
        var collidingPartial = TransactionalSwapManager.GetTransactionPartialPath(dst2, txId);
        File.WriteAllText(collidingPartial, "PREEXISTING-TX-PARTIAL-DO-NOT-DELETE");

        Assert.Throws<IOException>(() =>
            TransactionalSwapManager.MoveFileSafe(src2, dst2, transactionId: txId, forceCrossVolumeCopy: true));
        Assert.True(File.Exists(collidingPartial), "FileMode.CreateNew collision MUST NOT delete pre-existing partial!");
        Assert.Equal("PREEXISTING-TX-PARTIAL-DO-NOT-DELETE", File.ReadAllText(collidingPartial));

        // 3. RecoverOrRollback with persisted PartialFileIdentity:
        //    - Deletes ONLY when live FileIdentity matches PartialFileIdentity
        //    - Preserves untouched when replaced by a foreign file (different FileIdentity)
        var origId = FileIdentityHelper.TryGetFromPath(orig);
        var newId = FileIdentityHelper.TryGetFromPath(replacement);
        var foreignPartial = TransactionalSwapManager.GetTransactionPartialPath(backup, Guid.NewGuid());
        File.WriteAllText(foreignPartial, "ORIGINAL-PARTIAL");
        var recordedPartialId = FileIdentityHelper.TryGetFromPath(foreignPartial);

        // Replace foreignPartial with a DIFFERENT file (different OS FileIdentity) at the same path!
        File.Delete(foreignPartial);
        var tempSwapIn = Path.Combine(_tempDir, "intruder-partial.tmp");
        File.WriteAllText(tempSwapIn, "FOREIGN-FILE-AT-PARTIAL-PATH");
        File.Move(tempSwapIn, foreignPartial);
        Assert.False(recordedPartialId.Matches(FileIdentityHelper.TryGetFromPath(foreignPartial)));

        var journalPath = orig + ".shrink-journal.json";
        if (File.Exists(journalPath)) File.Delete(journalPath);
        TransactionalSwapManager.WriteJournalAtomic(journalPath, new SwapJournal(
            OriginalPath: orig,
            NewPath: replacement,
            BackupPath: backup,
            State: SwapTransactionState.MovingOriginalToBackup,
            UpdatedUtc: DateTimeOffset.UtcNow,
            TransactionId: Guid.NewGuid(),
            OriginalVolumeSerial: origId.VolumeSerialNumber,
            OriginalFileIdLow: origId.FileIdLow,
            OriginalFileIdHigh: origId.FileIdHigh,
            NewVolumeSerial: newId.VolumeSerialNumber,
            NewFileIdLow: newId.FileIdLow,
            NewFileIdHigh: newId.FileIdHigh,
            PartialPath: foreignPartial,
            PartialVolumeSerial: recordedPartialId.VolumeSerialNumber,
            PartialFileIdLow: recordedPartialId.FileIdLow,
            PartialFileIdHigh: recordedPartialId.FileIdHigh));

        var rolled = mgr.RecoverOrRollback(journalPath);
        Assert.Equal(SwapTransactionState.RolledBack, rolled.State);
        Assert.True(File.Exists(foreignPartial), "Foreign file with mismatched FileIdentity at PartialPath MUST be preserved!");
        Assert.Equal("FOREIGN-FILE-AT-PARTIAL-PATH", File.ReadAllText(foreignPartial));
        Assert.Contains("Preserved partial file", rolled.CleanupWarning ?? string.Empty, StringComparison.OrdinalIgnoreCase);
        Assert.True(File.Exists(fixedOrigPartial));
        Assert.True(File.Exists(fixedBackupPartial));
    }

    // -------------------------------------------------------------------------
    // SR-19 (P1): CommittedCleanupPending retains SwapJournal until cleanup completes,
    //             and RecoveryService supports safe idempotent retry cleanup!
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr19_CommittedCleanupPending_RetainsJournalUntilOwnedBackupCleaned_AndRecoveryRetriesIdempotently()
    {
        var orig = Path.Combine(_tempDir, "sr19.vhdx");
        var replacement = Path.Combine(_tempDir, "sr19.shrink-staging-1.vhdx");
        var backup = Path.Combine(_tempDir, "sr19.shrink-backup-1.vhdx");
        var journalPath = orig + ".shrink-journal.json";

        File.WriteAllText(orig, "ORIGINAL-OLD");
        File.WriteAllText(replacement, "COMMITTED-NEW");

        var mgr = new TransactionalSwapManager();
        FileStream? backupHold = null;
        SwapJournal swapResult;
        try
        {
            swapResult = mgr.ExecuteSwap(
                orig,
                replacement,
                explicitBackupPath: backup,
                postSwapValidator: null,
                preRollbackCleanup: _ => throw new InvalidOperationException("Must NEVER enter rollback after Committed!"),
                deleteBackupOnCommit: true,
                postCommitCleanupHook: (bkPath, _) =>
                {
                    // Lock backup file exclusively AFTER Committed is durably written so deleting backup fails!
                    backupHold = new FileStream(bkPath, FileMode.Open, FileAccess.Read, FileShare.None);
                });

            Assert.Equal(SwapTransactionState.Committed, swapResult.State);
            Assert.True(swapResult.CommittedCleanupPending);
            Assert.Equal("COMMITTED-NEW", File.ReadAllText(orig));
            Assert.True(File.Exists(backup), "Locked backup still exists.");
            Assert.True(File.Exists(journalPath), "SR-19: Committed swap journal MUST BE RETAINED while cleanup is pending!");

            // RecoveryService.Scan surfaces NeedsCommittedCleanupRetry=true and NeedsRollback=false
            var recovery = new RecoveryService(new StubVhdxService(), mgr);
            var scan1 = recovery.Scan(_tempDir);
            var dj = Assert.Single(scan1.Journals);
            Assert.False(dj.NeedsRollback);
            Assert.True(dj.NeedsCommittedCleanupRetry);
            Assert.Equal(SwapTransactionState.Committed, dj.Journal.State);

            // BuildApprovalManifest emits CleanupCommittedSwapJournal item
            var manifest = RecoveryService.BuildApprovalManifest(scan1, rollback: false, cleanupStaging: true);
            Assert.Contains(manifest.ApprovedItems!, i => i.ApprovedAction == RecoveryApprovedAction.CleanupCommittedSwapJournal);

            // Retry while backup is STILL locked -> journal MUST remain on disk and committed VHDX untouched!
            var retryWhileLocked = recovery.ApplyApprovedManifest(manifest);
            Assert.Empty(retryWhileLocked.CleanedCommittedSwapJournals ?? []);
            Assert.True(File.Exists(journalPath), "Journal must still be retained when retry cleanup cannot yet delete backup.");
            Assert.Equal("COMMITTED-NEW", File.ReadAllText(orig));
        }
        finally
        {
            backupHold?.Dispose();
        }

        // Now unlock backup -> idempotent retry via RecoveryService deletes owned backup AND finalizes journal!
        var recoveryAfterUnlock = new RecoveryService(new StubVhdxService(), mgr);
        var scan2 = recoveryAfterUnlock.Scan(_tempDir);
        var manifest2 = RecoveryService.BuildApprovalManifest(scan2, rollback: false, cleanupStaging: true);
        var retryRes = recoveryAfterUnlock.ApplyApprovedManifest(manifest2);

        Assert.Single(retryRes.CleanedCommittedSwapJournals!);
        Assert.False(File.Exists(backup), "Owned backup should be deleted once unlocked.");
        Assert.False(File.Exists(journalPath), "Committed journal should be finalized only after cleanup completes.");
        Assert.Equal("COMMITTED-NEW", File.ReadAllText(orig));
    }

    // -------------------------------------------------------------------------
    // SR-20 (P1): One-shot confirmation snapshots bind ALL effective Detach & Resume params
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public async Task Sr20_OneShotSnapshots_RejectAnyDetachOrResumeParameterDriftAndReplay()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr20-params.vhdx");
        var stagingA = Path.Combine(_tempDir, "staging-a");
        var stagingB = Path.Combine(_tempDir, "staging-b");
        Directory.CreateDirectory(stagingA);
        Directory.CreateDirectory(stagingB);

        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 64UL * 1024 * 1024, Dynamic: true));
        var cpPath = ShrinkResumeCheckpoint.GetDefaultPath(vhdxPath);
        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            ShrinkResumeCheckpoint.SaveAtomic(cpPath, new ShrinkResumeCheckpoint(
                Version: ShrinkResumeCheckpoint.CurrentVersion,
                VhdxPath: vhdxPath,
                TargetVirtualDiskSizeBytes: 32UL * 1024 * 1024,
                ReclaimExcessMetadataPools: true,
                ReclaimFreeLowRegionVhdxBlocks: true,
                CompactHostVhdxFile: true,
                UndoJournalPath: string.Empty,
                UndoJournalValidLengthBytes: 0,
                Phase: ShrinkResumePhase.Stage2CompactingHost,
                ExpectedSequenceNumber: ro.ActiveHeader.SequenceNumber,
                ExpectedFileWriteGuid: ro.ActiveHeader.FileWriteGuid,
                ExpectedDataWriteGuid: ro.ActiveHeader.DataWriteGuid,
                ExpectedHostFileLength: ro.HostFileSizeBytes,
                RelocationPlan: [],
                CompletedContainerCount: 0,
                Stage2TotalBlocksToMove: 4,
                Stage2CompletedBlocksMoved: 1,
                WasAlreadyAttached: false,
                OriginalMountPaths: [],
                WasAutoAttach: false,
                WasTrustedDevDrive: false,
                OriginalVirtualDiskSizeBytes: ro.VirtualDiskSizeBytes,
                OriginalHostFileSizeBytes: ro.HostFileSizeBytes,
                CreatedUtc: DateTimeOffset.UtcNow,
                UpdatedUtc: DateTimeOffset.UtcNow,
                TransactionId: Guid.NewGuid()));
        }

        var outbound = new ConcurrentQueue<BridgeOutboundMessage>();
        var executedCommands = new List<IpcCommand>();
        using var dispatcher = new AppBridgeDispatcher(
            postMessageJson: json => outbound.Enqueue(JsonSerializer.Deserialize<BridgeOutboundMessage>(json, IpcFrameCodec.JsonOptions)!),
            nativeServices: new NoOpNativeServices(),
            workerExecutablePath: null,
            orchestrator: new PassiveStubOrchestrator(vhdxPath),
            vhdxService: new StubVhdxService(),
            volumeService: null,
            recoveryService: new RecoveryService(new StubVhdxService()),
            discoveryService: null,
            workerClient: null,
            privilegeProvider: null,
            tokenDirectory: null,
            workerExecutorOverride: (cmd, _, _, _, _) =>
            {
                executedCommands.Add(cmd);
                return Task.FromResult(new WorkerExecutionOutcome(true, 0, null, null, null, null, null, [], [], WorkerTerminalState.Completed, true));
            });

        // --- DETACH parameter drift tests ---
        async Task<(string ForceSnapId, string GentleSnapId)> IssueDetachSnapshotsAsync(string reqId, string? staging)
        {
            await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
                new BridgeRequest(reqId, "inspectLocks", IpcFrameCodec.SerializePayloadToElement(
                    new BridgeInspectLocksPayload(vhdxPath, StagingDirectory: staging))),
                IpcFrameCodec.JsonOptions));
            var resp = Assert.Single(outbound, m => m.RequestId == reqId);
            Assert.True(resp.Ok, resp.ErrorMessage);
            var forceSnap = resp.Data!.Value.GetProperty("forceDetachConfirmationSnapshot").GetProperty("snapshotId").GetString()!;
            var gentleSnap = resp.Data!.Value.GetProperty("gentleDetachConfirmationSnapshot").GetProperty("snapshotId").GetString()!;
            return (forceSnap, gentleSnap);
        }

        // 1. ForceDismount drift: passing gentle snapshot to ForceDismount=true MUST fail with DRIFT, then REPLAY on retry!
        var (_, gentle1) = await IssueDetachSnapshotsAsync("locks-1", stagingA);
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("det-drift-force", "detach", IpcFrameCodec.SerializePayloadToElement(
                new BridgeDetachPayload(vhdxPath, ForceDismount: true, StagingDirectory: stagingA, ConfirmationSnapshotId: gentle1))),
            IpcFrameCodec.JsonOptions));
        Assert.Equal("CONFIRMATION_SNAPSHOT_DRIFT", Assert.Single(outbound, m => m.RequestId == "det-drift-force").ErrorCode);

        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("det-replay-1", "detach", IpcFrameCodec.SerializePayloadToElement(
                new BridgeDetachPayload(vhdxPath, ForceDismount: false, StagingDirectory: stagingA, ConfirmationSnapshotId: gentle1))),
            IpcFrameCodec.JsonOptions));
        Assert.Equal("CONFIRMATION_SNAPSHOT_REPLAY", Assert.Single(outbound, m => m.RequestId == "det-replay-1").ErrorCode);

        // 2. StagingDirectory drift on detach MUST fail with DRIFT!
        var (force2, _) = await IssueDetachSnapshotsAsync("locks-2", stagingA);
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("det-drift-staging", "detach", IpcFrameCodec.SerializePayloadToElement(
                new BridgeDetachPayload(vhdxPath, ForceDismount: true, StagingDirectory: stagingB, ConfirmationSnapshotId: force2))),
            IpcFrameCodec.JsonOptions));
        Assert.Equal("CONFIRMATION_SNAPSHOT_DRIFT", Assert.Single(outbound, m => m.RequestId == "det-drift-staging").ErrorCode);

        // 3. TerminateTargets drift on detach (via planDetach) MUST fail with DRIFT!
        var approvedTargets = new[] { new TerminateProcessTarget(4242, 133812345678901237L, "node") };
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("plan-det-term", "planDetach", IpcFrameCodec.SerializePayloadToElement(
                new BridgeDetachPayload(vhdxPath, ForceDismount: true, TerminateUserProcesses: true, ProcessTargetsToTerminate: approvedTargets, StagingDirectory: stagingA))),
            IpcFrameCodec.JsonOptions));
        var planDetResp = Assert.Single(outbound, m => m.RequestId == "plan-det-term");
        Assert.True(planDetResp.Ok, planDetResp.ErrorMessage);
        var planDetSnap = planDetResp.Data!.Value.GetProperty("confirmationSnapshot").GetProperty("snapshotId").GetString()!;

        var driftedTargets = new[] { new TerminateProcessTarget(9999, 133812345678901237L, "code") };
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("det-drift-targets", "detach", IpcFrameCodec.SerializePayloadToElement(
                new BridgeDetachPayload(vhdxPath, ForceDismount: true, TerminateUserProcesses: true, ProcessTargetsToTerminate: driftedTargets, StagingDirectory: stagingA, ConfirmationSnapshotId: planDetSnap))),
            IpcFrameCodec.JsonOptions));
        Assert.Equal("CONFIRMATION_SNAPSHOT_DRIFT", Assert.Single(outbound, m => m.RequestId == "det-drift-targets").ErrorCode);

        // --- RESUME parameter drift tests ---
        async Task<string> IssueResumeSnapshotAsync(string reqId, bool restoreLetter, string? staging, bool preserveOnCancel)
        {
            await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
                new BridgeRequest(reqId, "recoverScan", IpcFrameCodec.SerializePayloadToElement(
                    new BridgeRecoverScanPayload(cpPath, Recursive: false, RestoreDriveLetter: restoreLetter, StagingDirectory: staging, PreserveCheckpointOnCancel: preserveOnCancel))),
                IpcFrameCodec.JsonOptions));
            var resp = Assert.Single(outbound, m => m.RequestId == reqId);
            Assert.True(resp.Ok, resp.ErrorMessage);
            return resp.Data!.Value.GetProperty("resumeConfirmationSnapshots").GetProperty(cpPath).GetProperty("snapshotId").GetString()!;
        }

        // 4. RestoreDriveLetter drift on resume -> DRIFT + REPLAY!
        var resSnap1 = await IssueResumeSnapshotAsync("rscan-1", restoreLetter: true, staging: stagingA, preserveOnCancel: false);
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("res-drift-letter", "resume", IpcFrameCodec.SerializePayloadToElement(
                new BridgeResumePayload(cpPath, RestoreDriveLetter: false, StagingDirectory: stagingA, PreserveCheckpointOnCancel: false, ConfirmationSnapshotId: resSnap1))),
            IpcFrameCodec.JsonOptions));
        Assert.Equal("CONFIRMATION_SNAPSHOT_DRIFT", Assert.Single(outbound, m => m.RequestId == "res-drift-letter").ErrorCode);

        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("res-replay-1", "resume", IpcFrameCodec.SerializePayloadToElement(
                new BridgeResumePayload(cpPath, RestoreDriveLetter: true, StagingDirectory: stagingA, PreserveCheckpointOnCancel: false, ConfirmationSnapshotId: resSnap1))),
            IpcFrameCodec.JsonOptions));
        Assert.Equal("CONFIRMATION_SNAPSHOT_REPLAY", Assert.Single(outbound, m => m.RequestId == "res-replay-1").ErrorCode);

        // 5. StagingDirectory drift on resume -> DRIFT!
        var resSnap2 = await IssueResumeSnapshotAsync("rscan-2", restoreLetter: true, staging: stagingA, preserveOnCancel: false);
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("res-drift-staging", "resume", IpcFrameCodec.SerializePayloadToElement(
                new BridgeResumePayload(cpPath, RestoreDriveLetter: true, StagingDirectory: stagingB, PreserveCheckpointOnCancel: false, ConfirmationSnapshotId: resSnap2))),
            IpcFrameCodec.JsonOptions));
        Assert.Equal("CONFIRMATION_SNAPSHOT_DRIFT", Assert.Single(outbound, m => m.RequestId == "res-drift-staging").ErrorCode);

        // 6. PreserveCheckpointOnCancel drift on resume -> DRIFT!
        var resSnap3 = await IssueResumeSnapshotAsync("rscan-3", restoreLetter: true, staging: stagingA, preserveOnCancel: false);
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("res-drift-preserve", "resume", IpcFrameCodec.SerializePayloadToElement(
                new BridgeResumePayload(cpPath, RestoreDriveLetter: true, StagingDirectory: stagingA, PreserveCheckpointOnCancel: true, ConfirmationSnapshotId: resSnap3))),
            IpcFrameCodec.JsonOptions));
        Assert.Equal("CONFIRMATION_SNAPSHOT_DRIFT", Assert.Single(outbound, m => m.RequestId == "res-drift-preserve").ErrorCode);

        // No drifted request may ever reach worker execution!
        Assert.Empty(executedCommands);

        // 7. Exact match on planResume succeeds ONCE and rejects replay!
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("plan-res-ok", "planResume", IpcFrameCodec.SerializePayloadToElement(
                new BridgeResumePayload(cpPath, RestoreDriveLetter: false, StagingDirectory: stagingA, PreserveCheckpointOnCancel: true))),
            IpcFrameCodec.JsonOptions));
        var planResResp = Assert.Single(outbound, m => m.RequestId == "plan-res-ok");
        Assert.True(planResResp.Ok, planResResp.ErrorMessage);
        var exactResSnap = planResResp.Data!.Value.GetProperty("confirmationSnapshot").GetProperty("snapshotId").GetString()!;

        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("res-exact-ok", "resume", IpcFrameCodec.SerializePayloadToElement(
                new BridgeResumePayload(cpPath, RestoreDriveLetter: false, StagingDirectory: stagingA, PreserveCheckpointOnCancel: true, ConfirmationSnapshotId: exactResSnap))),
            IpcFrameCodec.JsonOptions));
        Assert.True(Assert.Single(outbound, m => m.RequestId == "res-exact-ok").Ok);
        Assert.Single(executedCommands, c => c == IpcCommand.Resume);

        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("res-exact-replay", "resume", IpcFrameCodec.SerializePayloadToElement(
                new BridgeResumePayload(cpPath, RestoreDriveLetter: false, StagingDirectory: stagingA, PreserveCheckpointOnCancel: true, ConfirmationSnapshotId: exactResSnap))),
            IpcFrameCodec.JsonOptions));
        Assert.Equal("CONFIRMATION_SNAPSHOT_REPLAY", Assert.Single(outbound, m => m.RequestId == "res-exact-replay").ErrorCode);
    }

    // -------------------------------------------------------------------------
    // SR-21 (P1): CLI recover MUST NOT auto-adopt NewPath from failed/skipped preview journals
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public async Task Sr21_CliRecover_NeverAutoAdoptsNewPathFromUnsucceededPreviewRollbackOrForeignFile()
    {
        var orig = Path.Combine(_tempDir, "cli-sr21.vhdx");
        var stagingNew = Path.Combine(_tempDir, "cli-sr21.shrink-staging-unrolled.vhdx");
        var backup = Path.Combine(_tempDir, "cli-sr21.shrink-backup-1.vhdx");
        var journalPath = orig + ".shrink-journal.json";

        File.WriteAllText(orig, "SWAPPED-FILE");
        File.WriteAllText(backup, "ORIGINAL-FILE");
        File.WriteAllText(stagingNew, "UNRELATED-NEW-FILE-AT-NEWPATH");

        var origId = FileIdentityHelper.TryGetFromPath(orig);
        var bkId = FileIdentityHelper.TryGetFromPath(backup);
        // Journal records a DIFFERENT NewFileIdentity than stagingNew!
        TransactionalSwapManager.WriteJournalAtomic(journalPath, new SwapJournal(
            OriginalPath: orig,
            NewPath: stagingNew,
            BackupPath: backup,
            State: SwapTransactionState.Swapped,
            UpdatedUtc: DateTimeOffset.UtcNow,
            TransactionId: Guid.NewGuid(),
            OriginalVolumeSerial: bkId.VolumeSerialNumber,
            OriginalFileIdLow: bkId.FileIdLow,
            OriginalFileIdHigh: bkId.FileIdHigh,
            NewVolumeSerial: origId.VolumeSerialNumber,
            NewFileIdLow: origId.FileIdLow,
            NewFileIdHigh: origId.FileIdHigh));

        // Stub recovery service reports journal was discovered for rollback, but Phase 1 skips/fails rolling it back!
        var skippingRecovery = new SkippingRollbackRecoveryService(new RecoveryService(new StubVhdxService()));
        var stdout = new StringWriter();
        var cli = new CliApplication(
            recoveryService: skippingRecovery,
            hardenElevatedPrivileges: () => { },
            stdout: stdout,
            stderr: new StringWriter(),
            confirmPrompt: _ => true,
            isInteractiveTerminal: false);

        var code = await cli.InvokeAsync(["recover", _tempDir, "--apply", "--yes", "--json"]);
        Assert.Equal(ExitCodes.Success, code);

        // Because the journal was NOT in rbRes.RolledBackJournals, CLI MUST NOT schedule stagingNew for deletion!
        Assert.True(File.Exists(stagingNew), "SR-21: CLI MUST NOT adopt NewPath from preview journalsToRollback when rollback did not succeed!");
        Assert.Equal("UNRELATED-NEW-FILE-AT-NEWPATH", File.ReadAllText(stagingNew));
    }

    // -------------------------------------------------------------------------
    // R2-07 (P1): External-directory orphan staging requires verifiable provenance,
    //             source-directory live-reference scan, and cross-process lease check!
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void R2_07_ExternalStaging_WithoutProvenanceOrWithActiveSourceJournalOrLease_IsRefusedAndPreserved()
    {
        var sourceDir = Path.Combine(_tempDir, "src-vhdx");
        var extStagingDir = Path.Combine(_tempDir, "ext-staging");
        Directory.CreateDirectory(sourceDir);
        Directory.CreateDirectory(extStagingDir);

        var origVhdx = Path.Combine(sourceDir, "devdrive.vhdx");
        var extStaging = Path.Combine(extStagingDir, "devdrive.shrink-staging-ext1.vhdx");
        var backupVhdx = Path.Combine(sourceDir, "devdrive.shrink-backup-ext1.vhdx");
        File.WriteAllText(origVhdx, "SOURCE-VHDX");
        File.WriteAllText(extStaging, "EXTERNAL-STAGING-BYTES");

        var vhdxStub = new StubVhdxService([extStaging]);
        var recovery = new RecoveryService(vhdxStub);

        // 1. No provenance sidecar & no co-located devdrive.vhdx in extStagingDir -> MUST be flagged NeedsManualReview and refused!
        var scanNoProv = recovery.Scan(extStagingDir);
        var itemNoProv = Assert.Single(scanNoProv.OrphanStagingFiles);
        Assert.False(itemNoProv.ProvenanceVerified);
        Assert.True(itemNoProv.NeedsManualReview);

        // BuildApprovalManifest excludes unprovenanced external staging
        var manifestNoProv = RecoveryService.BuildApprovalManifest(scanNoProv, rollback: false, cleanupStaging: true);
        Assert.Empty(manifestNoProv.ApprovedItems!);

        // Even forcing it into ApplyApprovedManifest OR CleanupOrphanStagingFiles MUST refuse deletion & never detach!
        var forcedManifest = new RecoveryApprovalManifest(ApprovedItems:
        [
            new RecoveryApprovedItem(extStaging, RecoveryApprovedAction.CleanupStagingFile, itemNoProv.ArtifactFileIdentity)
        ]);
        var forcedRes = recovery.ApplyApprovedManifest(forcedManifest);
        Assert.Empty(forcedRes.CleanedStagingFiles);
        Assert.Contains(forcedRes.Notes, n => n.Contains("PROVENANCE_UNVERIFIED", StringComparison.OrdinalIgnoreCase));
        Assert.True(File.Exists(extStaging));
        Assert.Empty(vhdxStub.DetachedPaths);

        var directRes = recovery.CleanupOrphanStagingFiles([extStaging]);
        Assert.Empty(directRes.CleanedStagingFiles);
        Assert.True(File.Exists(extStaging));

        // 2. Write valid provenance sidecar pointing to sourceDir\devdrive.vhdx, while sourceDir has an ACTIVE swap journal!
        RecoveryService.WriteStagingProvenanceSidecar(extStaging, origVhdx);
        var origId = FileIdentityHelper.TryGetFromPath(origVhdx);
        var stagingId = FileIdentityHelper.TryGetFromPath(extStaging);
        var activeJournalPath = origVhdx + ".shrink-journal.json";
        TransactionalSwapManager.WriteJournalAtomic(activeJournalPath, new SwapJournal(
            OriginalPath: origVhdx,
            NewPath: extStaging,
            BackupPath: backupVhdx,
            State: SwapTransactionState.MovingOriginalToBackup,
            UpdatedUtc: DateTimeOffset.UtcNow,
            TransactionId: Guid.NewGuid(),
            OriginalVolumeSerial: origId.VolumeSerialNumber,
            OriginalFileIdLow: origId.FileIdLow,
            OriginalFileIdHigh: origId.FileIdHigh,
            NewVolumeSerial: stagingId.VolumeSerialNumber,
            NewFileIdLow: stagingId.FileIdLow,
            NewFileIdHigh: stagingId.FileIdHigh));

        var scanWithActiveSource = recovery.Scan(extStagingDir);
        var itemActive = Assert.Single(scanWithActiveSource.OrphanStagingFiles);
        Assert.True(itemActive.ProvenanceVerified);
        Assert.True(itemActive.ReferencedByActiveJournal, "R2-07: Active swap journal in sourceDir MUST protect external staging!");

        var blockedBySource = recovery.ApplyApprovedManifest(forcedManifest);
        Assert.Empty(blockedBySource.CleanedStagingFiles);
        Assert.True(File.Exists(extStaging));

        // 3. Remove active journal, but hold a cross-process lease on sourceDir\devdrive.vhdx -> STILL protected!
        File.Delete(activeJournalPath);
        var sourceKeys = CrossProcessTargetLease.ExpandLeaseKeys(origVhdx);
        Assert.True(CrossProcessTargetLease.TryAcquire(sourceKeys, out var srcLease, out _));
        try
        {
            var blockedByLease = recovery.CleanupOrphanStagingFiles([extStaging]);
            Assert.Empty(blockedByLease.CleanedStagingFiles);
            Assert.Contains(blockedByLease.Notes, n => n.Contains("cross-process lease", StringComparison.OrdinalIgnoreCase));
            Assert.True(File.Exists(extStaging));
        }
        finally
        {
            srcLease?.Dispose();
        }

        // 4. With valid provenance, no active source journal, and no active lease -> safely detached & deleted!
        var scanClean = recovery.Scan(extStagingDir);
        var itemClean = Assert.Single(scanClean.OrphanStagingFiles);
        Assert.True(itemClean.ProvenanceVerified);
        Assert.False(itemClean.NeedsManualReview);
        Assert.False(itemClean.ReferencedByActiveJournal);

        var cleanManifest = RecoveryService.BuildApprovalManifest(scanClean, rollback: false, cleanupStaging: true);
        var cleanRes = recovery.ApplyApprovedManifest(cleanManifest);
        Assert.Single(cleanRes.CleanedStagingFiles);
        Assert.False(File.Exists(extStaging));
        Assert.False(File.Exists(RecoveryService.GetStagingProvenanceSidecarPath(extStaging)));
    }

    // -------------------------------------------------------------------------
    // SR-03 Recovery Consistency Gate: Superseded Stage 1 .shrink-undo MUST NOT be
    //             offered for replay or replayed when a valid matching Stage 2 checkpoint exists!
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData(ShrinkResumePhase.Stage2RotatingHeader)]
    [InlineData(ShrinkResumePhase.Stage2CompactingHost)]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr03_RecoveryConsistencyGate_SuppressesSupersededStage1UndoWhenValidStage2CheckpointMatches(ShrinkResumePhase stage2Phase)
    {
        var vhdxPath = Path.Combine(_tempDir, $"sr03-{stage2Phase}.vhdx");
        var undoPath = vhdxPath + UndoJournal.DefaultFileExtension;
        var cpPath = ShrinkResumeCheckpoint.GetDefaultPath(vhdxPath);

        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 64UL * 1024 * 1024, Dynamic: true));
        var origBytes = File.ReadAllBytes(vhdxPath);
        var fileId = FileIdentityHelper.GetRequiredFromPath(vhdxPath);

        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            using (var j = UndoJournal.Create(
                undoPath,
                (ulong)origBytes.Length,
                targetVhdxPath: vhdxPath,
                targetFileIdentity: fileId,
                preSequenceNumber: ro.ActiveHeader.SequenceNumber,
                preFileWriteGuid: ro.ActiveHeader.FileWriteGuid,
                preDataWriteGuid: ro.ActiveHeader.DataWriteGuid,
                preLogGuid: ro.ActiveHeader.LogGuid))
            {
                j.RecordPreImage(0, origBytes.AsSpan(0, 4096));
                j.Flush();
            }

            ShrinkResumeCheckpoint.SaveAtomic(cpPath, new ShrinkResumeCheckpoint(
                Version: ShrinkResumeCheckpoint.CurrentVersion,
                VhdxPath: vhdxPath,
                TargetVirtualDiskSizeBytes: 32UL * 1024 * 1024,
                ReclaimExcessMetadataPools: true,
                ReclaimFreeLowRegionVhdxBlocks: true,
                CompactHostVhdxFile: true,
                UndoJournalPath: string.Empty,
                UndoJournalValidLengthBytes: 0,
                Phase: stage2Phase,
                ExpectedSequenceNumber: ro.ActiveHeader.SequenceNumber,
                ExpectedFileWriteGuid: ro.ActiveHeader.FileWriteGuid,
                ExpectedDataWriteGuid: ro.ActiveHeader.DataWriteGuid,
                ExpectedHostFileLength: ro.HostFileSizeBytes,
                RelocationPlan: [],
                CompletedContainerCount: 0,
                Stage2TotalBlocksToMove: 4,
                Stage2CompletedBlocksMoved: 1,
                WasAlreadyAttached: false,
                OriginalMountPaths: [],
                WasAutoAttach: false,
                WasTrustedDevDrive: false,
                OriginalVirtualDiskSizeBytes: ro.VirtualDiskSizeBytes,
                OriginalHostFileSizeBytes: ro.HostFileSizeBytes,
                CreatedUtc: DateTimeOffset.UtcNow,
                UpdatedUtc: DateTimeOffset.UtcNow,
                TransactionId: Guid.NewGuid(),
                TargetVolumeSerial: fileId.VolumeSerialNumber,
                TargetFileIdLow: fileId.FileIdLow,
                TargetFileIdHigh: fileId.FileIdHigh));
        }

        var vhdxStub = new StubVhdxService([vhdxPath]);
        var recovery = new RecoveryService(vhdxStub);

        // Both directory scan AND single-artifact undo scan MUST mark the superseded Stage 1 WAL as NOT rollbackable!
        var dirScan = recovery.Scan(_tempDir);
        var discoveredUndo = Assert.Single(dirScan.UndoJournalsOrEmpty);
        Assert.False(discoveredUndo.NeedsRollback, "SR-03: Superseded Stage 1 .shrink-undo MUST NOT be listed as NeedsRollback!");
        Assert.True(discoveredUndo.NeedsManualReview);
        Assert.Contains("Superseded Stage 1", discoveredUndo.RecommendedAction, StringComparison.OrdinalIgnoreCase);

        var singleUndoScan = recovery.Scan(undoPath);
        var singleUndo = Assert.Single(singleUndoScan.UndoJournalsOrEmpty);
        Assert.False(singleUndo.NeedsRollback);
        Assert.True(singleUndo.NeedsManualReview);

        // BuildApprovalManifest MUST NOT schedule RollbackUndoJournal
        var manifest = RecoveryService.BuildApprovalManifest(dirScan, rollback: true, cleanupStaging: true);
        Assert.DoesNotContain(manifest.ApprovedItems!, i => i.ApprovedAction == RecoveryApprovedAction.RollbackUndoJournal);

        // Direct RollbackUndoJournal MUST throw without detaching or modifying VHDX!
        var ex = Assert.Throws<InvalidOperationException>(() => recovery.RollbackUndoJournal(undoPath));
        Assert.Contains("superseded Stage 1", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(vhdxStub.DetachedPaths);
    }

    // -------------------------------------------------------------------------
    // SR-24 (P1) & SR-18 (P1): Cross-session ACL exclusive lock file owned by actual
    //             Worker writer (no HostLeaseAcquired bypass), exception-path child exit
    //             verification, and Unknown lease retention across AppBridgeDispatcher.Dispose()!
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public async Task Sr24_Sr18_CrossSessionExclusiveFileLock_WorkerOwnsRealLock_ExceptionVerifiesExit_AndDisposeRetainsUnknownLease()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr24-lock.vhdx");
        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 64UL * 1024 * 1024, Dynamic: true));
        var keys = CrossProcessTargetLease.ExpandLeaseKeys(vhdxPath);
        var customLockDir = Path.Combine(_tempDir, "locks");

        // 1. Verify cross-session exclusive lock file ACL (current user + Administrators only, inheritance disabled)
        //    and kernel-level FileShare.None exclusivity!
        Assert.True(CrossProcessTargetLease.TryAcquire(keys, out var fileLease, out _, customLockDir));
        Assert.NotNull(fileLease);
        string lockFilePath;
        using (fileLease!)
        {
            lockFilePath = Assert.Single(fileLease.LockFilePaths);
            Assert.True(File.Exists(lockFilePath));
            Assert.Contains("lease-", Path.GetFileName(lockFilePath), StringComparison.OrdinalIgnoreCase);

            var acl = new FileInfo(lockFilePath).GetAccessControl();
            Assert.True(acl.AreAccessRulesProtected);
            var rules = acl.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToList();
            var curSid = WindowsIdentity.GetCurrent().User!;
            var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            Assert.All(rules, r => Assert.True(r.IdentityReference.Equals(curSid) || r.IdentityReference.Equals(adminSid)));

            // Opening the lock file directly MUST fail with sharing violation while held!
            Assert.Throws<IOException>(() => new FileStream(lockFilePath, FileMode.Open, FileAccess.ReadWrite, FileShare.None));
            Assert.True(CrossProcessTargetLease.IsAnyKeyCurrentlyContended(keys, customLockDir));
        }

        // Released cleanly after Dispose -> re-open succeeds
        Assert.False(CrossProcessTargetLease.IsAnyKeyCurrentlyContended(keys, customLockDir));

        var cleanHardening = new PrivilegeHardeningReport(
            IsAdministrator: false,
            RetainedPrivileges: [],
            RemovedPrivileges: [],
            FailedToRemovePrivileges: [],
            QuerySucceeded: true,
            EnforcementVerified: true);

        // 2. SR-24: WorkerIpcHandler MUST acquire the real OS lock ITSELF even when HostLeaseAcquired == true!
        Assert.True(CrossProcessTargetLease.TryAcquire(keys, out var externalLease, out _));
        try
        {
            var pipeBlocked = $"sdd-sr24-block-{Guid.NewGuid():N}";
            var tok = PipeSecurityHelper.GenerateAuthToken();
            var handler = new WorkerIpcHandler(
                orchestrator: new PassiveStubOrchestrator(vhdxPath),
                volumeService: null,
                recoveryService: null,
                discoveryService: null,
                hardenPrivileges: () => cleanHardening,
                acquireTempSeDebugScope: null);
            using var srv = new NamedPipeServerStream(pipeBlocked, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
            using var cli = new NamedPipeClientStream(".", pipeBlocked, PipeDirection.InOut, PipeOptions.Asynchronous);
            await Task.WhenAll(srv.WaitForConnectionAsync(), cli.ConnectAsync(5000));

            // Even with HostLeaseAcquired = true, Worker MUST NOT bypass lock acquisition!
            var req = new IpcRequestFrame(
                "req-bypass-attempt",
                IpcCommand.Compact,
                IpcFrameCodec.SerializePayloadToElement(new IpcCompactPayload(vhdxPath, ReTrimBeforeCompact: false)),
                HostLeaseAcquired: true);

            var sTask = WorkerIpcClient.RunServerSessionAsync(srv, tok, req, pipeContext: pipeBlocked);
            var wTask = handler.RunOverStreamAsync(cli, tok, pipeContext: pipeBlocked);
            var outc = await sTask;
            Assert.Equal(4, await wTask);
            Assert.False(outc.Success);
            Assert.Equal("TARGET_OPERATION_IN_PROGRESS", outc.ErrorCode);
            Assert.Equal(WorkerTerminalState.Rejected, outc.TerminalState);
        }
        finally
        {
            externalLease?.Dispose();
        }

        // And when uncontended, verify Worker ITSELF holds the OS file lock while executing the command!
        var workerHeldRealLockDuringExecution = false;
        var lockObservingOrch = new CallbackCompactOrchestrator(vhdxPath, () =>
        {
            // Spawn independent thread (no ExecutionContext inheritance) and verify OS lock file IS HELD by Worker!
            using (ExecutionContext.SuppressFlow())
            {
                var t = new Thread(() =>
                {
                    workerHeldRealLockDuringExecution = !CrossProcessTargetLease.TryAcquire(keys, out var probe, out _);
                    probe?.Dispose();
                });
                t.Start();
                t.Join(5000);
            }
        });
        {
            var pipeOwn = $"sdd-sr24-own-{Guid.NewGuid():N}";
            var tok = PipeSecurityHelper.GenerateAuthToken();
            var handler = new WorkerIpcHandler(
                orchestrator: lockObservingOrch,
                volumeService: null,
                recoveryService: null,
                discoveryService: null,
                hardenPrivileges: () => cleanHardening,
                acquireTempSeDebugScope: null);
            using var srv = new NamedPipeServerStream(pipeOwn, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
            using var cli = new NamedPipeClientStream(".", pipeOwn, PipeDirection.InOut, PipeOptions.Asynchronous);
            await Task.WhenAll(srv.WaitForConnectionAsync(), cli.ConnectAsync(5000));

            var req = new IpcRequestFrame(
                "req-worker-owns",
                IpcCommand.Compact,
                IpcFrameCodec.SerializePayloadToElement(new IpcCompactPayload(vhdxPath, ReTrimBeforeCompact: false)),
                HostLeaseAcquired: true);

            var sTask = WorkerIpcClient.RunServerSessionAsync(srv, tok, req, pipeContext: pipeOwn);
            var wTask = handler.RunOverStreamAsync(cli, tok, pipeContext: pipeOwn);
            var outc = await sTask;
            Assert.Equal(0, await wTask);
            Assert.True(outc.Success, outc.ErrorMessage);
            Assert.True(workerHeldRealLockDuringExecution, "SR-24: Worker MUST physically hold the exclusive OS lock file while executing!");
        }

        // 3. SR-18: WorkerIpcClient exception-path child exit verification!
        var exitCheckInvokedOnException = false;
        var stillRunningOutcome = await WorkerIpcClient.ExecuteSessionWithExitVerificationAsync(
            sessionRunner: () => Task.FromException<WorkerExecutionOutcome>(new EndOfStreamException("Pipe broke mid-session")),
            waitForExitConfirmed: _ => { exitCheckInvokedOnException = true; return false; },
            wasWorkerLaunched: () => true,
            exitTimeout: TimeSpan.FromMilliseconds(50));
        Assert.True(exitCheckInvokedOnException, "SR-18: Exception path MUST explicitly verify child worker exit!");
        Assert.False(stillRunningOutcome.WorkerProcessExited);
        Assert.Equal(WorkerTerminalState.WorkerStillRunning, stillRunningOutcome.TerminalState);
        Assert.Equal("WORKER_STILL_RUNNING", stillRunningOutcome.ErrorCode);

        var unknownExitedOutcome = await WorkerIpcClient.ExecuteSessionWithExitVerificationAsync(
            sessionRunner: () => Task.FromException<WorkerExecutionOutcome>(new IOException("Broken pipe")),
            waitForExitConfirmed: _ => true,
            wasWorkerLaunched: () => true,
            exitTimeout: TimeSpan.FromMilliseconds(50));
        Assert.True(unknownExitedOutcome.WorkerProcessExited);
        Assert.Equal(WorkerTerminalState.Unknown, unknownExitedOutcome.TerminalState);

        // 4. SR-18: AppBridgeDispatcher MUST keep Unknown / WorkerStillRunning lease locked even AFTER Dispose()!
        var outbound = new ConcurrentQueue<BridgeOutboundMessage>();
        var dispatcher = new AppBridgeDispatcher(
            postMessageJson: json => outbound.Enqueue(JsonSerializer.Deserialize<BridgeOutboundMessage>(json, IpcFrameCodec.JsonOptions)!),
            nativeServices: new NoOpNativeServices(),
            workerExecutablePath: null,
            orchestrator: new PassiveStubOrchestrator(vhdxPath),
            vhdxService: new StubVhdxService(),
            volumeService: null,
            recoveryService: null,
            discoveryService: null,
            workerClient: null,
            privilegeProvider: null,
            tokenDirectory: null,
            workerExecutorOverride: (_, _, _, _, _) => Task.FromResult(new WorkerExecutionOutcome(
                Success: false,
                ExitCode: 1,
                ErrorCode: "WORKER_STILL_RUNNING",
                ErrorMessage: "Worker did not exit before deadline.",
                Result: null,
                OccupyingProcesses: null,
                WorkerPrivileges: null,
                ProgressHistory: [],
                Logs: [],
                TerminalState: WorkerTerminalState.WorkerStillRunning,
                WorkerProcessExited: false)));

        try
        {
            await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
                new BridgeRequest("p-c", "planCompact", IpcFrameCodec.SerializePayloadToElement(new BridgeCompactPayload(vhdxPath, ReTrimBeforeCompact: false))),
                IpcFrameCodec.JsonOptions));
            var snapId = Assert.Single(outbound, m => m.RequestId == "p-c").Data!.Value
                .GetProperty("confirmationSnapshot").GetProperty("snapshotId").GetString()!;

            await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
                new BridgeRequest("c-unknown", "compact", IpcFrameCodec.SerializePayloadToElement(
                    new BridgeCompactPayload(vhdxPath, ReTrimBeforeCompact: false, ConfirmationSnapshotId: snapId))),
                IpcFrameCodec.JsonOptions));
            var resp = Assert.Single(outbound, m => m.RequestId == "c-unknown");
            Assert.False(resp.Ok);
            Assert.Equal(WorkerTerminalState.WorkerStillRunning, resp.TerminalState);
            Assert.True(dispatcher.HasUnsettledOrRunningWorkers);

            // Teardown / Dispose MUST NOT release the retained Unknown/WorkerStillRunning target lease!
            dispatcher.Dispose();
            Assert.True(dispatcher.HasUnsettledOrRunningWorkers, "SR-18: Dispose() MUST keep unsettled worker state flagged!");
            Assert.False(
                CrossProcessTargetLease.TryAcquire(keys, out var shouldFail, out _),
                "SR-18: Dispose() MUST NOT release retained Unknown/WorkerStillRunning target lease!");
            shouldFail?.Dispose();
        }
        finally
        {
            dispatcher.ReleaseRetainedLeasesForTestCleanup();
        }
    }

    // -------------------------------------------------------------------------
    // SR-26 (P2): Pinned trusted token directory containment + UAC sessionNonce
    //             & peer PID binding in mutual HMAC-SHA256 handshake
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public async Task Sr26_PinnedTokenDirectoryContainment_AndSessionNonceMutualHmacBinding()
    {
        var trustedDir = Path.Combine(_tempDir, "trusted-tokens");
        var otherDir = Path.Combine(_tempDir, "other-tokens");
        Directory.CreateDirectory(trustedDir);
        Directory.CreateDirectory(otherDir);

        var token = PipeSecurityHelper.GenerateAuthToken();
        var tokenPath = PipeSecurityHelper.CreateProtectedTokenFile(token, trustedDir);
        Assert.True(File.Exists(tokenPath));

        // Consuming with a mismatched expectedTrustedDirectory MUST reject and keep the file intact!
        Assert.Throws<UnauthorizedAccessException>(() =>
            PipeSecurityHelper.ConsumeTokenFile(tokenPath, expectedTrustedDirectory: otherDir));
        Assert.True(File.Exists(tokenPath));

        // Consuming with the matching pinned trusted directory succeeds and destroys the file!
        Assert.Equal(token, PipeSecurityHelper.ConsumeTokenFile(tokenPath, expectedTrustedDirectory: trustedDir));
        Assert.False(File.Exists(tokenPath));

        // SessionNonce mismatch MUST be rejected during mutual HMAC handshake!
        var pipeName = PipeSecurityHelper.GeneratePipeName();
        var hostSessionNonce = IpcFrameCodec.GenerateNonceHex();
        var wrongSessionNonce = IpcFrameCodec.GenerateNonceHex();
        var handler = new WorkerIpcHandler(orchestrator: new PassiveStubOrchestrator(_tempDir));

        using (var srv = PipeSecurityHelper.CreateRestrictedServerStream(pipeName))
        using (var cli = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous))
        {
            await Task.WhenAll(srv.WaitForConnectionAsync(), cli.ConnectAsync(5000));
            var req = new IpcRequestFrame("req-nonce-bad", IpcCommand.Ping);
            var serverTask = WorkerIpcClient.RunServerSessionAsync(
                srv,
                token,
                req,
                pipeContext: IpcFrameCodec.BuildAuthPipeContext(pipeName, hostSessionNonce),
                expectedSessionNonce: hostSessionNonce,
                expectedConnectedClientPid: Environment.ProcessId);
            var workerTask = handler.RunOverStreamAsync(
                cli,
                token,
                pipeContext: IpcFrameCodec.BuildAuthPipeContext(pipeName, wrongSessionNonce),
                sessionNonce: wrongSessionNonce);

            await Assert.ThrowsAsync<UnauthorizedAccessException>(() => serverTask);
            srv.Dispose();
            Assert.Equal(1, await workerTask);
        }

        // Matching SessionNonce + PID succeeds cleanly!
        var okPipe = PipeSecurityHelper.GeneratePipeName();
        using (var srv = PipeSecurityHelper.CreateRestrictedServerStream(okPipe))
        using (var cli = new NamedPipeClientStream(".", okPipe, PipeDirection.InOut, PipeOptions.Asynchronous))
        {
            await Task.WhenAll(srv.WaitForConnectionAsync(), cli.ConnectAsync(5000));
            var req = new IpcRequestFrame("req-nonce-ok", IpcCommand.Ping);
            var ctx = IpcFrameCodec.BuildAuthPipeContext(okPipe, hostSessionNonce);
            var serverTask = WorkerIpcClient.RunServerSessionAsync(
                srv,
                token,
                req,
                pipeContext: ctx,
                expectedSessionNonce: hostSessionNonce,
                expectedConnectedClientPid: Environment.ProcessId);
            var workerTask = handler.RunOverStreamAsync(cli, token, pipeContext: ctx, sessionNonce: hostSessionNonce);

            var outcome = await serverTask;
            Assert.Equal(0, await workerTask);
            Assert.True(outcome.Success, outcome.ErrorMessage);
        }
    }

    // -------------------------------------------------------------------------
    // SR-27 (P2 · IPC): Classify side-effects & privilege hardening strictly by
    //             EFFECTIVE PARAMETERS (not command name)!
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public async Task Sr27_WorkerIpcHandler_EnforcesStrictPrivilegeHardeningByEffectiveParameters()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr27-param.vhdx");
        File.WriteAllBytes(vhdxPath, new byte[4096]);

        // 1. Unit assertions on ClassifyCommandSecurity
        var locksPassive = WorkerIpcHandler.ClassifyCommandSecurity(new IpcRequestFrame(
            "1", IpcCommand.InspectLocks, IpcFrameCodec.SerializePayloadToElement(new IpcInspectLocksPayload(vhdxPath, ProbeActiveVolumeLock: false))));
        Assert.False(locksPassive.HasSideEffects);
        Assert.False(locksPassive.RequiresPrivilegeHardeningGate);
        Assert.True(locksPassive.AllowTemporarySeDebugForReadOnlyScan);

        var locksActive = WorkerIpcHandler.ClassifyCommandSecurity(new IpcRequestFrame(
            "2", IpcCommand.InspectLocks, IpcFrameCodec.SerializePayloadToElement(new IpcInspectLocksPayload(vhdxPath, ProbeActiveVolumeLock: true))));
        Assert.True(locksActive.HasSideEffects);
        Assert.True(locksActive.RequiresPrivilegeHardeningGate);
        Assert.False(locksActive.AllowTemporarySeDebugForReadOnlyScan);

        var inspectOffline = WorkerIpcHandler.ClassifyCommandSecurity(new IpcRequestFrame(
            "3", IpcCommand.Inspect, IpcFrameCodec.SerializePayloadToElement(new IpcInspectPayload(vhdxPath, AttachReadOnly: false))));
        Assert.False(inspectOffline.HasSideEffects);
        Assert.False(inspectOffline.RequiresPrivilegeHardeningGate);

        var inspectAttach = WorkerIpcHandler.ClassifyCommandSecurity(new IpcRequestFrame(
            "4", IpcCommand.Inspect, IpcFrameCodec.SerializePayloadToElement(new IpcInspectPayload(vhdxPath, AttachReadOnly: true))));
        Assert.True(inspectAttach.HasSideEffects);
        Assert.True(inspectAttach.RequiresPrivilegeHardeningGate);
        Assert.False(inspectAttach.AllowTemporarySeDebugForReadOnlyScan);

        var planShrinkProbe = WorkerIpcHandler.ClassifyCommandSecurity(new IpcRequestFrame(
            "5", IpcCommand.PlanShrink, IpcFrameCodec.SerializePayloadToElement(new IpcShrinkPayload(vhdxPath, 32UL * 1024 * 1024, ProbeActiveVolumeLock: true))));
        Assert.True(planShrinkProbe.HasSideEffects);
        Assert.True(planShrinkProbe.RequiresPrivilegeHardeningGate);
        Assert.False(planShrinkProbe.AllowTemporarySeDebugForReadOnlyScan);

        // 2. End-to-end pipe verification: failed privilege hardening MUST reject InspectLocks(ProbeActiveVolumeLock=true)
        //    AND Inspect(AttachReadOnly=true) WITHOUT ever acquiring temporary SeDebugPrivilege!
        var failedHardening = new PrivilegeHardeningReport(
            IsAdministrator: true,
            RetainedPrivileges: [AdvApi32Native.SeDebugPrivilege],
            RemovedPrivileges: [],
            FailedToRemovePrivileges: [AdvApi32Native.SeDebugPrivilege],
            QuerySucceeded: true,
            EnforcementVerified: false,
            FailureReason: "Simulated hardening failure");

        async Task<(WorkerExecutionOutcome Outcome, int ExitCode, int SeDebugCalls, int HardenCalls)> RunWithInjectedHardeningAsync(
            IpcRequestFrame req,
            PrivilegeHardeningReport reportToReturn)
        {
            var seDebugCalls = 0;
            var hardenCalls = 0;
            var handler = new WorkerIpcHandler(
                orchestrator: new PassiveStubOrchestrator(vhdxPath),
                volumeService: null,
                recoveryService: null,
                discoveryService: null,
                hardenPrivileges: () => { hardenCalls++; return reportToReturn; },
                acquireTempSeDebugScope: () => { seDebugCalls++; return new NoOpDisposable(); });

            var pipe = $"sdd-sr27-{Guid.NewGuid():N}";
            var tok = PipeSecurityHelper.GenerateAuthToken();
            using var srv = new NamedPipeServerStream(pipe, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
            using var cli = new NamedPipeClientStream(".", pipe, PipeDirection.InOut, PipeOptions.Asynchronous);
            await Task.WhenAll(srv.WaitForConnectionAsync(), cli.ConnectAsync(5000));

            var sTask = WorkerIpcClient.RunServerSessionAsync(srv, tok, req, pipeContext: pipe);
            var wTask = handler.RunOverStreamAsync(cli, tok, pipeContext: pipe);
            var outc = await sTask;
            var code = await wTask;
            return (outc, code, seDebugCalls, hardenCalls);
        }

        var activeLocksRes = await RunWithInjectedHardeningAsync(
            new IpcRequestFrame("sr27-locks-active", IpcCommand.InspectLocks,
                IpcFrameCodec.SerializePayloadToElement(new IpcInspectLocksPayload(vhdxPath, ProbeActiveVolumeLock: true))),
            failedHardening);
        Assert.Equal(0, activeLocksRes.SeDebugCalls);
        Assert.Equal(1, activeLocksRes.HardenCalls);
        Assert.Equal(1, activeLocksRes.ExitCode);
        Assert.False(activeLocksRes.Outcome.Success);
        Assert.Equal("PRIVILEGE_HARDENING_FAILED", activeLocksRes.Outcome.ErrorCode);
        Assert.Equal(WorkerTerminalState.Rejected, activeLocksRes.Outcome.TerminalState);

        var attachInspectRes = await RunWithInjectedHardeningAsync(
            new IpcRequestFrame("sr27-inspect-attach", IpcCommand.Inspect,
                IpcFrameCodec.SerializePayloadToElement(new IpcInspectPayload(vhdxPath, AttachReadOnly: true))),
            failedHardening);
        Assert.Equal(0, attachInspectRes.SeDebugCalls);
        Assert.Equal(1, attachInspectRes.HardenCalls);
        Assert.Equal(1, attachInspectRes.ExitCode);
        Assert.False(attachInspectRes.Outcome.Success);
        Assert.Equal("PRIVILEGE_HARDENING_FAILED", attachInspectRes.Outcome.ErrorCode);
        Assert.Equal(WorkerTerminalState.Rejected, attachInspectRes.Outcome.TerminalState);

        // Passive InspectLocks(ProbeActiveVolumeLock=false) still allows temporary SeDebugPrivilege scope and succeeds!
        var passiveLocksRes = await RunWithInjectedHardeningAsync(
            new IpcRequestFrame("sr27-locks-passive", IpcCommand.InspectLocks,
                IpcFrameCodec.SerializePayloadToElement(new IpcInspectLocksPayload(vhdxPath, ProbeActiveVolumeLock: false))),
            failedHardening);
        Assert.Equal(1, passiveLocksRes.SeDebugCalls);
        Assert.Equal(0, passiveLocksRes.ExitCode);
        Assert.True(passiveLocksRes.Outcome.Success, passiveLocksRes.Outcome.ErrorMessage);
    }

    // -------------------------------------------------------------------------
    // Web Isolation Anchor Seam (AppBridgeDispatcher <-> restoreIsolationAnchor)
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public async Task RestoreIsolationAnchorAction_RestoresZeroWalStage1Anchor_AndRejectsNonAnchorItems()
    {
        var origVhdx = Path.Combine(_tempDir, "anchor-target.vhdx");
        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(origVhdx, 64UL * 1024 * 1024, Dynamic: true));
        var txId = Guid.NewGuid();
        var isoPath = FileIdentityHelper.GetIsolatedWorkingPath(origVhdx, txId);
        var cpPath = ShrinkResumeCheckpoint.GetDefaultPath(origVhdx);
        var fileId = FileIdentityHelper.GetRequiredFromPath(origVhdx);

        using (var ro = VhdxRawDisk.OpenReadOnly(origVhdx))
        {
            ShrinkResumeCheckpoint.SaveAtomic(cpPath, new ShrinkResumeCheckpoint(
                Version: ShrinkResumeCheckpoint.CurrentVersion,
                VhdxPath: origVhdx,
                TargetVirtualDiskSizeBytes: 32UL * 1024 * 1024,
                ReclaimExcessMetadataPools: true,
                ReclaimFreeLowRegionVhdxBlocks: true,
                CompactHostVhdxFile: true,
                UndoJournalPath: string.Empty,
                UndoJournalValidLengthBytes: 0,
                Phase: ShrinkResumePhase.Stage1IsolatingTarget,
                ExpectedSequenceNumber: ro.ActiveHeader.SequenceNumber,
                ExpectedFileWriteGuid: ro.ActiveHeader.FileWriteGuid,
                ExpectedDataWriteGuid: ro.ActiveHeader.DataWriteGuid,
                ExpectedHostFileLength: ro.HostFileSizeBytes,
                RelocationPlan: [],
                CompletedContainerCount: 0,
                Stage2TotalBlocksToMove: 0,
                Stage2CompletedBlocksMoved: 0,
                WasAlreadyAttached: false,
                OriginalMountPaths: [],
                WasAutoAttach: false,
                WasTrustedDevDrive: false,
                OriginalVirtualDiskSizeBytes: ro.VirtualDiskSizeBytes,
                OriginalHostFileSizeBytes: ro.HostFileSizeBytes,
                CreatedUtc: DateTimeOffset.UtcNow,
                UpdatedUtc: DateTimeOffset.UtcNow,
                TransactionId: txId,
                TargetVolumeSerial: fileId.VolumeSerialNumber,
                TargetFileIdLow: fileId.FileIdLow,
                TargetFileIdHigh: fileId.FileIdHigh,
                IsolatedWorkingVhdxPath: isoPath));
        }

        File.Move(origVhdx, isoPath, overwrite: false);

        var workerExe = Path.Combine(AppContext.BaseDirectory, "shrinkdevdrive.exe");
        Assert.True(File.Exists(workerExe));

        var outbound = new ConcurrentQueue<BridgeOutboundMessage>();
        using var dispatcher = new AppBridgeDispatcher(
            postMessageJson: json => outbound.Enqueue(JsonSerializer.Deserialize<BridgeOutboundMessage>(json, IpcFrameCodec.JsonOptions)!),
            nativeServices: new NoOpNativeServices(),
            workerExecutablePath: workerExe,
            tokenDirectory: Path.Combine(_tempDir, "anchor-tok"));

        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("a-scan", "recoverScan", IpcFrameCodec.SerializePayloadToElement(new BridgeRecoverScanPayload(origVhdx))),
            IpcFrameCodec.JsonOptions));
        var scanResp = Assert.Single(outbound, m => m.RequestId == "a-scan");
        Assert.True(scanResp.Ok, scanResp.ErrorMessage);

        var recSnap = scanResp.Data!.Value.GetProperty("recoveryConfirmationSnapshot");
        var snapId = recSnap.GetProperty("snapshotId").GetString()!;
        var items = recSnap.GetProperty("approvedRecoveryItems").Deserialize<List<RecoveryApprovedItem>>(IpcFrameCodec.JsonOptions)!;
        var anchorItem = Assert.Single(items, i => i.ApprovedAction == RecoveryApprovedAction.RestoreIsolatedCheckpoint);

        // 1. restoreIsolationAnchor MUST reject non-RestoreIsolatedCheckpoint items (e.g. RollbackUndoJournal)
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("a-bad-action", "restoreIsolationAnchor", IpcFrameCodec.SerializePayloadToElement(
                new BridgeRecoverApplyPayload(
                    cpPath,
                    Rollback: true,
                    CleanupStaging: false,
                    ApprovedManifest: new RecoveryApprovalManifest(ApprovedItems:
                    [
                        anchorItem with { ApprovedAction = RecoveryApprovedAction.RollbackUndoJournal }
                    ]),
                    ConfirmationSnapshotId: snapId))),
            IpcFrameCodec.JsonOptions));
        Assert.Equal("CONFIRMATION_SNAPSHOT_DRIFT", Assert.Single(outbound, m => m.RequestId == "a-bad-action").ErrorCode);

        // 2. Valid restoreIsolationAnchor restores isolated VHDX via in-handle rename back to origVhdx and removes anchor!
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("a-restore", "restoreIsolationAnchor", IpcFrameCodec.SerializePayloadToElement(
                new BridgeRecoverApplyPayload(
                    cpPath,
                    Rollback: true,
                    CleanupStaging: false,
                    ApprovedManifest: new RecoveryApprovalManifest(ApprovedItems: [anchorItem]),
                    ConfirmationSnapshotId: snapId))),
            IpcFrameCodec.JsonOptions));
        var restoreResp = Assert.Single(outbound, m => m.Type == "response" && m.RequestId == "a-restore");
        Assert.True(restoreResp.Ok, restoreResp.ErrorMessage);
        Assert.True(File.Exists(origVhdx));
        Assert.False(File.Exists(isoPath));
        Assert.False(File.Exists(cpPath));
        Assert.True(fileId.Matches(FileIdentityHelper.GetRequiredFromPath(origVhdx)));

        // 3. Replaying the consumed recovery snapshot MUST be rejected with CONFIRMATION_SNAPSHOT_REPLAY!
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("a-replay", "restoreIsolationAnchor", IpcFrameCodec.SerializePayloadToElement(
                new BridgeRecoverApplyPayload(
                    cpPath,
                    Rollback: true,
                    CleanupStaging: false,
                    ApprovedManifest: new RecoveryApprovalManifest(ApprovedItems: [anchorItem]),
                    ConfirmationSnapshotId: snapId))),
            IpcFrameCodec.JsonOptions));
        Assert.Equal("CONFIRMATION_SNAPSHOT_REPLAY", Assert.Single(outbound, m => m.Type == "response" && m.RequestId == "a-replay").ErrorCode);
    }

    // -------------------------------------------------------------------------
    // Test helpers
    // -------------------------------------------------------------------------

    private sealed class NoOpDisposable : IDisposable
    {
        public void Dispose() { }
    }

    private sealed class NoOpNativeServices : IAppNativeServices
    {
        public Task<string?> PickVhdxFileAsync(string? initialDirectory = null) => Task.FromResult<string?>(null);
        public Task<string?> PickDirectoryAsync(string? initialDirectory = null) => Task.FromResult<string?>(null);
        public void RevealInExplorer(string path) { }
        public string GetSystemTheme() => "light";
        public void ApplyTitleBarTheme(string theme) { }
    }

    private sealed class StubVhdxService : IVirtualDiskService
    {
        private readonly HashSet<string> _attached;
        public List<string> DetachedPaths { get; } = [];

        public StubVhdxService(IEnumerable<string>? attachedPaths = null)
        {
            _attached = (attachedPaths ?? Array.Empty<string>()).Select(Path.GetFullPath).ToHashSet(StringComparer.OrdinalIgnoreCase);
        }

        public string? TryGetPhysicalPath(string vhdxPath) =>
            _attached.Contains(Path.GetFullPath(vhdxPath)) ? @"\\.\PhysicalDrive99" : null;

        public void Detach(string vhdxPath)
        {
            var full = Path.GetFullPath(vhdxPath);
            _attached.Remove(full);
            DetachedPaths.Add(full);
        }

        public VirtualDiskInfo GetInfo(string vhdxPath) => throw new NotImplementedException();
        public void CreateVhdx(VirtualDiskCreateOptions options) => throw new NotImplementedException();
        public string Attach(string vhdxPath, VirtualDiskAttachOptions? options = null) => throw new NotImplementedException();
        public VirtualDiskCompactResult Compact(string vhdxPath, bool zeroScan = true) => throw new NotImplementedException();
        public VirtualDiskResizeResult Resize(string vhdxPath, ulong? newVirtualSizeBytes, bool resizeToSmallestSafe = false, bool allowUnsafeVirtualSize = false) => throw new NotImplementedException();
    }

    private sealed class SkippingRollbackRecoveryService(IRecoveryService inner) : IRecoveryService
    {
        public RecoveryScanResult Scan(string pathOrDirectory, bool recursive = false) => inner.Scan(pathOrDirectory, recursive);
        public SwapJournal RollbackJournal(string journalPath, bool deleteJournalAfterRollback = false) => inner.RollbackJournal(journalPath, deleteJournalAfterRollback);
        public int RollbackUndoJournal(string undoJournalPath, bool deleteJournalAfterRollback = true) => inner.RollbackUndoJournal(undoJournalPath, deleteJournalAfterRollback);
        public bool CleanupUndoJournal(string undoJournalPath) => inner.CleanupUndoJournal(undoJournalPath);
        public bool CleanupResumeCheckpoint(string checkpointPath) => inner.CleanupResumeCheckpoint(checkpointPath);
        public RecoveryActionResult CleanupOrphanStagingFiles(IReadOnlyList<string> stagingFilePaths, IReadOnlySet<string>? protectedPaths = null) =>
            inner.CleanupOrphanStagingFiles(stagingFilePaths, protectedPaths);

        public RecoveryActionResult ApplyApprovedManifest(RecoveryApprovalManifest manifest, bool deleteSwapJournalAfterRollback = false, CancellationToken cancellationToken = default)
        {
            // Simulate Phase 1 skipping rollback (returns empty RolledBackJournals) while Phase 2 runs real cleanup!
            if (manifest.ApprovedItems is { Count: > 0 } && manifest.ApprovedItems.All(i => i.ApprovedAction == RecoveryApprovedAction.RollbackSwapJournal))
            {
                return new RecoveryActionResult(Array.Empty<string>(), Array.Empty<string>(), ["Simulated skipped rollback."]);
            }

            return inner.ApplyApprovedManifest(manifest, deleteSwapJournalAfterRollback, cancellationToken);
        }
    }

    private class PassiveStubOrchestrator(string vhdxPath) : IShrinkOrchestrator
    {
        protected string VhdxPath { get; } = vhdxPath;

        public VhdxInspectionReport Inspect(string vhdxPath, bool attachReadOnlyIfDetached = false) =>
            new(new VirtualDiskInfo(vhdxPath, VirtualDiskFormat.Vhdx, VirtualDiskAllocationType.Dynamic, 64UL * 1024 * 1024, 4UL * 1024 * 1024, 4UL * 1024 * 1024, 32 * 1024 * 1024, 512, 4096, Guid.Empty, Guid.Empty, true, false, null, null),
                false, null, null, [], null);

        public VhdxLockInspectionReport InspectLocks(string vhdxOrVolumePath, string? stagingDirectory = null) =>
            InspectLocks(vhdxOrVolumePath, stagingDirectory, probeActiveVolumeLock: false);

        public VhdxLockInspectionReport InspectLocks(string vhdxOrVolumePath, string? stagingDirectory, bool probeActiveVolumeLock) =>
            new(vhdxOrVolumePath, VhdxPath, IsAttached: true, PhysicalDrivePath: @"\\.\PhysicalDrive9", IsAdministrator: true, HasElevatedHandleScanPrivilege: true,
                Volumes: [], OccupyingProcesses: [], Reasons: [], UninspectableProcessCount: 0, UninspectableProcesses: [],
                RequiresElevationForFullHandleScan: false, AnyVolumeInUse: false, CanForceDismount: true, ForceDismountSafetyBlockers: []);

        public DetachWorkflowResult DetachVhdx(DetachWorkflowOptions options, CancellationToken cancellationToken = default) =>
            new(options.VhdxPath, true, true, options.ForceDismount, [], [], [], []);

        public TerminatedProcessOutcome TerminateOccupyingProcess(string targetVhdxOrVolumePath, TerminateProcessTarget target, string? stagingDirectory = null, CancellationToken cancellationToken = default) =>
            new(target.ProcessId, target.ExpectedProcessName ?? "proc", true, "ok");

        public CompactPlan PlanCompact(CompactWorkflowOptions options, CancellationToken cancellationToken = default) =>
            new(options.VhdxPath, Inspect(options.VhdxPath), options.ReTrimBeforeCompact, options.ZeroScan, false, [], [], [], [], true);

        public ShrinkPlan PlanShrink(ShrinkWorkflowOptions options, CancellationToken cancellationToken = default) =>
            new(
                VhdxPath: options.VhdxPath,
                Inspection: Inspect(options.VhdxPath),
                RecommendedStrategy: ShrinkStrategy.ReFsInPlace,
                SelectedStrategy: ShrinkStrategy.ReFsInPlace,
                CurrentVirtualSizeBytes: 64UL * 1024 * 1024,
                CurrentHostFileSizeBytes: 4UL * 1024 * 1024,
                TargetVirtualSizeBytes: options.TargetVirtualSizeBytes,
                SourceUsedBytes: 0,
                EstimatedMinimumSafeVirtualSizeBytes: 0,
                IsDevDrive: false,
                DevDriveFloorApplies: false,
                RequiresElevation: false,
                KeepBackup: true,
                AllowOnlineSource: false,
                StagingDirectory: Path.GetDirectoryName(options.VhdxPath)!,
                BackupDirectory: Path.GetDirectoryName(options.VhdxPath)!,
                HostStorageCheck: null,
                OccupyingProcesses: [],
                Blockers: [],
                Warnings: [],
                Steps: [],
                InPlaceSummary: null);

        public virtual CompactWorkflowResult Compact(CompactWorkflowOptions options, CancellationToken cancellationToken = default) =>
            new(options.VhdxPath, false, new VirtualDiskCompactResult(options.VhdxPath, 4096, 4096, 4096, 4096, TimeSpan.Zero), []);

        public ShrinkWorkflowResult Shrink(ShrinkWorkflowOptions options, IProgress<MigrationProgress>? progress = null, CancellationToken cancellationToken = default) =>
            throw new NotImplementedException();

        public ShrinkWorkflowResult ResumeShrink(ResumeWorkflowOptions options, IProgress<MigrationProgress>? progress = null, CancellationToken cancellationToken = default) =>
            throw new NotImplementedException();
    }

    private sealed class CallbackCompactOrchestrator(string vhdxPath, Action onCompact) : PassiveStubOrchestrator(vhdxPath)
    {
        public override CompactWorkflowResult Compact(CompactWorkflowOptions options, CancellationToken cancellationToken = default)
        {
            onCompact();
            return base.Compact(options, cancellationToken);
        }
    }
}
