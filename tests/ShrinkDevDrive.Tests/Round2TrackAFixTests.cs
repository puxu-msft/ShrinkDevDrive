using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using ShrinkDevDrive.App;
using ShrinkDevDrive.App.Bridge;
using ShrinkDevDrive.Cli;
using ShrinkDevDrive.Core.InPlace;
using ShrinkDevDrive.Core.InPlace.ReFs;
using ShrinkDevDrive.Core.InPlace.Vhdx;
using ShrinkDevDrive.Core.Ipc;
using ShrinkDevDrive.Core.Migration;
using ShrinkDevDrive.Core.VirtualDisk;
using ShrinkDevDrive.Core.Volume;
using ShrinkDevDrive.Core.Workflows;
using ShrinkDevDrive.Tests.Infrastructure;

namespace ShrinkDevDrive.Tests;

/// <summary>
/// Targeted regression suite for Round-2 Track A remediation items:
/// R2-03, R2-04, R2-05, R2-07, R2-09, SR-02(recovery unmount gate), SR-18, SR-19, SR-20, SR-21, SR-24, SR-26, SR-28.
/// </summary>
public sealed class Round2TrackAFixTests : IDisposable
{
    private readonly string _tempDir;

    public Round2TrackAFixTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"ShrinkDevDrive-R2TrackA-{Guid.NewGuid():N}");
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
    // R2-03 (P0): Swap failure MUST NEVER delete pre-existing/unowned backups
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void R2_03_ExecuteSwap_RefusesPreExistingBackupWithoutDeletingIt_AndRollbackPreservesUnownedBackup()
    {
        var orig = Path.Combine(_tempDir, "prod.vhdx");
        var replacement = Path.Combine(_tempDir, "prod.shrink-staging-1.vhdx");
        var foreignBackup = Path.Combine(_tempDir, "prod.shrink-backup-precious.vhdx");
        File.WriteAllText(orig, "ORIGINAL-DISK");
        File.WriteAllText(replacement, "NEW-DISK");
        File.WriteAllText(foreignBackup, "PRE-EXISTING-PRECIOUS-BACKUP");

        var mgr = new TransactionalSwapManager();

        // 1. Pre-flight check rejects pre-existing backup BEFORE creating journal or touching any file
        Assert.Throws<IOException>(() =>
            mgr.ExecuteSwap(orig, replacement, explicitBackupPath: foreignBackup));

        Assert.True(File.Exists(foreignBackup), "Pre-existing backup MUST NOT be deleted when ExecuteSwap fails!");
        Assert.Equal("PRE-EXISTING-PRECIOUS-BACKUP", File.ReadAllText(foreignBackup));
        Assert.Equal("ORIGINAL-DISK", File.ReadAllText(orig));
        Assert.False(File.Exists(orig + ".shrink-journal.json"));

        // 2. Simulate TOCTOU crash where journal entered MovingOriginalToBackup (BackupOwnedByTransaction=false)
        //    while foreignBackup sits at BackupPath and original never moved -> RecoverOrRollback MUST preserve foreignBackup!
        var origId = FileIdentityHelper.TryGetFromPath(orig);
        var newId = FileIdentityHelper.TryGetFromPath(replacement);
        var journalPath = orig + ".shrink-journal.json";
        var midJournal = new SwapJournal(
            OriginalPath: orig,
            NewPath: replacement,
            BackupPath: foreignBackup,
            State: SwapTransactionState.MovingOriginalToBackup,
            UpdatedUtc: DateTimeOffset.UtcNow,
            TransactionId: Guid.NewGuid(),
            OriginalVolumeSerial: origId.VolumeSerialNumber,
            OriginalFileIdLow: origId.FileIdLow,
            OriginalFileIdHigh: origId.FileIdHigh,
            NewVolumeSerial: newId.VolumeSerialNumber,
            NewFileIdLow: newId.FileIdLow,
            NewFileIdHigh: newId.FileIdHigh,
            SchemaVersion: SwapJournal.CurrentSchemaVersion,
            BackupOwnedByTransaction: false);
        TransactionalSwapManager.WriteJournalAtomic(journalPath, midJournal);

        var rolled = mgr.RecoverOrRollback(journalPath);
        Assert.Equal(SwapTransactionState.RolledBack, rolled.State);
        Assert.True(File.Exists(foreignBackup), "Unowned backup file MUST NEVER be deleted during rollback (R2-03)!");
        Assert.Equal("PRE-EXISTING-PRECIOUS-BACKUP", File.ReadAllText(foreignBackup));
        Assert.Equal("ORIGINAL-DISK", File.ReadAllText(orig));
        Assert.Contains("Preserved existing backup", rolled.CleanupWarning ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        // 3. Only when BackupOwnedByTransaction == true AND persisted BackupFileIdentity matches live backup
        //    (e.g. crash after cross-volume copy published backup, before deleting original) may rollback remove it.
        var ownedCopy = Path.Combine(_tempDir, "prod.shrink-backup-owned.vhdx");
        File.WriteAllText(ownedCopy, "CROSS-VOL-OWNED-COPY");
        var ownedCopyId = FileIdentityHelper.TryGetFromPath(ownedCopy);
        var ownedJournal = midJournal with
        {
            BackupPath = ownedCopy,
            BackupOwnedByTransaction = true,
            BackupVolumeSerial = ownedCopyId.VolumeSerialNumber,
            BackupFileIdLow = ownedCopyId.FileIdLow,
            BackupFileIdHigh = ownedCopyId.FileIdHigh
        };
        TransactionalSwapManager.WriteJournalAtomic(journalPath, ownedJournal);

        var rolledOwned = mgr.RecoverOrRollback(journalPath);
        Assert.Equal(SwapTransactionState.RolledBack, rolledOwned.State);
        Assert.False(File.Exists(ownedCopy), "Backup copy proven owned by this transaction should be cleaned on rollback.");
        Assert.Equal("ORIGINAL-DISK", File.ReadAllText(orig));
    }

    // -------------------------------------------------------------------------
    // R2-04 (P1): Legacy SwapTransactionState enum values + SchemaVersion validation
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void R2_04_LegacySwapStatesStayFixed_AndUnknownSchemaOrEnumForcesManualReview()
    {
        // Fixed legacy numeric compatibility values
        Assert.Equal(0, (int)SwapTransactionState.Prepared);
        Assert.Equal(1, (int)SwapTransactionState.OriginalBackedUp);
        Assert.Equal(2, (int)SwapTransactionState.Swapped);
        Assert.Equal(3, (int)SwapTransactionState.Committed);
        Assert.Equal(4, (int)SwapTransactionState.RolledBack);
        Assert.Equal(10, (int)SwapTransactionState.MovingOriginalToBackup);
        Assert.Equal(11, (int)SwapTransactionState.MovingNewToOriginal);

        var orig = Path.Combine(_tempDir, "legacy.vhdx");
        var staging = Path.Combine(_tempDir, "legacy.shrink-staging-1.vhdx");
        var backup = Path.Combine(_tempDir, "legacy.shrink-backup-1.vhdx");
        File.WriteAllText(orig, "COMMITTED-NEW");
        File.WriteAllText(backup, "OLD-BACKUP");

        // Legacy v1 JSON (no SchemaVersion, no IntegrityCrc32C, State = 3 -> Committed!)
        var legacyJournalPath = orig + ".shrink-journal.json";
        File.WriteAllText(legacyJournalPath, JsonSerializer.Serialize(new
        {
            OriginalPath = orig,
            NewPath = staging,
            BackupPath = backup,
            State = 3,
            UpdatedUtc = DateTimeOffset.UtcNow
        }));

        Assert.True(TransactionalSwapManager.TryReadAndVerifyJournal(legacyJournalPath, out var parsedLegacy, out var err), err);
        Assert.NotNull(parsedLegacy);
        Assert.Equal(SwapTransactionState.Committed, parsedLegacy!.State);
        Assert.Equal(SwapJournal.LegacySchemaVersion, parsedLegacy.SchemaVersion);

        var recovery = new RecoveryService(new TrackingStubVhdxService());
        var legacyScan = recovery.Scan(legacyJournalPath);
        var legacyItem = Assert.Single(legacyScan.Journals);
        Assert.False(legacyItem.NeedsRollback, "Legacy State=3 (Committed) MUST NOT be misclassified as NeedsRollback!");
        Assert.False(legacyItem.IsCorrupted);
        Assert.False(legacyItem.NeedsManualReview);

        // Unknown SchemaVersion (e.g. 99) -> rejected and forced into NeedsManualReview!
        var futureJournalPath = Path.Combine(_tempDir, "future.vhdx.shrink-journal.json");
        File.WriteAllText(futureJournalPath, JsonSerializer.Serialize(new
        {
            SchemaVersion = 99,
            OriginalPath = orig,
            NewPath = staging,
            BackupPath = backup,
            State = 1,
            UpdatedUtc = DateTimeOffset.UtcNow
        }));
        Assert.False(TransactionalSwapManager.TryReadAndVerifyJournal(futureJournalPath, out _, out var verErr));
        Assert.Contains("SchemaVersion", verErr!, StringComparison.OrdinalIgnoreCase);
        var futureScan = Assert.Single(recovery.Scan(futureJournalPath).Journals);
        Assert.True(futureScan.NeedsManualReview);
        Assert.True(futureScan.IsCorrupted);
        Assert.False(futureScan.NeedsRollback);

        // Unknown integer enum value (e.g. State = 77) -> rejected and forced into NeedsManualReview!
        var badEnumPath = Path.Combine(_tempDir, "badenum.vhdx.shrink-journal.json");
        File.WriteAllText(badEnumPath, JsonSerializer.Serialize(new
        {
            SchemaVersion = 2,
            OriginalPath = orig,
            NewPath = staging,
            BackupPath = backup,
            State = 77,
            UpdatedUtc = DateTimeOffset.UtcNow
        }));
        Assert.False(TransactionalSwapManager.TryReadAndVerifyJournal(badEnumPath, out _, out var enumErr));
        Assert.Contains("State", enumErr!, StringComparison.OrdinalIgnoreCase);
        var badEnumScan = Assert.Single(recovery.Scan(badEnumPath).Journals);
        Assert.True(badEnumScan.NeedsManualReview);
        Assert.False(badEnumScan.NeedsRollback);
    }

    // -------------------------------------------------------------------------
    // SR-19 (P1): Post-Committed cleanup failure MUST NEVER roll back committed swap
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr19_ExecuteSwap_PostCommitCleanupFailure_NeverEntersRollback_AndReturnsCommittedWithWarning()
    {
        var orig = Path.Combine(_tempDir, "commit-boundary.vhdx");
        var replacement = Path.Combine(_tempDir, "commit-boundary.shrink-staging-1.vhdx");
        var backup = Path.Combine(_tempDir, "commit-boundary.shrink-backup-1.vhdx");
        File.WriteAllText(orig, "ORIGINAL-OLD");
        File.WriteAllText(replacement, "COMMITTED-NEW");

        FileStream? journalLock = null;
        var mgr = new TransactionalSwapManager();
        SwapJournal result;
        try
        {
            result = mgr.ExecuteSwap(
                orig,
                replacement,
                explicitBackupPath: backup,
                postSwapValidator: null,
                preRollbackCleanup: _ => throw new InvalidOperationException("preRollbackCleanup MUST NEVER be called after Committed!"),
                deleteBackupOnCommit: true,
                postCommitCleanupHook: (bkPath, jPath) =>
                {
                    // Lock both backup and journal after Committed is durably written so cleanup fails!
                    journalLock = new FileStream(jPath, FileMode.Open, FileAccess.Read, FileShare.None);
                    throw new IOException("Simulated post-commit cleanup I/O error");
                });
        }
        finally
        {
            journalLock?.Dispose();
        }

        Assert.Equal(SwapTransactionState.Committed, result.State);
        Assert.True(result.CommittedCleanupPending);
        Assert.Contains("idempotent", result.CleanupWarning ?? string.Empty, StringComparison.OrdinalIgnoreCase);
        // Crucial: Committed replacement remains at OriginalPath (NOT rolled back to old backup!)
        Assert.Equal("COMMITTED-NEW", File.ReadAllText(orig));

        // RecoverOrRollback MUST refuse to roll back a Committed journal!
        var journalPath = orig + ".shrink-journal.json";
        if (File.Exists(journalPath))
        {
            Assert.Throws<InvalidOperationException>(() => mgr.RecoverOrRollback(journalPath));
        }
    }

    // -------------------------------------------------------------------------
    // R2-07 (P1) & SR-21 (P1) & SR-02: Active-transaction staging protection,
    // identity drift rejection, mandatory manifest, and pre-detach FileId check
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void R2_07_And_Sr21_ApplyApprovedManifest_ProtectsLiveSwapStaging_RejectsDriftedIdentity_AndPreVerifiesBeforeDetach()
    {
        var orig = Path.Combine(_tempDir, "live.vhdx");
        var stagingActive = Path.Combine(_tempDir, "live.shrink-staging-active.vhdx");
        var stagingDrifted = Path.Combine(_tempDir, "live.shrink-staging-drift.vhdx");
        var backup = Path.Combine(_tempDir, "live.shrink-backup-active.vhdx");
        File.WriteAllText(orig, "LIVE-ORIG");
        File.WriteAllText(stagingActive, "ACTIVE-STAGING-BYTES");
        File.WriteAllText(stagingDrifted, "OLD-DRIFT-FILE");

        var vhdxStub = new TrackingStubVhdxService([stagingActive]);
        var recovery = new RecoveryService(vhdxStub);

        // 1. User scans BEFORE an active swap transaction starts and approves both staging files
        var scan1 = recovery.Scan(_tempDir);
        var manifest = RecoveryService.BuildApprovalManifest(scan1, rollback: false, cleanupStaging: true);
        Assert.Equal(2, manifest.ApprovedItems!.Count);

        // 2. Now a live swap transaction appears referencing stagingActive! (R2-07)
        var origId = FileIdentityHelper.TryGetFromPath(orig);
        var activeStagingId = FileIdentityHelper.TryGetFromPath(stagingActive);
        TransactionalSwapManager.WriteJournalAtomic(
            orig + ".shrink-journal.json",
            new SwapJournal(
                orig, stagingActive, backup, SwapTransactionState.MovingOriginalToBackup, DateTimeOffset.UtcNow,
                TransactionId: Guid.NewGuid(),
                OriginalVolumeSerial: origId.VolumeSerialNumber, OriginalFileIdLow: origId.FileIdLow, OriginalFileIdHigh: origId.FileIdHigh,
                NewVolumeSerial: activeStagingId.VolumeSerialNumber, NewFileIdLow: activeStagingId.FileIdLow, NewFileIdHigh: activeStagingId.FileIdHigh));

        // 3. Meanwhile stagingDrifted is replaced at the same path by a brand-new file (different FileId)! (SR-21)
        File.Delete(stagingDrifted);
        var tempOther = Path.Combine(_tempDir, "temp-fresh.vhdx");
        File.WriteAllText(tempOther, "BRAND-NEW-UNRELATED-FILE-AT-SAME-PATH");
        File.Move(tempOther, stagingDrifted);

        var actionRes = recovery.ApplyApprovedManifest(manifest);
        Assert.Empty(actionRes.CleanedStagingFiles);
        Assert.True(File.Exists(stagingActive), "R2-07: Staging referenced by a live swap journal MUST NOT be deleted!");
        Assert.DoesNotContain(Path.GetFullPath(stagingActive), vhdxStub.DetachedPaths);
        Assert.True(File.Exists(stagingDrifted), "SR-21: Staging whose FileId drifted after preview MUST NOT be deleted!");
        Assert.Contains(actionRes.Notes, n => n.Contains("DRIFT_REJECTED", StringComparison.OrdinalIgnoreCase));

        // 4. SR-02 recovery link: RollbackUndoJournal MUST check TargetFileIdentity BEFORE detaching an attached disk!
        var undoTarget = Path.Combine(_tempDir, "undo-orig.vhdx");
        var undoPath = undoTarget + UndoJournal.DefaultFileExtension;
        File.WriteAllBytes(undoTarget, new byte[4096]);
        var originalTargetId = FileIdentityHelper.TryGetFromPath(undoTarget);
        using (var j = UndoJournal.Create(undoPath, 4096, targetVhdxPath: undoTarget, targetFileIdentity: originalTargetId))
        {
            j.RecordPreImage(0, new byte[512]);
            j.Flush();
        }

        // Replace undoTarget with a completely different file (different FileId) and mark it "attached" in stub
        File.Delete(undoTarget);
        var intruder = Path.Combine(_tempDir, "intruder.vhdx");
        File.WriteAllBytes(intruder, new byte[4096]);
        File.Move(intruder, undoTarget);

        var detachTracker = new TrackingStubVhdxService([undoTarget]);
        var rec2 = new RecoveryService(detachTracker);
        Assert.Throws<InvalidOperationException>(() => rec2.RollbackUndoJournal(undoPath));
        Assert.Empty(detachTracker.DetachedPaths);
    }

    // -------------------------------------------------------------------------
    // R2-09 (P1) & SR-18 (P1): Structured terminal states, no exception-text guessing,
    // WorkerStillRunning detection, and shutdown admission gate
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public async Task R2_09_And_Sr18_NeverGuessesRolledBackFromText_DetectsPartialCommit_AndEnforcesExitAndShutdownGates()
    {
        var vhdxPath = Path.Combine(_tempDir, "stage2.vhdx");
        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 64UL * 1024 * 1024, Dynamic: true));

        // 1. WorkerIpcHandler MUST NOT guess RolledBack when an exception message happens to say "rolled back"!
        var deceptiveMsgEx = new InvalidOperationException("Stage 2 batch 1 failed and rolled back 4 mini-journal frame(s)");
        var shrinkReqNoCp = new IpcRequestFrame("req-1", IpcCommand.Shrink, IpcFrameCodec.SerializePayloadToElement(new IpcShrinkPayload(vhdxPath, 32UL * 1024 * 1024)));
        Assert.Equal(WorkerTerminalState.RecoveryRequired, WorkerIpcHandler.ClassifyFailureTerminalState(shrinkReqNoCp, deceptiveMsgEx, isMutatingCommand: true));

        // 2. When a persisted Stage 2 checkpoint exists on disk, classify as PartialCommit (Stage 1 committed, Stage 2 interrupted)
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
                Stage2TotalBlocksToMove: 10,
                Stage2CompletedBlocksMoved: 3,
                WasAlreadyAttached: false,
                OriginalMountPaths: [],
                WasAutoAttach: false,
                WasTrustedDevDrive: false,
                OriginalVirtualDiskSizeBytes: ro.VirtualDiskSizeBytes,
                OriginalHostFileSizeBytes: ro.HostFileSizeBytes,
                CreatedUtc: DateTimeOffset.UtcNow,
                UpdatedUtc: DateTimeOffset.UtcNow));
        }

        Assert.Equal(WorkerTerminalState.PartialCommit, WorkerIpcHandler.ClassifyFailureTerminalState(shrinkReqNoCp, deceptiveMsgEx, isMutatingCommand: true));

        // 3. Explicit structured ITerminalStateException IS honored authoritatively
        var explicitRollbackEx = new OperationTerminalStateException(WorkerTerminalState.RolledBack, "Verified full transaction rollback");
        Assert.Equal(WorkerTerminalState.RolledBack, WorkerIpcHandler.ClassifyFailureTerminalState(shrinkReqNoCp, explicitRollbackEx, isMutatingCommand: true));

        // 4. WorkerIpcClient.ApplyWorkerExitOutcome marks WorkerStillRunning when WaitForExit does not confirm exit
        var nominalOutcome = new WorkerExecutionOutcome(true, 0, null, null, null, null, null, [], [], WorkerTerminalState.Completed, WorkerProcessExited: true);
        var stillRunning = WorkerIpcClient.ApplyWorkerExitOutcome(nominalOutcome, workerProcessExited: false);
        Assert.False(stillRunning.Success);
        Assert.False(stillRunning.WorkerProcessExited);
        Assert.Equal(WorkerTerminalState.WorkerStillRunning, stillRunning.TerminalState);
        Assert.Equal("WORKER_STILL_RUNNING", stillRunning.ErrorCode);

        // Real short-lived child process that sleeps 3s -> WaitForProcessExitConfirmed(100ms) MUST return false!
        using var sleeper = Process.Start(new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.SystemDirectory, "cmd.exe"),
            Arguments = "/c ping -n 4 127.0.0.1 >nul",
            UseShellExecute = false,
            CreateNoWindow = true
        })!;
        try
        {
            Assert.False(WorkerIpcClient.WaitForProcessExitConfirmed(sleeper, TimeSpan.FromMilliseconds(100)));
        }
        finally
        {
            try { sleeper.Kill(entireProcessTree: true); sleeper.WaitForExit(2000); } catch { }
        }

        // 5. AppBridgeDispatcher: local cancellation of mutating action MUST NOT fabricate RolledBack,
        //    and BeginShutdown() rejects any queued/new mutating action with APP_SHUTTING_DOWN!
        var outbound = new ConcurrentQueue<BridgeOutboundMessage>();
        using var dispatcher = new AppBridgeDispatcher(
            postMessageJson: json => outbound.Enqueue(JsonSerializer.Deserialize<BridgeOutboundMessage>(json, IpcFrameCodec.JsonOptions)!),
            nativeServices: new NoOpNativeServices(),
            orchestrator: new CancellingStubOrchestrator());

        // Obtain valid terminateProcess snapshot via inspectLocks, then trigger local OperationCanceledException
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("r-locks", "inspectLocks", IpcFrameCodec.SerializePayloadToElement(new BridgeInspectLocksPayload(vhdxPath))),
            IpcFrameCodec.JsonOptions));
        var lockResp = Assert.Single(outbound, m => m.RequestId == "r-locks");
        var snapId = lockResp.Data!.Value.GetProperty("terminateConfirmationSnapshots").GetProperty("4321:133812345678901237").GetProperty("snapshotId").GetString();

        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("r-cancel-term", "terminateProcess", IpcFrameCodec.SerializePayloadToElement(
                new BridgeTerminateProcessPayload(vhdxPath, 4321, "133812345678901237", "pwsh", ConfirmationSnapshotId: snapId))),
            IpcFrameCodec.JsonOptions));
        var cancelResp = Assert.Single(outbound, m => m.RequestId == "r-cancel-term");
        Assert.False(cancelResp.Ok);
        Assert.NotEqual(WorkerTerminalState.RolledBack, cancelResp.TerminalState);
        Assert.Equal(WorkerTerminalState.RecoveryRequired, cancelResp.TerminalState);

        // Close shutdown admission gate -> new mutating action MUST be rejected immediately!
        dispatcher.BeginShutdown();
        Assert.True(dispatcher.IsShuttingDown);
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("r-after-shutdown", "compact", IpcFrameCodec.SerializePayloadToElement(new BridgeCompactPayload(vhdxPath))),
            IpcFrameCodec.JsonOptions));
        var shutdownResp = Assert.Single(outbound, m => m.RequestId == "r-after-shutdown");
        Assert.False(shutdownResp.Ok);
        Assert.Equal("APP_SHUTTING_DOWN", shutdownResp.ErrorCode);
        Assert.Equal(WorkerTerminalState.Rejected, shutdownResp.TerminalState);
    }

    // -------------------------------------------------------------------------
    // R2-05 (P2): Lossless 64-bit FILETIME decimal string across IPC/CLI JSON
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void R2_05_CreationTimeFileTime_RoundTripsLosslesslyAsUnsignedDecimalStringAboveJsSafeInt()
    {
        const long exactFileTime = 133812345678901237L; // > 2^53 - 1 (9007199254740991)
        var proc = new OccupyingProcessInfo(
            ProcessId: 9001,
            ProcessName: "code",
            DisplayName: null,
            ExecutablePath: null,
            DetectionSource: "KernelHandleTable",
            CreationTimeFileTime: exactFileTime);

        var ipcJson = JsonSerializer.Serialize(proc, IpcFrameCodec.JsonOptions);
        using (var doc = JsonDocument.Parse(ipcJson))
        {
            var prop = doc.RootElement.GetProperty("creationTimeFileTime");
            Assert.Equal(JsonValueKind.String, prop.ValueKind);
            Assert.Equal("133812345678901237", prop.GetString());
        }

        var roundTripped = JsonSerializer.Deserialize<OccupyingProcessInfo>(ipcJson, IpcFrameCodec.JsonOptions);
        Assert.NotNull(roundTripped);
        Assert.Equal(exactFileTime, roundTripped!.CreationTimeFileTime);

        // CLI JSON formatter also emits lossless string
        var cliJson = JsonSerializer.Serialize(proc, CliOutputFormatter.JsonOptions);
        using (var doc = JsonDocument.Parse(cliJson))
        {
            Assert.Equal(JsonValueKind.String, doc.RootElement.GetProperty("creationTimeFileTime").ValueKind);
            Assert.Equal("133812345678901237", doc.RootElement.GetProperty("creationTimeFileTime").GetString());
        }

        // Passing a numeric JSON token MUST be rejected to prevent IEEE-754 precision loss
        const string numericJson = """{"processId":9001,"processName":"code","detectionSource":"test","creationTimeFileTime":133812345678901237}""";
        Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<OccupyingProcessInfo>(numericJson, IpcFrameCodec.JsonOptions));

        // Strict unsigned decimal parser rejects invalid inputs
        Assert.True(IpcFrameCodec.TryParseFileTimeText("133812345678901237", out var parsed));
        Assert.Equal(exactFileTime, parsed);
        Assert.False(IpcFrameCodec.TryParseFileTimeText("-1", out _));
        Assert.False(IpcFrameCodec.TryParseFileTimeText("0", out _));
        Assert.False(IpcFrameCodec.TryParseFileTimeText("13381234567890123.5", out _));
        Assert.False(IpcFrameCodec.TryParseFileTimeText("99999999999999999999999999", out _));
    }

    // -------------------------------------------------------------------------
    // SR-20 (P1) & SR-24 (P1) & SR-28 (P2): Mandatory one-time snapshots, full parameter hash,
    // cross-process FileId lease across App/CLI, and WebView2 frame isolation
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public async Task Sr20_Sr24_Sr28_EnforcesMandatoryOneTimeSnapshots_CrossProcessLease_AndStrictFramePolicy()
    {
        // SR-28: Unconditionally block ALL sub-frames (including same-origin iframes) and tighten top-level URI checks!
        Assert.False(MainWindow.IsAllowedSubFrameNavigation("https://app.shrinkdevdrive.local/index.html"));
        Assert.False(MainWindow.IsAllowedSubFrameNavigation("https://app.shrinkdevdrive.local/"));
        Assert.False(MainWindow.IsAllowedSubFrameNavigation("about:blank"));
        Assert.True(MainWindow.IsAllowedTopLevelNavigation("https://app.shrinkdevdrive.local/index.html"));
        Assert.True(MainWindow.IsAllowedTopLevelNavigation("https://app.shrinkdevdrive.local/"));
        Assert.False(MainWindow.IsAllowedTopLevelNavigation("https://app.shrinkdevdrive.local/index.html?x=1"));
        Assert.False(MainWindow.IsAllowedTopLevelNavigation("https://app.shrinkdevdrive.local/sub.html"));

        var vhdxPath = Path.Combine(_tempDir, "sr20-strict.vhdx");
        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 64UL * 1024 * 1024, Dynamic: true));

        var outbound = new ConcurrentQueue<BridgeOutboundMessage>();
        using var dispatcher = new AppBridgeDispatcher(
            postMessageJson: json => outbound.Enqueue(JsonSerializer.Deserialize<BridgeOutboundMessage>(json, IpcFrameCodec.JsonOptions)!),
            nativeServices: new NoOpNativeServices(),
            orchestrator: new CancellingStubOrchestrator());

        // 1. Missing ConfirmationSnapshotId MUST be rejected on shrink, compact, detach, terminateProcess, recoverApply, rollback!
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("m-compact", "compact", IpcFrameCodec.SerializePayloadToElement(new BridgeCompactPayload(vhdxPath))),
            IpcFrameCodec.JsonOptions));
        Assert.Equal("CONFIRMATION_SNAPSHOT_REQUIRED", Assert.Single(outbound, m => m.RequestId == "m-compact").ErrorCode);

        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("m-shrink", "shrink", IpcFrameCodec.SerializePayloadToElement(new BridgeShrinkPayload(vhdxPath, TargetSizeInput: "32MiB"))),
            IpcFrameCodec.JsonOptions));
        Assert.Equal("CONFIRMATION_SNAPSHOT_REQUIRED", Assert.Single(outbound, m => m.RequestId == "m-shrink").ErrorCode);

        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("m-detach", "detach", IpcFrameCodec.SerializePayloadToElement(new BridgeDetachPayload(vhdxPath, ForceDismount: true))),
            IpcFrameCodec.JsonOptions));
        Assert.Equal("CONFIRMATION_SNAPSHOT_REQUIRED", Assert.Single(outbound, m => m.RequestId == "m-detach").ErrorCode);

        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("m-rec", "recoverApply", IpcFrameCodec.SerializePayloadToElement(new BridgeRecoverApplyPayload(_tempDir))),
            IpcFrameCodec.JsonOptions));
        Assert.Equal("RECOVERY_MANIFEST_REQUIRED", Assert.Single(outbound, m => m.RequestId == "m-rec").ErrorCode);

        // 2. PlanShrink parameter hash includes ProbeActiveVolumeLock & PreserveCheckpointOnCancel,
        //    AND snapshot is ONE-TIME (replay rejected with CONFIRMATION_SNAPSHOT_REPLAY)!
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("p-s1", "planShrink", IpcFrameCodec.SerializePayloadToElement(
                new BridgeShrinkPayload(vhdxPath, TargetSizeInput: "32MiB", ProbeActiveVolumeLock: false, PreserveCheckpointOnCancel: false))),
            IpcFrameCodec.JsonOptions));
        var planS1 = Assert.Single(outbound, m => m.RequestId == "p-s1");
        Assert.True(planS1.Ok, planS1.ErrorMessage);
        var snapS1 = planS1.Data!.Value.GetProperty("confirmationSnapshot").GetProperty("snapshotId").GetString()!;

        // Mutating ProbeActiveVolumeLock MUST trigger CONFIRMATION_SNAPSHOT_DRIFT (and consume snapS1!)
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("exec-s1-drift", "shrink", IpcFrameCodec.SerializePayloadToElement(
                new BridgeShrinkPayload(vhdxPath, TargetSizeInput: "32MiB", ProbeActiveVolumeLock: true, PreserveCheckpointOnCancel: false, ConfirmationSnapshotId: snapS1))),
            IpcFrameCodec.JsonOptions));
        Assert.Equal("CONFIRMATION_SNAPSHOT_DRIFT", Assert.Single(outbound, m => m.RequestId == "exec-s1-drift").ErrorCode);

        // Replaying the consumed snapS1 even with original params MUST fail with CONFIRMATION_SNAPSHOT_REPLAY!
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("exec-s1-replay", "shrink", IpcFrameCodec.SerializePayloadToElement(
                new BridgeShrinkPayload(vhdxPath, TargetSizeInput: "32MiB", ProbeActiveVolumeLock: false, PreserveCheckpointOnCancel: false, ConfirmationSnapshotId: snapS1))),
            IpcFrameCodec.JsonOptions));
        Assert.Equal("CONFIRMATION_SNAPSHOT_REPLAY", Assert.Single(outbound, m => m.RequestId == "exec-s1-replay").ErrorCode);

        // 3. Plan generation supersession: issuing a second planShrink invalidates the earlier generation's snapshot!
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("p-s2", "planShrink", IpcFrameCodec.SerializePayloadToElement(
                new BridgeShrinkPayload(vhdxPath, TargetSizeInput: "32MiB"))),
            IpcFrameCodec.JsonOptions));
        var snapOldGen = Assert.Single(outbound, m => m.RequestId == "p-s2").Data!.Value.GetProperty("confirmationSnapshot").GetProperty("snapshotId").GetString()!;

        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("p-s3", "planShrink", IpcFrameCodec.SerializePayloadToElement(
                new BridgeShrinkPayload(vhdxPath, TargetSizeInput: "32MiB"))),
            IpcFrameCodec.JsonOptions));
        Assert.True(Assert.Single(outbound, m => m.RequestId == "p-s3").Ok);

        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("exec-old-gen", "shrink", IpcFrameCodec.SerializePayloadToElement(
                new BridgeShrinkPayload(vhdxPath, TargetSizeInput: "32MiB", ConfirmationSnapshotId: snapOldGen))),
            IpcFrameCodec.JsonOptions));
        Assert.Equal("CONFIRMATION_SNAPSHOT_DRIFT", Assert.Single(outbound, m => m.RequestId == "exec-old-gen").ErrorCode);

        // 4. SR-20: Missing target file MUST NOT downgrade to fuzzy PATH: identity!
        var missingPath = Path.Combine(_tempDir, "does-not-exist.vhdx");
        Assert.Throws<FileNotFoundException>(() => CrossProcessTargetLease.ResolveStrictTargetIdentityKey(missingPath));

        // 5. SR-24: Cross-process named-mutex lease blocks overlapping CLI execution on the same VHDX FileId
        //    AND links checkpoint/undo artifacts to the same VHDX lease key!
        var leaseKeys = CrossProcessTargetLease.ExpandLeaseKeys(vhdxPath);
        Assert.True(CrossProcessTargetLease.TryAcquire(leaseKeys, out var activeLease, out _));
        try
        {
            Assert.False(CrossProcessTargetLease.TryAcquire(leaseKeys, out _, out var conflict));
            Assert.NotNull(conflict);

            // CLI compact on the SAME VHDX while lease is held MUST return VolumeLocked / TARGET_OPERATION_IN_PROGRESS!
            var cliOut = new StringWriter();
            var cliApp = new CliApplication(
                orchestrator: new CancellingStubOrchestrator(),
                stdout: cliOut,
                stderr: new StringWriter(),
                hardenElevatedPrivileges: () => { },
                isInteractiveTerminal: false);
            var exitCode = await cliApp.InvokeAsync(["compact", vhdxPath, "--no-retrim", "--yes", "--json"]);
            Assert.Equal(ExitCodes.VolumeLocked, exitCode);
            Assert.Contains("TARGET_OPERATION_IN_PROGRESS", cliOut.ToString(), StringComparison.Ordinal);
        }
        finally
        {
            activeLease?.Dispose();
        }

        // Retaining lease on Unknown terminal state prevents Dispose() from releasing until ForceRelease()
        Assert.True(CrossProcessTargetLease.TryAcquire(leaseKeys, out var retainedLease, out _));
        retainedLease!.RetainOnUnknownTerminalState();
        retainedLease.Dispose();
        Assert.False(CrossProcessTargetLease.TryAcquire(leaseKeys, out _, out _));
        retainedLease.ForceRelease();
        Assert.True(CrossProcessTargetLease.TryAcquire(leaseKeys, out var reacquired, out _));
        reacquired!.Dispose();
    }

    // -------------------------------------------------------------------------
    // SR-26 (P2): Local-only pipe ACL + first-instance squatting protection +
    // ancestor reparse rejection + mutual HMAC-SHA256 handshake rejecting spoofed auth_ok
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public async Task Sr26_LocalOnlyPipe_AncestorReparseRejection_AndMutualHmacRejectsSpoofedServerAuthOk()
    {
        // 1. Named pipe denies NT AUTHORITY\NETWORK SID and refuses duplicate instance squatting (FILE_FLAG_FIRST_PIPE_INSTANCE)
        var pipeName = PipeSecurityHelper.GeneratePipeName();
        using (var server = PipeSecurityHelper.CreateRestrictedServerStream(pipeName))
        {
            var sec = server.GetAccessControl();
            var rules = sec.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier))
                .Cast<PipeAccessRule>()
                .ToList();
            var networkSid = new SecurityIdentifier(WellKnownSidType.NetworkSid, null);
            Assert.Contains(rules, r => r.IdentityReference.Equals(networkSid) && r.AccessControlType == AccessControlType.Deny);

            // Attempting to squat the same pipe name must fail!
            Assert.ThrowsAny<Exception>(() => PipeSecurityHelper.CreateRestrictedServerStream(pipeName));
        }

        // 2. Ancestor directory reparse point (junction parent -> nested child dir) MUST be rejected!
        var realRoot = Path.Combine(_tempDir, "real-root");
        var juncRoot = Path.Combine(_tempDir, "junc-root");
        Directory.CreateDirectory(realRoot);
        using (var mk = Process.Start(new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.SystemDirectory, "cmd.exe"),
            Arguments = $"/c mklink /J \"{juncRoot}\" \"{realRoot}\"",
            UseShellExecute = false,
            CreateNoWindow = true
        })!)
        {
            mk.WaitForExit(5000);
            Assert.Equal(0, mk.ExitCode);
        }

        var nestedUnderJunction = Path.Combine(juncRoot, "nested", "tokens");
        var token = PipeSecurityHelper.GenerateAuthToken();
        Assert.Throws<UnauthorizedAccessException>(() => PipeSecurityHelper.CreateProtectedTokenFile(token, nestedUnderJunction));

        // 3. Mutual HMAC-SHA256 handshake: spoofed server replying with plain "auth_ok" (no valid ServerProof)
        //    MUST be rejected by WorkerIpcHandler without executing the command!
        var spoofPipe = PipeSecurityHelper.GeneratePipeName();
        using var fakeServer = PipeSecurityHelper.CreateRestrictedServerStream(spoofPipe);
        using var workerClient = new NamedPipeClientStream(".", spoofPipe, PipeDirection.InOut, PipeOptions.Asynchronous);

        var acceptTask = fakeServer.WaitForConnectionAsync();
        await workerClient.ConnectAsync(5000);
        await acceptTask;

        var handler = new WorkerIpcHandler(orchestrator: new CancellingStubOrchestrator());
        var workerTask = handler.RunOverStreamAsync(workerClient, token, pipeContext: spoofPipe);

        using var wl = new SemaphoreSlim(1, 1);
        var clientAuth = await IpcFrameCodec.ReadFrameAsync<IpcAuthFrame>(fakeServer);
        Assert.NotNull(clientAuth);
        // Raw auth token MUST NOT be transmitted on the wire!
        Assert.Null(clientAuth!.AuthToken);
        Assert.True(IpcFrameCodec.IsValidNonceHex(clientAuth.ClientNonce));
        Assert.False(string.IsNullOrWhiteSpace(clientAuth.ClientProof));

        // Fake server sends plain "auth_ok" with forged/missing ServerProof
        await IpcFrameCodec.WriteFrameAsync(fakeServer, new IpcEventFrame(Type: "auth_ok", RequestId: "spoof-req", ServerNonce: IpcFrameCodec.GenerateNonceHex(), ServerProof: "0000"), wl);
        await IpcFrameCodec.WriteFrameAsync(fakeServer, new IpcRequestFrame("spoof-req", IpcCommand.Ping), wl);

        var workerExitCode = await workerTask;
        Assert.Equal(1, workerExitCode);

        // 4. WorkerIpcHandler MUST reject RecoverApply without identity-bound ApprovedManifest!
        var recPipe = PipeSecurityHelper.GeneratePipeName();
        using var realServer = PipeSecurityHelper.CreateRestrictedServerStream(recPipe);
        using var realClient = new NamedPipeClientStream(".", recPipe, PipeDirection.InOut, PipeOptions.Asynchronous);
        var acc2 = realServer.WaitForConnectionAsync();
        await realClient.ConnectAsync(5000);
        await acc2;

        var workerTask2 = handler.RunOverStreamAsync(realClient, token, pipeContext: recPipe);
        var outcomeNoManifest = await WorkerIpcClient.RunServerSessionAsync(
            realServer,
            token,
            new IpcRequestFrame("req-no-manifest", IpcCommand.RecoverApply, IpcFrameCodec.SerializePayloadToElement(new IpcRecoverApplyPayload(_tempDir, ApprovedManifest: null))),
            pipeContext: recPipe);
        await workerTask2;

        Assert.False(outcomeNoManifest.Success);
        Assert.Equal("RECOVERY_MANIFEST_REQUIRED", outcomeNoManifest.ErrorCode);
        Assert.Equal(WorkerTerminalState.Rejected, outcomeNoManifest.TerminalState);
    }

    // -------------------------------------------------------------------------
    // Local test stubs
    // -------------------------------------------------------------------------

    private sealed class TrackingStubVhdxService(IEnumerable<string>? attachedPaths = null) : IVirtualDiskService
    {
        private readonly HashSet<string> _attached = (attachedPaths ?? [])
            .Select(Path.GetFullPath)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        public List<string> DetachedPaths { get; } = [];

        public string? TryGetPhysicalPath(string vhdxPath) =>
            _attached.Contains(Path.GetFullPath(vhdxPath)) ? @"\\.\PhysicalDrive98" : null;

        public void Detach(string vhdxPath)
        {
            var full = Path.GetFullPath(vhdxPath);
            _attached.Remove(full);
            DetachedPaths.Add(full);
        }

        public VirtualDiskInfo GetInfo(string vhdxPath) => throw new NotSupportedException();
        public void CreateVhdx(VirtualDiskCreateOptions options) => throw new NotSupportedException();
        public string Attach(string vhdxPath, VirtualDiskAttachOptions? options = null) => throw new NotSupportedException();
        public VirtualDiskCompactResult Compact(string vhdxPath, bool zeroScan = true) => throw new NotSupportedException();
        public VirtualDiskResizeResult Resize(string vhdxPath, ulong? newVirtualSizeBytes, bool resizeToSmallestSafe = false, bool allowUnsafeVirtualSize = false) => throw new NotSupportedException();
    }

    private sealed class CancellingStubOrchestrator : IShrinkOrchestrator
    {
        public VhdxInspectionReport Inspect(string vhdxPath, bool attachReadOnlyIfDetached = false) => new(
            new VirtualDiskInfo(vhdxPath, VirtualDiskFormat.Vhdx, VirtualDiskAllocationType.Dynamic, 64UL * 1024 * 1024, 4UL * 1024 * 1024, 4UL * 1024 * 1024, 32 * 1024 * 1024, 512, 4096, Guid.NewGuid(), Guid.NewGuid(), true, false, 0, null),
            false, null, null, [], null);

        public VhdxLockInspectionReport InspectLocks(string vhdxOrVolumePath, string? stagingDirectory = null) => new(
            InputPath: vhdxOrVolumePath,
            VhdxPath: vhdxOrVolumePath,
            IsAttached: true,
            PhysicalDrivePath: @"\\.\PhysicalDrive9",
            IsAdministrator: true,
            HasElevatedHandleScanPrivilege: true,
            Volumes: [],
            OccupyingProcesses: [new OccupyingProcessInfo(4321, "pwsh", null, null, "Stub", CreationTimeFileTime: 133812345678901237L)],
            Reasons: [],
            UninspectableProcessCount: 0,
            UninspectableProcesses: [],
            RequiresElevationForFullHandleScan: false,
            AnyVolumeInUse: true,
            CanForceDismount: true,
            ForceDismountSafetyBlockers: []);

        public TerminatedProcessOutcome TerminateOccupyingProcess(string vhdxOrVolumePath, TerminateProcessTarget target, string? stagingDirectory = null, CancellationToken cancellationToken = default) =>
            throw new OperationCanceledException("Simulated local cancel during process termination");

        public DetachWorkflowResult DetachVhdx(DetachWorkflowOptions options, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public CompactPlan PlanCompact(CompactWorkflowOptions options, CancellationToken cancellationToken = default) => new(
            options.VhdxPath, Inspect(options.VhdxPath), options.ReTrimBeforeCompact, options.ZeroScan, false, [], [], [], ["Compact"], options.ForceDismount);

        public CompactWorkflowResult Compact(CompactWorkflowOptions options, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public ShrinkPlan PlanShrink(ShrinkWorkflowOptions options, CancellationToken cancellationToken = default) => new(
            VhdxPath: options.VhdxPath,
            Inspection: Inspect(options.VhdxPath),
            RecommendedStrategy: ShrinkStrategy.ReFsInPlace,
            SelectedStrategy: ShrinkStrategy.ReFsInPlace,
            CurrentVirtualSizeBytes: 64UL * 1024 * 1024,
            CurrentHostFileSizeBytes: 4UL * 1024 * 1024,
            TargetVirtualSizeBytes: options.TargetVirtualSizeBytes,
            SourceUsedBytes: 1UL * 1024 * 1024,
            EstimatedMinimumSafeVirtualSizeBytes: 16UL * 1024 * 1024,
            IsDevDrive: false,
            DevDriveFloorApplies: false,
            RequiresElevation: false,
            KeepBackup: options.KeepBackup,
            AllowOnlineSource: options.AllowOnlineSource,
            StagingDirectory: Path.GetDirectoryName(options.VhdxPath)!,
            BackupDirectory: Path.GetDirectoryName(options.VhdxPath)!,
            HostStorageCheck: null,
            OccupyingProcesses: [],
            Blockers: [],
            Warnings: [],
            Steps: ["Shrink"]);

        public ShrinkWorkflowResult Shrink(ShrinkWorkflowOptions options, IProgress<MigrationProgress>? progress = null, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public ShrinkWorkflowResult ResumeShrink(ResumeWorkflowOptions options, IProgress<MigrationProgress>? progress = null, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();
    }

    private sealed class NoOpNativeServices : IAppNativeServices
    {
        public Task<string?> PickVhdxFileAsync(string? initialDirectory = null) => Task.FromResult<string?>(null);
        public Task<string?> PickDirectoryAsync(string? initialDirectory = null) => Task.FromResult<string?>(null);
        public void RevealInExplorer(string path) { }
        public string GetSystemTheme() => "light";
        public void ApplyTitleBarTheme(string theme) { }
    }
}
