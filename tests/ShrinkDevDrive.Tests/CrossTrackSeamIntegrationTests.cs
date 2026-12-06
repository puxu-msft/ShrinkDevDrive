using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Pipes;
using System.Text.Json;
using ShrinkDevDrive.App.Bridge;
using ShrinkDevDrive.Cli;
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
using Xunit;

namespace ShrinkDevDrive.Tests;

public sealed class CrossTrackSeamIntegrationTests : IDisposable
{
    private readonly string _tempDir;

    public CrossTrackSeamIntegrationTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"ShrinkDevDrive-SeamTests-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch
        {
            // Best-effort cleanup
        }
    }

    // -------------------------------------------------------------------------
    // Seam 1: R2-02 & R2-01 RecoveryService <-> Track B Checkpoint / UndoJournal
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Seam1_RecoveryService_RecognizesStage1IsolatingTargetAndStage2RotatingHeader_AndRestoresIsolatedVhdx()
    {
        var originalVhdx = Path.Combine(_tempDir, "seam1-isolated.vhdx");
        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(originalVhdx, 128UL * 1024 * 1024, Dynamic: true));
        var origId = FileIdentityHelper.GetRequiredFromPath(originalVhdx);
        var txId = Guid.NewGuid();
        var isolatedPath = FileIdentityHelper.GetIsolatedWorkingPath(originalVhdx, txId);
        var cpPath = ShrinkResumeCheckpoint.GetDefaultPath(originalVhdx);

        ulong seq;
        Guid fileGuid;
        Guid dataGuid;
        ulong hostLen;
        ulong virtualLen;
        using (var ro = VhdxRawDisk.OpenReadOnly(originalVhdx))
        {
            seq = ro.ActiveHeader.SequenceNumber;
            fileGuid = ro.ActiveHeader.FileWriteGuid;
            dataGuid = ro.ActiveHeader.DataWriteGuid;
            hostLen = ro.HostFileSizeBytes;
            virtualLen = ro.VirtualDiskSizeBytes;
        }

        // Simulate crash right after Stage1IsolatingTarget anchor + in-handle rename (before WAL creation)
        var anchor = new ShrinkResumeCheckpoint(
            Version: ShrinkResumeCheckpoint.CurrentVersion,
            VhdxPath: originalVhdx,
            TargetVirtualDiskSizeBytes: 64UL * 1024 * 1024,
            ReclaimExcessMetadataPools: true,
            ReclaimFreeLowRegionVhdxBlocks: true,
            CompactHostVhdxFile: true,
            UndoJournalPath: originalVhdx + UndoJournal.DefaultFileExtension,
            UndoJournalValidLengthBytes: 0,
            Phase: ShrinkResumePhase.Stage1IsolatingTarget,
            ExpectedSequenceNumber: seq,
            ExpectedFileWriteGuid: fileGuid,
            ExpectedDataWriteGuid: dataGuid,
            ExpectedHostFileLength: hostLen,
            RelocationPlan: [],
            CompletedContainerCount: 0,
            Stage2TotalBlocksToMove: 0,
            Stage2CompletedBlocksMoved: 0,
            WasAlreadyAttached: false,
            OriginalMountPaths: [],
            WasAutoAttach: false,
            WasTrustedDevDrive: false,
            OriginalVirtualDiskSizeBytes: virtualLen,
            OriginalHostFileSizeBytes: hostLen,
            CreatedUtc: DateTimeOffset.UtcNow,
            UpdatedUtc: DateTimeOffset.UtcNow,
            TransactionId: txId,
            TargetVolumeSerial: origId.VolumeSerialNumber,
            TargetFileIdLow: origId.FileIdLow,
            TargetFileIdHigh: origId.FileIdHigh,
            IsolatedWorkingVhdxPath: isolatedPath);
        ShrinkResumeCheckpoint.SaveAtomic(cpPath, anchor);
        File.Move(originalVhdx, isolatedPath, overwrite: false);

        var recovery = new RecoveryService(new DetachedStubVirtualDiskService());

        // Scanning either the isolated working file OR the missing original path MUST link back to the anchor!
        var scanByIsolated = recovery.Scan(isolatedPath);
        var cpFromIso = Assert.Single(scanByIsolated.ResumeCheckpointsOrEmpty);
        Assert.Equal(ShrinkResumePhase.Stage1IsolatingTarget, cpFromIso.Phase);
        Assert.Equal(originalVhdx, cpFromIso.VhdxPath, StringComparer.OrdinalIgnoreCase);
        Assert.Equal(isolatedPath, cpFromIso.IsolatedWorkingVhdxPath, StringComparer.OrdinalIgnoreCase);
        Assert.True(cpFromIso.CanResume);
        Assert.True(cpFromIso.CanRollback);
        Assert.False(cpFromIso.NeedsManualReview);

        var scanByOriginal = recovery.Scan(originalVhdx);
        var cpFromOrig = Assert.Single(scanByOriginal.ResumeCheckpointsOrEmpty);
        Assert.Equal(cpPath, cpFromOrig.CheckpointPath, StringComparer.OrdinalIgnoreCase);

        // BuildApprovalManifest + ApplyApprovedManifest MUST restore the isolated file to originalVhdx and clean anchor!
        var manifest = RecoveryService.BuildApprovalManifest(scanByOriginal, rollback: true, cleanupStaging: false);
        Assert.Contains(manifest.ApprovedItems!, i => i.ApprovedAction == RecoveryApprovedAction.RestoreIsolatedCheckpoint);
        var applied = recovery.ApplyApprovedManifest(manifest);
        Assert.True(File.Exists(originalVhdx));
        Assert.False(File.Exists(isolatedPath));
        Assert.False(File.Exists(cpPath));
        Assert.Contains(cpPath, applied.CleanedResumeCheckpoints ?? Array.Empty<string>(), StringComparer.OrdinalIgnoreCase);
        Assert.True(FileIdentityHelper.GetRequiredFromPath(originalVhdx).Matches(origId));

        // Verify Stage2RotatingHeader with PendingFileWriteGuid/PendingSequenceNumber is recognized as resumable (R2-01)
        var rotatingCp = anchor with
        {
            Phase = ShrinkResumePhase.Stage2RotatingHeader,
            IsolatedWorkingVhdxPath = null,
            UndoJournalPath = string.Empty,
            Stage2TotalBlocksToMove = 6,
            Stage2CompletedBlocksMoved = 2,
            PendingFileWriteGuid = Guid.NewGuid(),
            PendingSequenceNumber = seq + 2
        };
        ShrinkResumeCheckpoint.SaveAtomic(cpPath, rotatingCp);
        var scanRotating = recovery.Scan(cpPath);
        var discoveredRot = Assert.Single(scanRotating.ResumeCheckpointsOrEmpty);
        Assert.Equal(ShrinkResumePhase.Stage2RotatingHeader, discoveredRot.Phase);
        Assert.True(discoveredRot.FingerprintMatches);
        Assert.True(discoveredRot.CanResume);
        Assert.False(discoveredRot.CanRollback);
        Assert.False(discoveredRot.NeedsManualReview);
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Seam1_RecoveryService_RollbackUndoJournal_RestoresOriginalVhdxPath_AndEnforcesSr02PreDetachGuards()
    {
        // Case A: v4 UndoJournal records OriginalVhdxPath != isolated TargetVhdxPath (no checkpoint file present)
        var originalVhdx = Path.Combine(_tempDir, "seam1-undo-orig.vhdx");
        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(originalVhdx, 128UL * 1024 * 1024, Dynamic: true));
        var txId = Guid.NewGuid();
        var isolatedVhdx = FileIdentityHelper.GetIsolatedWorkingPath(originalVhdx, txId);
        File.Move(originalVhdx, isolatedVhdx, overwrite: false);

        var origBytes = File.ReadAllBytes(isolatedVhdx);
        var undoPath = originalVhdx + UndoJournal.DefaultFileExtension;
        var isoId = FileIdentityHelper.GetRequiredFromPath(isolatedVhdx);
        ulong preSeq;
        Guid preFileGuid;
        Guid preDataGuid;
        Guid preLogGuid;
        using (var ro = VhdxRawDisk.OpenReadOnly(isolatedVhdx))
        {
            preSeq = ro.ActiveHeader.SequenceNumber;
            preFileGuid = ro.ActiveHeader.FileWriteGuid;
            preDataGuid = ro.ActiveHeader.DataWriteGuid;
            preLogGuid = ro.ActiveHeader.LogGuid;
        }

        using (var j = UndoJournal.Create(
            undoPath,
            (ulong)origBytes.Length,
            targetVhdxPath: isolatedVhdx,
            transactionId: txId,
            targetFileIdentity: isoId,
            preSequenceNumber: preSeq,
            preFileWriteGuid: preFileGuid,
            preDataWriteGuid: preDataGuid,
            originalVhdxPath: originalVhdx,
            preLogGuid: preLogGuid))
        {
            j.RecordPreImage(4096, origBytes.AsSpan(4096, 512));
            j.Flush();
        }

        // Mutate bytes at offset 4096 (outside VHDX headers)
        using (var fs = new FileStream(isolatedVhdx, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            fs.Seek(4096, SeekOrigin.Begin);
            fs.Write(new byte[512]);
            fs.Flush(true);
        }

        var recovery = new RecoveryService(new DetachedStubVirtualDiskService());
        var scan = recovery.Scan(originalVhdx);
        var discoveredUndo = Assert.Single(scan.UndoJournalsOrEmpty);
        Assert.Equal(originalVhdx, discoveredUndo.OriginalVhdxPath, StringComparer.OrdinalIgnoreCase);
        Assert.True(discoveredUndo.NeedsRollback);
        Assert.False(discoveredUndo.NeedsManualReview);

        var replayed = recovery.RollbackUndoJournal(undoPath, deleteJournalAfterRollback: true);
        Assert.Equal(1, replayed);
        Assert.True(File.Exists(originalVhdx));
        Assert.False(File.Exists(isolatedVhdx));
        Assert.Equal(origBytes, File.ReadAllBytes(originalVhdx));

        // Case B: SR-02 pre-detach fail-closed guard when FileWriteGuid generation diverges on a mounted VHDX!
        var trackedVhdx = new AttachedTrackingVirtualDiskService(originalVhdx);
        var badGenUndo = Path.Combine(_tempDir, "bad-gen.shrink-undo");
        using (var j = UndoJournal.Create(
            badGenUndo,
            (ulong)origBytes.Length,
            targetVhdxPath: originalVhdx,
            targetFileIdentity: FileIdentityHelper.GetRequiredFromPath(originalVhdx),
            preSequenceNumber: preSeq,
            preFileWriteGuid: Guid.NewGuid(), // Mismatched FileWriteGuid at same SequenceNumber!
            preDataWriteGuid: preDataGuid,
            originalVhdxPath: originalVhdx,
            preLogGuid: preLogGuid))
        {
            j.RecordPreImage(4096, origBytes.AsSpan(4096, 64));
            j.Flush();
        }

        var guardRecovery = new RecoveryService(trackedVhdx);
        var badScan = guardRecovery.Scan(badGenUndo);
        var badDiscovered = Assert.Single(badScan.UndoJournalsOrEmpty);
        Assert.True(badDiscovered.NeedsManualReview);
        Assert.False(badDiscovered.NeedsRollback);

        var ex = Assert.Throws<InvalidOperationException>(() => guardRecovery.RollbackUndoJournal(badGenUndo));
        Assert.Contains("Refusing to detach or roll back", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(0, trackedVhdx.DetachCallCount);
    }

    // -------------------------------------------------------------------------
    // Seam 2: SR-14/15/17/27 ShrinkOrchestrator <-> Track C Volume/Guards/Privileges
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Seam2_UnrestoredTemporaryPrivilege_HardBlocksAllMutatingWorkflows_AndCompactUsesCheckedOnline()
    {
        var vhdxPath = Path.Combine(_tempDir, "seam2-priv.vhdx");
        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 64UL * 1024 * 1024, Dynamic: true));

        var volGuid = @"\\?\Volume{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}\";
        var onlineStub = new CheckedOnlineStubVolumeService(volGuid, failOnline: true);
        var attachedStub = new AttachedTrackingVirtualDiskService(vhdxPath);
        var orch = new ShrinkOrchestrator(
            vhdx: attachedStub,
            volume: onlineStub,
            lockInspector: new CleanStubLockInspector(),
            isAdministratorProvider: () => true);

        // 1. Verify Compact passes expectedVolumeGuids to EnsureDiskVolumesOnlineChecked on ForceDismount reattach!
        var compactRes = orch.Compact(new CompactWorkflowOptions(vhdxPath, ReTrimBeforeCompact: false, ZeroScan: false, ForceDismount: true));
        Assert.True(onlineStub.CheckedOnlineCalled);
        Assert.NotNull(onlineStub.LastExpectedVolumeGuids);
        Assert.Contains(volGuid, onlineStub.LastExpectedVolumeGuids!, StringComparer.OrdinalIgnoreCase);
        Assert.Contains(compactRes.Notes, n => n.Contains("Failed to verify", StringComparison.OrdinalIgnoreCase));

        // 2. SR-27: Taint temporary privilege state -> ALL mutating workflows MUST refuse BEFORE touching disk!
        using var scope = PrivilegeManager.BeginIsolatedTemporaryPrivilegeTestScope();
        var tempScope = PrivilegeManager.AcquireTemporaryPrivilegeScopeCore(
            AdvApi32Native.SeDebugPrivilege,
            out var acquired,
            queryPrivileges: () => new TokenPrivilegesQueryResult(true, [new TokenPrivilegeInfo(AdvApi32Native.SeDebugPrivilege, false, false)]),
            enablePrivilege: _ => true,
            disablePrivilege: _ => false); // Simulated restore failure!
        Assert.True(acquired);
        tempScope.Dispose();
        Assert.True(PrivilegeManager.HasUnrestoredTemporaryPrivilege);

        Assert.Throws<InvalidOperationException>(() => orch.DetachVhdx(new DetachWorkflowOptions(vhdxPath)));
        Assert.Throws<InvalidOperationException>(() => orch.Compact(new CompactWorkflowOptions(vhdxPath, ReTrimBeforeCompact: false)));
        Assert.Throws<InvalidOperationException>(() => orch.Shrink(new ShrinkWorkflowOptions(vhdxPath, 32UL * 1024 * 1024)));
        Assert.Throws<InvalidOperationException>(() => orch.ResumeShrink(new ResumeWorkflowOptions(vhdxPath)));
        Assert.Throws<InvalidOperationException>(() => orch.TerminateOccupyingProcess(vhdxPath, new TerminateProcessTarget(9999, 123456789)));
        Assert.Throws<InvalidOperationException>(() => new ReFsInPlaceShrinker().ShrinkVhdx(new ReFsInPlaceShrinkOptions(vhdxPath, 32UL * 1024 * 1024)));
        Assert.Throws<InvalidOperationException>(() => new RecoveryService(attachedStub).ApplyApprovedManifest(new RecoveryApprovalManifest()));
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Seam2_DetachVhdx_RefusesDynamicBulkKillExpansion_AndRestrictsTerminationToBoundVolumes()
    {
        var vhdxPath = Path.Combine(_tempDir, "seam2-detach.vhdx");
        File.WriteAllBytes(vhdxPath, new byte[4096]);

        using var child = Process.Start(new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.SystemDirectory, "cmd.exe"),
            Arguments = "/c ping -n 20 127.0.0.1 >nul",
            UseShellExecute = false,
            CreateNoWindow = true
        })!;

        try
        {
            var realCreation = ProcessSafetyGuard.TryGetProcessCreationTimeFileTime(child.Id);
            Assert.True(realCreation is > 0);

            var volA = @"\\?\Volume{11111111-1111-1111-1111-111111111111}\";
            var volB = @"\\?\Volume{22222222-2222-2222-2222-222222222222}\";
            var occChild = new OccupyingProcessInfo(
                child.Id, "cmd", "cmd.exe", null, "KernelHandle",
                IsSystemOrCritical: false, HandleCount: 1, TotalMatchedHandles: 1,
                CreationTimeFileTime: realCreation);

            var multiVolLock = new MultiVolumeStubLockInspector(new Dictionary<string, IReadOnlyList<OccupyingProcessInfo>>(StringComparer.OrdinalIgnoreCase)
            {
                [volA] = Array.Empty<OccupyingProcessInfo>(),
                [volB] = [occChild]
            });

            var orch = new ShrinkOrchestrator(
                vhdx: new AttachedTrackingVirtualDiskService(vhdxPath),
                volume: new TwoVolumeStubVolumeService(volA, volB),
                lockInspector: multiVolLock,
                isAdministratorProvider: () => true);

            // 1. TerminateUserProcesses=true with NO explicit ProcessTargetsToTerminate MUST be rejected (no dynamic expansion!)
            var argEx = Assert.Throws<ArgumentException>(() =>
                orch.DetachVhdx(new DetachWorkflowOptions(vhdxPath, ForceDismount: true, TerminateUserProcesses: true)));
            Assert.Contains("EXPLICIT_PROCESS_TARGETS_REQUIRED", argEx.Message, StringComparison.OrdinalIgnoreCase);
            Assert.False(child.HasExited);

            // 2. Passing child in ProcessTargetsToTerminate while BoundVolumeGuidPaths only binds volA (child occupies volB)
            //    MUST NOT terminate child!
            var res = orch.DetachVhdx(new DetachWorkflowOptions(
                vhdxPath,
                ForceDismount: true,
                TerminateUserProcesses: true,
                ProcessTargetsToTerminate: [new TerminateProcessTarget(child.Id, realCreation.Value, "cmd")],
                BoundVolumeGuidPaths: [volA]));
            Assert.False(child.HasExited, "Process occupying an unbound volume MUST NOT be terminated!");
            var outcome = Assert.Single(res.TerminatedProcesses);
            Assert.False(outcome.Terminated);
            Assert.Contains("no longer holding", outcome.StatusMessage, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            try { if (!child.HasExited) child.Kill(entireProcessTree: true); child.WaitForExit(2000); } catch { }
        }
    }

    // -------------------------------------------------------------------------
    // Seam 3: R2-09 Structured Terminal State (Track B <-> IPC <-> AppBridge <-> CLI)
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public async Task Seam3_Stage2CompactionFailed_PropagatesPartialCommitAcrossWorkerIpcAppBridgeAndCli()
    {
        var vhdxPath = Path.Combine(_tempDir, "seam3-stage2.vhdx");
        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 64UL * 1024 * 1024, Dynamic: true));
        var cpPath = ShrinkResumeCheckpoint.GetDefaultPath(vhdxPath);

        // 1. Verify ITerminalStateException contracts directly on Track B exceptions
        var stage2Ex = new Stage2CompactionFailedException(cpPath, vhdxPath, committedStage2Batches: 3, "Stage 2 failed on batch 4");
        Assert.Equal(WorkerTerminalState.PartialCommit, ((ITerminalStateException)stage2Ex).TerminalState);
        Assert.Equal("STAGE2_COMPACTION_FAILED", ((ITerminalStateException)stage2Ex).StructuredErrorCode);

        var rbEx = new ResumeRequiresRollbackException(cpPath, vhdxPath + ".shrink-undo", "Stage 1B interrupted");
        Assert.Equal(WorkerTerminalState.RecoveryRequired, ((ITerminalStateException)rbEx).TerminalState);

        var fpEx = new ResumeFingerprintMismatchException(cpPath, vhdxPath, "Header mismatch");
        Assert.Equal(WorkerTerminalState.Rejected, ((ITerminalStateException)fpEx).TerminalState);

        // 2. Verify WorkerIpcHandler emits PartialCommit + STAGE2_COMPACTION_FAILED + IpcStage2FailureSummary over real pipe
        var pipeName = $"sdd-seam3-{Guid.NewGuid():N}";
        var token = PipeSecurityHelper.GenerateAuthToken();
        var throwingOrch = new Stage2ThrowingStubOrchestrator(stage2Ex);
        var handler = new WorkerIpcHandler(orchestrator: throwingOrch);

        using var server = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        using var client = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        await Task.WhenAll(server.WaitForConnectionAsync(), client.ConnectAsync(5000));

        var req = new IpcRequestFrame(
            RequestId: "req-stage2-fail",
            Command: IpcCommand.Shrink,
            Payload: IpcFrameCodec.SerializePayloadToElement(new IpcShrinkPayload(vhdxPath, 32UL * 1024 * 1024)),
            HostLeaseAcquired: true);

        var serverTask = WorkerIpcClient.RunServerSessionAsync(server, token, req, pipeContext: pipeName);
        var workerTask = handler.RunOverStreamAsync(client, token, pipeContext: pipeName);
        var workerOutcome = await serverTask;
        var workerExit = await workerTask;

        Assert.Equal(1, workerExit);
        Assert.False(workerOutcome.Success);
        Assert.Equal("STAGE2_COMPACTION_FAILED", workerOutcome.ErrorCode);
        Assert.Equal(WorkerTerminalState.PartialCommit, workerOutcome.TerminalState);
        Assert.NotNull(workerOutcome.Result);
        var summary = workerOutcome.DeserializeResult<IpcStage2FailureSummary>();
        Assert.NotNull(summary);
        Assert.True(summary!.Stage1AlreadyCommitted);
        Assert.Equal(3, summary.CommittedStage2Batches);

        // 3. Verify WorkerIpcHandler.ClassifyFailureTerminalState recognizes Stage2RotatingHeader checkpoint as PartialCommit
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
                Phase: ShrinkResumePhase.Stage2RotatingHeader,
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
                UpdatedUtc: DateTimeOffset.UtcNow));
        }

        Assert.Equal(
            WorkerTerminalState.PartialCommit,
            WorkerIpcHandler.ClassifyFailureTerminalState(req, new InvalidOperationException("generic failure"), isMutatingCommand: true));

        // 4. Verify CLI reports structured STAGE2_COMPACTION_FAILED error code in JSON mode
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var cli = new CliApplication(
            orchestrator: throwingOrch,
            hardenElevatedPrivileges: () => { },
            stdout: stdout,
            stderr: stderr,
            confirmPrompt: _ => true,
            isInteractiveTerminal: false);
        var cliExit = await cli.InvokeAsync(["shrink", vhdxPath, "--size", "32MiB", "--yes", "--json"]);
        Assert.Equal(ExitCodes.ExecutionFailed, cliExit);
        Assert.Contains("STAGE2_COMPACTION_FAILED", stdout.ToString(), StringComparison.Ordinal);

        // 5. Verify AppBridgeDispatcher handles Stage2CompactionFailedException directly on local dispatch with PartialCommit
        var outbound = new ConcurrentQueue<BridgeOutboundMessage>();
        using var dispatcher = new AppBridgeDispatcher(
            postMessageJson: json => outbound.Enqueue(JsonSerializer.Deserialize<BridgeOutboundMessage>(json, IpcFrameCodec.JsonOptions)!),
            nativeServices: new SeamNoOpNativeServices(),
            orchestrator: throwingOrch);

        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("r-locks", "inspectLocks", IpcFrameCodec.SerializePayloadToElement(new BridgeInspectLocksPayload(vhdxPath))),
            IpcFrameCodec.JsonOptions));
        var lockResp = Assert.Single(outbound, m => m.RequestId == "r-locks");
        var snapId = lockResp.Data!.Value.GetProperty("terminateConfirmationSnapshots").GetProperty("7777:133812345678901237").GetProperty("snapshotId").GetString();

        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("r-term-s2", "terminateProcess", IpcFrameCodec.SerializePayloadToElement(
                new BridgeTerminateProcessPayload(vhdxPath, 7777, "133812345678901237", "pwsh", ConfirmationSnapshotId: snapId))),
            IpcFrameCodec.JsonOptions));
        var bridgeResp = Assert.Single(outbound, m => m.RequestId == "r-term-s2");
        Assert.False(bridgeResp.Ok);
        Assert.Equal("STAGE2_COMPACTION_FAILED", bridgeResp.ErrorCode);
        Assert.Equal(WorkerTerminalState.PartialCommit, bridgeResp.TerminalState);
    }

    // -------------------------------------------------------------------------
    // Seam 4: SR-24 Unified Cross-Process Lease across App / CLI / Worker / Shrinker
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Seam4_UnifiedCrossProcessLease_SharesMutexIdentity_BlocksCrossActor_AndSupportsExecutionScope()
    {
        var vhdxPath = Path.Combine(_tempDir, "seam4-lease.vhdx");
        File.WriteAllBytes(vhdxPath, new byte[4096]);
        var id = FileIdentityHelper.GetRequiredFromPath(vhdxPath);
        var canonicalKey = FileIdentityHelper.FormatCanonicalIdentityKey(id);

        // 1. Exact mutex name parity between CrossProcessTargetLease and FileIdentityHelper (full 256-bit SHA-256!)
        var fromLease = CrossProcessTargetLease.ComputeMutexName(canonicalKey);
        var fromHelper = FileIdentityHelper.GetCrossProcessLeaseMutexName(id);
        Assert.Equal(fromLease, fromHelper);
        Assert.StartsWith(@"Local\ShrinkDevDrive.Lease.", fromLease, StringComparison.Ordinal);
        Assert.Equal(@"Local\ShrinkDevDrive.Lease.".Length + 64, fromLease.Length);

        // 2. Lease held via CrossProcessTargetLease (App/CLI/Worker/Recovery) MUST block ReFsInPlaceShrinker's lease!
        var keys = CrossProcessTargetLease.ExpandLeaseKeys(vhdxPath);
        Assert.Contains(canonicalKey, keys);
        Assert.True(CrossProcessTargetLease.TryAcquire(keys, out var outerLease, out _));
        Assert.NotNull(outerLease);
        using (outerLease!)
        {
            Assert.Throws<InvalidOperationException>(() =>
                FileIdentityHelper.AcquireCrossProcessTransactionLease(id, vhdxPath));

            // 3. Inside EnterExecutionScope (CLI / App->Worker), downstream ReFsInPlaceShrinker inherits without self-deadlock,
            //    while an independent thread/task is STILL blocked on the exact same OS mutex!
            using (CrossProcessTargetLease.EnterExecutionScope(outerLease!.LockedKeys))
            {
                using var inherited = FileIdentityHelper.AcquireCrossProcessTransactionLease(id, vhdxPath, allowInheritedExecutionScope: true);
                Assert.True(inherited.IsInheritedScope);
                Assert.Equal(fromLease, inherited.MutexName);

                // Spawn a truly independent actor (no inherited ExecutionContext) -> MUST remain blocked on OS mutex!
                var blockedOnOtherThread = false;
                Thread t;
                using (ExecutionContext.SuppressFlow())
                {
                    t = new Thread(() =>
                    {
                        try
                        {
                            using var _ = FileIdentityHelper.AcquireCrossProcessTransactionLease(id, vhdxPath, allowInheritedExecutionScope: true);
                        }
                        catch (InvalidOperationException)
                        {
                            blockedOnOtherThread = true;
                        }
                    });
                    t.Start();
                }
                t.Join(TimeSpan.FromSeconds(5));
                Assert.True(blockedOnOtherThread, "Independent actor MUST remain blocked even when caller entered execution scope!");
            }
        }

        // 4. Reverse direction: Lease held via FileIdentityHelper (direct ReFsInPlaceShrinker) MUST block CrossProcessTargetLease!
        using (var directLease = FileIdentityHelper.AcquireCrossProcessTransactionLease(id, vhdxPath))
        {
            Assert.False(CrossProcessTargetLease.TryAcquire(keys, out _, out var conflict));
            Assert.Equal(canonicalKey, conflict);
        }

        // 5. Isolated working file anchor: ExpandLeaseKeys(originalPath) resolves the SAME canonical FID key!
        var txId = Guid.NewGuid();
        var isoPath = FileIdentityHelper.GetIsolatedWorkingPath(vhdxPath, txId);
        var cpPath = ShrinkResumeCheckpoint.GetDefaultPath(vhdxPath);
        ShrinkResumeCheckpoint.SaveAtomic(cpPath, new ShrinkResumeCheckpoint(
            Version: ShrinkResumeCheckpoint.CurrentVersion,
            VhdxPath: vhdxPath,
            TargetVirtualDiskSizeBytes: 32UL * 1024 * 1024,
            ReclaimExcessMetadataPools: true,
            ReclaimFreeLowRegionVhdxBlocks: true,
            CompactHostVhdxFile: true,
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
            OriginalVirtualDiskSizeBytes: 64UL * 1024 * 1024,
            OriginalHostFileSizeBytes: 4096,
            CreatedUtc: DateTimeOffset.UtcNow,
            UpdatedUtc: DateTimeOffset.UtcNow,
            TransactionId: txId,
            TargetVolumeSerial: id.VolumeSerialNumber,
            TargetFileIdLow: id.FileIdLow,
            TargetFileIdHigh: id.FileIdHigh,
            IsolatedWorkingVhdxPath: isoPath));
        File.Move(vhdxPath, isoPath, overwrite: false);

        var keysFromOriginalWhileIsolated = CrossProcessTargetLease.ExpandLeaseKeys(vhdxPath);
        var keysFromIsolated = CrossProcessTargetLease.ExpandLeaseKeys(isoPath);
        Assert.Contains(canonicalKey, keysFromOriginalWhileIsolated);
        Assert.Contains(canonicalKey, keysFromIsolated);
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void VolumeLockInspector_ActiveProbeFreeClearsTransientSystemHandleSnapshot_AndRetriesOnlyForSystemCandidates()
    {
        var vol = new VolumeInfo(
            VolumeGuidPath: @"\\?\Volume{99999999-8888-7777-6666-555555555555}\",
            MountPaths: [],
            DiskNumber: 9,
            DiskExtentStartOffsetBytes: 0,
            DiskExtentLengthBytes: 64L * 1024 * 1024,
            FileSystem: "ReFS",
            Label: "TransientProbe",
            VolumeSerialNumber: 1,
            ClusterSizeBytes: 4096,
            TotalBytes: 64UL * 1024 * 1024,
            FreeBytes: 60UL * 1024 * 1024,
            DevDrive: null);

        var svchostHit = new IsolatedHandleMatchedProcess(
            ProcessId: 5460,
            ProcessName: "svchost",
            DisplayName: "svchost.exe",
            ExecutablePath: @"C:\Windows\System32\svchost.exe",
            CommandLine: null,
            CreationTimeFileTime: 133800000000000000L,
            OwnerSid: "S-1-5-18",
            Sources: ["KernelHandle"],
            MatchedPaths: [new IsolatedMatchedPathEntry(@"C:\Temp\mnt\", VolumeHandleKind.OpenDirectory, true)]);

        var userHit = new IsolatedHandleMatchedProcess(
            ProcessId: 12345,
            ProcessName: "notepad",
            DisplayName: "notepad.exe",
            ExecutablePath: @"C:\Windows\System32\notepad.exe",
            CommandLine: null,
            CreationTimeFileTime: 133800000000000001L,
            OwnerSid: "S-1-5-21-1-2-3-1001",
            Sources: ["KernelHandle"],
            MatchedPaths: [new IsolatedMatchedPathEntry(@"C:\Temp\mnt\a.txt", VolumeHandleKind.OpenFile, true)]);

        // Use a real existing volume GUID (with empty MountPaths so module/RM scan won't sweep C:\ processes)
        // so TryResolveNtDevicePath resolves an NT device path and invokes the injected scanner deterministically.
        var sysDriveRoot = Path.GetPathRoot(Environment.SystemDirectory)!;
        var sysVolGuid = VolumeLockInspector.TryGetVolumeGuidForPath(sysDriveRoot) ?? vol.VolumeGuidPath;
        var probeVol = vol with { VolumeGuidPath = sysVolGuid, MountPaths = [] };

        bool? sawRetryForSystemOnly = null;
        var transientScanCalls = 0;
        var inspectorTransientFree = new VolumeLockInspector(
            mountedVirtualDisksProvider: () => Array.Empty<MountedVirtualDiskRecord>(),
            activePagefilePathsProvider: () => Array.Empty<string>(),
            activeServicesProvider: () => new Dictionary<int, IReadOnlyList<string>> { [5460] = ["ShellHWDetection"] },
            isAdministratorProvider: () => true,
            useIsolatedHelperProcess: false,
            isolatedScanProvider: (_, _) => Interlocked.Increment(ref transientScanCalls) == 1
                ? new IsolatedHandleScanResult([svchostHit], Array.Empty<UninspectableProcessInfo>(), false, null)
                : new IsolatedHandleScanResult(Array.Empty<IsolatedHandleMatchedProcess>(), Array.Empty<UninspectableProcessInfo>(), false, null),
            rootPagefileExclusiveProber: (_, _) => Array.Empty<string>(),
            volumeLockProber: (_, _, retryTransient) =>
            {
                sawRetryForSystemOnly = retryTransient;
                return (VolumeLockProbeStatus.Free, null);
            });

        var freeReport = inspectorTransientFree.InspectVolumeOccupancy(probeVol, stagingDirectory: null, probeActiveVolumeLock: true);
        Assert.True(sawRetryForSystemOnly);
        Assert.Equal(2, transientScanCalls);
        Assert.Equal(VolumeLockProbeStatus.Free, freeReport.LockProbeStatus);
        Assert.False(freeReport.IsInUse);
        Assert.Empty(freeReport.OccupyingProcesses);

        // When a real non-system user process holds a handle and FSCTL_LOCK_VOLUME denies, do NOT delay-retry and keep full attribution!
        bool? sawRetryForUserProc = null;
        var inspectorUserLocked = new VolumeLockInspector(
            mountedVirtualDisksProvider: () => Array.Empty<MountedVirtualDiskRecord>(),
            activePagefilePathsProvider: () => Array.Empty<string>(),
            activeServicesProvider: () => new Dictionary<int, IReadOnlyList<string>>(),
            isAdministratorProvider: () => true,
            useIsolatedHelperProcess: false,
            isolatedScanProvider: (_, _) => new IsolatedHandleScanResult([userHit], Array.Empty<UninspectableProcessInfo>(), false, null),
            rootPagefileExclusiveProber: (_, _) => Array.Empty<string>(),
            volumeLockProber: (_, _, retryTransient) =>
            {
                sawRetryForUserProc = retryTransient;
                return (VolumeLockProbeStatus.InUse, "FSCTL_LOCK_VOLUME denied");
            });

        var lockedReport = inspectorUserLocked.InspectVolumeOccupancy(probeVol, stagingDirectory: null, probeActiveVolumeLock: true);
        Assert.False(sawRetryForUserProc);
        Assert.Equal(VolumeLockProbeStatus.InUse, lockedReport.LockProbeStatus);
        Assert.True(lockedReport.IsInUse);
        Assert.Contains(lockedReport.OccupyingProcesses, p => p.ProcessId == 12345);
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Seam5_RecoveryService_RollbackAndRestoreUnregisterActiveTxIndex_AndEnforceStrictV5GenerationGate()
    {
        var activeTxDir = Path.Combine(_tempDir, "active-tx-seam");
        Directory.CreateDirectory(activeTxDir);
        var prevActiveTxOverride = FileIdentityHelper.ActiveTransactionIndexDirectoryOverrideForTest;
        FileIdentityHelper.ActiveTransactionIndexDirectoryOverrideForTest = activeTxDir;
        try
        {
            // Part 1: Strict v5 generation whitelist blocks RecoveryService detach/rollback on external generation,
            // while legal transaction rollback cleanly unregisters ActiveTxIndex even if staging dir is later removed!
            var stagingDir = Path.Combine(_tempDir, "staging-seam");
            Directory.CreateDirectory(stagingDir);
            var vhdxPath = Path.Combine(_tempDir, "seam5-target.vhdx");
            new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 128UL * 1024 * 1024, Dynamic: true));

            var txId = Guid.NewGuid();
            var allowedPostFileGuid = Guid.NewGuid();
            var allowedPostDataGuid = Guid.NewGuid();
            FileIdentityInfo targetId;
            ulong preSeq;
            Guid preFileGuid;
            Guid preDataGuid;
            Guid preLogGuid;
            ulong origLen;
            using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPath))
            {
                targetId = ro.FileIdentity;
                preSeq = ro.ActiveHeader.SequenceNumber;
                preFileGuid = ro.ActiveHeader.FileWriteGuid;
                preDataGuid = ro.ActiveHeader.DataWriteGuid;
                preLogGuid = ro.ActiveHeader.LogGuid;
                origLen = ro.HostFileSizeBytes;
            }

            var undoPath = Path.Combine(stagingDir, "seam5-target.vhdx.shrink-undo");
            var cpPath = Path.Combine(stagingDir, "seam5-target.vhdx.shrink-resume.json");

            byte[] originalHeader1;
            using (var fs = new FileStream(vhdxPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                originalHeader1 = new byte[4096];
                fs.Seek((long)VhdxRawDisk.Header1Offset, SeekOrigin.Begin);
                fs.ReadExactly(originalHeader1);
            }

            using (var journal = UndoJournal.Create(
                undoPath,
                origLen,
                targetVhdxPath: vhdxPath,
                transactionId: txId,
                journalKind: UndoJournalKind.Stage1Undo,
                targetFileIdentity: targetId,
                preSequenceNumber: preSeq,
                preFileWriteGuid: preFileGuid,
                preDataWriteGuid: preDataGuid,
                preLogGuid: preLogGuid,
                expectedPostFileWriteGuid: allowedPostFileGuid,
                expectedPostDataWriteGuid: allowedPostDataGuid,
                allowedMaxSequenceNumber: preSeq + 16))
            {
                journal.RecordPreImage(VhdxRawDisk.Header1Offset, originalHeader1);
                journal.Flush();
            }

            FileIdentityHelper.RegisterActiveTransaction(new ActiveFileTransactionRecord(
                Version: ActiveFileTransactionRecord.CurrentVersion,
                TransactionId: txId,
                VolumeSerialNumber: targetId.VolumeSerialNumber,
                FileIdLow: targetId.FileIdLow,
                FileIdHigh: targetId.FileIdHigh,
                OriginalVhdxPath: vhdxPath,
                WorkingVhdxPath: vhdxPath,
                CheckpointPath: cpPath,
                UndoJournalPath: undoPath,
                MiniUndoJournalPath: null,
                CreatedUtc: DateTimeOffset.UtcNow,
                UpdatedUtc: DateTimeOffset.UtcNow));

            // 1a. Simulate an external mount/write advancing FileWriteGuid outside the transaction whitelist!
            using (var externalRw = VhdxRawDisk.OpenReadWrite(vhdxPath))
            {
                externalRw.EnsurePreWriteGuidBarrier(dataContentChanging: true);
            }

            var attachedStub = new AttachedTrackingVirtualDiskService(vhdxPath);
            var recovery = new RecoveryService(vhdx: attachedStub);

            var scanBlocked = recovery.Scan(undoPath);
            var uScan = Assert.Single(scanBlocked.UndoJournalsOrEmpty);
            Assert.True(uScan.NeedsManualReview);
            Assert.False(uScan.NeedsRollback);
            Assert.Throws<InvalidOperationException>(() => recovery.RollbackUndoJournal(undoPath));
            Assert.Equal(0, attachedStub.DetachCallCount); // Strict v5 generation gate blocked BEFORE detach!

            // 1b. Now reset VHDX to an allowed transaction generation (allowedPostFileGuid / allowedPostDataGuid)
            //     and verify RollbackUndoJournal succeeds and unregisters ActiveTxIndex!
            var vhdxPathLegal = Path.Combine(_tempDir, "seam5-legal.vhdx");
            new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPathLegal, 128UL * 1024 * 1024, Dynamic: true));
            var txLegal = Guid.NewGuid();
            var legalFileGuid = Guid.NewGuid();
            var legalDataGuid = Guid.NewGuid();
            FileIdentityInfo legalId;
            ulong legalPreSeq;
            Guid legalPreFile;
            Guid legalPreData;
            Guid legalPreLog;
            ulong legalOrigLen;
            using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPathLegal))
            {
                legalId = ro.FileIdentity;
                legalPreSeq = ro.ActiveHeader.SequenceNumber;
                legalPreFile = ro.ActiveHeader.FileWriteGuid;
                legalPreData = ro.ActiveHeader.DataWriteGuid;
                legalPreLog = ro.ActiveHeader.LogGuid;
                legalOrigLen = ro.HostFileSizeBytes;
            }

            var legalUndo = Path.Combine(stagingDir, "seam5-legal.vhdx.shrink-undo");
            var legalCp = Path.Combine(stagingDir, "seam5-legal.vhdx.shrink-resume.json");
            byte[] preHdr1 = new byte[4096], preHdr2 = new byte[4096];
            using (var fs = new FileStream(vhdxPathLegal, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                fs.Seek((long)VhdxRawDisk.Header1Offset, SeekOrigin.Begin);
                fs.ReadExactly(preHdr1);
                fs.Seek((long)VhdxRawDisk.Header2Offset, SeekOrigin.Begin);
                fs.ReadExactly(preHdr2);
            }

            using (var j = UndoJournal.Create(
                legalUndo,
                legalOrigLen,
                targetVhdxPath: vhdxPathLegal,
                transactionId: txLegal,
                journalKind: UndoJournalKind.Stage1Undo,
                targetFileIdentity: legalId,
                preSequenceNumber: legalPreSeq,
                preFileWriteGuid: legalPreFile,
                preDataWriteGuid: legalPreData,
                preLogGuid: legalPreLog,
                expectedPostFileWriteGuid: legalFileGuid,
                expectedPostDataWriteGuid: legalDataGuid,
                allowedMaxSequenceNumber: legalPreSeq + 16))
            {
                j.RecordPreImage(VhdxRawDisk.Header1Offset, preHdr1);
                j.RecordPreImage(VhdxRawDisk.Header2Offset, preHdr2);
                j.Flush();
            }

            FileIdentityHelper.RegisterActiveTransaction(new ActiveFileTransactionRecord(
                Version: ActiveFileTransactionRecord.CurrentVersion,
                TransactionId: txLegal,
                VolumeSerialNumber: legalId.VolumeSerialNumber,
                FileIdLow: legalId.FileIdLow,
                FileIdHigh: legalId.FileIdHigh,
                OriginalVhdxPath: vhdxPathLegal,
                WorkingVhdxPath: vhdxPathLegal,
                CheckpointPath: legalCp,
                UndoJournalPath: legalUndo,
                MiniUndoJournalPath: null,
                CreatedUtc: DateTimeOffset.UtcNow,
                UpdatedUtc: DateTimeOffset.UtcNow));

            using (var txRw = VhdxRawDisk.OpenReadWrite(vhdxPathLegal))
            {
                txRw.EnsurePreWriteGuidBarrier(
                    dataContentChanging: true,
                    explicitFileWriteGuid: legalFileGuid,
                    explicitDataWriteGuid: legalDataGuid);
            }

            var recoveryDetached = new RecoveryService(vhdx: new DetachedStubVirtualDiskService());
            var replayed = recoveryDetached.RollbackUndoJournal(legalUndo, deleteJournalAfterRollback: true);
            Assert.Equal(2, replayed);
            Assert.False(FileIdentityHelper.TryGetActiveTransaction(legalId, out _, out _));

            // Part 2: RestoreIsolatedCheckpoint also unregisters ActiveTxIndex cleanly!
            var isoOriginal = Path.Combine(_tempDir, "seam5-isolated.vhdx");
            new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(isoOriginal, 128UL * 1024 * 1024, Dynamic: true));
            var isoTx = Guid.NewGuid();
            var isoWorking = Path.Combine(_tempDir, $"seam5-isolated.shrink-inprogress-{isoTx:N}.vhdx");
            var isoCpPath = Path.Combine(stagingDir, "seam5-isolated.vhdx.shrink-resume.json");
            File.Move(isoOriginal, isoWorking);

            FileIdentityInfo isoId;
            ShrinkResumeCheckpoint isoCp;
            using (var ro = VhdxRawDisk.OpenReadOnly(isoWorking))
            {
                isoId = ro.FileIdentity;
                isoCp = new ShrinkResumeCheckpoint(
                    Version: ShrinkResumeCheckpoint.CurrentVersion,
                    VhdxPath: isoOriginal,
                    TargetVirtualDiskSizeBytes: 64UL * 1024 * 1024,
                    ReclaimExcessMetadataPools: true,
                    ReclaimFreeLowRegionVhdxBlocks: true,
                    CompactHostVhdxFile: true,
                    UndoJournalPath: Path.Combine(stagingDir, "seam5-isolated.vhdx.shrink-undo"),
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
                    TransactionId: isoTx,
                    TargetVolumeSerial: isoId.VolumeSerialNumber,
                    TargetFileIdLow: isoId.FileIdLow,
                    TargetFileIdHigh: isoId.FileIdHigh,
                    IsolatedWorkingVhdxPath: isoWorking);
            }
            ShrinkResumeCheckpoint.SaveAtomic(isoCpPath, isoCp);
            FileIdentityHelper.RegisterActiveTransaction(new ActiveFileTransactionRecord(
                Version: ActiveFileTransactionRecord.CurrentVersion,
                TransactionId: isoTx,
                VolumeSerialNumber: isoId.VolumeSerialNumber,
                FileIdLow: isoId.FileIdLow,
                FileIdHigh: isoId.FileIdHigh,
                OriginalVhdxPath: isoOriginal,
                WorkingVhdxPath: isoWorking,
                CheckpointPath: isoCpPath,
                UndoJournalPath: isoCp.UndoJournalPath,
                MiniUndoJournalPath: null,
                CreatedUtc: DateTimeOffset.UtcNow,
                UpdatedUtc: DateTimeOffset.UtcNow));

            var restored = recoveryDetached.RestoreIsolatedCheckpoint(isoCpPath);
            Assert.Equal(Path.GetFullPath(isoOriginal), Path.GetFullPath(restored));
            Assert.True(File.Exists(isoOriginal));
            Assert.False(File.Exists(isoWorking));
            Assert.False(FileIdentityHelper.TryGetActiveTransaction(isoId, out _, out _));
        }
        finally
        {
            FileIdentityHelper.ActiveTransactionIndexDirectoryOverrideForTest = prevActiveTxOverride;
        }
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public async Task Seam6_AppBridgeDispatcher_StampsExplicitRequestorIdentityAndBoundVolumesForTerminateAndDetach()
    {
        var vhdxPath = Path.Combine(_tempDir, "seam6-term.vhdx");
        File.WriteAllBytes(vhdxPath, [0x76, 0x68, 0x64, 0x78]);
        const string volGuid = @"\\?\Volume{66666666-6666-6666-6666-666666666666}\";

        TerminateProcessTarget? capturedInProcTarget = null;
        IpcDetachPayload? capturedWorkerDetach = null;
        var sent = new List<BridgeOutboundMessage>();

        var orch = new CapturingTerminateStubOrchestrator(vhdxPath, volGuid, t => capturedInProcTarget = t);
        using var dispatcher = new AppBridgeDispatcher(
            postMessageJson: json => sent.Add(JsonSerializer.Deserialize<BridgeOutboundMessage>(json, IpcFrameCodec.JsonOptions)!),
            nativeServices: new SeamNoOpNativeServices(),
            workerExecutablePath: null,
            orchestrator: orch,
            vhdxService: null,
            volumeService: null,
            recoveryService: null,
            discoveryService: null,
            workerClient: null,
            privilegeProvider: null,
            tokenDirectory: null,
            workerExecutorOverride: (cmd, payload, _, _, _) =>
            {
                if (cmd == IpcCommand.Detach && payload is IpcDetachPayload dp)
                {
                    capturedWorkerDetach = dp;
                }
                return Task.FromResult(new WorkerExecutionOutcome(
                    Success: true,
                    ExitCode: 0,
                    ErrorCode: null,
                    ErrorMessage: null,
                    Result: IpcFrameCodec.SerializePayloadToElement(new DetachWorkflowResult(
                        vhdxPath, true, true, false, [volGuid], Array.Empty<OccupyingProcessInfo>(), Array.Empty<TerminatedProcessOutcome>(), ["ok"])),
                    OccupyingProcesses: null,
                    WorkerPrivileges: null,
                    ProgressHistory: Array.Empty<IpcProgressPayload>(),
                    Logs: Array.Empty<IpcLogPayload>(),
                    TerminalState: WorkerTerminalState.Completed));
            });

        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(new BridgeRequest(
            "req-locks",
            "inspectLocks",
            IpcFrameCodec.SerializePayloadToElement(new BridgeInspectLocksPayload(vhdxPath))), IpcFrameCodec.JsonOptions));

        var lockResp = sent.Single(m => m.Type == "response" && m.RequestId == "req-locks");
        Assert.True(lockResp.Ok);
        var termSnapId = lockResp.Data!.Value
            .GetProperty("terminateConfirmationSnapshots")
            .GetProperty("7777:133812345678901237")
            .GetProperty("snapshotId")
            .GetString();
        var gentleDetachSnapId = lockResp.Data!.Value
            .GetProperty("gentleDetachConfirmationSnapshot")
            .GetProperty("snapshotId")
            .GetString();

        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(new BridgeRequest(
            "req-term",
            "terminateProcess",
            IpcFrameCodec.SerializePayloadToElement(new BridgeTerminateProcessPayload(
                vhdxPath, 7777, "133812345678901237", "pwsh", ConfirmationSnapshotId: termSnapId))), IpcFrameCodec.JsonOptions));

        Assert.NotNull(capturedInProcTarget);
        Assert.Equal(ProcessSafetyGuard.TryGetCurrentUserOwnerSid(), capturedInProcTarget!.RequestorOwnerSid);
        Assert.Equal(ProcessSafetyGuard.TryGetCurrentProcessSessionId(), capturedInProcTarget.RequestorSessionId);
        Assert.NotNull(capturedInProcTarget.BoundVolumeGuidPaths);
        Assert.Contains(volGuid, capturedInProcTarget.BoundVolumeGuidPaths!);

        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(new BridgeRequest(
            "req-detach",
            "detach",
            IpcFrameCodec.SerializePayloadToElement(new BridgeDetachPayload(
                vhdxPath, ForceDismount: false, ConfirmationSnapshotId: gentleDetachSnapId))), IpcFrameCodec.JsonOptions));

        Assert.NotNull(capturedWorkerDetach);
        Assert.NotNull(capturedWorkerDetach!.BoundVolumeGuidPaths);
        Assert.Contains(volGuid, capturedWorkerDetach.BoundVolumeGuidPaths!);
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Seam7_Round4CrossTrack_PreGuidRejectPauseUnsealWatermarkAndR401RestoreDirFlush()
    {
        // 1. Track B RecoveryService MUST fail closed (Scan + pre-detach RollbackUndoJournal) on Track A's missing pre-GUID Stage 1 WAL!
        var vhdxPreGuid = Path.Combine(_tempDir, "seam7-missing-preguid.vhdx");
        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPreGuid, 128UL * 1024 * 1024, Dynamic: true));
        var origBytes = File.ReadAllBytes(vhdxPreGuid);
        var fidPreGuid = FileIdentityHelper.GetRequiredFromPath(vhdxPreGuid);
        var walPreGuid = vhdxPreGuid + UndoJournal.DefaultFileExtension;
        using (var j = UndoJournal.Create(
            walPreGuid,
            (ulong)origBytes.Length,
            targetVhdxPath: vhdxPreGuid,
            targetFileIdentity: fidPreGuid,
            preFileWriteGuid: Guid.Empty,
            preDataWriteGuid: Guid.Empty,
            autoCapturePreGeneration: false))
        {
            j.RecordPreImage(4096, origBytes.AsSpan(4096, 512));
            j.Flush();
        }

        var attachedPreGuidStub = new AttachedTrackingVirtualDiskService(vhdxPreGuid);
        var recPreGuid = new RecoveryService(vhdx: attachedPreGuidStub);
        var scanPreGuid = recPreGuid.Scan(walPreGuid);
        var discPreGuid = Assert.Single(scanPreGuid.UndoJournalsOrEmpty);
        Assert.True(discPreGuid.NeedsManualReview);
        Assert.False(discPreGuid.NeedsRollback);
        Assert.Throws<InvalidOperationException>(() => recPreGuid.RollbackUndoJournal(walPreGuid));
        Assert.Equal(0, attachedPreGuidStub.DetachCallCount);

        // 2. Pause SDDEND seal -> OpenForAppend unseals via onBeforeUnsealPauseSeal callback -> checkpoint watermark
        //    lowers atomically BEFORE stripping 28-byte seal so RecoveryService & WalWatermarkTracker stay consistent!
        var vhdxPause = Path.Combine(_tempDir, "seam7-pause-unseal.vhdx");
        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPause, 128UL * 1024 * 1024, Dynamic: true));
        var pauseOrigBytes = File.ReadAllBytes(vhdxPause);
        var pauseFid = FileIdentityHelper.GetRequiredFromPath(vhdxPause);
        var pauseTxId = Guid.NewGuid();
        var pauseWal = vhdxPause + UndoJournal.DefaultFileExtension;
        var pauseCpPath = ShrinkResumeCheckpoint.GetDefaultPath(vhdxPause);
        long payloadEnd;
        long sealedLen;
        ulong pauseSeq;
        Guid pauseFileGuid;
        Guid pauseDataGuid;
        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPause))
        {
            pauseSeq = ro.ActiveHeader.SequenceNumber;
            pauseFileGuid = ro.ActiveHeader.FileWriteGuid;
            pauseDataGuid = ro.ActiveHeader.DataWriteGuid;
        }
        using (var j = UndoJournal.Create(
            pauseWal,
            (ulong)pauseOrigBytes.Length,
            targetVhdxPath: vhdxPause,
            transactionId: pauseTxId,
            targetFileIdentity: pauseFid))
        {
            j.RecordPreImage(4096, pauseOrigBytes.AsSpan(4096, 512));
            payloadEnd = j.CurrentValidLengthBytes;
            j.SealAndFlush();
            sealedLen = j.CurrentValidLengthBytes;
        }
        Assert.Equal(payloadEnd + 28L, sealedLen);

        var pauseCp = new ShrinkResumeCheckpoint(
            Version: ShrinkResumeCheckpoint.CurrentVersion,
            VhdxPath: vhdxPause,
            TargetVirtualDiskSizeBytes: 64UL * 1024 * 1024,
            ReclaimExcessMetadataPools: true,
            ReclaimFreeLowRegionVhdxBlocks: true,
            CompactHostVhdxFile: false,
            UndoJournalPath: pauseWal,
            UndoJournalValidLengthBytes: sealedLen,
            Phase: ShrinkResumePhase.Stage1RelocatingContainers,
            ExpectedSequenceNumber: pauseSeq,
            ExpectedFileWriteGuid: pauseFileGuid,
            ExpectedDataWriteGuid: pauseDataGuid,
            ExpectedHostFileLength: (ulong)pauseOrigBytes.Length,
            RelocationPlan: [],
            CompletedContainerCount: 0,
            Stage2TotalBlocksToMove: 0,
            Stage2CompletedBlocksMoved: 0,
            WasAlreadyAttached: false,
            OriginalMountPaths: [],
            WasAutoAttach: false,
            WasTrustedDevDrive: false,
            OriginalVirtualDiskSizeBytes: 128UL * 1024 * 1024,
            OriginalHostFileSizeBytes: (ulong)pauseOrigBytes.Length,
            CreatedUtc: DateTimeOffset.UtcNow,
            UpdatedUtc: DateTimeOffset.UtcNow,
            TransactionId: pauseTxId,
            TargetVolumeSerial: pauseFid.VolumeSerialNumber,
            TargetFileIdLow: pauseFid.FileIdLow,
            TargetFileIdHigh: pauseFid.FileIdHigh,
            RequiredUndoJournalLengthBytes: sealedLen);
        ShrinkResumeCheckpoint.SaveAtomic(pauseCpPath, pauseCp);

        var tracker = new ReFsInPlaceShrinker.WalWatermarkTracker(sealedLen);
        long? observedCallbackLen = null;
        using (var reopened = UndoJournal.OpenForAppend(
            pauseWal,
            vhdxPause,
            expectedValidLength: sealedLen,
            expectedTargetFileIdentity: pauseFid,
            expectedTransactionId: pauseTxId,
            onBeforeUnsealPauseSeal: unsealedLen =>
            {
                observedCallbackLen = unsealedLen;
                // WAL still has the 28-byte seal on disk when callback runs (crash-safe ordering!)
                Assert.Equal(sealedLen, new FileInfo(pauseWal).Length);
                var updated = pauseCp with
                {
                    UndoJournalValidLengthBytes = unsealedLen,
                    RequiredUndoJournalLengthBytes = unsealedLen,
                    UpdatedUtc = DateTimeOffset.UtcNow
                };
                ShrinkResumeCheckpoint.SaveAtomic(pauseCpPath, updated);
                tracker.ResetAfterUnseal(unsealedLen);
            }))
        {
            Assert.Equal(payloadEnd, reopened.CurrentValidLengthBytes);
        }
        Assert.Equal(payloadEnd, observedCallbackLen);
        Assert.Equal(payloadEnd, tracker.CurrentRequiredWalBytes);

        // Even if process aborts immediately after unseal before writing any new WAL frame, RecoveryService succeeds!
        var recPause = new RecoveryService(vhdx: new DetachedStubVirtualDiskService());
        var scanAfterUnseal = recPause.Scan(pauseWal);
        var discAfterUnseal = Assert.Single(scanAfterUnseal.UndoJournalsOrEmpty);
        Assert.False(discAfterUnseal.NeedsManualReview);
        Assert.True(discAfterUnseal.NeedsRollback);
        Assert.Equal(1, recPause.RollbackUndoJournal(pauseWal, deleteJournalAfterRollback: true));
        Assert.False(File.Exists(pauseCpPath));

        // 3. R4-01 seam: Stage1IsolatingTarget anchor preserved after rename-back dir flush failed (file already at
        //    originalPath while IsolatedWorkingVhdxPath is non-null) -> RestoreIsolatedCheckpoint MUST flush parent
        //    dir before deleting anchor (preserving anchor if flush still fails)!
        var r401Dir = Path.Combine(_tempDir, "seam7-r401");
        Directory.CreateDirectory(r401Dir);
        var r401Orig = Path.Combine(r401Dir, "r401-orig.vhdx");
        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(r401Orig, 128UL * 1024 * 1024, Dynamic: true));
        var r401Tx = Guid.NewGuid();
        var r401Iso = FileIdentityHelper.GetIsolatedWorkingPath(r401Orig, r401Tx);
        var r401CpPath = ShrinkResumeCheckpoint.GetDefaultPath(r401Orig);
        using (var ro = VhdxRawDisk.OpenReadOnly(r401Orig))
        {
            var r401Anchor = new ShrinkResumeCheckpoint(
                Version: ShrinkResumeCheckpoint.CurrentVersion,
                VhdxPath: r401Orig,
                TargetVirtualDiskSizeBytes: 64UL * 1024 * 1024,
                ReclaimExcessMetadataPools: true,
                ReclaimFreeLowRegionVhdxBlocks: true,
                CompactHostVhdxFile: false,
                UndoJournalPath: r401Orig + UndoJournal.DefaultFileExtension,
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
                TransactionId: r401Tx,
                TargetVolumeSerial: ro.FileIdentity.VolumeSerialNumber,
                TargetFileIdLow: ro.FileIdentity.FileIdLow,
                TargetFileIdHigh: ro.FileIdentity.FileIdHigh,
                IsolatedWorkingVhdxPath: r401Iso);
            ShrinkResumeCheckpoint.SaveAtomic(r401CpPath, r401Anchor);
        }

        var prevFlushOverride = FileIdentityHelper.DirectoryFlushOverrideForTest;
        var flushAttempts = 0;
        try
        {
            FileIdentityHelper.DirectoryFlushOverrideForTest = dir =>
            {
                if (string.Equals(Path.GetFullPath(dir), Path.GetFullPath(r401Dir), StringComparison.OrdinalIgnoreCase))
                {
                    flushAttempts++;
                    return flushAttempts > 1; // Fail first flush, succeed second!
                }
                return true;
            };

            var recR401 = new RecoveryService(vhdx: new DetachedStubVirtualDiskService());
            Assert.Throws<IOException>(() => recR401.RestoreIsolatedCheckpoint(r401CpPath));
            Assert.Equal(1, flushAttempts);
            Assert.True(File.Exists(r401CpPath), "Anchor MUST be preserved when R4-01 parent directory flush fails!");

            var restoredR401 = recR401.RestoreIsolatedCheckpoint(r401CpPath);
            Assert.Equal(Path.GetFullPath(r401Orig), Path.GetFullPath(restoredR401));
            Assert.Equal(2, flushAttempts);
            Assert.False(File.Exists(r401CpPath));
        }
        finally
        {
            FileIdentityHelper.DirectoryFlushOverrideForTest = prevFlushOverride;
        }
    }

    // -------------------------------------------------------------------------
    // Minimal focused test doubles
    // -------------------------------------------------------------------------

    private sealed class DetachedStubVirtualDiskService : IVirtualDiskService
    {
        public VirtualDiskInfo GetInfo(string path) => throw new NotSupportedException();
        public string? TryGetPhysicalPath(string path) => null;
        public string Attach(string path, VirtualDiskAttachOptions? options = null) => throw new NotSupportedException();
        public void Detach(string path) { }
        public void CreateVhdx(VirtualDiskCreateOptions options) => throw new NotSupportedException();
        public VirtualDiskCompactResult Compact(string path, bool zeroScan = true) => throw new NotSupportedException();
        public VirtualDiskResizeResult Resize(string path, ulong? newSizeBytes = null, bool resizeToSmallestSafe = false, bool allowUnsafeVirtualSize = false) => throw new NotSupportedException();
    }

    private sealed class AttachedTrackingVirtualDiskService(string attachedPath) : IVirtualDiskService
    {
        private bool _attached = true;
        public int DetachCallCount { get; private set; }

        public VirtualDiskInfo GetInfo(string path) => new(
            path, VirtualDiskFormat.Vhdx, VirtualDiskAllocationType.Dynamic, 64UL * 1024 * 1024, 4096, 4096, 32 * 1024 * 1024, 512, 4096, Guid.Empty, Guid.Empty, true, _attached, null, null);

        public string? TryGetPhysicalPath(string path) =>
            _attached && string.Equals(Path.GetFullPath(path), Path.GetFullPath(attachedPath), StringComparison.OrdinalIgnoreCase)
                ? @"\\.\PhysicalDrive9"
                : null;

        public VirtualDiskAttachStatus GetAttachStatus(string path) =>
            TryGetPhysicalPath(path) is { } p
                ? new VirtualDiskAttachStatus(VirtualDiskAttachQueryState.Attached, p)
                : new VirtualDiskAttachStatus(VirtualDiskAttachQueryState.Detached, null);

        public string Attach(string path, VirtualDiskAttachOptions? options = null)
        {
            _attached = true;
            return @"\\.\PhysicalDrive9";
        }

        public void Detach(string path)
        {
            DetachCallCount++;
            _attached = false;
        }

        public void CreateVhdx(VirtualDiskCreateOptions options) => throw new NotSupportedException();
        public VirtualDiskCompactResult Compact(string path, bool zeroScan = true) => new(path, 4096, 4096, 4096, 4096, TimeSpan.Zero, "stub");
        public VirtualDiskResizeResult Resize(string path, ulong? newSizeBytes = null, bool resizeToSmallestSafe = false, bool allowUnsafeVirtualSize = false) => throw new NotSupportedException();
    }

    private sealed class CheckedOnlineStubVolumeService(string volGuid, bool failOnline) : IVolumeService
    {
        public bool CheckedOnlineCalled { get; private set; }
        public IReadOnlyCollection<string>? LastExpectedVolumeGuids { get; private set; }

        public uint ParseDiskNumber(string physicalDrivePath) => 9;
        public DiskLayoutInfo GetDiskLayout(uint diskNumber) => throw new NotSupportedException();
        public IReadOnlyList<VolumeInfo> EnumerateVolumesForDisk(uint diskNumber, bool queryDevDrive = true) =>
            [new VolumeInfo(volGuid, [@"Z:\"], diskNumber, 0, 64L * 1024 * 1024, "ReFS", "Test", 1, 4096, 64UL * 1024 * 1024, 60UL * 1024 * 1024, null)];
        public VolumeInfo? GetVolumeInfo(string volumeOrRootPath, bool queryDevDrive = true) => EnumerateVolumesForDisk(9).First();
        public DevDriveStatus QueryDevDriveStatus(string? volumePath = null) => new(true, false, false, string.Empty);
        public IReadOnlyList<AutoAttachVirtualDiskEntry> GetAutoAttachVirtualDisks() => Array.Empty<AutoAttachVirtualDiskEntry>();
        public AutoAttachVirtualDiskEntry? FindAutoAttachEntry(string vhdxPath) => null;
        public int CleanupStaleAutoAttachEntries(string vhdxPath, Guid? activeVirtualDiskId = null) => 0;
        public VolumeInfo InitializePartitionAndFormat(FormatDiskRequest request, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public string ReTrimVolume(string volumeGuidOrDrivePath, CancellationToken cancellationToken = default) => string.Empty;
        public void FlushAndDismountVolume(string volumeGuidPath) { }
        public void FlushAndDismountVolume(string volumeGuidPath, bool forceDismount) { }
        public VolumeDismountState FlushAndDismountVolumeTracked(string volumeGuidPath, bool forceDismount = false, ForceDismountSafetyContext? safetyContext = null) =>
            new(volumeGuidPath, true, !forceDismount, true, forceDismount, 9);
        public IReadOnlyList<VolumeOnlineOutcome> EnsureDiskVolumesOnlineChecked(uint diskNumber, IReadOnlyCollection<string>? expectedVolumeGuids, bool requireAtLeastOneVolume = true)
        {
            CheckedOnlineCalled = true;
            LastExpectedVolumeGuids = expectedVolumeGuids;
            return failOnline
                ? [new VolumeOnlineOutcome(volGuid, OnlineSucceeded: false, Win32ErrorCode: 21, Diagnostic: "Simulated online failure")]
                : [new VolumeOnlineOutcome(volGuid, OnlineSucceeded: true)];
        }
        public PartitionSupportedSizeRange GetPartitionSupportedSize(uint diskNumber, uint partitionNumber, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public void ResizePartition(uint diskNumber, uint partitionNumber, ulong newSizeBytes, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public void TrustDevDrive(string volumePath, bool forceDismount = false, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public void AddMountPoint(string mountPointPath, string volumeGuidPath) => throw new NotSupportedException();
        public void RemoveMountPoint(string mountPointPath) => throw new NotSupportedException();
    }

    private sealed class TwoVolumeStubVolumeService(string volA, string volB) : IVolumeService
    {
        public uint ParseDiskNumber(string physicalDrivePath) => 9;
        public DiskLayoutInfo GetDiskLayout(uint diskNumber) => throw new NotSupportedException();
        public IReadOnlyList<VolumeInfo> EnumerateVolumesForDisk(uint diskNumber, bool queryDevDrive = true) =>
        [
            new VolumeInfo(volA, [@"X:\"], diskNumber, 0, 64L * 1024 * 1024, "ReFS", "VolA", 1, 4096, 64UL * 1024 * 1024, 60UL * 1024 * 1024, null),
            new VolumeInfo(volB, [@"Y:\"], diskNumber, 64L * 1024 * 1024, 64L * 1024 * 1024, "ReFS", "VolB", 2, 4096, 64UL * 1024 * 1024, 60UL * 1024 * 1024, null)
        ];
        public VolumeInfo? GetVolumeInfo(string volumeOrRootPath, bool queryDevDrive = true) => EnumerateVolumesForDisk(9).First();
        public DevDriveStatus QueryDevDriveStatus(string? volumePath = null) => new(true, false, false, string.Empty);
        public IReadOnlyList<AutoAttachVirtualDiskEntry> GetAutoAttachVirtualDisks() => Array.Empty<AutoAttachVirtualDiskEntry>();
        public AutoAttachVirtualDiskEntry? FindAutoAttachEntry(string vhdxPath) => null;
        public int CleanupStaleAutoAttachEntries(string vhdxPath, Guid? activeVirtualDiskId = null) => 0;
        public VolumeInfo InitializePartitionAndFormat(FormatDiskRequest request, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public string ReTrimVolume(string volumeGuidOrDrivePath, CancellationToken cancellationToken = default) => string.Empty;
        public void FlushAndDismountVolume(string volumeGuidPath) { }
        public void FlushAndDismountVolume(string volumeGuidPath, bool forceDismount) { }
        public VolumeDismountState FlushAndDismountVolumeTracked(string volumeGuidPath, bool forceDismount = false, ForceDismountSafetyContext? safetyContext = null) =>
            new(volumeGuidPath, true, !forceDismount, true, forceDismount, 9);
        public PartitionSupportedSizeRange GetPartitionSupportedSize(uint diskNumber, uint partitionNumber, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public void ResizePartition(uint diskNumber, uint partitionNumber, ulong newSizeBytes, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public void TrustDevDrive(string volumePath, bool forceDismount = false, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public void AddMountPoint(string mountPointPath, string volumeGuidPath) => throw new NotSupportedException();
        public void RemoveMountPoint(string mountPointPath) => throw new NotSupportedException();
    }

    private sealed class CleanStubLockInspector : IVolumeLockInspector
    {
        public VolumeOccupancyReport InspectVolumeOccupancy(VolumeInfo volume) =>
            InspectVolumeOccupancy(volume, stagingDirectory: null, probeActiveVolumeLock: false);

        public VolumeOccupancyReport InspectVolumeOccupancy(VolumeInfo volume, string? stagingDirectory = null) =>
            InspectVolumeOccupancy(volume, stagingDirectory, probeActiveVolumeLock: false);

        public VolumeOccupancyReport InspectVolumeOccupancy(VolumeInfo volume, string? stagingDirectory, bool probeActiveVolumeLock, CancellationToken cancellationToken = default) =>
            new(
                TargetPath: volume.PrimaryDriveLetter ?? volume.VolumeGuidPath,
                LockProbeStatus: VolumeLockProbeStatus.Free,
                OccupyingProcesses: Array.Empty<OccupyingProcessInfo>(),
                DiagnosticMessage: "Clean",
                VolumeGuidPath: volume.VolumeGuidPath,
                MountPaths: volume.MountPaths,
                CanForceDismount: true);

        public IReadOnlyList<OccupyingProcessInfo> GetFileLockingProcesses(IReadOnlyList<string> filePaths) => Array.Empty<OccupyingProcessInfo>();
    }

    private sealed class MultiVolumeStubLockInspector(IReadOnlyDictionary<string, IReadOnlyList<OccupyingProcessInfo>> occupiersByVolume) : IVolumeLockInspector
    {
        public VolumeOccupancyReport InspectVolumeOccupancy(VolumeInfo volume) =>
            InspectVolumeOccupancy(volume, stagingDirectory: null, probeActiveVolumeLock: false);

        public VolumeOccupancyReport InspectVolumeOccupancy(VolumeInfo volume, string? stagingDirectory = null) =>
            InspectVolumeOccupancy(volume, stagingDirectory, probeActiveVolumeLock: false);

        public VolumeOccupancyReport InspectVolumeOccupancy(VolumeInfo volume, string? stagingDirectory, bool probeActiveVolumeLock, CancellationToken cancellationToken = default)
        {
            occupiersByVolume.TryGetValue(volume.VolumeGuidPath, out var procs);
            procs ??= Array.Empty<OccupyingProcessInfo>();
            return new VolumeOccupancyReport(
                TargetPath: volume.PrimaryDriveLetter ?? volume.VolumeGuidPath,
                LockProbeStatus: procs.Count > 0 ? VolumeLockProbeStatus.InUse : VolumeLockProbeStatus.Free,
                OccupyingProcesses: procs,
                DiagnosticMessage: null,
                VolumeGuidPath: volume.VolumeGuidPath,
                MountPaths: volume.MountPaths,
                CanForceDismount: true);
        }

        public IReadOnlyList<OccupyingProcessInfo> GetFileLockingProcesses(IReadOnlyList<string> filePaths) => Array.Empty<OccupyingProcessInfo>();
    }

    private sealed class Stage2ThrowingStubOrchestrator(Stage2CompactionFailedException exceptionToThrow) : IShrinkOrchestrator
    {
        public VhdxInspectionReport Inspect(string vhdxPath, bool attachReadOnlyIfDetached = false) =>
            new(new VirtualDiskInfo(vhdxPath, VirtualDiskFormat.Vhdx, VirtualDiskAllocationType.Dynamic, 64UL * 1024 * 1024, 4096, 4096, 32 * 1024 * 1024, 512, 4096, Guid.Empty, Guid.Empty, true, false, null, null),
                false, null, null, Array.Empty<VolumeInfo>(), null);

        public VhdxLockInspectionReport InspectLocks(string vhdxOrVolumePath, string? stagingDirectory = null) =>
            InspectLocks(vhdxOrVolumePath, stagingDirectory, probeActiveVolumeLock: false);

        public VhdxLockInspectionReport InspectLocks(string vhdxOrVolumePath, string? stagingDirectory, bool probeActiveVolumeLock) =>
            new(vhdxOrVolumePath, vhdxOrVolumePath, true, @"\\.\PhysicalDrive9", false, false, Array.Empty<VolumeOccupancyReport>(),
                [new OccupyingProcessInfo(7777, "pwsh", "PowerShell", null, "KernelHandle", IsSystemOrCritical: false, HandleCount: 1, TotalMatchedHandles: 1, CreationTimeFileTime: 133812345678901237L)],
                Array.Empty<VolumeOccupancyReason>(), 0, Array.Empty<UninspectableProcessInfo>(), false, true, true, Array.Empty<string>());

        public TerminatedProcessOutcome TerminateOccupyingProcess(string vhdxOrVolumePath, TerminateProcessTarget target, string? stagingDirectory = null, CancellationToken cancellationToken = default) =>
            throw exceptionToThrow;

        public DetachWorkflowResult DetachVhdx(DetachWorkflowOptions options, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public CompactPlan PlanCompact(CompactWorkflowOptions options, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public CompactWorkflowResult Compact(CompactWorkflowOptions options, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public ShrinkPlan PlanShrink(ShrinkWorkflowOptions options, CancellationToken cancellationToken = default) =>
            new(options.VhdxPath, Inspect(options.VhdxPath), ShrinkStrategy.ReFsInPlace, ShrinkStrategy.ReFsInPlace,
                64UL * 1024 * 1024, 4096, options.TargetVirtualSizeBytes, null, null, false, false, false, false, false,
                Path.GetDirectoryName(options.VhdxPath)!, Path.GetDirectoryName(options.VhdxPath)!, null,
                Array.Empty<OccupyingProcessInfo>(), Array.Empty<PlanBlocker>(), Array.Empty<PlanWarning>(), ["Shrink"]);

        public ShrinkWorkflowResult Shrink(ShrinkWorkflowOptions options, IProgress<MigrationProgress>? progress = null, CancellationToken cancellationToken = default) =>
            throw exceptionToThrow;

        public ShrinkWorkflowResult ResumeShrink(ResumeWorkflowOptions options, IProgress<MigrationProgress>? progress = null, CancellationToken cancellationToken = default) =>
            throw exceptionToThrow;
    }

    private sealed class CapturingTerminateStubOrchestrator(
        string vhdxPath,
        string volGuid,
        Action<TerminateProcessTarget> onTerminate) : IShrinkOrchestrator
    {
        public VhdxInspectionReport Inspect(string path, bool attachReadOnlyIfDetached = false) =>
            new(new VirtualDiskInfo(path, VirtualDiskFormat.Vhdx, VirtualDiskAllocationType.Dynamic, 64UL * 1024 * 1024, 4096, 4096, 32 * 1024 * 1024, 512, 4096, Guid.Empty, Guid.Empty, true, true, null, null),
                true, @"\\.\PhysicalDrive9", null, Array.Empty<VolumeInfo>(), null);

        public VhdxLockInspectionReport InspectLocks(string vhdxOrVolumePath, string? stagingDirectory = null) =>
            InspectLocks(vhdxOrVolumePath, stagingDirectory, probeActiveVolumeLock: false);

        public VhdxLockInspectionReport InspectLocks(string vhdxOrVolumePath, string? stagingDirectory, bool probeActiveVolumeLock)
        {
            var proc = new OccupyingProcessInfo(7777, "pwsh", "PowerShell", null, "KernelHandle", IsSystemOrCritical: false, HandleCount: 1, TotalMatchedHandles: 1, CreationTimeFileTime: 133812345678901237L);
            var volReport = new VolumeOccupancyReport(
                TargetPath: volGuid,
                LockProbeStatus: VolumeLockProbeStatus.InUse,
                OccupyingProcesses: [proc],
                DiagnosticMessage: "in use",
                VolumeGuidPath: volGuid,
                MountPaths: [@"Z:\"],
                CanForceDismount: true);
            return new VhdxLockInspectionReport(vhdxOrVolumePath, vhdxPath, true, @"\\.\PhysicalDrive9", false, false, [volReport], [proc],
                Array.Empty<VolumeOccupancyReason>(), 0, Array.Empty<UninspectableProcessInfo>(), false, true, true, Array.Empty<string>());
        }

        public TerminatedProcessOutcome TerminateOccupyingProcess(string vhdxOrVolumePath, TerminateProcessTarget target, string? stagingDirectory = null, CancellationToken cancellationToken = default)
        {
            onTerminate(target);
            return new TerminatedProcessOutcome(target.ProcessId, target.ExpectedProcessName ?? "pwsh", true, "Terminated", target.CreationTimeFileTime);
        }

        public DetachWorkflowResult DetachVhdx(DetachWorkflowOptions options, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public CompactPlan PlanCompact(CompactWorkflowOptions options, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public CompactWorkflowResult Compact(CompactWorkflowOptions options, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public ShrinkPlan PlanShrink(ShrinkWorkflowOptions options, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public ShrinkWorkflowResult Shrink(ShrinkWorkflowOptions options, IProgress<MigrationProgress>? progress = null, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public ShrinkWorkflowResult ResumeShrink(ResumeWorkflowOptions options, IProgress<MigrationProgress>? progress = null, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    private sealed class SeamNoOpNativeServices : IAppNativeServices
    {
        public Task<string?> PickVhdxFileAsync(string? initialDirectory = null) => Task.FromResult<string?>(null);
        public Task<string?> PickDirectoryAsync(string? initialDirectory = null) => Task.FromResult<string?>(null);
        public void RevealInExplorer(string fullPath) { }
        public string GetSystemTheme() => "dark";
        public void ApplyTitleBarTheme(string theme) { }
    }
}
