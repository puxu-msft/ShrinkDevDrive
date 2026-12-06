using System.Collections.Concurrent;
using System.Text.Json;
using ShrinkDevDrive.App.Bridge;
using ShrinkDevDrive.Core.InPlace;
using ShrinkDevDrive.Core.InPlace.ReFs;
using ShrinkDevDrive.Core.InPlace.Vhdx;
using ShrinkDevDrive.Core.Ipc;
using ShrinkDevDrive.Core.Migration;
using ShrinkDevDrive.Core.VirtualDisk;
using ShrinkDevDrive.Core.Volume;
using ShrinkDevDrive.Tests.Infrastructure;

namespace ShrinkDevDrive.Tests;

public sealed class AppBridgeDispatcherTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _activeTxDir;
    private readonly string _lockDir;
    private readonly string? _prevActiveTxDir;
    private readonly string? _prevLockDir;

    public AppBridgeDispatcherTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"ShrinkDevDrive-BridgeTest-{Guid.NewGuid():N}");
        _activeTxDir = Path.Combine(_tempDir, "active-tx");
        _lockDir = Path.Combine(_tempDir, "locks");
        Directory.CreateDirectory(_tempDir);
        Directory.CreateDirectory(_activeTxDir);
        Directory.CreateDirectory(_lockDir);
        _prevActiveTxDir = FileIdentityHelper.ActiveTransactionIndexDirectoryOverrideForTest;
        _prevLockDir = CrossProcessTargetLease.LockDirectoryOverrideForTest;
        FileIdentityHelper.ActiveTransactionIndexDirectoryOverrideForTest = _activeTxDir;
        CrossProcessTargetLease.LockDirectoryOverrideForTest = _lockDir;
    }

    public void Dispose()
    {
        CrossProcessTargetLease.LockDirectoryOverrideForTest = _prevLockDir;
        FileIdentityHelper.ActiveTransactionIndexDirectoryOverrideForTest = _prevActiveTxDir;
        if (Directory.Exists(_tempDir))
        {
            try { Directory.Delete(_tempDir, recursive: true); } catch { /* ignore */ }
        }
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public async Task Dispatcher_HandlesNativeActions_EnforcesRevealWhitelist_AndValidatesPrivilegeDecisions()
    {
        var outbound = new ConcurrentQueue<BridgeOutboundMessage>();
        var native = new FakeAppNativeServices
        {
            PickedVhdx = @"D:\Dev\Test.vhdx",
            PickedDirectory = @"D:\Staging"
        };

        using var dispatcher = new AppBridgeDispatcher(
            postMessageJson: json => outbound.Enqueue(JsonSerializer.Deserialize<BridgeOutboundMessage>(json, IpcFrameCodec.JsonOptions)!),
            nativeServices: native);

        // 1. Elevation routing rules
        Assert.False(AppBridgeDispatcher.ShouldElevateInspect(attachReadOnly: false));
        Assert.True(AppBridgeDispatcher.ShouldElevateInspect(attachReadOnly: true));
        Assert.False(AppBridgeDispatcher.ShouldElevateInspectLocks(useElevatedWorker: false));
        Assert.True(AppBridgeDispatcher.ShouldElevateInspectLocks(useElevatedWorker: true));
        Assert.True(AppBridgeDispatcher.ShouldElevateDetach());
        Assert.False(AppBridgeDispatcher.ShouldElevateCompact(reTrimBeforeCompact: false, isCurrentlyAttached: false));
        Assert.True(AppBridgeDispatcher.ShouldElevateCompact(reTrimBeforeCompact: true, isCurrentlyAttached: false));
        Assert.True(AppBridgeDispatcher.ShouldElevateCompact(reTrimBeforeCompact: false, isCurrentlyAttached: true));

        // 1b. inspectLocks on detached temp VHDX returns structured report non-elevated
        var detachedVhdx = Path.Combine(_tempDir, "bridge-locks.vhdx");
        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(detachedVhdx, 64UL * 1024 * 1024, Dynamic: true));
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("r-locks", "inspectLocks", IpcFrameCodec.SerializePayloadToElement(new BridgeInspectLocksPayload(detachedVhdx, UseElevatedWorker: false))),
            IpcFrameCodec.JsonOptions));
        var locksResp = Assert.Single(outbound, m => m.RequestId == "r-locks");
        Assert.True(locksResp.Ok, locksResp.ErrorMessage);
        Assert.False(locksResp.Data!.Value.GetProperty("isAttached").GetBoolean());

        // 1c. terminateProcess without host confirmation snapshot is rejected (SR-20)
        var selfCreation = (ProcessSafetyGuard.TryGetProcessCreationTimeFileTime(Environment.ProcessId) ?? 1L).ToString(System.Globalization.CultureInfo.InvariantCulture);
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("r-term-self", "terminateProcess", IpcFrameCodec.SerializePayloadToElement(new BridgeTerminateProcessPayload(detachedVhdx, Environment.ProcessId, selfCreation))),
            IpcFrameCodec.JsonOptions));
        var termResp = Assert.Single(outbound, m => m.RequestId == "r-term-self");
        Assert.False(termResp.Ok);
        Assert.Equal("CONFIRMATION_SNAPSHOT_REQUIRED", termResp.ErrorCode);

        // 2. Native picker + theme actions
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(new BridgeRequest("r1", "pickVhdxFile"), IpcFrameCodec.JsonOptions));
        var r1 = Assert.Single(outbound, m => m.RequestId == "r1");
        Assert.True(r1.Ok);
        Assert.Equal(@"D:\Dev\Test.vhdx", r1.Data!.Value.GetProperty("path").GetString());

        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("r2", "setTitleBarTheme", IpcFrameCodec.SerializePayloadToElement(new BridgeThemePayload("dark"))),
            IpcFrameCodec.JsonOptions));
        Assert.Equal("dark", native.AppliedTitleBarTheme);

        // 3. RevealInExplorer whitelist: blocks .exe, allows .vhdx & directory
        var badExe = Path.Combine(_tempDir, "calc.exe");
        var goodVhdx = Path.Combine(_tempDir, "disk.vhdx");
        File.WriteAllText(badExe, "MZ");
        File.WriteAllText(goodVhdx, "VHDX");

        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("r3", "revealInExplorer", IpcFrameCodec.SerializePayloadToElement(new BridgeRevealPayload(badExe))),
            IpcFrameCodec.JsonOptions));
        var r3 = Assert.Single(outbound, m => m.RequestId == "r3");
        Assert.False(r3.Ok);
        Assert.Equal("INVALID_INPUT", r3.ErrorCode);
        Assert.Null(native.RevealedPath);

        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("r4", "revealInExplorer", IpcFrameCodec.SerializePayloadToElement(new BridgeRevealPayload(goodVhdx))),
            IpcFrameCodec.JsonOptions));
        var r4 = Assert.Single(outbound, m => m.RequestId == "r4");
        Assert.True(r4.Ok);
        Assert.Equal(Path.GetFullPath(goodVhdx), native.RevealedPath);

        // 4. Unknown action & malformed JSON return structured errors
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(new BridgeRequest("r5", "execArbitraryShell"), IpcFrameCodec.JsonOptions));
        var r5 = Assert.Single(outbound, m => m.RequestId == "r5");
        Assert.False(r5.Ok);
        Assert.Equal("UNKNOWN_ACTION", r5.ErrorCode);

        await dispatcher.HandleRawMessageAsync("{not-valid-json");
        Assert.Contains(outbound, m => m.ErrorCode == "INVALID_JSON");
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public async Task Dispatcher_EndToEndWithRealCompiledWorker_InspectsCompactsAndRecoversOverNamedPipe()
    {
        var workerExe = Path.Combine(AppContext.BaseDirectory, "shrinkdevdrive.exe");
        Assert.True(File.Exists(workerExe), $"Expected shrinkdevdrive.exe at '{workerExe}'.");

        var vhdxPath = Path.Combine(_tempDir, "bridge-e2e.vhdx");
        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 1UL * 1024 * 1024 * 1024, Dynamic: true));

        var outbound = new ConcurrentQueue<BridgeOutboundMessage>();
        using var dispatcher = new AppBridgeDispatcher(
            postMessageJson: json => outbound.Enqueue(JsonSerializer.Deserialize<BridgeOutboundMessage>(json, IpcFrameCodec.JsonOptions)!),
            nativeServices: new FakeAppNativeServices(),
            workerExecutablePath: workerExe,
            tokenDirectory: Path.Combine(_tempDir, "tokens"));

        // 1. Non-elevated inspect
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("req-inspect", "inspect", IpcFrameCodec.SerializePayloadToElement(new BridgeInspectPayload(vhdxPath, AttachReadOnly: false))),
            IpcFrameCodec.JsonOptions));

        var inspectMsg = Assert.Single(outbound, m => m.Type == "response" && m.RequestId == "req-inspect");
        Assert.True(inspectMsg.Ok, inspectMsg.ErrorMessage);
        Assert.Equal(1UL * 1024 * 1024 * 1024,
            inspectMsg.Data!.Value.GetProperty("report").GetProperty("diskInfo").GetProperty("virtualSizeBytes").GetUInt64());

        // 2. PlanCompact -> host issues one-time ConfirmationSnapshotId -> Compact routed through real shrinkdevdrive.exe worker over Named Pipe
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("req-plan-compact", "planCompact", IpcFrameCodec.SerializePayloadToElement(new BridgeCompactPayload(vhdxPath, ReTrimBeforeCompact: false, ZeroScan: true))),
            IpcFrameCodec.JsonOptions));
        var planCompactResp = Assert.Single(outbound, m => m.Type == "response" && m.RequestId == "req-plan-compact");
        Assert.True(planCompactResp.Ok, planCompactResp.ErrorMessage);
        var compactSnapId = planCompactResp.Data!.Value.GetProperty("confirmationSnapshot").GetProperty("snapshotId").GetString();
        Assert.False(string.IsNullOrWhiteSpace(compactSnapId));

        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("req-compact", "compact", IpcFrameCodec.SerializePayloadToElement(new BridgeCompactPayload(vhdxPath, ReTrimBeforeCompact: false, ZeroScan: true, ConfirmationSnapshotId: compactSnapId))),
            IpcFrameCodec.JsonOptions));

        var compactResp = Assert.Single(outbound, m => m.Type == "response" && m.RequestId == "req-compact");
        Assert.True(compactResp.Ok, compactResp.ErrorMessage);
        Assert.Contains(outbound, m => m.Type == "progress" && m.RequestId == "req-compact");
        Assert.Contains(outbound, m => m.Type == "log" && m.RequestId == "req-compact");

        // 3. Recovery scan + identity-bound manifest apply via real worker (SR-20 & SR-21)
        var recDir = Path.Combine(_tempDir, "rec");
        Directory.CreateDirectory(recDir);
        var orig = Path.Combine(recDir, "disk.vhdx");
        var staging = Path.Combine(recDir, "disk.shrink-staging-999.vhdx");
        var backup = Path.Combine(recDir, "disk.shrink-backup-20261206.vhdx");
        var journalPath = orig + ".shrink-journal.json";
        File.WriteAllText(orig, "SWAPPED-BAD");
        File.WriteAllText(backup, "ORIGINAL-GOOD");
        File.WriteAllText(journalPath, JsonSerializer.Serialize(new SwapJournal(orig, staging, backup, SwapTransactionState.Swapped, DateTimeOffset.UtcNow)));

        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("req-rec-scan", "recoverScan", IpcFrameCodec.SerializePayloadToElement(new BridgeRecoverScanPayload(recDir))),
            IpcFrameCodec.JsonOptions));
        var scanResp = Assert.Single(outbound, m => m.Type == "response" && m.RequestId == "req-rec-scan");
        Assert.True(scanResp.Ok, scanResp.ErrorMessage);
        Assert.Equal(1, scanResp.Data!.Value.GetProperty("journals").GetArrayLength());

        var recSnap = scanResp.Data!.Value.GetProperty("recoveryConfirmationSnapshot");
        var recSnapId = recSnap.GetProperty("snapshotId").GetString();
        var approvedItems = recSnap.GetProperty("approvedRecoveryItems").Deserialize<List<RecoveryApprovedItem>>(IpcFrameCodec.JsonOptions);
        Assert.NotNull(approvedItems);
        Assert.Single(approvedItems!);

        // Rollback swap journal via worker using host-issued snapshot + identity-bound manifest
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("req-rec-apply", "recoverApply", IpcFrameCodec.SerializePayloadToElement(
                new BridgeRecoverApplyPayload(
                    recDir,
                    Rollback: true,
                    CleanupStaging: false,
                    DeleteJournal: true,
                    Elevated: false,
                    ApprovedManifest: new RecoveryApprovalManifest(ApprovedItems: approvedItems),
                    ConfirmationSnapshotId: recSnapId))),
            IpcFrameCodec.JsonOptions));
        var applyResp = Assert.Single(outbound, m => m.Type == "response" && m.RequestId == "req-rec-apply");
        Assert.True(applyResp.Ok, applyResp.ErrorMessage);
        Assert.Equal("ORIGINAL-GOOD", File.ReadAllText(orig));
        Assert.True(File.Exists(staging));
        Assert.False(File.Exists(journalPath));

        // Second scan discovers restored orphan staging file -> clean up with fresh snapshot + identity-bound manifest
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("req-rec-scan2", "recoverScan", IpcFrameCodec.SerializePayloadToElement(new BridgeRecoverScanPayload(recDir))),
            IpcFrameCodec.JsonOptions));
        var scanResp2 = Assert.Single(outbound, m => m.Type == "response" && m.RequestId == "req-rec-scan2");
        Assert.True(scanResp2.Ok, scanResp2.ErrorMessage);
        var recSnap2 = scanResp2.Data!.Value.GetProperty("recoveryConfirmationSnapshot");
        var recSnapId2 = recSnap2.GetProperty("snapshotId").GetString();
        var approvedItems2 = recSnap2.GetProperty("approvedRecoveryItems").Deserialize<List<RecoveryApprovedItem>>(IpcFrameCodec.JsonOptions);
        Assert.NotNull(approvedItems2);
        Assert.Single(approvedItems2!);

        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("req-rec-clean", "recoverApply", IpcFrameCodec.SerializePayloadToElement(
                new BridgeRecoverApplyPayload(
                    recDir,
                    Rollback: false,
                    CleanupStaging: true,
                    DeleteJournal: false,
                    Elevated: false,
                    ApprovedManifest: new RecoveryApprovalManifest(ApprovedItems: approvedItems2),
                    ConfirmationSnapshotId: recSnapId2))),
            IpcFrameCodec.JsonOptions));
        var cleanResp = Assert.Single(outbound, m => m.Type == "response" && m.RequestId == "req-rec-clean");
        Assert.True(cleanResp.Ok, cleanResp.ErrorMessage);
        Assert.False(File.Exists(staging));
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public async Task AppBridgeDispatcher_ResumeElevationPolicy_And_FingerprintMismatchAndPauseHandling()
    {
        // Detached & no mount restoration -> NO elevation (zero UAC!)
        Assert.False(AppBridgeDispatcher.ShouldElevateResume(targetIsCurrentlyAttached: false, checkpointWasAlreadyAttached: false, restoreDriveLetter: true));
        Assert.False(AppBridgeDispatcher.ShouldElevateResume(targetIsCurrentlyAttached: false, checkpointWasAlreadyAttached: true, restoreDriveLetter: false));
        // Originally attached with mount restoration, or currently attached -> requires elevation
        Assert.True(AppBridgeDispatcher.ShouldElevateResume(targetIsCurrentlyAttached: false, checkpointWasAlreadyAttached: true, restoreDriveLetter: true));
        Assert.True(AppBridgeDispatcher.ShouldElevateResume(targetIsCurrentlyAttached: true, checkpointWasAlreadyAttached: false, restoreDriveLetter: false));

        var workerExe = Path.Combine(AppContext.BaseDirectory, "shrinkdevdrive.exe");
        Assert.True(File.Exists(workerExe), $"Expected shrinkdevdrive.exe at '{workerExe}'.");

        var vhdxPath = Path.Combine(_tempDir, "bridge-resume-fp.vhdx");
        var undoPath = vhdxPath + UndoJournal.DefaultFileExtension;
        var cpPath = ShrinkResumeCheckpoint.GetDefaultPath(vhdxPath);

        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 128UL * 1024 * 1024, Dynamic: true));
        using (var j = UndoJournal.Create(undoPath, (ulong)new FileInfo(vhdxPath).Length, targetVhdxPath: vhdxPath))
        {
            j.Flush();
        }

        // Write matching checkpoint first so recoverScan issues a valid resumeConfirmationSnapshot,
        // THEN mutate the VHDX header sequence before calling resume so real non-elevated worker detects RESUME_FINGERPRINT_MISMATCH!
        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            ShrinkResumeCheckpoint.SaveAtomic(cpPath, new ShrinkResumeCheckpoint(
                Version: ShrinkResumeCheckpoint.CurrentVersion,
                VhdxPath: vhdxPath,
                TargetVirtualDiskSizeBytes: 64UL * 1024 * 1024,
                ReclaimExcessMetadataPools: true,
                ReclaimFreeLowRegionVhdxBlocks: true,
                CompactHostVhdxFile: true,
                UndoJournalPath: undoPath,
                UndoJournalValidLengthBytes: new FileInfo(undoPath).Length,
                Phase: ShrinkResumePhase.Stage1RelocatingContainers,
                ExpectedSequenceNumber: ro.ActiveHeader.SequenceNumber,
                ExpectedFileWriteGuid: ro.ActiveHeader.FileWriteGuid,
                ExpectedDataWriteGuid: ro.ActiveHeader.DataWriteGuid,
                ExpectedHostFileLength: ro.HostFileSizeBytes,
                RelocationPlan: [new ReFsContainerRelocationPlan(0x10, 0x4000, 8, 2, 16384)],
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
                UpdatedUtc: DateTimeOffset.UtcNow));
        }

        var outbound = new ConcurrentQueue<BridgeOutboundMessage>();
        using var dispatcher = new AppBridgeDispatcher(
            postMessageJson: json => outbound.Enqueue(JsonSerializer.Deserialize<BridgeOutboundMessage>(json, IpcFrameCodec.JsonOptions)!),
            nativeServices: new FakeAppNativeServices(),
            workerExecutablePath: workerExe,
            tokenDirectory: Path.Combine(_tempDir, "tokens-resume"));

        // 1. pause action for unknown request returns paused=false cleanly
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("req-pause", "pause", IpcFrameCodec.SerializePayloadToElement(new BridgePausePayload("nonexistent"))),
            IpcFrameCodec.JsonOptions));
        var pauseResp = Assert.Single(outbound, m => m.Type == "response" && m.RequestId == "req-pause");
        Assert.True(pauseResp.Ok);
        Assert.False(pauseResp.Data!.Value.GetProperty("paused").GetBoolean());

        // 2. recoverScan issues one-time resumeConfirmationSnapshot for this checkpoint
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("req-resume-scan", "recoverScan", IpcFrameCodec.SerializePayloadToElement(new BridgeRecoverScanPayload(cpPath))),
            IpcFrameCodec.JsonOptions));
        var scanResumeResp = Assert.Single(outbound, m => m.Type == "response" && m.RequestId == "req-resume-scan");
        Assert.True(scanResumeResp.Ok, scanResumeResp.ErrorMessage);
        var resumeSnapId = scanResumeResp.Data!.Value.GetProperty("resumeConfirmationSnapshots").GetProperty(cpPath).GetProperty("snapshotId").GetString();
        Assert.False(string.IsNullOrWhiteSpace(resumeSnapId));

        // Mutate the VHDX header sequence number in-place (preserving FileId) so worker rejects with RESUME_FINGERPRINT_MISMATCH
        using (var rw = VhdxRawDisk.OpenReadWrite(vhdxPath))
        {
            rw.EnsurePreWriteGuidBarrier(dataContentChanging: true);
        }

        // 3. resume action runs non-elevated worker and surfaces RESUME_FINGERPRINT_MISMATCH
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("req-resume", "resume", IpcFrameCodec.SerializePayloadToElement(new BridgeResumePayload(cpPath, ConfirmationSnapshotId: resumeSnapId))),
            IpcFrameCodec.JsonOptions));
        var resumeResp = Assert.Single(outbound, m => m.Type == "response" && m.RequestId == "req-resume");
        Assert.False(resumeResp.Ok);
        Assert.Equal(ResumeFingerprintMismatchException.DefaultErrorCode, resumeResp.ErrorCode);
    }

    private sealed class FakeAppNativeServices : IAppNativeServices
    {
        public string? PickedVhdx { get; set; }
        public string? PickedDirectory { get; set; }
        public string? RevealedPath { get; private set; }
        public string AppliedTitleBarTheme { get; private set; } = "light";

        public Task<string?> PickVhdxFileAsync(string? initialDirectory = null) => Task.FromResult(PickedVhdx);
        public Task<string?> PickDirectoryAsync(string? initialDirectory = null) => Task.FromResult(PickedDirectory);
        public void RevealInExplorer(string path) => RevealedPath = path;
        public string GetSystemTheme() => AppliedTitleBarTheme;
        public void ApplyTitleBarTheme(string theme) => AppliedTitleBarTheme = theme;
    }
}
