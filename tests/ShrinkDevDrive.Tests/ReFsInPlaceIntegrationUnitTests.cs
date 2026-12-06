using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json;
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

public sealed class ReFsInPlaceIntegrationUnitTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _activeTxDir;
    private readonly string _lockDir;
    private readonly string? _prevActiveTxDir;
    private readonly string? _prevLockDir;

    public ReFsInPlaceIntegrationUnitTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"ShrinkDevDrive-InPlaceInt-{Guid.NewGuid():N}");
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
    public void ShrinkOrchestrator_ExplicitReFsInPlace_NeverSilentlyFallsBack_AndEnforcesDevDrive50GiBFloor()
    {
        var vhdxPath = Path.Combine(_tempDir, "dummy-devdrive.vhdx");
        File.WriteAllText(vhdxPath, "NOT-A-REAL-VHDX");

        var fakeVhdx = new StubVhdxService(virtualSize: 100UL * 1024 * 1024 * 1024, attached: false);
        var fakeVol = new StubVolumeService("ReFS", isDevDrive: true, isTrusted: true);

        // 1. Detached VHDX + explicit ReFsInPlace -> RequiresElevation == false, never falls back to RebuildAndMigrate, blocks REFS_INPLACE_UNSUPPORTED + DEV_DRIVE_MIN_SIZE
        var orchNonAdmin = new ShrinkOrchestrator(
            vhdx: fakeVhdx,
            volume: fakeVol,
            lockInspector: new NoLockInspector(),
            freeSpaceProvider: _ => 500UL * 1024 * 1024 * 1024,
            isAdministratorProvider: () => false);

        var planDetached = orchNonAdmin.PlanShrink(new ShrinkWorkflowOptions(
            VhdxPath: vhdxPath,
            TargetVirtualSizeBytes: 60UL * 1024 * 1024 * 1024,
            Strategy: ShrinkStrategy.ReFsInPlace));

        Assert.Equal(ShrinkStrategy.ReFsInPlace, planDetached.SelectedStrategy);
        Assert.False(planDetached.RequiresElevation);
        Assert.DoesNotContain(planDetached.Blockers, b => b.Code == "ELEVATION_REQUIRED");
        Assert.Contains(planDetached.Blockers, b => b.Code == "REFS_INPLACE_UNSUPPORTED");

        // 2. Attached Dev Drive + explicit ReFsInPlace < 50 GiB even with DowngradeDevDriveToStandardReFs=true MUST block DEV_DRIVE_MIN_SIZE!
        var fakeVhdxAttached = new StubVhdxService(virtualSize: 100UL * 1024 * 1024 * 1024, attached: true);
        var orchAdmin = new ShrinkOrchestrator(
            vhdx: fakeVhdxAttached,
            volume: fakeVol,
            lockInspector: new NoLockInspector(),
            freeSpaceProvider: _ => 500UL * 1024 * 1024 * 1024,
            isAdministratorProvider: () => true);

        var planDevDriveBelow50 = orchAdmin.PlanShrink(new ShrinkWorkflowOptions(
            VhdxPath: vhdxPath,
            TargetVirtualSizeBytes: 40UL * 1024 * 1024 * 1024,
            Strategy: ShrinkStrategy.ReFsInPlace,
            DowngradeDevDriveToStandardReFs: true));

        Assert.Equal(ShrinkStrategy.ReFsInPlace, planDevDriveBelow50.SelectedStrategy);
        Assert.True(planDevDriveBelow50.RequiresElevation);
        Assert.True(planDevDriveBelow50.DevDriveFloorApplies);
        Assert.Contains(planDevDriveBelow50.Blockers, b =>
            b.Code == "DEV_DRIVE_MIN_SIZE"
            && (b.Remediation?.Contains("--strategy rebuild --downgrade-devdrive", StringComparison.OrdinalIgnoreCase) ?? false));
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void AppBridgeDispatcher_ShouldElevateShrink_AndRevealWhitelist_HandleReFsInPlaceAndUndoFiles()
    {
        var eligibleProbe = new ReFsOfflineProbeSummary(
            IsReFs: true, Version: "3.14", ClusterSizeBytes: 4096, TotalContainers: 100, TotalClusters: 100 * 16384,
            PartitionOffsetBytes: 16 * 1024 * 1024, PartitionLengthBytes: 6400UL * 1024 * 1024,
            SupportsInPlaceShrink: true, UnsupportedReason: null, IsCleanlyDismounted: true, HasPendingVhdxLog: false,
            ChecksumsVerified: 22, ChecksumsFailed: 0, ActiveDataContainers: 2, AllocatedDataBytes: 64 * 1024 * 1024,
            EmptyContainerAllocPoolBands: 2, EmptySmallAllocPoolBands: 1, ReclaimableMetadataPoolBytes: 192 * 1024 * 1024, RedoLogBands: 4);

        var unsupportedProbe = eligibleProbe with { SupportsInPlaceShrink = false, UnsupportedReason = "64 KiB cluster" };

        // Detached + ReFsInPlace / Auto(eligible) => NO UAC!
        Assert.False(AppBridgeDispatcher.ShouldElevateShrink(ShrinkStrategy.ReFsInPlace, isCurrentlyAttached: false, eligibleProbe));
        Assert.False(AppBridgeDispatcher.ShouldElevateShrink(ShrinkStrategy.Auto, isCurrentlyAttached: false, eligibleProbe));

        // Attached OR Rebuild OR unsupported probe => Requires UAC!
        Assert.True(AppBridgeDispatcher.ShouldElevateShrink(ShrinkStrategy.ReFsInPlace, isCurrentlyAttached: true, eligibleProbe));
        Assert.True(AppBridgeDispatcher.ShouldElevateShrink(ShrinkStrategy.Auto, isCurrentlyAttached: true, eligibleProbe));
        Assert.True(AppBridgeDispatcher.ShouldElevateShrink(ShrinkStrategy.Auto, isCurrentlyAttached: false, unsupportedProbe));
        Assert.True(AppBridgeDispatcher.ShouldElevateShrink(ShrinkStrategy.RebuildAndMigrate, isCurrentlyAttached: false, eligibleProbe));

        // RevealInExplorer whitelist allows .shrink-undo
        var undoPath = Path.Combine(_tempDir, "disk.vhdx.shrink-undo");
        File.WriteAllBytes(undoPath, [1, 2, 3]);
        Assert.Equal(Path.GetFullPath(undoPath), AppBridgeDispatcher.ValidateRevealPath(undoPath));
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public async Task RecoveryService_Cli_AndAppBridgeWorker_ScanAndRollbackInPlaceUndoJournals()
    {
        var targetVhdx = Path.Combine(_tempDir, "disk-inplace.vhdx");
        var undoPath = targetVhdx + UndoJournal.DefaultFileExtension;
        var staleUndoPath = Path.Combine(_tempDir, "empty.vhdx.shrink-undo");

        var originalData = new byte[128 * 1024];
        new Random(1234).NextBytes(originalData);
        File.WriteAllBytes(targetVhdx, originalData);
        var originalSha = Convert.ToHexString(SHA256.HashData(originalData));

        // Simulate crash mid-shrink: write SDDUNDO2 journal with target path embedded, then corrupt & truncate target file
        using (var j = UndoJournal.Create(undoPath, (ulong)originalData.Length, targetVhdxPath: targetVhdx))
        {
            j.RecordPreImage(0, originalData.AsSpan(0, 16384));
            j.RecordPreImage(65536, originalData.AsSpan(65536, 65536));
            j.Flush();
        }
        using (var fs = new FileStream(targetVhdx, FileMode.Open, FileAccess.ReadWrite))
        {
            fs.Write(new byte[16384]); // zero first 16K
            fs.SetLength(65536); // truncate tail
            fs.Flush(true);
        }

        // Also create a zero-entry stale .shrink-undo to verify cleanup
        using (var stale = UndoJournal.Create(staleUndoPath, 1024, targetVhdxPath: targetVhdx))
        {
            stale.Flush();
        }

        // 1. RecoveryService.Scan discovers both undo journals with exact metadata
        var recovery = new RecoveryService();
        var scan = recovery.Scan(_tempDir);
        Assert.Equal(2, scan.UndoJournalsOrEmpty.Count);
        var active = Assert.Single(scan.UndoJournalsOrEmpty, u => u.JournalPath.Equals(undoPath, StringComparison.OrdinalIgnoreCase));
        Assert.True(active.IsHeaderValid);
        Assert.True(active.NeedsRollback);
        Assert.Equal(2, active.ValidEntryCount);
        Assert.Equal(Path.GetFullPath(targetVhdx), active.TargetVhdxPath);
        Assert.Equal((ulong)originalData.Length, active.OriginalFileLengthBytes);

        // 2. CLI recover --list --json includes undoJournals
        var listOut = new StringWriter();
        var cli = new CliApplication(stdout: listOut, stderr: new StringWriter(), isInteractiveTerminal: false);
        Assert.Equal(ExitCodes.Success, await cli.InvokeAsync(["recover", _tempDir, "--list", "--json"]));
        using (var doc = JsonDocument.Parse(listOut.ToString()))
        {
            Assert.Equal(2, doc.RootElement.GetProperty("undoJournals").GetArrayLength());
        }

        // 3. Real compiled shrinkdevdrive.exe Worker via AppBridgeDispatcher executes recoverApply (non-elevated!)
        var workerExe = Path.Combine(AppContext.BaseDirectory, "shrinkdevdrive.exe");
        Assert.True(File.Exists(workerExe));
        var outbound = new ConcurrentQueue<BridgeOutboundMessage>();
        using var dispatcher = new AppBridgeDispatcher(
            postMessageJson: json => outbound.Enqueue(JsonSerializer.Deserialize<BridgeOutboundMessage>(json, IpcFrameCodec.JsonOptions)!),
            nativeServices: new DummyNativeServices(),
            workerExecutablePath: workerExe,
            tokenDirectory: Path.Combine(_tempDir, "tokens"));

        // Preview via recoverScan to obtain host-issued one-time ConfirmationSnapshotId + identity-bound ApprovedItems (SR-20 & SR-21)
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("req-undo-scan", "recoverScan", IpcFrameCodec.SerializePayloadToElement(
                new BridgeRecoverScanPayload(_tempDir, Recursive: false))),
            IpcFrameCodec.JsonOptions));
        var scanResp = Assert.Single(outbound, m => m.Type == "response" && m.RequestId == "req-undo-scan");
        Assert.True(scanResp.Ok, scanResp.ErrorMessage);
        var recSnap = scanResp.Data!.Value.GetProperty("recoveryConfirmationSnapshot");
        var recSnapId = recSnap.GetProperty("snapshotId").GetString();
        var approvedItems = recSnap.GetProperty("approvedRecoveryItems").Deserialize<List<RecoveryApprovedItem>>(IpcFrameCodec.JsonOptions);
        Assert.NotNull(approvedItems);

        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("req-undo-apply", "recoverApply", IpcFrameCodec.SerializePayloadToElement(
                new BridgeRecoverApplyPayload(
                    _tempDir,
                    Rollback: true,
                    CleanupStaging: true,
                    DeleteJournal: true,
                    Elevated: false,
                    ApprovedManifest: new RecoveryApprovalManifest(ApprovedItems: approvedItems),
                    ConfirmationSnapshotId: recSnapId))),
            IpcFrameCodec.JsonOptions));

        var resp = Assert.Single(outbound, m => m.Type == "response" && m.RequestId == "req-undo-apply");
        Assert.True(resp.Ok, resp.ErrorMessage);
        Assert.Equal(1, resp.Data!.Value.GetProperty("rolledBackUndoJournals").GetArrayLength());
        Assert.Equal(1, resp.Data!.Value.GetProperty("cleanedUndoJournals").GetArrayLength());

        // Verify byte-for-byte restoration of target VHDX and cleanup of both undo journals!
        Assert.Equal(originalData.Length, new FileInfo(targetVhdx).Length);
        Assert.Equal(originalSha, Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(targetVhdx))));
        Assert.False(File.Exists(undoPath));
        Assert.False(File.Exists(staleUndoPath));
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public async Task CliShrink_ParsesNewInPlaceStrategyAliases_AndReclaimFlags()
    {
        var vhdxPath = Path.Combine(_tempDir, "strategy-parse.vhdx");
        File.WriteAllText(vhdxPath, "DUMMY");

        var recorded = new List<ShrinkWorkflowOptions>();
        var stubOrch = new RecordingOrchestrator(recorded);

        foreach (var (arg, expected) in new[]
        {
            ("refs-inplace", ShrinkStrategy.ReFsInPlace),
            ("ntfs-inplace", ShrinkStrategy.NativeNtfsInPlace),
            ("rebuild", ShrinkStrategy.RebuildAndMigrate),
            ("auto", ShrinkStrategy.Auto)
        })
        {
            var app = new CliApplication(orchestrator: stubOrch, stdout: new StringWriter(), stderr: new StringWriter(), isInteractiveTerminal: false);
            var code = await app.InvokeAsync(["shrink", vhdxPath, "--size", "50GiB", "--strategy", arg, "--no-reclaim-metadata-pools", "--no-reclaim-low-blocks", "--dry-run", "--json"]);
            Assert.Equal(ExitCodes.Success, code);
            Assert.Equal(expected, recorded[^1].Strategy);
            Assert.False(recorded[^1].ReclaimExcessMetadataPools);
            Assert.False(recorded[^1].ReclaimFreeLowRegionVhdxBlocks);
        }

        // Default behavior keeps both reclaim optimizations enabled
        var defaultApp = new CliApplication(orchestrator: stubOrch, stdout: new StringWriter(), stderr: new StringWriter(), isInteractiveTerminal: false);
        var defaultCode = await defaultApp.InvokeAsync(["shrink", vhdxPath, "--size", "50GiB", "--dry-run", "--json"]);
        Assert.Equal(ExitCodes.Success, defaultCode);
        Assert.True(recorded[^1].ReclaimExcessMetadataPools);
        Assert.True(recorded[^1].ReclaimFreeLowRegionVhdxBlocks);
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void RecoveryService_ScansResumeCheckpoints_ValidatesFingerprints_AndProtectsUndoJournalsOnCleanup()
    {
        var vhdxPath = Path.Combine(_tempDir, "cp-scan.vhdx");
        var undoPath = vhdxPath + UndoJournal.DefaultFileExtension;
        var cpPath = ShrinkResumeCheckpoint.GetDefaultPath(vhdxPath);

        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 128UL * 1024 * 1024, Dynamic: true));
        var origBytes = File.ReadAllBytes(vhdxPath);
        long undoValidLen;
        using (var j = UndoJournal.Create(undoPath, (ulong)origBytes.Length, targetVhdxPath: vhdxPath))
        {
            j.RecordPreImage(0, origBytes.AsSpan(0, 4096));
            j.Flush();
            undoValidLen = j.CurrentValidLengthBytes;
        }

        ShrinkResumeCheckpoint baseCp;
        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            baseCp = new ShrinkResumeCheckpoint(
                Version: ShrinkResumeCheckpoint.CurrentVersion,
                VhdxPath: vhdxPath,
                TargetVirtualDiskSizeBytes: 64UL * 1024 * 1024,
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
                RelocationPlan:
                [
                    new ReFsContainerRelocationPlan(0x10, 0x4000, 8, 2, 16384),
                    new ReFsContainerRelocationPlan(0x11, 0x4000, 9, 3, 16384)
                ],
                CompletedContainerCount: 1,
                Stage2TotalBlocksToMove: 0,
                Stage2CompletedBlocksMoved: 0,
                WasAlreadyAttached: false,
                OriginalMountPaths: [],
                WasAutoAttach: false,
                WasTrustedDevDrive: false,
                OriginalVirtualDiskSizeBytes: ro.VirtualDiskSizeBytes,
                OriginalHostFileSizeBytes: ro.HostFileSizeBytes,
                CreatedUtc: DateTimeOffset.UtcNow,
                UpdatedUtc: DateTimeOffset.UtcNow);
        }

        ShrinkResumeCheckpoint.SaveAtomic(cpPath, baseCp);

        var svc = new RecoveryService(new StubVhdxService(128UL * 1024 * 1024, attached: false));

        // 1. Valid Stage 1A checkpoint: CanResume=true, CanRollback=true, FingerprintMatches=true
        var scan1 = svc.Scan(_tempDir);
        var cp1 = Assert.Single(scan1.ResumeCheckpointsOrEmpty);
        Assert.Equal(ShrinkResumePhase.Stage1RelocatingContainers, cp1.Phase);
        Assert.Equal(1, cp1.CompletedSteps);
        Assert.Equal(2, cp1.TotalSteps);
        Assert.True(cp1.FingerprintMatches);
        Assert.True(cp1.UndoJournalIntact);
        Assert.True(cp1.CanResume);
        Assert.True(cp1.CanRollback);

        // 2. Stage 1B committing metadata: CanResume=false, CanRollback=true
        ShrinkResumeCheckpoint.SaveAtomic(cpPath, baseCp with { Phase = ShrinkResumePhase.Stage1CommittingMetadata, CompletedContainerCount = 2 });
        var scan1B = svc.Scan(vhdxPath);
        var cp1B = Assert.Single(scan1B.ResumeCheckpointsOrEmpty);
        Assert.False(cp1B.CanResume);
        Assert.True(cp1B.CanRollback);

        // 3. Fingerprint mismatch: CanResume=false, CanRollback=true
        ShrinkResumeCheckpoint.SaveAtomic(cpPath, baseCp with { ExpectedSequenceNumber = baseCp.ExpectedSequenceNumber + 99 });
        var scanBadFp = svc.Scan(cpPath);
        var cpBadFp = Assert.Single(scanBadFp.ResumeCheckpointsOrEmpty);
        Assert.False(cpBadFp.FingerprintMatches);
        Assert.False(cpBadFp.CanResume);
        Assert.True(cpBadFp.CanRollback);

        // 4. CleanupResumeCheckpoint deletes ONLY .shrink-resume.json and NEVER deletes the pending .shrink-undo!
        Assert.True(svc.CleanupResumeCheckpoint(cpPath));
        Assert.False(File.Exists(cpPath));
        Assert.True(File.Exists(undoPath));

        // 5. Re-create checkpoint and RollbackUndoJournal -> restores VHDX and cleans BOTH .shrink-undo and associated .shrink-resume.json!
        ShrinkResumeCheckpoint.SaveAtomic(cpPath, baseCp);
        var replayed = svc.RollbackUndoJournal(undoPath, deleteJournalAfterRollback: true);
        Assert.Equal(1, replayed);
        Assert.False(File.Exists(undoPath));
        Assert.False(File.Exists(cpPath));
    }

    private sealed class StubVhdxService(ulong virtualSize, bool attached) : IVirtualDiskService
    {
        public VirtualDiskInfo GetInfo(string vhdxPath) => new(
            vhdxPath, VirtualDiskFormat.Vhdx, VirtualDiskAllocationType.Dynamic,
            virtualSize, virtualSize / 2, virtualSize / 2, 32 * 1024 * 1024, 512, 4096,
            Guid.NewGuid(), Guid.NewGuid(), true, attached, 0, null);
        public void CreateVhdx(VirtualDiskCreateOptions options) => throw new NotSupportedException();
        public string Attach(string vhdxPath, VirtualDiskAttachOptions? options = null) => @"\\.\PhysicalDrive99";
        public void Detach(string vhdxPath) { }
        public string? TryGetPhysicalPath(string vhdxPath) => attached ? @"\\.\PhysicalDrive99" : null;
        public VirtualDiskCompactResult Compact(string vhdxPath, bool zeroScan = true) => throw new NotSupportedException();
        public VirtualDiskResizeResult Resize(string vhdxPath, ulong? newVirtualSizeBytes, bool resizeToSmallestSafe = false, bool allowUnsafeVirtualSize = false) => throw new NotSupportedException();
    }

    private sealed class StubVolumeService(string fs, bool isDevDrive, bool isTrusted) : IVolumeService
    {
        public uint ParseDiskNumber(string physicalDrivePath) => 99;
        public DiskLayoutInfo GetDiskLayout(uint diskNumber) => new(diskNumber, @"\\.\PhysicalDrive99", PartitionTableStyle.Gpt, Guid.NewGuid(), 0L, 100L * 1024 * 1024 * 1024, []);
        public IReadOnlyList<VolumeInfo> EnumerateVolumesForDisk(uint diskNumber, bool queryDevDrive = true) =>
        [
            new VolumeInfo(@"\\?\Volume{00000000-0000-0000-0000-000000000099}\", [@"Z:\"], diskNumber, 16 * 1024 * 1024, 99L * 1024 * 1024 * 1024,
                fs, "StubVol", 1, 4096, 99UL * 1024 * 1024 * 1024, 80UL * 1024 * 1024 * 1024,
                new DevDriveStatus(true, isDevDrive, isTrusted, "ok"))
        ];
        public VolumeInfo? GetVolumeInfo(string volumeGuidOrRootPath, bool queryDevDrive = true) => EnumerateVolumesForDisk(99, queryDevDrive).First();
        public DevDriveStatus QueryDevDriveStatus(string? volumePath = null) => new(true, isDevDrive, isTrusted, "ok");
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

    private sealed class NoLockInspector : IVolumeLockInspector
    {
        public VolumeOccupancyReport InspectVolumeOccupancy(VolumeInfo volume) =>
            new(volume.VolumeGuidPath, VolumeLockProbeStatus.Free, [], null);
        public IReadOnlyList<OccupyingProcessInfo> GetFileLockingProcesses(IReadOnlyList<string> filePaths) => [];
    }

    private sealed class RecordingOrchestrator(List<ShrinkWorkflowOptions> recorded) : IShrinkOrchestrator
    {
        public VhdxInspectionReport Inspect(string vhdxPath, bool attachReadOnlyIfDetached = false) =>
            new(new VirtualDiskInfo(vhdxPath, VirtualDiskFormat.Vhdx, VirtualDiskAllocationType.Dynamic, 100UL * 1024 * 1024 * 1024, 10UL * 1024 * 1024 * 1024, 10UL * 1024 * 1024 * 1024, 32 * 1024 * 1024, 512, 4096, Guid.Empty, Guid.Empty, true, false, 0, null),
                false, null, null, [], null);
        public VhdxLockInspectionReport InspectLocks(string vhdxOrVolumePath, string? stagingDirectory = null) =>
            new(vhdxOrVolumePath, vhdxOrVolumePath, false, null, false, false, [], [], [], 0, [], false, false, false, []);
        public DetachWorkflowResult DetachVhdx(DetachWorkflowOptions options, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public CompactPlan PlanCompact(CompactWorkflowOptions options, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public CompactWorkflowResult Compact(CompactWorkflowOptions options, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public ShrinkPlan PlanShrink(ShrinkWorkflowOptions options, CancellationToken cancellationToken = default)
        {
            recorded.Add(options);
            return new ShrinkPlan(options.VhdxPath, Inspect(options.VhdxPath), options.Strategy, options.Strategy,
                100UL * 1024 * 1024 * 1024, 10UL * 1024 * 1024 * 1024, options.TargetVirtualSizeBytes, 0, 1UL * 1024 * 1024 * 1024,
                false, false, false, false, false, Path.GetDirectoryName(options.VhdxPath)!, Path.GetDirectoryName(options.VhdxPath)!,
                null, [], [], [], []);
        }
        public ShrinkWorkflowResult Shrink(ShrinkWorkflowOptions options, IProgress<MigrationProgress>? progress = null, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public ShrinkWorkflowResult ResumeShrink(ResumeWorkflowOptions options, IProgress<MigrationProgress>? progress = null, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    private sealed class DummyNativeServices : IAppNativeServices
    {
        public Task<string?> PickVhdxFileAsync(string? initialDirectory = null) => Task.FromResult<string?>(null);
        public Task<string?> PickDirectoryAsync(string? initialDirectory = null) => Task.FromResult<string?>(null);
        public void RevealInExplorer(string path) { }
        public string GetSystemTheme() => "light";
        public void ApplyTitleBarTheme(string theme) { }
    }
}
