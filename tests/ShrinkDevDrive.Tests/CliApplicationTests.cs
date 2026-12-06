using System.Text.Json;
using ShrinkDevDrive.Cli;
using ShrinkDevDrive.Core.InPlace;
using ShrinkDevDrive.Core.InPlace.ReFs;
using ShrinkDevDrive.Core.InPlace.Vhdx;
using ShrinkDevDrive.Core.Migration;
using ShrinkDevDrive.Core.Native;
using ShrinkDevDrive.Core.VirtualDisk;
using ShrinkDevDrive.Core.Volume;
using ShrinkDevDrive.Core.Workflows;
using ShrinkDevDrive.Tests.Infrastructure;

namespace ShrinkDevDrive.Tests;

public sealed class CliApplicationTests : IDisposable
{
    private readonly string _tempDir;

    public CliApplicationTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"ShrinkDevDrive-CliTest-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            try { Directory.Delete(_tempDir, recursive: true); } catch { /* ignore */ }
        }
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public async Task EnvCommand_EmitsValidJsonAndZeroExitCode()
    {
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var app = new CliApplication(stdout: stdout, stderr: stderr, isInteractiveTerminal: false);

        var code = await app.InvokeAsync(["env", "--json"]);

        Assert.Equal(ExitCodes.Success, code);
        using var doc = JsonDocument.Parse(stdout.ToString());
        Assert.True(doc.RootElement.TryGetProperty("osVersion", out _));
        Assert.True(doc.RootElement.TryGetProperty("isAdministrator", out _));
        Assert.True(doc.RootElement.TryGetProperty("devDriveStatus", out _));
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public async Task InspectAndCompactCommands_WorkWithDryRunConfirmationAndJsonOnTempVhdx()
    {
        var vhdxPath = Path.Combine(_tempDir, "cli-test.vhdx");
        var vdisk = new VirtualDiskService();
        vdisk.CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 1UL * 1024 * 1024 * 1024, Dynamic: true));

        // 1. inspect --json
        var inspectOut = new StringWriter();
        var inspectApp = new CliApplication(stdout: inspectOut, stderr: new StringWriter(), isInteractiveTerminal: false);
        var inspectCode = await inspectApp.InvokeAsync(["inspect", vhdxPath, "--json"]);
        Assert.Equal(ExitCodes.Success, inspectCode);
        using (var doc = JsonDocument.Parse(inspectOut.ToString()))
        {
            Assert.Equal("vhdx", doc.RootElement.GetProperty("report").GetProperty("diskInfo").GetProperty("format").GetString());
            Assert.Equal(1UL * 1024 * 1024 * 1024, doc.RootElement.GetProperty("report").GetProperty("diskInfo").GetProperty("virtualSizeBytes").GetUInt64());
        }

        // 2. compact --no-retrim --dry-run --json (detached + no-retrim works non-elevated!)
        var dryOut = new StringWriter();
        var dryApp = new CliApplication(stdout: dryOut, stderr: new StringWriter(), isInteractiveTerminal: false);
        var dryCode = await dryApp.InvokeAsync(["compact", vhdxPath, "--no-retrim", "--dry-run", "--json"]);
        Assert.Equal(ExitCodes.Success, dryCode);
        using (var doc = JsonDocument.Parse(dryOut.ToString()))
        {
            Assert.True(doc.RootElement.GetProperty("dryRun").GetBoolean());
            Assert.True(doc.RootElement.GetProperty("plan").GetProperty("canProceed").GetBoolean());
        }

        // 3. compact --no-retrim declined confirmation -> exit code 5 (CancelledByUser)
        var declineApp = new CliApplication(
            stdout: new StringWriter(),
            stderr: new StringWriter(),
            confirmPrompt: _ => false,
            isInteractiveTerminal: true);
        var declineCode = await declineApp.InvokeAsync(["compact", vhdxPath, "--no-retrim"]);
        Assert.Equal(ExitCodes.CancelledByUser, declineCode);

        // 4. compact --no-retrim --yes --json -> executes real virtdisk.dll CompactVirtualDisk and succeeds
        var execOut = new StringWriter();
        var execApp = new CliApplication(stdout: execOut, stderr: new StringWriter(), isInteractiveTerminal: false);
        var execCode = await execApp.InvokeAsync(["compact", vhdxPath, "--no-retrim", "--yes", "--json"]);
        Assert.Equal(ExitCodes.Success, execCode);
        using (var doc = JsonDocument.Parse(execOut.ToString()))
        {
            Assert.False(doc.RootElement.GetProperty("reTrimExecuted").GetBoolean());
            Assert.True(doc.RootElement.GetProperty("compactResult").GetProperty("hostFileSizeAfterBytes").GetUInt64() > 0);
        }
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public async Task ShrinkCommand_MapsExitCodesForParseError_InvalidSize_ElevationRequired_AndLockedVolume()
    {
        var vhdxPath = Path.Combine(_tempDir, "shrink-cli.vhdx");
        File.WriteAllText(vhdxPath, "DUMMY");

        // 0. Missing required --size with --json -> ExitCodes.InvalidArgumentsOrPrecheckBlocked (2) + JSON envelope
        var parseOut = new StringWriter();
        var appParse = new CliApplication(stdout: parseOut, stderr: new StringWriter(), isInteractiveTerminal: false);
        var parseCode = await appParse.InvokeAsync(["shrink", vhdxPath, "--json"]);
        Assert.Equal(ExitCodes.InvalidArgumentsOrPrecheckBlocked, parseCode);
        using (var doc = JsonDocument.Parse(parseOut.ToString()))
        {
            Assert.False(doc.RootElement.GetProperty("ok").GetBoolean());
            Assert.Equal("PARSE_ERROR", doc.RootElement.GetProperty("errorCode").GetString());
        }

        // 1. Invalid size format -> ExitCodes.InvalidArgumentsOrPrecheckBlocked (2) + JSON error envelope
        var invalidOut = new StringWriter();
        var appInvalid = new CliApplication(stdout: invalidOut, stderr: new StringWriter(), isInteractiveTerminal: false);
        var invalidCode = await appInvalid.InvokeAsync(["shrink", vhdxPath, "--size", "50XB", "--json"]);
        Assert.Equal(ExitCodes.InvalidArgumentsOrPrecheckBlocked, invalidCode);
        using (var doc = JsonDocument.Parse(invalidOut.ToString()))
        {
            Assert.False(doc.RootElement.GetProperty("ok").GetBoolean());
            Assert.Equal("INVALID_SIZE", doc.RootElement.GetProperty("errorCode").GetString());
        }

        // 2. Non-elevated dry-run -> ExitCodes.ElevationRequired (3) + JSON plan with requestedSize
        var elevOut = new StringWriter();
        var elevApp = new CliApplication(
            orchestrator: new StubCliOrchestrator(blockerCode: "ELEVATION_REQUIRED"),
            stdout: elevOut,
            stderr: new StringWriter(),
            isInteractiveTerminal: false);
        var elevCode = await elevApp.InvokeAsync(["shrink", vhdxPath, "--size", "50GB", "--dry-run", "--json"]);
        Assert.Equal(ExitCodes.ElevationRequired, elevCode);
        using (var doc = JsonDocument.Parse(elevOut.ToString()))
        {
            Assert.Equal(50_000_000_000UL, doc.RootElement.GetProperty("requestedSize").GetProperty("bytes").GetUInt64());
            Assert.True(doc.RootElement.GetProperty("requestedSize").GetProperty("isDecimalUnit").GetBoolean());
        }

        // 3. Locked volume -> ExitCodes.VolumeLocked (4), AND non-JSON dry-run expands occupying processes & paths!
        var lockOut = new StringWriter();
        var lockApp = new CliApplication(
            orchestrator: new StubCliOrchestrator(blockerCode: "VOLUME_IN_USE"),
            stdout: lockOut,
            stderr: new StringWriter(),
            isInteractiveTerminal: false);
        var lockCode = await lockApp.InvokeAsync(["shrink", vhdxPath, "--size", "50GiB", "--dry-run", "--json"]);
        Assert.Equal(ExitCodes.VolumeLocked, lockCode);

        var lockTextOut = new StringWriter();
        var lockTextApp = new CliApplication(
            orchestrator: new StubCliOrchestrator(blockerCode: "VOLUME_IN_USE"),
            stdout: lockTextOut,
            stderr: new StringWriter(),
            isInteractiveTerminal: false);
        Assert.Equal(ExitCodes.VolumeLocked, await lockTextApp.InvokeAsync(["shrink", vhdxPath, "--size", "50GiB", "--dry-run"]));
        var lockText = lockTextOut.ToString();
        Assert.Contains("pwsh", lockText, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("4242", lockText);
        Assert.Contains(@"E:\repos\deep\locked.log", lockText);
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public async Task Cli_Locks_DetachForce_AndForceDismountFlags_WorkWithJsonAndTextOutput()
    {
        var vhdxPath = Path.Combine(_tempDir, "locks-detach.vhdx");
        File.WriteAllText(vhdxPath, "DUMMY");
        var stub = new StubCliOrchestrator(attachedWithLocks: true);

        // 1. locks --json
        var locksOut = new StringWriter();
        var appLocks = new CliApplication(orchestrator: stub, stdout: locksOut, stderr: new StringWriter(), isInteractiveTerminal: false);
        Assert.Equal(ExitCodes.Success, await appLocks.InvokeAsync(["locks", vhdxPath, "--json"]));
        using (var doc = JsonDocument.Parse(locksOut.ToString()))
        {
            Assert.True(doc.RootElement.GetProperty("anyVolumeInUse").GetBoolean());
            Assert.Equal(4242, doc.RootElement.GetProperty("occupyingProcesses")[0].GetProperty("processId").GetInt32());
        }

        // 2. detach without --force while locked -> VolumeLocked (4)
        var gentleOut = new StringWriter();
        var appGentle = new CliApplication(orchestrator: stub, stdout: gentleOut, stderr: new StringWriter(), isInteractiveTerminal: false);
        Assert.Equal(ExitCodes.VolumeLocked, await appGentle.InvokeAsync(["detach", vhdxPath, "--yes", "--json"]));

        // 3. detach --force --yes --json -> succeeds and invokes DetachVhdx(ForceDismount: true)
        var forceDetachOut = new StringWriter();
        var appForceDetach = new CliApplication(orchestrator: stub, stdout: forceDetachOut, stderr: new StringWriter(), isInteractiveTerminal: false);
        Assert.Equal(ExitCodes.Success, await appForceDetach.InvokeAsync(["detach", vhdxPath, "--force", "--yes", "--json"]));
        Assert.True(stub.LastDetachOptions?.ForceDismount);
        using (var doc = JsonDocument.Parse(forceDetachOut.ToString()))
        {
            Assert.True(doc.RootElement.GetProperty("detached").GetBoolean());
            Assert.True(doc.RootElement.GetProperty("forceDismountUsed").GetBoolean());
        }

        // 4. shrink --force-dismount & compact --force-dismount forward ForceDismount=true
        var dryShrinkOut = new StringWriter();
        var appForceShrink = new CliApplication(orchestrator: stub, stdout: dryShrinkOut, stderr: new StringWriter(), isInteractiveTerminal: false);
        Assert.Equal(ExitCodes.Success, await appForceShrink.InvokeAsync(["shrink", vhdxPath, "--size", "50GiB", "--force-dismount", "--dry-run", "--json"]));
        Assert.True(stub.LastPlanShrinkOptions?.ForceDismount);

        var dryCompactOut = new StringWriter();
        var appForceCompact = new CliApplication(orchestrator: stub, stdout: dryCompactOut, stderr: new StringWriter(), isInteractiveTerminal: false);
        Assert.Equal(ExitCodes.Success, await appForceCompact.InvokeAsync(["compact", vhdxPath, "--force-dismount", "--dry-run", "--json"]));
        Assert.True(stub.LastPlanCompactOptions?.ForceDismount);
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public async Task RecoverCommand_ListsRollsBackAndCleansStagingViaCli()
    {
        var origPath = Path.Combine(_tempDir, "disk.vhdx");
        var stagingPath = Path.Combine(_tempDir, "disk.shrink-staging-111.vhdx");
        var backupPath = Path.Combine(_tempDir, "disk.shrink-backup-20261205.vhdx");
        var journalPath = origPath + ".shrink-journal.json";

        File.WriteAllText(origPath, "BAD-SWAPPED");
        File.WriteAllText(backupPath, "GOOD-ORIGINAL");
        var journal = new SwapJournal(origPath, stagingPath, backupPath, SwapTransactionState.Swapped, DateTimeOffset.UtcNow);
        File.WriteAllText(journalPath, JsonSerializer.Serialize(journal));

        // 1. recover --list --json
        var listOut = new StringWriter();
        var app = new CliApplication(stdout: listOut, stderr: new StringWriter(), isInteractiveTerminal: false);
        var listCode = await app.InvokeAsync(["recover", _tempDir, "--list", "--json"]);
        Assert.Equal(ExitCodes.Success, listCode);
        using (var doc = JsonDocument.Parse(listOut.ToString()))
        {
            Assert.Equal(1, doc.RootElement.GetProperty("journals").GetArrayLength());
        }

        // 2. recover --apply --delete-journal declined confirmation -> CancelledByUser (5)
        var declineApp = new CliApplication(
            stdout: new StringWriter(),
            stderr: new StringWriter(),
            confirmPrompt: _ => false,
            isInteractiveTerminal: true);
        Assert.Equal(ExitCodes.CancelledByUser, await declineApp.InvokeAsync(["recover", _tempDir, "--apply", "--delete-journal"]));

        // 3. recover --apply --delete-journal --yes --json -> rolls back AND cleans staging
        var actOut = new StringWriter();
        var actApp = new CliApplication(stdout: actOut, stderr: new StringWriter(), isInteractiveTerminal: false);
        var actCode = await actApp.InvokeAsync(["recover", _tempDir, "--apply", "--delete-journal", "--yes", "--json"]);
        Assert.Equal(ExitCodes.Success, actCode);
        Assert.Equal("GOOD-ORIGINAL", File.ReadAllText(origPath));
        Assert.False(File.Exists(stagingPath));
        Assert.False(File.Exists(journalPath));
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public async Task Cli_ShrinkResume_RecoverResume_AndPauseOnCancel_WorkEndToEndWithJson()
    {
        var vhdxPath = Path.Combine(_tempDir, "resumable.vhdx");
        var undoPath = vhdxPath + UndoJournal.DefaultFileExtension;
        var cpPath = ShrinkResumeCheckpoint.GetDefaultPath(vhdxPath);

        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 128UL * 1024 * 1024, Dynamic: true));
        var origBytes = File.ReadAllBytes(vhdxPath);
        long validLen;
        using (var j = UndoJournal.Create(undoPath, (ulong)origBytes.Length, targetVhdxPath: vhdxPath))
        {
            j.RecordPreImage(0, origBytes.AsSpan(0, 4096));
            j.Flush();
            validLen = j.CurrentValidLengthBytes;
        }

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
                UndoJournalValidLengthBytes: validLen,
                Phase: ShrinkResumePhase.Stage1RelocatingContainers,
                ExpectedSequenceNumber: ro.ActiveHeader.SequenceNumber,
                ExpectedFileWriteGuid: ro.ActiveHeader.FileWriteGuid,
                ExpectedDataWriteGuid: ro.ActiveHeader.DataWriteGuid,
                ExpectedHostFileLength: ro.HostFileSizeBytes,
                RelocationPlan: [new ReFsContainerRelocationPlan(0x10, 0x4000, 8, 2, 16384)],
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
                UpdatedUtc: DateTimeOffset.UtcNow));
        }

        var stub = new StubCliOrchestrator();

        // 1. shrink without --size and without --resume -> INVALID_SIZE (2)
        var noSizeOut = new StringWriter();
        var appNoSize = new CliApplication(orchestrator: stub, stdout: noSizeOut, stderr: new StringWriter(), isInteractiveTerminal: false);
        Assert.Equal(ExitCodes.InvalidArgumentsOrPrecheckBlocked, await appNoSize.InvokeAsync(["shrink", vhdxPath, "--json"]));

        // 2. shrink <vhdx> --resume --yes --json -> succeeds without --size and calls ResumeShrink
        var shrinkResumeOut = new StringWriter();
        var appResume = new CliApplication(orchestrator: stub, stdout: shrinkResumeOut, stderr: new StringWriter(), isInteractiveTerminal: false);
        var shrinkResumeCode = await appResume.InvokeAsync(["shrink", vhdxPath, "--resume", "--yes", "--json"]);
        Assert.Equal(ExitCodes.Success, shrinkResumeCode);
        using (var doc = JsonDocument.Parse(shrinkResumeOut.ToString()))
        {
            Assert.True(doc.RootElement.GetProperty("inPlaceResult").GetProperty("resumedFromCheckpoint").GetBoolean());
            Assert.Equal(2, doc.RootElement.GetProperty("inPlaceResult").GetProperty("skippedAlreadyRelocatedContainers").GetInt32());
        }

        // 3. recover <dir> --list --json displays discovered resumeCheckpoints
        var recListOut = new StringWriter();
        var appRecList = new CliApplication(orchestrator: stub, stdout: recListOut, stderr: new StringWriter(), isInteractiveTerminal: false);
        Assert.Equal(ExitCodes.Success, await appRecList.InvokeAsync(["recover", _tempDir, "--list", "--json"]));
        using (var doc = JsonDocument.Parse(recListOut.ToString()))
        {
            Assert.Equal(1, doc.RootElement.GetProperty("resumeCheckpoints").GetArrayLength());
            Assert.True(doc.RootElement.GetProperty("resumeCheckpoints")[0].GetProperty("canResume").GetBoolean());
        }

        // 4. recover <dir> --resume --yes --json invokes ResumeShrink
        var recResumeOut = new StringWriter();
        var appRecResume = new CliApplication(orchestrator: stub, stdout: recResumeOut, stderr: new StringWriter(), isInteractiveTerminal: false);
        Assert.Equal(ExitCodes.Success, await appRecResume.InvokeAsync(["recover", _tempDir, "--resume", "--yes", "--json"]));
        using (var doc = JsonDocument.Parse(recResumeOut.ToString()))
        {
            Assert.True(doc.RootElement.GetProperty("inPlaceResult").GetProperty("resumedFromCheckpoint").GetBoolean());
        }

        // 5. shrink --pause-on-cancel forwards PreserveCheckpointOnCancel=true and formats ShrinkPausedException as ExitCode 6
        var pauseStub = new StubCliOrchestrator(throwPausedOnShrink: true);
        var pauseOut = new StringWriter();
        var appPause = new CliApplication(orchestrator: pauseStub, stdout: pauseOut, stderr: new StringWriter(), isInteractiveTerminal: false);
        var pauseCode = await appPause.InvokeAsync(["shrink", vhdxPath, "--size", "64MiB", "--pause-on-cancel", "--yes", "--json"]);
        Assert.Equal(ExitCodes.PausedWithCheckpoint, pauseCode);
        Assert.True(pauseStub.LastShrinkOptions?.PreserveCheckpointOnCancel);
        using (var doc = JsonDocument.Parse(pauseOut.ToString()))
        {
            Assert.True(doc.RootElement.GetProperty("paused").GetBoolean());
            Assert.Equal("PAUSED", doc.RootElement.GetProperty("errorCode").GetString());
        }
    }

    private sealed class StubCliOrchestrator(string? blockerCode = null, bool throwPausedOnShrink = false, bool attachedWithLocks = false) : IShrinkOrchestrator
    {
        public ShrinkWorkflowOptions? LastShrinkOptions { get; private set; }
        public ShrinkWorkflowOptions? LastPlanShrinkOptions { get; private set; }
        public CompactWorkflowOptions? LastPlanCompactOptions { get; private set; }
        public DetachWorkflowOptions? LastDetachOptions { get; private set; }

        private static readonly OccupyingProcessInfo SampleOccupier = new(
            ProcessId: 4242,
            ProcessName: "pwsh",
            DisplayName: "PowerShell",
            ExecutablePath: @"C:\Program Files\PowerShell\7\pwsh.exe",
            DetectionSource: "KernelHandleTable,PebCwd",
            CommandLine: "pwsh.exe -NoLogo",
            SessionId: 1,
            IsSystemOrCritical: false,
            HandleCount: 2,
            OccupiedPaths: [@"E:\repos\deep\locked.log", @"E:\repos\deep"],
            TotalMatchedHandles: 2,
            HandleKinds: [VolumeHandleKind.CurrentWorkingDirectory, VolumeHandleKind.OpenFile]);

        public VhdxInspectionReport Inspect(string vhdxPath, bool attachReadOnlyIfDetached = false) =>
            new(
                new VirtualDiskInfo(vhdxPath, VirtualDiskFormat.Vhdx, VirtualDiskAllocationType.Dynamic,
                    100UL * 1024 * 1024 * 1024, 10UL * 1024 * 1024 * 1024, 10UL * 1024 * 1024 * 1024,
                    32 * 1024 * 1024, 512, 4096, Guid.NewGuid(), Guid.NewGuid(), true, false, 0, null),
                attachedWithLocks, attachedWithLocks ? @"\\.\PhysicalDrive9" : null, null, Array.Empty<VolumeInfo>(), null);

        public VhdxLockInspectionReport InspectLocks(string vhdxOrVolumePath, string? stagingDirectory = null) =>
            new(
                vhdxOrVolumePath,
                vhdxOrVolumePath,
                attachedWithLocks,
                attachedWithLocks ? @"\\.\PhysicalDrive9" : null,
                true,
                true,
                [],
                attachedWithLocks || blockerCode == "VOLUME_IN_USE" ? [SampleOccupier] : [],
                [],
                0,
                [],
                false,
                attachedWithLocks || blockerCode == "VOLUME_IN_USE",
                attachedWithLocks,
                []);

        public DetachWorkflowResult DetachVhdx(DetachWorkflowOptions options, CancellationToken cancellationToken = default)
        {
            LastDetachOptions = options;
            return new(options.VhdxPath, true, true, options.ForceDismount, [@"E:\"], [SampleOccupier], [], ["Detached in stub"]);
        }

        public CompactPlan PlanCompact(CompactWorkflowOptions options, CancellationToken cancellationToken = default)
        {
            LastPlanCompactOptions = options;
            return new(options.VhdxPath, Inspect(options.VhdxPath), options.ReTrimBeforeCompact, options.ZeroScan, false,
                blockerCode == "VOLUME_IN_USE" ? [SampleOccupier] : Array.Empty<OccupyingProcessInfo>(),
                blockerCode is null ? Array.Empty<PlanBlocker>() : [new PlanBlocker(blockerCode, "Blocked in stub")],
                Array.Empty<PlanWarning>(),
                ["Compact step"],
                ForceDismountEnabled: options.ForceDismount);
        }

        public CompactWorkflowResult Compact(CompactWorkflowOptions options, CancellationToken cancellationToken = default) =>
            throw new NotImplementedException();

        public ShrinkPlan PlanShrink(ShrinkWorkflowOptions options, CancellationToken cancellationToken = default)
        {
            LastPlanShrinkOptions = options;
            return new(
                options.VhdxPath,
                Inspect(options.VhdxPath),
                ShrinkStrategy.RebuildAndMigrate,
                ShrinkStrategy.RebuildAndMigrate,
                100UL * 1024 * 1024 * 1024,
                10UL * 1024 * 1024 * 1024,
                options.TargetVirtualSizeBytes,
                2UL * 1024 * 1024 * 1024,
                50UL * 1024 * 1024 * 1024,
                true,
                true,
                true,
                options.KeepBackup,
                options.AllowOnlineSource,
                Path.GetDirectoryName(Path.GetFullPath(options.VhdxPath))!,
                Path.GetDirectoryName(Path.GetFullPath(options.VhdxPath))!,
                null,
                blockerCode == "VOLUME_IN_USE" ? [SampleOccupier] : Array.Empty<OccupyingProcessInfo>(),
                blockerCode is null ? Array.Empty<PlanBlocker>() : [new PlanBlocker(blockerCode, "Blocked in stub")],
                Array.Empty<PlanWarning>(),
                ["Rebuild step"],
                ForceDismountEnabled: options.ForceDismount,
                LockReport: blockerCode == "VOLUME_IN_USE" ? InspectLocks(options.VhdxPath) : null);
        }

        public ShrinkWorkflowResult Shrink(ShrinkWorkflowOptions options, IProgress<MigrationProgress>? progress = null, CancellationToken cancellationToken = default)
        {
            LastShrinkOptions = options;
            if (throwPausedOnShrink)
            {
                var cpPath = ShrinkResumeCheckpoint.GetDefaultPath(options.VhdxPath);
                var cp = new ShrinkResumeCheckpoint(
                    ShrinkResumeCheckpoint.CurrentVersion, options.VhdxPath, options.TargetVirtualSizeBytes,
                    true, true, true, options.VhdxPath + UndoJournal.DefaultFileExtension, 128,
                    ShrinkResumePhase.Stage1RelocatingContainers, 1, Guid.Empty, Guid.Empty, 1024,
                    [new ReFsContainerRelocationPlan(0x10, 0x4000, 8, 2, 16384)], 1, 0, 0,
                    false, [], false, false, 128UL * 1024 * 1024, 1024, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow);
                throw new ShrinkPausedException(cpPath, cp, "Paused at container 1/1 in stub.");
            }
            throw new NotImplementedException();
        }

        public ShrinkWorkflowResult ResumeShrink(ResumeWorkflowOptions options, IProgress<MigrationProgress>? progress = null, CancellationToken cancellationToken = default) =>
            new(
                VhdxPath: options.CheckpointOrVhdxPath,
                ExecutedStrategy: ShrinkStrategy.ReFsInPlace,
                VirtualSizeBeforeBytes: 4UL * 1024 * 1024 * 1024,
                VirtualSizeAfterBytes: 2UL * 1024 * 1024 * 1024,
                HostFileSizeBeforeBytes: 2UL * 1024 * 1024 * 1024,
                HostFileSizeAfterBytes: 1UL * 1024 * 1024 * 1024,
                BackupVhdxPath: null,
                MigrationReport: null,
                VerificationReport: null,
                TotalDuration: TimeSpan.FromSeconds(1),
                Notes: ["Resumed in stub"],
                InPlaceResult: new InPlaceShrinkResultSummary(
                    63, 31, 4, 256UL * 1024 * 1024, 0, 0, 0, 50, 0, true, false,
                    ResumedFromCheckpoint: true, SkippedAlreadyRelocatedContainers: 2));
    }
}
