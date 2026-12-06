using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using ShrinkDevDrive.Cli;
using ShrinkDevDrive.Core.InPlace.Gpt;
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

[Collection(ElevatedVhdxSequentialCollection.Name)]
[Trait(TestLayers.TraitName, TestLayers.ElevatedE2E)]
public sealed class ElevatedVhdxE2ETests
{
    [ElevatedFact]
    public void ReFsAndNtfsVhdx_Compact_ReTrimAndReadOnlyFullCompactReclaimHostSpaceAndPreserveData()
    {
        using var sandbox = new VhdxTestSandbox("E2E-Compact");
        var orchestrator = new ShrinkOrchestrator(sandbox.VhdxService, sandbox.VolumeService);

        // Part A: NTFS dynamic VHDX — ReTrim + Read-Only Full CompactVirtualDisk must reclaim >= 128 MiB of 192 MiB deleted data
        var ntfsPath = sandbox.GetVhdxPath("compact-ntfs.vhdx");
        var ntfsVol = sandbox.CreateFormattedVhdx(
            ntfsPath,
            virtualSizeBytes: 2UL * 1024 * 1024 * 1024,
            fileSystemKind: TargetFileSystemKind.Ntfs,
            label: "CompactNTFS",
            leaveAttached: true);

        var ntfsBloat = Path.Combine(ntfsVol.VolumeGuidPath, "deletable-192m.bin");
        var ntfsKeep = Path.Combine(ntfsVol.VolumeGuidPath, "retained-16m.bin");
        VhdxTestSandbox.WritePatternFile(ntfsBloat, 192 * 1024 * 1024);
        VhdxTestSandbox.WritePatternFile(ntfsKeep, 16 * 1024 * 1024);
        var ntfsExpectedHash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(ntfsKeep)));

        File.Delete(ntfsBloat);
        sandbox.VhdxService.Detach(ntfsPath);
        Thread.Sleep(400);

        var ntfsBefore = sandbox.VhdxService.GetInfo(ntfsPath);
        var ntfsCompact = orchestrator.Compact(new CompactWorkflowOptions(
            VhdxPath: ntfsPath,
            ReTrimBeforeCompact: true,
            ZeroScan: true));

        Assert.True(ntfsCompact.ReTrimExecuted);
        Assert.True(ntfsCompact.CompactResult.HostFileSizeAfterBytes < ntfsBefore.HostFileSizeBytes,
            $"Expected NTFS host VHDX size to decrease after ReTrim+RO-Full Compact: host={ntfsBefore.HostFileSizeBytes}->{ntfsCompact.CompactResult.HostFileSizeAfterBytes}, phys={ntfsBefore.PhysicalSizeBytes}->{ntfsCompact.CompactResult.PhysicalSizeAfterBytes}, notes={string.Join(" | ", ntfsCompact.Notes)}");
        Assert.True(ntfsCompact.CompactResult.ReclaimedBytes >= 128L * 1024 * 1024,
            $"Expected at least 128 MiB reclaimed on NTFS VHDX, got {ntfsCompact.CompactResult.ReclaimedBytes} bytes. Notes={string.Join(" | ", ntfsCompact.Notes)}");

        var ntfsPhys = sandbox.VhdxService.Attach(ntfsPath, new VirtualDiskAttachOptions(ReadOnly: true, NoDriveLetter: true, PermanentLifetime: true));
        Thread.Sleep(500);
        var ntfsMounted = sandbox.VolumeService.EnumerateVolumesForDisk(sandbox.VolumeService.ParseDiskNumber(ntfsPhys), queryDevDrive: false).First();
        Assert.Equal(ntfsExpectedHash, Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(Path.Combine(ntfsMounted.VolumeGuidPath, "retained-16m.bin")))));
        sandbox.VhdxService.Detach(ntfsPath);
        Thread.Sleep(300);

        // Part B: ReFS dynamic VHDX (4 GiB) — verify ReTrim + Compact executes cleanly without data loss;
        // on 32 MiB-block dynamic ReFS VHDXs, Windows ReFS frequently pins slabs as unmovable (Allocations trimmed = 0),
        // in which case Compact must emit actionable guidance and follow-up RebuildAndMigrate Shrink must reclaim host space.
        var refsPath = sandbox.GetVhdxPath("compact-refs.vhdx");
        var refsVol = sandbox.CreateFormattedVhdx(
            refsPath,
            virtualSizeBytes: 4UL * 1024 * 1024 * 1024,
            fileSystemKind: TargetFileSystemKind.ReFs,
            label: "CompactReFS",
            leaveAttached: true);

        var refsBloat = Path.Combine(refsVol.VolumeGuidPath, "deletable-256m.bin");
        var refsKeep = Path.Combine(refsVol.VolumeGuidPath, "retained-16m.bin");
        VhdxTestSandbox.WritePatternFile(refsBloat, 256 * 1024 * 1024);
        VhdxTestSandbox.WritePatternFile(refsKeep, 16 * 1024 * 1024);
        var refsExpectedHash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(refsKeep)));

        File.Delete(refsBloat);
        sandbox.VolumeService.FlushAndDismountVolume(refsVol.VolumeGuidPath);
        sandbox.VhdxService.Detach(refsPath);
        Thread.Sleep(400);

        var refsBefore = sandbox.VhdxService.GetInfo(refsPath);
        var refsCompact = orchestrator.Compact(new CompactWorkflowOptions(
            VhdxPath: refsPath,
            ReTrimBeforeCompact: true,
            ZeroScan: true));

        Assert.True(refsCompact.ReTrimExecuted);
        Assert.True(refsCompact.CompactResult.HostFileSizeAfterBytes <= refsBefore.HostFileSizeBytes);

        if (refsCompact.CompactResult.ReclaimedBytes <= 0)
        {
            // Confirm user-facing note guides user to RebuildAndMigrate shrink when ReFS pins 32 MiB slabs.
            Assert.Contains(refsCompact.Notes, n => n.Contains("RebuildAndMigrate", StringComparison.OrdinalIgnoreCase));

            // Prove that RebuildAndMigrate Shrink DOES shrink the bloated ReFS host VHDX file and virtual size.
            var refsShrink = orchestrator.Shrink(new ShrinkWorkflowOptions(
                VhdxPath: refsPath,
                TargetVirtualSizeBytes: 2UL * 1024 * 1024 * 1024,
                Strategy: ShrinkStrategy.RebuildAndMigrate,
                VerifyContentHashes: true,
                KeepBackup: false));

            Assert.Equal(2UL * 1024 * 1024 * 1024, refsShrink.VirtualSizeAfterBytes);
            Assert.True(refsShrink.HostFileSizeAfterBytes < refsBefore.HostFileSizeBytes,
                $"Expected ReFS RebuildAndMigrate shrink to reclaim bloated host space: before={refsBefore.HostFileSizeBytes}, after={refsShrink.HostFileSizeAfterBytes}");
        }

        var refsPhys = sandbox.VhdxService.Attach(refsPath, new VirtualDiskAttachOptions(ReadOnly: true, NoDriveLetter: true, PermanentLifetime: true));
        Thread.Sleep(500);
        var refsMounted = sandbox.VolumeService.EnumerateVolumesForDisk(sandbox.VolumeService.ParseDiskNumber(refsPhys), queryDevDrive: false).First();
        Assert.Equal(refsExpectedHash, Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(Path.Combine(refsMounted.VolumeGuidPath, "retained-16m.bin")))));
    }

    [ElevatedFact]
    public void ReFsVhdx_RebuildAndMigrateShrink_ViaRealCliProcess_PreservesFidelityLabelAndFolderMountPoint()
    {
        using var sandbox = new VhdxTestSandbox("E2E-ReFS-Shrink-CLI");
        var vhdxPath = sandbox.GetVhdxPath("refs-shrink.vhdx");
        var folderMount = sandbox.CreateFolderMountPoint("refs-mnt");

        // Use 4 GiB -> 2 GiB because ReFS reserves ~650-800 MiB baseline metadata on small volumes.
        sandbox.CreateFormattedVhdx(
            vhdxPath,
            virtualSizeBytes: 4UL * 1024 * 1024 * 1024,
            fileSystemKind: TargetFileSystemKind.ReFs,
            label: "ShrinkE2E",
            leaveAttached: true,
            folderMountPoint: folderMount);

        var expectedPayload = VhdxTestSandbox.PopulateDeveloperPayload(folderMount, junctionTargetBase: folderMount);

        // 1. Real CLI inspect --json
        var inspectProc = VhdxTestSandbox.RunCompiledCliProcess("inspect", vhdxPath, "--json");
        Assert.True(inspectProc.ExitCode == ExitCodes.Success,
            $"inspect failed (code={inspectProc.ExitCode}). StdOut: {inspectProc.StdOut} StdErr: {inspectProc.StdErr}");
        using (var doc = JsonDocument.Parse(inspectProc.StdOut))
        {
            var report = doc.RootElement.GetProperty("report");
            Assert.Equal(4UL * 1024 * 1024 * 1024, report.GetProperty("diskInfo").GetProperty("virtualSizeBytes").GetUInt64());
            Assert.Equal("ReFS", report.GetProperty("volumes")[0].GetProperty("fileSystem").GetString());
        }

        // 2. Real CLI shrink --strategy rebuild --dry-run --json
        var dryProc = VhdxTestSandbox.RunCompiledCliProcess("shrink", vhdxPath, "--size", "2GiB", "--strategy", "rebuild", "--dry-run", "--json");
        Assert.True(dryProc.ExitCode == ExitCodes.Success,
            $"shrink --dry-run failed (code={dryProc.ExitCode}). StdOut: {dryProc.StdOut} StdErr: {dryProc.StdErr}");
        using (var doc = JsonDocument.Parse(dryProc.StdOut))
        {
            Assert.True(doc.RootElement.GetProperty("dryRun").GetBoolean());
            Assert.True(doc.RootElement.GetProperty("plan").GetProperty("canProceed").GetBoolean());
            Assert.Equal("rebuildAndMigrate", doc.RootElement.GetProperty("plan").GetProperty("selectedStrategy").GetString());
        }

        // 3. Real CLI shrink --strategy rebuild --yes --json (keeps backup by default)
        var shrinkProc = VhdxTestSandbox.RunCompiledCliProcess("shrink", vhdxPath, "--size", "2GiB", "--strategy", "rebuild", "--yes", "--json");
        Assert.True(shrinkProc.ExitCode == ExitCodes.Success,
            $"Expected CLI exit code 0, got {shrinkProc.ExitCode}. StdOut: {shrinkProc.StdOut} StdErr: {shrinkProc.StdErr}");

        using (var doc = JsonDocument.Parse(shrinkProc.StdOut))
        {
            Assert.Equal("rebuildAndMigrate", doc.RootElement.GetProperty("executedStrategy").GetString());
            Assert.Equal(4UL * 1024 * 1024 * 1024, doc.RootElement.GetProperty("virtualSizeBeforeBytes").GetUInt64());
            Assert.Equal(2UL * 1024 * 1024 * 1024, doc.RootElement.GetProperty("virtualSizeAfterBytes").GetUInt64());
            Assert.True(doc.RootElement.GetProperty("verificationReport").GetProperty("passed").GetBoolean());
            Assert.True(doc.RootElement.GetProperty("verificationReport").GetProperty("hardLinkGroupsVerified").GetInt32() >= 1);
            var backupPath = doc.RootElement.GetProperty("backupVhdxPath").GetString();
            Assert.False(string.IsNullOrWhiteSpace(backupPath));
            Assert.True(File.Exists(backupPath!));
        }

        // 4. Verify volume label, filesystem, restored folder mount point, and 100% file/metadata/hardlink/reparse/ADS fidelity
        var afterInspect = new ShrinkOrchestrator(sandbox.VhdxService, sandbox.VolumeService).Inspect(vhdxPath);
        Assert.True(afterInspect.WasAlreadyAttached);
        Assert.Equal(2UL * 1024 * 1024 * 1024, afterInspect.DiskInfo.VirtualSizeBytes);
        var mountedVol = Assert.Single(afterInspect.Volumes);
        Assert.Equal("ReFS", mountedVol.FileSystem);
        Assert.Equal("ShrinkE2E", mountedVol.Label);
        Assert.Contains(mountedVol.MountPaths, m => string.Equals(m.TrimEnd('\\'), folderMount.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase));

        VhdxTestSandbox.AssertDeveloperPayloadIntact(folderMount, expectedPayload);
    }

    [ElevatedFact]
    public void NtfsVhdx_AutoInPlaceShrink_AndExplicitRebuildShrink_PreserveDataIntegrity()
    {
        using var sandbox = new VhdxTestSandbox("E2E-NTFS-Shrink");
        var orchestrator = new ShrinkOrchestrator(sandbox.VhdxService, sandbox.VolumeService);

        // Part A: NTFS Auto strategy -> NativeNtfsInPlace (2 GiB -> 1 GiB)
        var inPlacePath = sandbox.GetVhdxPath("ntfs-inplace.vhdx");
        var volA = sandbox.CreateFormattedVhdx(
            inPlacePath,
            virtualSizeBytes: 2UL * 1024 * 1024 * 1024,
            fileSystemKind: TargetFileSystemKind.Ntfs,
            label: "NtfsInPlace",
            leaveAttached: true);

        var keepPath = Path.Combine(volA.VolumeGuidPath, "keep-24m.bin");
        var tempPath = Path.Combine(volA.VolumeGuidPath, "temp-64m.bin");
        VhdxTestSandbox.WritePatternFile(keepPath, 24 * 1024 * 1024);
        VhdxTestSandbox.WritePatternFile(tempPath, 64 * 1024 * 1024);
        var keepHash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(keepPath)));
        File.Delete(tempPath);

        sandbox.VhdxService.Detach(inPlacePath);
        Thread.Sleep(400);

        var inPlaceRes = orchestrator.Shrink(new ShrinkWorkflowOptions(
            VhdxPath: inPlacePath,
            TargetVirtualSizeBytes: 1UL * 1024 * 1024 * 1024,
            Strategy: ShrinkStrategy.Auto,
            AllowRebuildFallbackForNtfs: false));

        Assert.Equal(ShrinkStrategy.NativeNtfsInPlace, inPlaceRes.ExecutedStrategy);
        Assert.Equal(1UL * 1024 * 1024 * 1024, inPlaceRes.VirtualSizeAfterBytes);

        var physA = sandbox.VhdxService.Attach(inPlacePath, new VirtualDiskAttachOptions(ReadOnly: true, NoDriveLetter: true, PermanentLifetime: true));
        Thread.Sleep(500);
        var mountedA = sandbox.VolumeService.EnumerateVolumesForDisk(sandbox.VolumeService.ParseDiskNumber(physA), queryDevDrive: false).First();
        Assert.Equal(keepHash, Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(Path.Combine(mountedA.VolumeGuidPath, "keep-24m.bin")))));
        sandbox.VhdxService.Detach(inPlacePath);
        Thread.Sleep(300);

        // Part B: NTFS Explicit RebuildAndMigrate (2 GiB -> 1 GiB) with full developer payload fidelity
        var rebuildPath = sandbox.GetVhdxPath("ntfs-rebuild.vhdx");
        var volB = sandbox.CreateFormattedVhdx(
            rebuildPath,
            virtualSizeBytes: 2UL * 1024 * 1024 * 1024,
            fileSystemKind: TargetFileSystemKind.Ntfs,
            label: "NtfsRebuild",
            leaveAttached: true);

        var expectedB = VhdxTestSandbox.PopulateDeveloperPayload(volB.VolumeGuidPath);
        sandbox.VhdxService.Detach(rebuildPath);
        Thread.Sleep(400);

        var rebuildRes = orchestrator.Shrink(new ShrinkWorkflowOptions(
            VhdxPath: rebuildPath,
            TargetVirtualSizeBytes: 1UL * 1024 * 1024 * 1024,
            Strategy: ShrinkStrategy.RebuildAndMigrate,
            VerifyContentHashes: true,
            KeepBackup: false));

        Assert.Equal(ShrinkStrategy.RebuildAndMigrate, rebuildRes.ExecutedStrategy);
        Assert.Equal(1UL * 1024 * 1024 * 1024, rebuildRes.VirtualSizeAfterBytes);
        Assert.NotNull(rebuildRes.VerificationReport);
        Assert.True(rebuildRes.VerificationReport!.Passed);

        var physB = sandbox.VhdxService.Attach(rebuildPath, new VirtualDiskAttachOptions(ReadOnly: true, NoDriveLetter: true, PermanentLifetime: true));
        Thread.Sleep(500);
        var mountedB = sandbox.VolumeService.EnumerateVolumesForDisk(sandbox.VolumeService.ParseDiskNumber(physB), queryDevDrive: false).First();
        VhdxTestSandbox.AssertDeveloperPayloadIntact(mountedB.VolumeGuidPath, expectedB);
    }

    [ElevatedFact]
    public async Task MountedVhdx_VolumeLockDetection_BlocksShrinkAndCliReturnsVolumeLockedExitCode4()
    {
        using var sandbox = new VhdxTestSandbox("E2E-VolumeLock");
        var vhdxPath = sandbox.GetVhdxPath("locked-vol.vhdx");
        var folderMount = sandbox.CreateFolderMountPoint("lock-mnt");

        var vol = sandbox.CreateFormattedVhdx(
            vhdxPath,
            virtualSizeBytes: 1UL * 1024 * 1024 * 1024,
            fileSystemKind: TargetFileSystemKind.Ntfs,
            label: "LockTest",
            leaveAttached: true,
            folderMountPoint: folderMount);

        var heldFilePath = Path.Combine(folderMount, "held-open.dat");
        using (var lockHandle = new FileStream(heldFilePath, FileMode.Create, FileAccess.ReadWrite, FileShare.None))
        {
            lockHandle.WriteByte(0x55);
            lockHandle.Flush(flushToDisk: true);

            // 1. Direct VolumeLockInspector probe on the real mounted VHDX volume
            var inspector = new VolumeLockInspector();
            var occ = inspector.InspectVolumeOccupancy(vol);
            Assert.True(occ.IsInUse, $"Expected mounted VHDX volume to report IsInUse=true. Status={occ.LockProbeStatus}, Diag={occ.DiagnosticMessage}");
            Assert.Contains(occ.OccupyingProcesses, p => p.ProcessId == Environment.ProcessId);

            // 2. CLI dry-run & execution must both exit with ExitCodes.VolumeLocked (4)
            var dryOut = new StringWriter();
            var appDry = new CliApplication(stdout: dryOut, stderr: new StringWriter(), isInteractiveTerminal: false);
            var dryCode = await appDry.InvokeAsync(["shrink", vhdxPath, "--size", "512MiB", "--dry-run", "--json"]);
            Assert.Equal(ExitCodes.VolumeLocked, dryCode);
            using (var doc = JsonDocument.Parse(dryOut.ToString()))
            {
                var plan = doc.RootElement.GetProperty("plan");
                Assert.False(plan.GetProperty("canProceed").GetBoolean());
                Assert.Contains(plan.GetProperty("occupyingProcesses").EnumerateArray(),
                    p => p.GetProperty("processId").GetInt32() == Environment.ProcessId);
            }

            var execOut = new StringWriter();
            var appExec = new CliApplication(stdout: execOut, stderr: new StringWriter(), isInteractiveTerminal: false);
            var execCode = await appExec.InvokeAsync(["shrink", vhdxPath, "--size", "512MiB", "--yes", "--json"]);
            Assert.Equal(ExitCodes.VolumeLocked, execCode);
        }
    }

    [ElevatedFact]
    public void MountedVhdx_FaultInjectionPostSwapRollback_AndRealCliCrashRecovery()
    {
        using var sandbox = new VhdxTestSandbox("E2E-FaultRollback-Recover");

        // Part A: Inject post-swap AddMountPoint failure AFTER the swapped 1 GiB VHDX is attached by Windows vhdmp.sys.
        var vhdxPath = sandbox.GetVhdxPath("fault-refs.vhdx");
        var folderMount = sandbox.CreateFolderMountPoint("fault-mnt");

        sandbox.CreateFormattedVhdx(
            vhdxPath,
            virtualSizeBytes: 2UL * 1024 * 1024 * 1024,
            fileSystemKind: TargetFileSystemKind.ReFs,
            label: "FaultReFS",
            leaveAttached: true,
            folderMountPoint: folderMount);

        var markerFile = Path.Combine(folderMount, "marker.txt");
        File.WriteAllText(markerFile, "ORIGINAL-2G-MARKER");

        var faultVolumeService = new FailOnceOnAddMountPointVolumeDecorator(sandbox.VolumeService);
        var orchestrator = new ShrinkOrchestrator(sandbox.VhdxService, faultVolumeService);

        Assert.Throws<InvalidOperationException>(() => orchestrator.Shrink(new ShrinkWorkflowOptions(
            VhdxPath: vhdxPath,
            TargetVirtualSizeBytes: 1UL * 1024 * 1024 * 1024,
            Strategy: ShrinkStrategy.RebuildAndMigrate,
            VerifyContentHashes: true,
            KeepBackup: true)));

        // Verify swapped VHDX was detached before rollback, original 2 GiB VHDX was restored, AND re-attached online!
        var restoredInfo = sandbox.VhdxService.GetInfo(vhdxPath);
        Assert.Equal(2UL * 1024 * 1024 * 1024, restoredInfo.VirtualSizeBytes);
        Assert.False(string.IsNullOrEmpty(sandbox.VhdxService.TryGetPhysicalPath(vhdxPath)));
        Assert.Equal("ORIGINAL-2G-MARKER", File.ReadAllText(markerFile));

        // Part B: Real attached VHDX crash recovery via compiled shrinkdevdrive CLI `recover --apply`
        var recDir = Path.Combine(sandbox.RootDirectory, "recover-case");
        Directory.CreateDirectory(recDir);
        var origRec = Path.Combine(recDir, "target.vhdx");
        var stagingRec = Path.Combine(recDir, "target.shrink-staging-e2e999.vhdx");
        var backupRec = Path.Combine(recDir, "target.shrink-backup-20261205.vhdx");
        var journalRec = origRec + ".shrink-journal.json";

        // Create real 1 GiB original VHDX and real 512 MiB staging VHDX
        sandbox.VhdxService.CreateVhdx(new VirtualDiskCreateOptions(origRec, 1UL * 1024 * 1024 * 1024, Dynamic: true));
        sandbox.VhdxService.CreateVhdx(new VirtualDiskCreateOptions(stagingRec, 512UL * 1024 * 1024, Dynamic: true));

        // Simulate crash mid-postSwapValidator: backup holds original 1 GiB, origRec holds 512 MiB AND is attached in Windows!
        File.Move(origRec, backupRec);
        File.Move(stagingRec, origRec);
        sandbox.VhdxService.Attach(origRec, new VirtualDiskAttachOptions(ReadOnly: false, NoDriveLetter: true, PermanentLifetime: true));
        Thread.Sleep(400);

        var journal = new SwapJournal(origRec, stagingRec, backupRec, SwapTransactionState.Swapped, DateTimeOffset.UtcNow);
        File.WriteAllText(journalRec, JsonSerializer.Serialize(journal));

        var recProc = VhdxTestSandbox.RunCompiledCliProcess("recover", recDir, "--apply", "--delete-journal", "--yes", "--json");
        Assert.True(recProc.ExitCode == ExitCodes.Success,
            $"Expected recover exit code 0, got {recProc.ExitCode}. StdOut: {recProc.StdOut} StdErr: {recProc.StdErr}");

        Assert.True(File.Exists(origRec));
        Assert.False(File.Exists(stagingRec));
        Assert.False(File.Exists(journalRec));
        Assert.Equal(1UL * 1024 * 1024 * 1024, sandbox.VhdxService.GetInfo(origRec).VirtualSizeBytes);
    }

    [ElevatedFact]
    public async Task ElevatedHardenedWorker_StripsHighRiskPrivileges_AndShrinksRealReFsVhdxWithStreamingProgress()
    {
        using var sandbox = new VhdxTestSandbox("E2E-HardenedWorker-ReFS");
        var vhdxPath = sandbox.GetVhdxPath("worker-refs.vhdx");
        var folderMount = sandbox.CreateFolderMountPoint("worker-mnt");
        var tokenDir = Path.Combine(sandbox.RootDirectory, "ipc-tokens");

        sandbox.CreateFormattedVhdx(
            vhdxPath,
            virtualSizeBytes: 4UL * 1024 * 1024 * 1024,
            fileSystemKind: TargetFileSystemKind.ReFs,
            label: "HardenedE2E",
            leaveAttached: true,
            folderMountPoint: folderMount);

        var expectedPayload = VhdxTestSandbox.PopulateDeveloperPayload(folderMount, junctionTargetBase: folderMount);

        var workerExe = Path.Combine(AppContext.BaseDirectory, "shrinkdevdrive.exe");
        Assert.True(File.Exists(workerExe), $"Expected compiled shrinkdevdrive.exe at '{workerExe}'.");

        var client = new WorkerIpcClient();
        var launchOpts = new WorkerLaunchOptions(
            WorkerExecutablePath: workerExe,
            Elevated: true,
            TokenDirectory: tokenDir);

        // 1. Ping elevated worker over Named Pipe and verify SE_PRIVILEGE_REMOVED permanently stripped high-risk privileges.
        var pingOutcome = await client.ExecuteAsync(IpcCommand.Ping, new IpcPingPayload(), launchOpts);
        Assert.True(pingOutcome.Success, pingOutcome.ErrorMessage);
        var ping = pingOutcome.DeserializeResult<WorkerPingResult>();
        Assert.NotNull(ping);
        Assert.True(ping!.IsAdministrator);

        var retainedNames = ping.TokenPrivileges.Select(p => p.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain(AdvApi32Native.SeDebugPrivilege, retainedNames);
        Assert.DoesNotContain(AdvApi32Native.SeLoadDriverPrivilege, retainedNames);
        Assert.DoesNotContain(AdvApi32Native.SeShutdownPrivilege, retainedNames);
        Assert.DoesNotContain(AdvApi32Native.SeRemoteShutdownPrivilege, retainedNames);
        Assert.DoesNotContain(AdvApi32Native.SeImpersonatePrivilege, retainedNames);
        Assert.DoesNotContain(AdvApi32Native.SeSystemEnvironmentPrivilege, retainedNames);

        foreach (var retained in retainedNames)
        {
            Assert.Contains(retained, PrivilegeManager.RequiredElevatedPrivilegeWhitelist);
        }

        // 2. Inspect + PlanShrink through hardened elevated worker
        var inspectOutcome = await client.ExecuteAsync(IpcCommand.Inspect, new IpcInspectPayload(vhdxPath, AttachReadOnly: false), launchOpts);
        Assert.True(inspectOutcome.Success, inspectOutcome.ErrorMessage);
        var inspectReport = inspectOutcome.DeserializeResult<VhdxInspectionReport>();
        Assert.NotNull(inspectReport);
        Assert.Equal(4UL * 1024 * 1024 * 1024, inspectReport!.DiskInfo.VirtualSizeBytes);

        var shrinkReq = new IpcShrinkPayload(
            VhdxPath: vhdxPath,
            TargetVirtualSizeBytes: 2UL * 1024 * 1024 * 1024,
            Strategy: ShrinkStrategy.RebuildAndMigrate,
            VerifyContentHashes: true,
            KeepBackup: false);

        var planOutcome = await client.ExecuteAsync(IpcCommand.PlanShrink, shrinkReq, launchOpts);
        Assert.True(planOutcome.Success, planOutcome.ErrorMessage);
        var plan = planOutcome.DeserializeResult<ShrinkPlan>();
        Assert.NotNull(plan);
        Assert.True(plan!.CanProceed, string.Join("; ", plan.Blockers.Select(b => $"{b.Code}: {b.Message}")));
        Assert.Equal(ShrinkStrategy.RebuildAndMigrate, plan.SelectedStrategy);

        // 3. Full real ReFS VHDX Shrink through hardened elevated worker with live streamed progress & logs
        var streamedProgress = new List<IpcProgressPayload>();
        var streamedLogs = new List<IpcLogPayload>();
        var shrinkOutcome = await client.ExecuteAsync(
            IpcCommand.Shrink,
            shrinkReq,
            launchOpts,
            onProgress: streamedProgress.Add,
            onLog: streamedLogs.Add);

        Assert.True(shrinkOutcome.Success,
            $"Hardened worker shrink failed: code={shrinkOutcome.ExitCode}, err={shrinkOutcome.ErrorCode}: {shrinkOutcome.ErrorMessage}");
        Assert.NotEmpty(streamedProgress);
        Assert.NotEmpty(streamedLogs);
        Assert.NotNull(shrinkOutcome.WorkerPrivileges);
        Assert.DoesNotContain(AdvApi32Native.SeDebugPrivilege, shrinkOutcome.WorkerPrivileges!.RetainedPrivileges, StringComparer.OrdinalIgnoreCase);

        var shrinkResult = shrinkOutcome.DeserializeResult<ShrinkWorkflowResult>();
        Assert.NotNull(shrinkResult);
        Assert.Equal(ShrinkStrategy.RebuildAndMigrate, shrinkResult!.ExecutedStrategy);
        Assert.Equal(2UL * 1024 * 1024 * 1024, shrinkResult.VirtualSizeAfterBytes);
        Assert.NotNull(shrinkResult.VerificationReport);
        Assert.True(shrinkResult.VerificationReport!.Passed);
        Assert.True(shrinkResult.VerificationReport.HardLinkGroupsVerified >= 1);

        // Verify zero residual token files
        Assert.Empty(Directory.GetFiles(tokenDir));

        // Verify volume label, restored folder mount point, and 100% file/hardlink/reparse/ADS/sparse/SHA-256 fidelity
        var afterInspect = new ShrinkOrchestrator(sandbox.VhdxService, sandbox.VolumeService).Inspect(vhdxPath);
        Assert.True(afterInspect.WasAlreadyAttached);
        var mountedVol = Assert.Single(afterInspect.Volumes);
        Assert.Equal("ReFS", mountedVol.FileSystem);
        Assert.Equal("HardenedE2E", mountedVol.Label);
        Assert.Contains(mountedVol.MountPaths, m => string.Equals(m.TrimEnd('\\'), folderMount.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase));

        VhdxTestSandbox.AssertDeveloperPayloadIntact(folderMount, expectedPayload);
    }

    [ElevatedFact]
    public void MountedReFsVhdx_DeepFileHandleAndChildCwd_IdentifiedPreciselyByCliLocks()
    {
        using var sandbox = new VhdxTestSandbox("E2E-DeepLocks");
        var vhdxPath = sandbox.GetVhdxPath("refs-deep-locks.vhdx");
        var folderMount = sandbox.CreateFolderMountPoint("deep-lock-mnt");

        sandbox.CreateFormattedVhdx(
            vhdxPath,
            virtualSizeBytes: 4UL * 1024 * 1024 * 1024,
            fileSystemKind: TargetFileSystemKind.ReFs,
            label: "DeepLocksE2E",
            leaveAttached: true,
            folderMountPoint: folderMount);

        // Depth 5 directory + file (far beyond legacy 2-level / 64-file Restart Manager sampling).
        var deepDir = Path.Combine(folderMount, "lvl1", "lvl2", "lvl3", "lvl4", "lvl5");
        Directory.CreateDirectory(deepDir);
        var deepFile = Path.Combine(deepDir, "deep-payload.dat");
        File.WriteAllText(deepFile, "deep-refs-lock-target");

        using var holder = StartExternalHandleHolderProcess(deepDir, deepFile);
        try
        {
            var locksProc = VhdxTestSandbox.RunCompiledCliProcess("locks", vhdxPath, "--json");
            Assert.True(locksProc.ExitCode == ExitCodes.Success,
                $"Expected locks exit code 0, got {locksProc.ExitCode}. StdOut: {locksProc.StdOut} StdErr: {locksProc.StdErr}");

            using var doc = JsonDocument.Parse(locksProc.StdOut);
            var root = doc.RootElement;
            Assert.True(root.GetProperty("isAttached").GetBoolean());
            Assert.True(root.GetProperty("anyVolumeInUse").GetBoolean());
            Assert.True(root.GetProperty("canForceDismount").GetBoolean());

            var procs = root.GetProperty("occupyingProcesses").EnumerateArray().ToList();
            var match = procs.FirstOrDefault(p => p.GetProperty("processId").GetInt32() == holder.Id);
            Assert.True(match.ValueKind == JsonValueKind.Object,
                $"Expected child PID {holder.Id} in locks JSON output. Raw:\n{locksProc.StdOut}");

            var kinds = match.GetProperty("handleKinds").EnumerateArray().Select(k => k.GetString()).ToList();
            Assert.Contains("currentWorkingDirectory", kinds, StringComparer.OrdinalIgnoreCase);
            Assert.Contains("openFile", kinds, StringComparer.OrdinalIgnoreCase);

            var paths = match.GetProperty("occupiedPaths").EnumerateArray().Select(p => p.GetString() ?? string.Empty).ToList();
            Assert.Contains(paths, p => p.EndsWith("deep-payload.dat", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(paths, p => p.TrimEnd('\\').EndsWith(@"lvl1\lvl2\lvl3\lvl4\lvl5", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            StopExternalHandleHolderProcess(holder);
        }
    }

    [ElevatedFact]
    public void MountedReFsVhdx_WithActiveHandles_ForceDismountShrinkAndForceDetach_PreserveDataAndZeroMismatch()
    {
        using var sandbox = new VhdxTestSandbox("E2E-ForceDismount");
        var vhdxPath = sandbox.GetVhdxPath("refs-force-dismount.vhdx");
        var folderMount = sandbox.CreateFolderMountPoint("force-mnt");

        sandbox.CreateFormattedVhdx(
            vhdxPath,
            virtualSizeBytes: 4UL * 1024 * 1024 * 1024,
            fileSystemKind: TargetFileSystemKind.ReFs,
            label: "ForceDismountE2E",
            leaveAttached: true,
            folderMountPoint: folderMount);

        var expectedPayload = VhdxTestSandbox.PopulateDeveloperPayload(folderMount, junctionTargetBase: folderMount);

        var deepDir = Path.Combine(folderMount, "d1", "d2", "d3", "d4");
        Directory.CreateDirectory(deepDir);
        var heldFile = Path.Combine(deepDir, "held-open.bin");
        VhdxTestSandbox.WritePatternFile(heldFile, 16 * 1024 * 1024);
        var heldExpectedHash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(heldFile)));

        // Step 1 & 2: External child holds BOTH CWD and open file handle on the mounted ReFS VHDX
        using (var holder1 = StartExternalHandleHolderProcess(deepDir, heldFile))
        {
            try
            {
                // 1a. Without --force-dismount: MUST block with ExitCode 4 and pinpoint child PID + deep path!
                var blockedProc = VhdxTestSandbox.RunCompiledCliProcess("shrink", vhdxPath, "--size", "2GiB", "--yes", "--json");
                Assert.Equal(ExitCodes.VolumeLocked, blockedProc.ExitCode);
                using (var doc = JsonDocument.Parse(blockedProc.StdOut))
                {
                    var plan = doc.RootElement.GetProperty("plan");
                    Assert.False(plan.GetProperty("canProceed").GetBoolean());
                    var procs = plan.GetProperty("occupyingProcesses").EnumerateArray().ToList();
                    var childJson = procs.FirstOrDefault(p => p.GetProperty("processId").GetInt32() == holder1.Id);
                    Assert.True(childJson.ValueKind == JsonValueKind.Object,
                        $"Expected child PID {holder1.Id} in blocked plan JSON. Raw:\n{blockedProc.StdOut}");
                    Assert.Contains(
                        childJson.GetProperty("occupiedPaths").EnumerateArray().Select(e => e.GetString() ?? string.Empty),
                        p => p.EndsWith("held-open.bin", StringComparison.OrdinalIgnoreCase));
                }

                // 1b. With --force-dismount: MUST flush -> FSCTL_DISMOUNT_VOLUME + IOCTL_VOLUME_OFFLINE -> Detach -> ReFS in-place shrink -> remount!
                var forcedProc = VhdxTestSandbox.RunCompiledCliProcess("shrink", vhdxPath, "--size", "2GiB", "--force-dismount", "--yes", "--json");
                Assert.True(forcedProc.ExitCode == ExitCodes.Success,
                    $"Expected --force-dismount shrink exit code 0, got {forcedProc.ExitCode}. StdOut: {forcedProc.StdOut} StdErr: {forcedProc.StdErr}");

                using (var doc = JsonDocument.Parse(forcedProc.StdOut))
                {
                    Assert.Equal("reFsInPlace", doc.RootElement.GetProperty("executedStrategy").GetString());
                    Assert.Equal(2UL * 1024 * 1024 * 1024, doc.RootElement.GetProperty("virtualSizeAfterBytes").GetUInt64());
                    var ip = doc.RootElement.GetProperty("inPlaceResult");
                    Assert.Equal(0, ip.GetProperty("postShrinkChecksumsFailed").GetInt32());
                    Assert.True(ip.GetProperty("mountVerificationPassed").GetBoolean());
                    Assert.False(ip.GetProperty("rolledBack").GetBoolean());
                }

                // External child process itself was NOT killed — only its volume handles were invalidated cleanly.
                Assert.False(holder1.HasExited);
            }
            finally
            {
                StopExternalHandleHolderProcess(holder1);
            }
        }

        // Verify remounted 2 GiB ReFS volume has 100% intact data & restored folder mount point!
        var afterShrinkInspect = new ShrinkOrchestrator(sandbox.VhdxService, sandbox.VolumeService).Inspect(vhdxPath);
        Assert.True(afterShrinkInspect.WasAlreadyAttached);
        Assert.Equal(2UL * 1024 * 1024 * 1024, afterShrinkInspect.DiskInfo.VirtualSizeBytes);
        var remountedVol = Assert.Single(afterShrinkInspect.Volumes);
        Assert.Equal("ReFS", remountedVol.FileSystem);
        Assert.Equal("ForceDismountE2E", remountedVol.Label);
        Assert.Contains(remountedVol.MountPaths, m => string.Equals(m.TrimEnd('\\'), folderMount.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase));

        VhdxTestSandbox.AssertDeveloperPayloadIntact(folderMount, expectedPayload);
        Assert.Equal(heldExpectedHash, Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(heldFile))));

        // Step 3: Standalone `shrinkdevdrive detach <vhdx> --force --yes --json` while a second child holds handles
        using (var holder2 = StartExternalHandleHolderProcess(deepDir, heldFile))
        {
            try
            {
                var detachProc = VhdxTestSandbox.RunCompiledCliProcess("detach", vhdxPath, "--force", "--yes", "--json");
                Assert.True(detachProc.ExitCode == ExitCodes.Success,
                    $"Expected detach --force exit code 0, got {detachProc.ExitCode}. StdOut: {detachProc.StdOut} StdErr: {detachProc.StdErr}");

                using (var doc = JsonDocument.Parse(detachProc.StdOut))
                {
                    Assert.True(doc.RootElement.GetProperty("detached").GetBoolean());
                    Assert.True(doc.RootElement.GetProperty("forceDismountUsed").GetBoolean());
                    Assert.Contains(
                        doc.RootElement.GetProperty("disconnectedProcesses").EnumerateArray(),
                        p => p.GetProperty("processId").GetInt32() == holder2.Id);
                }

                Assert.True(string.IsNullOrEmpty(sandbox.VhdxService.TryGetPhysicalPath(vhdxPath)));
            }
            finally
            {
                StopExternalHandleHolderProcess(holder2);
            }
        }

        // Offline ReFS 3.14 verification immediately after force-dismount + detach:
        // confirms clean dismount & 0-mismatch Merkle checksums!
        var probe = new ReFsInPlaceShrinker().TryProbeReadOnly(vhdxPath);
        Assert.NotNull(probe);
        Assert.True(probe!.IsCleanlyDismounted, "Expected ReFS volume to be cleanly dismounted after Flush + FSCTL_DISMOUNT_VOLUME + IOCTL_VOLUME_OFFLINE + Detach.");
        Assert.Equal(0, probe.ChecksumsFailed);

        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            var gpt = GptDiskParser.Parse(ro);
            var part = gpt.Partitions.First(p => p.PartitionTypeGuid == GptDiskLayout.BasicDataPartitionTypeGuid);
            var snap = new ReFsVolumeReader(ro, part.StartingOffsetBytes(512), part.LengthBytes(512)).ReadSnapshot(true);
            Assert.Equal(0, snap.TotalChecksumsFailed);
            Assert.True(snap.ContainerTablesMatch);
        }
    }

    [ElevatedFact]
    public void MountedReFsVhdx_ForceOfflineThenCompensatedOnline_RestoresFullVolumeAccessibility()
    {
        using var sandbox = new VhdxTestSandbox("E2E-OfflineOnlineComp");
        var vhdxPath = sandbox.GetVhdxPath("refs-offline-online.vhdx");
        var mountDir = sandbox.CreateFolderMountPoint("mnt-offline-online");

        sandbox.VhdxService.CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 2UL * 1024 * 1024 * 1024, Dynamic: true));
        var phys = sandbox.VhdxService.Attach(vhdxPath, new VirtualDiskAttachOptions(
            ReadOnly: false,
            NoDriveLetter: true,
            PermanentLifetime: true));
        Thread.Sleep(500);

        var diskNum = sandbox.VolumeService.ParseDiskNumber(phys);
        var vol = sandbox.VolumeService.InitializePartitionAndFormat(new FormatDiskRequest(
            DiskNumber: diskNum,
            FileSystemKind: TargetFileSystemKind.ReFs,
            Label: "CompOnline",
            AllocationUnitSizeBytes: 4096,
            AssignDriveLetter: false));
        sandbox.VolumeService.AddMountPoint(mountDir, vol.VolumeGuidPath);
        Thread.Sleep(300);

        var testFile = Path.Combine(mountDir, "survives-offline-online.txt");
        File.WriteAllText(testFile, "COMPENSATION-INTACT-12345");

        // 1. Force-dismount & take volume OFFLINE with verified state (SR-14)
        var safetyCtx = new ForceDismountSafetyContext(ExpectedDiskNumber: diskNum);
        var dismountState = sandbox.VolumeService.FlushAndDismountVolumeTracked(vol.VolumeGuidPath, forceDismount: true, safetyCtx);
        Assert.True(dismountState.Flushed);
        Assert.True(dismountState.Dismounted);
        Assert.True(dismountState.Offlined);

        // 2. Simulate pre-detach failure/cancellation compensation: bring volume back ONLINE via SetVolumeOnline!
        var onlineOutcome = sandbox.VolumeService.SetVolumeOnline(vol.VolumeGuidPath);
        Assert.True(onlineOutcome.OnlineSucceeded, onlineOutcome.Diagnostic);
        Thread.Sleep(400);

        // 3. Verify volume and original file are completely accessible again!
        Assert.Equal("COMPENSATION-INTACT-12345", File.ReadAllText(testFile));

        // Clean unmount & detach
        sandbox.VolumeService.RemoveMountPoint(mountDir);
        sandbox.VolumeService.FlushAndDismountVolume(vol.VolumeGuidPath);
        Thread.Sleep(300);
        sandbox.VhdxService.Detach(vhdxPath);
        Assert.True(sandbox.VhdxService.GetAttachStatus(vhdxPath).IsConfirmedDetached);
    }

    [ElevatedFact]
    public void MountedVhdx_InitializeAndFormatWithCurlyQuotesUnicodeLabel_SucceedsSafelyWithoutPowerShellInjection()
    {
        using var sandbox = new VhdxTestSandbox("E2E-CurlyQuoteLabel");
        var vhdxPath = sandbox.GetVhdxPath("refs-curly-label.vhdx");

        sandbox.VhdxService.CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 2UL * 1024 * 1024 * 1024, Dynamic: true));
        var phys = sandbox.VhdxService.Attach(vhdxPath, new VirtualDiskAttachOptions(
            ReadOnly: false,
            NoDriveLetter: true,
            PermanentLifetime: true));
        Thread.Sleep(500);

        const string unicodeCurlyLabel = "Dev\u2018s\u2019Lab'1";
        var diskNum = sandbox.VolumeService.ParseDiskNumber(phys);
        var vol = sandbox.VolumeService.InitializePartitionAndFormat(new FormatDiskRequest(
            DiskNumber: diskNum,
            FileSystemKind: TargetFileSystemKind.ReFs,
            Label: unicodeCurlyLabel,
            AllocationUnitSizeBytes: 4096,
            AssignDriveLetter: false));

        Assert.Equal("ReFS", vol.FileSystem);
        Assert.Equal(unicodeCurlyLabel, vol.Label);

        sandbox.VolumeService.FlushAndDismountVolume(vol.VolumeGuidPath);
        Thread.Sleep(300);
        sandbox.VhdxService.Detach(vhdxPath);
        Assert.True(sandbox.VhdxService.GetAttachStatus(vhdxPath).IsConfirmedDetached);
    }

    private static Process StartExternalHandleHolderProcess(string workingDirectory, string filePathToHold)
    {
        var escapedFile = filePathToHold.Replace("'", "''");
        var psScript = $"$fs = [System.IO.File]::Open('{escapedFile}', [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite); Write-Output 'READY'; [Console]::In.ReadLine() | Out-Null; try {{ $fs.Dispose() }} catch {{ }}";

        var proc = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = $"-NoProfile -NonInteractive -Command \"{psScript}\"",
                WorkingDirectory = workingDirectory,
                RedirectStandardOutput = true,
                RedirectStandardInput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            }
        };

        proc.Start();
        var readyTask = proc.StandardOutput.ReadLineAsync();
        if (!readyTask.Wait(TimeSpan.FromSeconds(15)) || readyTask.Result?.Trim() != "READY")
        {
            StopExternalHandleHolderProcess(proc);
            throw new InvalidOperationException("Failed to start external handle-holder child process.");
        }

        return proc;
    }

    private static void StopExternalHandleHolderProcess(Process proc)
    {
        try
        {
            if (!proc.HasExited)
            {
                try
                {
                    proc.StandardInput.WriteLine("EXIT");
                    proc.StandardInput.Close();
                }
                catch
                {
                    // ignore
                }

                if (!proc.WaitForExit(2000))
                {
                    proc.Kill(entireProcessTree: true);
                    proc.WaitForExit(3000);
                }
            }
        }
        catch
        {
            // ignore
        }
    }

    private sealed class FailOnceOnAddMountPointVolumeDecorator(IVolumeService inner) : IVolumeService
    {
        private bool _hasFailedOnce;

        public uint ParseDiskNumber(string physicalDrivePath) => inner.ParseDiskNumber(physicalDrivePath);
        public DiskLayoutInfo GetDiskLayout(uint diskNumber) => inner.GetDiskLayout(diskNumber);
        public IReadOnlyList<VolumeInfo> EnumerateVolumesForDisk(uint diskNumber, bool queryDevDrive = true) => inner.EnumerateVolumesForDisk(diskNumber, queryDevDrive);
        public VolumeInfo? GetVolumeInfo(string volumeOrRootPath, bool queryDevDrive = true) => inner.GetVolumeInfo(volumeOrRootPath, queryDevDrive);
        public DevDriveStatus QueryDevDriveStatus(string? volumePath = null) => inner.QueryDevDriveStatus(volumePath);
        public IReadOnlyList<AutoAttachVirtualDiskEntry> GetAutoAttachVirtualDisks() => inner.GetAutoAttachVirtualDisks();
        public AutoAttachVirtualDiskEntry? FindAutoAttachEntry(string vhdxPath) => inner.FindAutoAttachEntry(vhdxPath);
        public int CleanupStaleAutoAttachEntries(string vhdxPath, Guid? activeVirtualDiskId = null) => inner.CleanupStaleAutoAttachEntries(vhdxPath, activeVirtualDiskId);
        public VolumeInfo InitializePartitionAndFormat(FormatDiskRequest request, CancellationToken cancellationToken = default) => inner.InitializePartitionAndFormat(request, cancellationToken);
        public string ReTrimVolume(string volumeGuidOrDrivePath, CancellationToken cancellationToken = default) => inner.ReTrimVolume(volumeGuidOrDrivePath, cancellationToken);
        public void FlushAndDismountVolume(string volumeGuidPath) => inner.FlushAndDismountVolume(volumeGuidPath);
        public void FlushAndDismountVolume(string volumeGuidPath, bool forceDismount) => inner.FlushAndDismountVolume(volumeGuidPath, forceDismount);
        public void EnsureDiskVolumesOnline(uint diskNumber) => inner.EnsureDiskVolumesOnline(diskNumber);
        public PartitionSupportedSizeRange GetPartitionSupportedSize(uint diskNumber, uint partitionNumber, CancellationToken cancellationToken = default) => inner.GetPartitionSupportedSize(diskNumber, partitionNumber, cancellationToken);
        public void ResizePartition(uint diskNumber, uint partitionNumber, ulong newSizeBytes, CancellationToken cancellationToken = default) => inner.ResizePartition(diskNumber, partitionNumber, newSizeBytes, cancellationToken);
        public void TrustDevDrive(string volumePath, bool forceDismount = false, CancellationToken cancellationToken = default) => inner.TrustDevDrive(volumePath, forceDismount, cancellationToken);
        public void RemoveMountPoint(string mountPointPath) => inner.RemoveMountPoint(mountPointPath);

        public void AddMountPoint(string mountPointPath, string volumeGuidPath)
        {
            if (!_hasFailedOnce)
            {
                _hasFailedOnce = true;
                throw new InvalidOperationException("Injected post-swap mount point restoration failure.");
            }
            inner.AddMountPoint(mountPointPath, volumeGuidPath);
        }
    }
}
