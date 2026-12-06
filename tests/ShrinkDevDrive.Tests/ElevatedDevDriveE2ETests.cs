using ShrinkDevDrive.Core.Volume;
using ShrinkDevDrive.Core.Workflows;
using ShrinkDevDrive.Tests.Infrastructure;

namespace ShrinkDevDrive.Tests;

[Collection(ElevatedVhdxSequentialCollection.Name)]
[Trait(TestLayers.TraitName, TestLayers.ElevatedDevDrive)]
public sealed class ElevatedDevDriveE2ETests
{
    [ElevatedDevDriveFact]
    public void DevDriveVhdx_Enforces50GiBFloor_AllowsDowngrade_AndShrinks60GiBTo50GiBPreservingTrustAndAutoAttach()
    {
        using var sandbox = new VhdxTestSandbox("E2E-DevDrive");
        var vhdxPath = sandbox.GetVhdxPath("devdrive-60g.vhdx");
        var folderMount = sandbox.CreateFolderMountPoint("dd-mnt");

        // 1. Create a 60 GiB dynamic Dev Drive (host file starts ~4 MiB), register AT_BOOT, and trust it.
        var initialVol = sandbox.CreateFormattedVhdx(
            vhdxPath,
            virtualSizeBytes: 60UL * 1024 * 1024 * 1024,
            fileSystemKind: TargetFileSystemKind.DevDriveReFs,
            label: "DevDriveE2E",
            leaveAttached: true,
            folderMountPoint: folderMount,
            registerAtBoot: true);

        sandbox.VolumeService.TrustDevDrive(folderMount, forceDismount: true);
        sandbox.WaitForMountPointReady(folderMount);
        VhdxTestSandbox.WaitUntil(() => sandbox.VolumeService.QueryDevDriveStatus(folderMount).IsTrusted, timeoutMs: 3000, pollIntervalMs: 50);

        var initialStatus = sandbox.VolumeService.QueryDevDriveStatus(folderMount);
        Assert.True(initialStatus.IsDevDrive, $"Expected formatted volume to be a Dev Drive. Raw: {initialStatus.RawQueryOutput}");
        Assert.True(initialStatus.IsTrusted, $"Expected Dev Drive to be trusted after fsutil devdrv trust. Raw: {initialStatus.RawQueryOutput}");

        var expectedPayload = VhdxTestSandbox.PopulateDeveloperPayload(folderMount, junctionTargetBase: folderMount);
        var orchestrator = new ShrinkOrchestrator(sandbox.VhdxService, sandbox.VolumeService);

        // 2. PlanShrink below 50 GiB must be blocked by DEV_DRIVE_MIN_SIZE
        var blockedPlan = orchestrator.PlanShrink(new ShrinkWorkflowOptions(
            VhdxPath: vhdxPath,
            TargetVirtualSizeBytes: 40UL * 1024 * 1024 * 1024));
        Assert.False(blockedPlan.CanProceed);
        Assert.Contains(blockedPlan.Blockers, b => b.Code == "DEV_DRIVE_MIN_SIZE");

        // 3. PlanShrink below 50 GiB with DowngradeDevDriveToStandardReFs must be allowed with warning
        var downgradePlan = orchestrator.PlanShrink(new ShrinkWorkflowOptions(
            VhdxPath: vhdxPath,
            TargetVirtualSizeBytes: 40UL * 1024 * 1024 * 1024,
            DowngradeDevDriveToStandardReFs: true));
        Assert.True(downgradePlan.CanProceed, string.Join("; ", downgradePlan.Blockers.Select(b => b.Message)));
        Assert.Contains(downgradePlan.Warnings, w => w.Code == "DEV_DRIVE_DOWNGRADE");

        // 4. Shrink 60 GiB -> 50 GiB preserving Dev Drive status, trust state, mount point, payload, and AutoAttach deduplication
        var shrinkResult = orchestrator.Shrink(new ShrinkWorkflowOptions(
            VhdxPath: vhdxPath,
            TargetVirtualSizeBytes: 50UL * 1024 * 1024 * 1024,
            Strategy: ShrinkStrategy.RebuildAndMigrate,
            VerifyContentHashes: true,
            KeepBackup: false));

        Assert.Equal(ShrinkStrategy.RebuildAndMigrate, shrinkResult.ExecutedStrategy);
        Assert.Equal(60UL * 1024 * 1024 * 1024, shrinkResult.VirtualSizeBeforeBytes);
        Assert.Equal(50UL * 1024 * 1024 * 1024, shrinkResult.VirtualSizeAfterBytes);
        Assert.NotNull(shrinkResult.VerificationReport);
        Assert.True(shrinkResult.VerificationReport!.Passed);
        Assert.True(shrinkResult.VerificationReport.HardLinkGroupsVerified >= 1);

        // 5. Verify Dev Drive property, trust state, mount point, payload, and deduplicated AutoAttachVirtualDisks
        var afterInspect = orchestrator.Inspect(vhdxPath);
        Assert.True(afterInspect.WasAlreadyAttached);
        var mountedVol = Assert.Single(afterInspect.Volumes);
        Assert.Equal("ReFS", mountedVol.FileSystem);
        Assert.Equal("DevDriveE2E", mountedVol.Label);
        Assert.NotNull(mountedVol.DevDrive);
        Assert.True(mountedVol.DevDrive!.IsDevDrive, "Expected Dev Drive attribute to be preserved after shrink.");
        Assert.True(mountedVol.DevDrive.IsTrusted, "Expected Dev Drive trust state to be restored after shrink.");

        var autoAttachForThisVhdx = sandbox.VolumeService
            .GetAutoAttachVirtualDisks()
            .Where(e => string.Equals(e.RegisteredPath.TrimStart('\\', '?'), vhdxPath, StringComparison.OrdinalIgnoreCase)
                || string.Equals(e.RegisteredPath, vhdxPath, StringComparison.OrdinalIgnoreCase))
            .ToList();
        Assert.True(autoAttachForThisVhdx.Count <= 1,
            $"Expected stale AutoAttachVirtualDisks entries to be pruned (<=1 remaining), found {autoAttachForThisVhdx.Count}.");

        Assert.True(
            mountedVol.MountPaths.Any(m => string.Equals(m.TrimEnd('\\'), folderMount.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)),
            $"Expected folder mount point '{folderMount}' in mountedVol.MountPaths=[{string.Join(", ", mountedVol.MountPaths)}]. VolGuid={mountedVol.VolumeGuidPath}. Notes: {string.Join(" | ", shrinkResult.Notes)}");

        var rootEntries = Directory.GetFileSystemEntries(mountedVol.VolumeGuidPath);
        Assert.True(rootEntries.Any(e => e.EndsWith(@"\store", StringComparison.OrdinalIgnoreCase)),
            $"Expected 'store' folder at Dev Drive root '{mountedVol.VolumeGuidPath}', actual entries=[{string.Join(", ", rootEntries)}]. Notes: {string.Join(" | ", shrinkResult.Notes)}");

        VhdxTestSandbox.AssertDeveloperPayloadIntact(mountedVol.VolumeGuidPath, expectedPayload);
        VhdxTestSandbox.AssertDeveloperPayloadIntact(folderMount, expectedPayload);
    }

    [ElevatedDevDriveFact]
    public void DevDriveVhdx_ReFsInPlaceShrink_60GiBTo50GiB_PreservesDevDriveTrustMountPointAndBlockCloning()
    {
        using var sandbox = new VhdxTestSandbox("E2E-DevDrive-InPlace");
        var vhdxPath = sandbox.GetVhdxPath("devdrive-inplace-60g.vhdx");
        var folderMount = sandbox.CreateFolderMountPoint("dd-inplace-mnt");

        // 1. Create a 60 GiB dynamic Dev Drive (4K ReFS 3.14), register AT_BOOT, trust it, and populate fidelity + Block Cloning payload
        sandbox.CreateFormattedVhdx(
            vhdxPath,
            virtualSizeBytes: 60UL * 1024 * 1024 * 1024,
            fileSystemKind: TargetFileSystemKind.DevDriveReFs,
            label: "DevInPlace",
            leaveAttached: true,
            folderMountPoint: folderMount,
            registerAtBoot: true);

        sandbox.VolumeService.TrustDevDrive(folderMount, forceDismount: true);
        sandbox.WaitForMountPointReady(folderMount);
        VhdxTestSandbox.WaitUntil(() => sandbox.VolumeService.QueryDevDriveStatus(folderMount).IsTrusted, timeoutMs: 3000, pollIntervalMs: 50);

        var initialStatus = sandbox.VolumeService.QueryDevDriveStatus(folderMount);
        Assert.True(initialStatus.IsDevDrive);
        Assert.True(initialStatus.IsTrusted);

        var expectedPayload = VhdxTestSandbox.PopulateDeveloperPayload(folderMount, junctionTargetBase: folderMount);
        var srcPath = Path.Combine(folderMount, "dd-clone-src.bin");
        var dstPath = Path.Combine(folderMount, "dd-clone-dst.bin");
        var srcBytes = new byte[16 * 1024 * 1024];
        new Random(6050).NextBytes(srcBytes);
        File.WriteAllBytes(srcPath, srcBytes);
        var expectedCloneHash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(srcBytes));
        ReFsBlockCloneHelper.CloneFile(srcPath, dstPath, clusterSizeBytes: 4096);

        var orchestrator = new ShrinkOrchestrator(sandbox.VhdxService, sandbox.VolumeService);

        // 2. PlanShrink via Auto MUST recommend ReFsInPlace; below 50 GiB MUST block DEV_DRIVE_MIN_SIZE even with downgrade flag
        var blockedBelow50 = orchestrator.PlanShrink(new ShrinkWorkflowOptions(
            VhdxPath: vhdxPath,
            TargetVirtualSizeBytes: 40UL * 1024 * 1024 * 1024,
            Strategy: ShrinkStrategy.ReFsInPlace,
            DowngradeDevDriveToStandardReFs: true));
        Assert.False(blockedBelow50.CanProceed);
        Assert.Contains(blockedBelow50.Blockers, b => b.Code == "DEV_DRIVE_MIN_SIZE");

        var plan50 = orchestrator.PlanShrink(new ShrinkWorkflowOptions(
            VhdxPath: vhdxPath,
            TargetVirtualSizeBytes: 50UL * 1024 * 1024 * 1024,
            Strategy: ShrinkStrategy.Auto));
        Assert.True(plan50.CanProceed, string.Join("; ", plan50.Blockers.Select(b => b.Message)));
        Assert.Equal(ShrinkStrategy.ReFsInPlace, plan50.SelectedStrategy);
        Assert.True(
            plan50.InPlaceSummary is not null || plan50.Warnings.Any(w => w.Code == "LIVE_MOUNTED_SNAPSHOT_SAMPLING"),
            "Expected either exact InPlaceSummary or LIVE_MOUNTED_SNAPSHOT_SAMPLING warning for a newly mounted Dev Drive.");

        // 3. Execute Auto (-> ReFsInPlace) 60 GiB -> 50 GiB
        var result = orchestrator.Shrink(new ShrinkWorkflowOptions(
            VhdxPath: vhdxPath,
            TargetVirtualSizeBytes: 50UL * 1024 * 1024 * 1024,
            Strategy: ShrinkStrategy.Auto));

        Assert.Equal(ShrinkStrategy.ReFsInPlace, result.ExecutedStrategy);
        Assert.Equal(60UL * 1024 * 1024 * 1024, result.VirtualSizeBeforeBytes);
        Assert.Equal(50UL * 1024 * 1024 * 1024, result.VirtualSizeAfterBytes);
        Assert.NotNull(result.InPlaceResult);
        Assert.Equal(0, result.InPlaceResult!.PostShrinkChecksumsFailed);
        Assert.True(result.InPlaceResult.MountVerificationPassed);

        // 4. Verify Dev Drive status, Trust state, mount point, AutoAttach dedup, payload, Block Cloning, and post-shrink RW health
        var afterInspect = orchestrator.Inspect(vhdxPath);
        Assert.True(afterInspect.WasAlreadyAttached);
        var mountedVol = Assert.Single(afterInspect.Volumes);
        Assert.Equal("ReFS", mountedVol.FileSystem);
        Assert.Equal("DevInPlace", mountedVol.Label);
        Assert.NotNull(mountedVol.DevDrive);
        Assert.True(mountedVol.DevDrive!.IsDevDrive, "Expected Dev Drive attribute preserved after ReFsInPlace shrink.");
        Assert.True(mountedVol.DevDrive.IsTrusted, "Expected Dev Drive trust state preserved after ReFsInPlace shrink.");
        Assert.Contains(mountedVol.MountPaths, m => string.Equals(m.TrimEnd('\\'), folderMount.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase));

        VhdxTestSandbox.AssertDeveloperPayloadIntact(folderMount, expectedPayload);
        Assert.Equal(expectedCloneHash, Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(srcPath))));
        Assert.Equal(expectedCloneHash, Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(dstPath))));

        // Post-shrink RW write test
        var postWritePath = Path.Combine(folderMount, "post-inplace-dd.txt");
        File.WriteAllText(postWritePath, "devdrive-inplace-rw-healthy");
        Assert.Equal("devdrive-inplace-rw-healthy", File.ReadAllText(postWritePath));
    }
}
