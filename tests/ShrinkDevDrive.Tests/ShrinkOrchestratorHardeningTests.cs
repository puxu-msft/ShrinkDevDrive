using ShrinkDevDrive.Core.Migration;
using ShrinkDevDrive.Core.VirtualDisk;
using ShrinkDevDrive.Core.Volume;
using ShrinkDevDrive.Core.Workflows;
using ShrinkDevDrive.Tests.Infrastructure;

namespace ShrinkDevDrive.Tests;

[Trait(TestLayers.TraitName, TestLayers.Unit)]
public sealed class ShrinkOrchestratorHardeningTests : IDisposable
{
    private readonly string _tempDir;

    public ShrinkOrchestratorHardeningTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"ShrinkDevDrive-OrchTest-{Guid.NewGuid():N}");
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
    public void Shrink_WhenPostSwapValidationFailsAfterAttach_DetachesSwappedVhdxRollsBackAndReattachesOriginal()
    {
        var vhdxPath = Path.Combine(_tempDir, "devdrive.vhdx");
        var srcVolumeDir = Path.Combine(_tempDir, "vol-src");
        var dstVolumeDir = Path.Combine(_tempDir, "vol-dst");
        var folderMount = Path.Combine(_tempDir, "folder-mount");
        Directory.CreateDirectory(srcVolumeDir);
        Directory.CreateDirectory(dstVolumeDir);
        File.WriteAllText(vhdxPath, "ORIGINAL-VHDX-HEADER");
        File.WriteAllText(Path.Combine(srcVolumeDir, "code.cs"), "Console.WriteLine(42);");

        var events = new List<string>();
        var fakeVhdx = new FakeVirtualDiskService(vhdxPath, initiallyAttached: true, events, virtualSize: 80UL * 1024 * 1024 * 1024);
        var fakeVol = new FakeVolumeService(
            srcVolumeDir,
            dstVolumeDir,
            fileSystem: "ReFS",
            isDevDrive: true,
            isTrusted: true,
            mountPaths: [@"X:\", folderMount + @"\"],
            autoAttachEntry: new AutoAttachVirtualDiskEntry("{11111111-1111-1111-1111-111111111111}", vhdxPath),
            events: events)
        {
            FailTrustDevDrive = true
        };
        var fakeLock = new FakeVolumeLockInspector();

        var orchestrator = new ShrinkOrchestrator(
            vhdx: fakeVhdx,
            volume: fakeVol,
            lockInspector: fakeLock,
            freeSpaceProvider: _ => 200UL * 1024 * 1024 * 1024,
            isAdministratorProvider: () => true);

        Assert.Throws<InvalidOperationException>(() => orchestrator.Shrink(new ShrinkWorkflowOptions(
            VhdxPath: vhdxPath,
            TargetVirtualSizeBytes: 50UL * 1024 * 1024 * 1024,
            Strategy: ShrinkStrategy.RebuildAndMigrate,
            VerifyContentHashes: true,
            KeepBackup: true)));

        // 1. Original file content must be fully restored after rollback
        Assert.True(File.Exists(vhdxPath));
        Assert.Equal("ORIGINAL-VHDX-HEADER", File.ReadAllText(vhdxPath));

        // 2. The swapped VHDX that postSwapValidator attached MUST have been detached before rollback moved files
        var swappedAttachIdx = events.FindIndex(e => e.StartsWith("Attach(RW,AtBoot=True):devdrive.vhdx", StringComparison.Ordinal));
        var trustFailIdx = events.IndexOf("TrustDevDrive:FAIL");
        var preRollbackDetachIdx = events.FindIndex(trustFailIdx + 1, e => e == "Detach:devdrive.vhdx");
        Assert.True(swappedAttachIdx >= 0, "Expected postSwapValidator to attach swapped VHDX.");
        Assert.True(preRollbackDetachIdx > trustFailIdx, "Expected preRollbackCleanup to detach swapped VHDX after postSwapValidator failed.");

        // 3. Original VHDX should be re-attached online RW after rollback
        var restoreAttachIdx = events.FindLastIndex(e => e.StartsWith("Attach(RW,AtBoot=True):devdrive.vhdx", StringComparison.Ordinal));
        Assert.True(restoreAttachIdx > preRollbackDetachIdx, "Expected original VHDX to be re-attached RW after rollback.");
        Assert.True(fakeVhdx.IsAttached(vhdxPath));
    }

    [Fact]
    public void Shrink_QuiescesRwSourceToReadOnly_RestoresAllMountPoints_AndPrunesStaleAutoAttachEntries()
    {
        var vhdxPath = Path.Combine(_tempDir, "devdrive-ok.vhdx");
        var srcVolumeDir = Path.Combine(_tempDir, "ok-src");
        var dstVolumeDir = Path.Combine(_tempDir, "ok-dst");
        var folderMount = Path.Combine(_tempDir, "ok-folder-mount");
        Directory.CreateDirectory(srcVolumeDir);
        Directory.CreateDirectory(dstVolumeDir);
        File.WriteAllText(vhdxPath, "ORIGINAL-VHDX-DATA");
        File.WriteAllText(Path.Combine(srcVolumeDir, "app.txt"), "hello-devdrive");

        var events = new List<string>();
        var fakeVhdx = new FakeVirtualDiskService(vhdxPath, initiallyAttached: true, events, virtualSize: 80UL * 1024 * 1024 * 1024);
        var fakeVol = new FakeVolumeService(
            srcVolumeDir,
            dstVolumeDir,
            fileSystem: "ReFS",
            isDevDrive: true,
            isTrusted: true,
            mountPaths: [@"Y:\", folderMount + @"\"],
            autoAttachEntry: new AutoAttachVirtualDiskEntry("{22222222-2222-2222-2222-222222222222}", vhdxPath),
            events: events);
        var fakeLock = new FakeVolumeLockInspector();

        var orchestrator = new ShrinkOrchestrator(
            vhdx: fakeVhdx,
            volume: fakeVol,
            lockInspector: fakeLock,
            freeSpaceProvider: _ => 200UL * 1024 * 1024 * 1024,
            isAdministratorProvider: () => true);

        var result = orchestrator.Shrink(new ShrinkWorkflowOptions(
            VhdxPath: vhdxPath,
            TargetVirtualSizeBytes: 50UL * 1024 * 1024 * 1024,
            Strategy: ShrinkStrategy.RebuildAndMigrate,
            VerifyContentHashes: true,
            KeepBackup: true));

        Assert.Equal(ShrinkStrategy.RebuildAndMigrate, result.ExecutedStrategy);
        Assert.Equal(50UL * 1024 * 1024 * 1024, result.VirtualSizeAfterBytes);
        Assert.NotNull(result.BackupVhdxPath);
        Assert.True(File.Exists(result.BackupVhdxPath!));

        // Verify source was detached RW and remounted ReadOnly before migration
        Assert.Contains("Attach(RO,AtBoot=False):devdrive-ok.vhdx", events);

        // Verify staging volume was flushed & cleanly dismounted BEFORE Detach(staging)
        var flushStagingIdx = events.FindLastIndex(e => e.StartsWith("FlushAndDismount:", StringComparison.Ordinal));
        var detachStagingIdx = events.FindIndex(e => e.StartsWith("Detach:devdrive-ok.shrink-staging-", StringComparison.Ordinal));
        Assert.True(flushStagingIdx >= 0 && detachStagingIdx > flushStagingIdx,
            $"Expected FlushAndDismount before staging Detach. Events: {string.Join(" -> ", events)}");

        // Verify ALL mount points (both drive letter AND folder mount point) were restored
        Assert.Contains(@"AddMountPoint:Y:\", events);
        Assert.Contains($@"AddMountPoint:{folderMount}\", events);

        // Verify stale AutoAttachVirtualDisks entries were cleaned up
        Assert.True(fakeVol.CleanupStaleAutoAttachCalled);
        Assert.Contains(result.Notes, n => n.Contains("pruned 1 stale AutoAttachVirtualDisks", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void PlanAndShrink_RejectsLockedVolumeByDefault_AndWarnsWhenAllowOnlineSourceEnabled()
    {
        var vhdxPath = Path.Combine(_tempDir, "locked.vhdx");
        var srcVolumeDir = Path.Combine(_tempDir, "locked-src");
        var dstVolumeDir = Path.Combine(_tempDir, "locked-dst");
        Directory.CreateDirectory(srcVolumeDir);
        Directory.CreateDirectory(dstVolumeDir);
        File.WriteAllText(vhdxPath, "ORIGINAL");

        var events = new List<string>();
        var fakeVhdx = new FakeVirtualDiskService(vhdxPath, initiallyAttached: true, events, virtualSize: 10UL * 1024 * 1024 * 1024);
        var fakeVol = new FakeVolumeService(srcVolumeDir, dstVolumeDir, "ReFS", isDevDrive: false, isTrusted: false, [@"Z:\"], null, events);
        var fakeLock = new FakeVolumeLockInspector
        {
            LockedProcesses =
            [
                new OccupyingProcessInfo(4242, "node", "Node.js", @"Z:\repo\node.exe", "RestartManager"),
                new OccupyingProcessInfo(9001, "devenv", "Visual Studio", @"C:\VS\devenv.exe", "LoadedModule")
            ]
        };

        var orchestrator = new ShrinkOrchestrator(
            vhdx: fakeVhdx,
            volume: fakeVol,
            lockInspector: fakeLock,
            freeSpaceProvider: _ => 100UL * 1024 * 1024 * 1024,
            isAdministratorProvider: () => true);

        // Default (AllowOnlineSource = false): blocked by VOLUME_IN_USE
        var blockedPlan = orchestrator.PlanShrink(new ShrinkWorkflowOptions(vhdxPath, 4UL * 1024 * 1024 * 1024));
        Assert.False(blockedPlan.CanProceed);
        Assert.Contains(blockedPlan.Blockers, b => b.Code == "VOLUME_IN_USE");
        Assert.Equal(2, blockedPlan.OccupyingProcesses.Count);

        var ex = Assert.Throws<VolumeInUseException>(() =>
            orchestrator.Shrink(new ShrinkWorkflowOptions(vhdxPath, 4UL * 1024 * 1024 * 1024)));
        Assert.Equal(2, ex.OccupyingProcesses.Count);

        // With AllowOnlineSource = true: warning emitted instead of blocker, and shrink skips RO remount
        var onlinePlan = orchestrator.PlanShrink(new ShrinkWorkflowOptions(vhdxPath, 4UL * 1024 * 1024 * 1024, AllowOnlineSource: true));
        Assert.True(onlinePlan.CanProceed);
        Assert.Contains(onlinePlan.Warnings, w => w.Code == "ONLINE_SOURCE_MUTATION_RISK");
    }

    [Fact]
    public void PlanShrink_EvaluatesDevDriveFloor_HostFreeSpace_AndElevationBlockers()
    {
        var vhdxPath = Path.Combine(_tempDir, "plan.vhdx");
        var srcVolumeDir = Path.Combine(_tempDir, "plan-src");
        var dstVolumeDir = Path.Combine(_tempDir, "plan-dst");
        Directory.CreateDirectory(srcVolumeDir);
        Directory.CreateDirectory(dstVolumeDir);
        File.WriteAllText(vhdxPath, "PLAN-VHDX");

        var events = new List<string>();
        var fakeVhdx = new FakeVirtualDiskService(vhdxPath, initiallyAttached: true, events, virtualSize: 100UL * 1024 * 1024 * 1024);
        var fakeVol = new FakeVolumeService(srcVolumeDir, dstVolumeDir, "ReFS", isDevDrive: true, isTrusted: true, [@"Q:\"], null, events, usedBytes: 10UL * 1024 * 1024 * 1024);

        // 1. Dev Drive < 50 GiB blocked + low host free space blocked
        var lowSpaceOrch = new ShrinkOrchestrator(
            vhdx: fakeVhdx,
            volume: fakeVol,
            lockInspector: new FakeVolumeLockInspector(),
            freeSpaceProvider: _ => 1UL * 1024 * 1024 * 1024,
            isAdministratorProvider: () => true);

        var planBlocked = lowSpaceOrch.PlanShrink(new ShrinkWorkflowOptions(vhdxPath, 40UL * 1024 * 1024 * 1024));
        Assert.False(planBlocked.CanProceed);
        Assert.Contains(planBlocked.Blockers, b => b.Code == "DEV_DRIVE_MIN_SIZE");
        Assert.Contains(planBlocked.Blockers, b => b.Code == "INSUFFICIENT_HOST_SPACE");

        // 2. Downgrading Dev Drive + sufficient host space passes with warning
        var okOrch = new ShrinkOrchestrator(
            vhdx: fakeVhdx,
            volume: fakeVol,
            lockInspector: new FakeVolumeLockInspector(),
            freeSpaceProvider: _ => 80UL * 1024 * 1024 * 1024,
            isAdministratorProvider: () => true);

        var planDowngrade = okOrch.PlanShrink(new ShrinkWorkflowOptions(
            vhdxPath,
            40UL * 1024 * 1024 * 1024,
            DowngradeDevDriveToStandardReFs: true));
        Assert.True(planDowngrade.CanProceed);
        Assert.Contains(planDowngrade.Warnings, w => w.Code == "DEV_DRIVE_DOWNGRADE");

        // 3. Non-elevated produces ELEVATION_REQUIRED blocker
        var nonAdminOrch = new ShrinkOrchestrator(
            vhdx: fakeVhdx,
            volume: fakeVol,
            lockInspector: new FakeVolumeLockInspector(),
            freeSpaceProvider: _ => 80UL * 1024 * 1024 * 1024,
            isAdministratorProvider: () => false);

        var planNonAdmin = nonAdminOrch.PlanShrink(new ShrinkWorkflowOptions(vhdxPath, 60UL * 1024 * 1024 * 1024));
        Assert.False(planNonAdmin.CanProceed);
        Assert.Contains(planNonAdmin.Blockers, b => b.Code == "ELEVATION_REQUIRED");
    }

    [Fact]
    public void PlanCompact_EnforcesElevationForReTrimAndDetectsVolumeLock()
    {
        var vhdxPath = Path.Combine(_tempDir, "compact-plan.vhdx");
        var srcVolumeDir = Path.Combine(_tempDir, "cp-src");
        var dstVolumeDir = Path.Combine(_tempDir, "cp-dst");
        Directory.CreateDirectory(srcVolumeDir);
        Directory.CreateDirectory(dstVolumeDir);
        File.WriteAllText(vhdxPath, "COMPACT-VHDX");

        var events = new List<string>();
        var detachedVhdx = new FakeVirtualDiskService(vhdxPath, initiallyAttached: false, events, virtualSize: 10UL * 1024 * 1024 * 1024);
        var fakeVol = new FakeVolumeService(srcVolumeDir, dstVolumeDir, "ReFS", false, false, [@"M:\"], null, events);

        // Detached + NoReTrim does not require elevation
        var nonAdminDetachedOrch = new ShrinkOrchestrator(
            vhdx: detachedVhdx,
            volume: fakeVol,
            lockInspector: new FakeVolumeLockInspector(),
            isAdministratorProvider: () => false);

        var okPlan = nonAdminDetachedOrch.PlanCompact(new CompactWorkflowOptions(vhdxPath, ReTrimBeforeCompact: false));
        Assert.True(okPlan.CanProceed);
        Assert.False(okPlan.RequiresElevation);

        // ReTrim requires elevation
        var reTrimPlan = nonAdminDetachedOrch.PlanCompact(new CompactWorkflowOptions(vhdxPath, ReTrimBeforeCompact: true));
        Assert.False(reTrimPlan.CanProceed);
        Assert.True(reTrimPlan.RequiresElevation);
        Assert.Contains(reTrimPlan.Blockers, b => b.Code == "ELEVATION_REQUIRED");

        // Attached & locked volume triggers VOLUME_IN_USE
        var attachedVhdx = new FakeVirtualDiskService(vhdxPath, initiallyAttached: true, events, virtualSize: 10UL * 1024 * 1024 * 1024);
        var lockedOrch = new ShrinkOrchestrator(
            vhdx: attachedVhdx,
            volume: fakeVol,
            lockInspector: new FakeVolumeLockInspector
            {
                LockedProcesses = [new OccupyingProcessInfo(777, "msbuild", "MSBuild", @"M:\msbuild.exe", "RestartManager")]
            },
            isAdministratorProvider: () => true);

        var lockedPlan = lockedOrch.PlanCompact(new CompactWorkflowOptions(vhdxPath, ReTrimBeforeCompact: true));
        Assert.False(lockedPlan.CanProceed);
        Assert.Contains(lockedPlan.Blockers, b => b.Code == "VOLUME_IN_USE");
        Assert.Single(lockedPlan.OccupyingProcesses);
    }

    [Fact]
    public void ForceDismount_UnblocksLockedPlanWithWarning_AndDetachVhdxEnforcesForceAndSafetyGuardrails()
    {
        var vhdxPath = Path.Combine(_tempDir, "force-detach.vhdx");
        var srcVolumeDir = Path.Combine(_tempDir, "fd-src");
        var dstVolumeDir = Path.Combine(_tempDir, "fd-dst");
        Directory.CreateDirectory(srcVolumeDir);
        Directory.CreateDirectory(dstVolumeDir);
        File.WriteAllText(vhdxPath, "ORIGINAL-DATA");

        var events = new List<string>();
        var fakeVhdx = new FakeVirtualDiskService(vhdxPath, initiallyAttached: true, events, virtualSize: 10UL * 1024 * 1024 * 1024);
        var fakeVol = new FakeVolumeService(srcVolumeDir, dstVolumeDir, "ReFS", false, false, [@"Z:\"], null, events);
        var fakeLock = new FakeVolumeLockInspector
        {
            LockedProcesses =
            [
                new OccupyingProcessInfo(
                    4242, "node", "Node.js", @"Z:\repo\node.exe", "KernelHandleTable",
                    OccupiedPaths: [@"Z:\repo\a\b\c\deep.log"],
                    TotalMatchedHandles: 3,
                    HandleKinds: [VolumeHandleKind.CurrentWorkingDirectory, VolumeHandleKind.OpenFile])
            ],
            CanForceDismount = true
        };

        var orchestrator = new ShrinkOrchestrator(
            vhdx: fakeVhdx,
            volume: fakeVol,
            lockInspector: fakeLock,
            freeSpaceProvider: _ => 100UL * 1024 * 1024 * 1024,
            isAdministratorProvider: () => true);

        // 1. ForceDismount=true converts VOLUME_IN_USE blocker to FORCE_DISMOUNT_ENABLED warning
        var forcedPlan = orchestrator.PlanShrink(new ShrinkWorkflowOptions(vhdxPath, 4UL * 1024 * 1024 * 1024, ForceDismount: true));
        Assert.True(forcedPlan.CanProceed);
        Assert.True(forcedPlan.ForceDismountEnabled);
        Assert.Contains(forcedPlan.Warnings, w => w.Code == "FORCE_DISMOUNT_ENABLED");
        Assert.NotNull(forcedPlan.LockReport);

        // 2. Gentle detach throws VolumeInUseException with occupying processes
        var ex = Assert.Throws<VolumeInUseException>(() => orchestrator.DetachVhdx(new DetachWorkflowOptions(vhdxPath, ForceDismount: false)));
        Assert.Single(ex.OccupyingProcesses);

        // 3. Force detach invokes FlushAndDismountVolume(forceDismount: true) and detaches VHDX
        var detachRes = orchestrator.DetachVhdx(new DetachWorkflowOptions(vhdxPath, ForceDismount: true));
        Assert.True(detachRes.WasAttached);
        Assert.True(detachRes.Detached);
        Assert.True(detachRes.ForceDismountUsed);
        Assert.Single(detachRes.DisconnectedProcesses);
        Assert.False(fakeVhdx.IsAttached(vhdxPath));
        Assert.Contains(events, e => e.StartsWith("ForceFlushAndDismount:", StringComparison.Ordinal));
        Assert.Contains("Detach:force-detach.vhdx", events);

        // 4. Safety blocker prevents ForceDismount on protected volumes
        fakeVhdx.Attach(vhdxPath);
        fakeLock.CanForceDismount = false;
        fakeLock.SafetyBlockers = ["目标卷是 Windows 系统/启动卷"];
        var unsafePlan = orchestrator.PlanShrink(new ShrinkWorkflowOptions(vhdxPath, 4UL * 1024 * 1024 * 1024, ForceDismount: true));
        Assert.False(unsafePlan.CanProceed);
        Assert.Contains(unsafePlan.Blockers, b => b.Code == "FORCE_DISMOUNT_UNSAFE");
        Assert.Throws<InvalidOperationException>(() => orchestrator.DetachVhdx(new DetachWorkflowOptions(vhdxPath, ForceDismount: true)));
    }

    private sealed class FakeVirtualDiskService : IVirtualDiskService
    {
        private readonly Dictionary<string, (ulong VirtualSize, Guid Id)> _disks = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _attached = new(StringComparer.OrdinalIgnoreCase);
        private readonly List<string> _events;
        private int _nextDiskNum = 10;

        public FakeVirtualDiskService(string initialPath, bool initiallyAttached, List<string> events, ulong virtualSize)
        {
            _events = events;
            var full = Path.GetFullPath(initialPath);
            _disks[full] = (virtualSize, Guid.NewGuid());
            if (initiallyAttached)
            {
                _attached[full] = @"\\.\PhysicalDrive9";
            }
        }

        public bool IsAttached(string path) => _attached.ContainsKey(Path.GetFullPath(path));

        public VirtualDiskInfo GetInfo(string vhdxPath)
        {
            var full = Path.GetFullPath(vhdxPath);
            var (vsize, id) = _disks.TryGetValue(full, out var entry) ? entry : (50UL * 1024 * 1024 * 1024, Guid.NewGuid());
            var hostLen = File.Exists(full) ? (ulong)new FileInfo(full).Length : 4096UL;
            return new VirtualDiskInfo(
                Path: full,
                Format: VirtualDiskFormat.Vhdx,
                AllocationType: VirtualDiskAllocationType.Dynamic,
                VirtualSizeBytes: vsize,
                PhysicalSizeBytes: hostLen,
                HostFileSizeBytes: hostLen,
                BlockSizeBytes: 32 * 1024 * 1024,
                LogicalSectorSizeBytes: 512,
                PhysicalSectorSizeBytes: 4096,
                Identifier: id,
                VirtualDiskId: id,
                Is4kAligned: true,
                IsLoaded: _attached.ContainsKey(full),
                FragmentationPercentage: 0,
                SmallestSafeVirtualSizeBytes: null);
        }

        public void CreateVhdx(VirtualDiskCreateOptions options)
        {
            var full = Path.GetFullPath(options.Path);
            File.WriteAllText(full, "STAGING-VHDX-DATA");
            _disks[full] = (options.VirtualSizeBytes, options.UniqueId ?? Guid.NewGuid());
            _events.Add($"Create:{Path.GetFileName(full)}");
        }

        public string Attach(string vhdxPath, VirtualDiskAttachOptions? options = null)
        {
            options ??= new VirtualDiskAttachOptions();
            var full = Path.GetFullPath(vhdxPath);
            var phys = $@"\\.\PhysicalDrive{_nextDiskNum++}";
            _attached[full] = phys;
            // After a swap, reflect the newly swapped size if the file content changed.
            if (File.Exists(full) && File.ReadAllText(full) == "STAGING-VHDX-DATA")
            {
                var stagingEntry = _disks.FirstOrDefault(kv => kv.Key.Contains(".shrink-staging-", StringComparison.OrdinalIgnoreCase));
                if (stagingEntry.Value.VirtualSize > 0)
                {
                    _disks[full] = stagingEntry.Value;
                }
            }
            _events.Add($"Attach({(options.ReadOnly ? "RO" : "RW")},AtBoot={options.AtBoot}):{Path.GetFileName(full)}");
            return phys;
        }

        public void Detach(string vhdxPath)
        {
            var full = Path.GetFullPath(vhdxPath);
            _attached.Remove(full);
            _events.Add($"Detach:{Path.GetFileName(full)}");
        }

        public string? TryGetPhysicalPath(string vhdxPath)
        {
            var full = Path.GetFullPath(vhdxPath);
            return _attached.TryGetValue(full, out var phys) ? phys : null;
        }

        public VirtualDiskCompactResult Compact(string vhdxPath, bool zeroScan = true)
        {
            var len = (ulong)new FileInfo(vhdxPath).Length;
            return new VirtualDiskCompactResult(vhdxPath, len, len, len, len, TimeSpan.FromMilliseconds(5));
        }

        public VirtualDiskResizeResult Resize(string vhdxPath, ulong? newVirtualSizeBytes, bool resizeToSmallestSafe = false, bool allowUnsafeVirtualSize = false)
        {
            var full = Path.GetFullPath(vhdxPath);
            var oldSize = _disks[full].VirtualSize;
            var newSize = newVirtualSizeBytes ?? oldSize;
            _disks[full] = (newSize, _disks[full].Id);
            return new VirtualDiskResizeResult(full, oldSize, newSize, 4096, 4096, TimeSpan.FromMilliseconds(5));
        }
    }

    private sealed class FakeVolumeService : IVolumeService
    {
        private readonly string _srcVolPath;
        private readonly string _dstVolPath;
        private readonly string _fs;
        private readonly bool _isDevDrive;
        private readonly bool _isTrusted;
        private readonly IReadOnlyList<string> _mountPaths;
        private readonly AutoAttachVirtualDiskEntry? _autoAttach;
        private readonly List<string> _events;
        private readonly ulong _usedBytes;
        private uint? _dstDiskNum;

        public bool FailTrustDevDrive { get; set; }
        public bool CleanupStaleAutoAttachCalled { get; private set; }

        public FakeVolumeService(
            string srcVolPath,
            string dstVolPath,
            string fileSystem,
            bool isDevDrive,
            bool isTrusted,
            IReadOnlyList<string> mountPaths,
            AutoAttachVirtualDiskEntry? autoAttachEntry,
            List<string> events,
            ulong usedBytes = 256UL * 1024 * 1024)
        {
            _srcVolPath = srcVolPath.EndsWith('\\') ? srcVolPath : srcVolPath + "\\";
            _dstVolPath = dstVolPath.EndsWith('\\') ? dstVolPath : dstVolPath + "\\";
            _fs = fileSystem;
            _isDevDrive = isDevDrive;
            _isTrusted = isTrusted;
            _mountPaths = mountPaths;
            _autoAttach = autoAttachEntry;
            _events = events;
            _usedBytes = usedBytes;
        }

        public uint ParseDiskNumber(string physicalDrivePath) =>
            uint.Parse(physicalDrivePath.Replace(@"\\.\PhysicalDrive", string.Empty));

        public DiskLayoutInfo GetDiskLayout(uint diskNumber) =>
            new(diskNumber, $@"\\.\PhysicalDrive{diskNumber}", PartitionTableStyle.Gpt, Guid.NewGuid(), 1024 * 1024, 80L * 1024 * 1024 * 1024,
                [new PartitionInfo(1, PartitionTableStyle.Gpt, 1024 * 1024, 79L * 1024 * 1024 * 1024, Guid.NewGuid(), Guid.NewGuid(), "Basic data partition")]);

        public IReadOnlyList<VolumeInfo> EnumerateVolumesForDisk(uint diskNumber, bool queryDevDrive = true)
        {
            var isSwappedOrNew = _dstDiskNum is not null && diskNumber > _dstDiskNum.Value;
            var volPath = isSwappedOrNew ? _dstVolPath : _srcVolPath;
            var mounts = isSwappedOrNew ? Array.Empty<string>() : _mountPaths;
            return
            [
                new VolumeInfo(
                    VolumeGuidPath: volPath,
                    MountPaths: mounts,
                    DiskNumber: diskNumber,
                    DiskExtentStartOffsetBytes: 1024 * 1024,
                    DiskExtentLengthBytes: 79L * 1024 * 1024 * 1024,
                    FileSystem: _fs,
                    Label: "DevDriveTest",
                    VolumeSerialNumber: 12345,
                    ClusterSizeBytes: 4096,
                    TotalBytes: 80UL * 1024 * 1024 * 1024,
                    FreeBytes: (80UL * 1024 * 1024 * 1024) - _usedBytes,
                    DevDrive: queryDevDrive ? new DevDriveStatus(true, _isDevDrive, _isTrusted, "mock") : null)
            ];
        }

        public VolumeInfo? GetVolumeInfo(string volumeOrRootPath, bool queryDevDrive = true) => null;

        public DevDriveStatus QueryDevDriveStatus(string? volumePath = null) => new(true, _isDevDrive, _isTrusted, "mock");

        public IReadOnlyList<AutoAttachVirtualDiskEntry> GetAutoAttachVirtualDisks() =>
            _autoAttach is not null ? [_autoAttach] : Array.Empty<AutoAttachVirtualDiskEntry>();

        public AutoAttachVirtualDiskEntry? FindAutoAttachEntry(string vhdxPath) => _autoAttach;

        public int CleanupStaleAutoAttachEntries(string vhdxPath, Guid? activeVirtualDiskId = null)
        {
            CleanupStaleAutoAttachCalled = true;
            _events.Add($"CleanupAutoAttach:{activeVirtualDiskId}");
            return _autoAttach is not null ? 1 : 0;
        }

        public VolumeInfo InitializePartitionAndFormat(FormatDiskRequest request, CancellationToken cancellationToken = default)
        {
            _dstDiskNum = request.DiskNumber;
            _events.Add($"Format({request.FileSystemKind}):Disk{request.DiskNumber}");
            return new VolumeInfo(
                VolumeGuidPath: _dstVolPath,
                MountPaths: Array.Empty<string>(),
                DiskNumber: request.DiskNumber,
                DiskExtentStartOffsetBytes: 1024 * 1024,
                DiskExtentLengthBytes: 50L * 1024 * 1024 * 1024,
                FileSystem: request.FileSystemKind == TargetFileSystemKind.Ntfs ? "NTFS" : "ReFS",
                Label: request.Label ?? string.Empty,
                VolumeSerialNumber: 67890,
                ClusterSizeBytes: request.AllocationUnitSizeBytes ?? 4096,
                TotalBytes: 50UL * 1024 * 1024 * 1024,
                FreeBytes: 50UL * 1024 * 1024 * 1024,
                DevDrive: new DevDriveStatus(true, request.FileSystemKind == TargetFileSystemKind.DevDriveReFs, false, "mock"));
        }

        public string ReTrimVolume(string volumeGuidOrDrivePath, CancellationToken cancellationToken = default)
        {
            _events.Add($"ReTrim:{volumeGuidOrDrivePath}");
            return "mock-retrim";
        }

        public void FlushAndDismountVolume(string volumeGuidPath) =>
            _events.Add($"FlushAndDismount:{volumeGuidPath}");

        public void FlushAndDismountVolume(string volumeGuidPath, bool forceDismount) =>
            _events.Add(forceDismount ? $"ForceFlushAndDismount:{volumeGuidPath}" : $"FlushAndDismount:{volumeGuidPath}");

        public PartitionSupportedSizeRange GetPartitionSupportedSize(uint diskNumber, uint partitionNumber, CancellationToken cancellationToken = default) =>
            new(10UL * 1024 * 1024 * 1024, 80UL * 1024 * 1024 * 1024);

        public void ResizePartition(uint diskNumber, uint partitionNumber, ulong newSizeBytes, CancellationToken cancellationToken = default) =>
            _events.Add($"ResizePartition:{newSizeBytes}");

        public void TrustDevDrive(string volumePath, bool forceDismount = false, CancellationToken cancellationToken = default)
        {
            if (FailTrustDevDrive)
            {
                _events.Add("TrustDevDrive:FAIL");
                throw new InvalidOperationException("Simulated fsutil devdrv trust failure");
            }
            _events.Add($"TrustDevDrive:{volumePath}");
        }

        public void AddMountPoint(string mountPointPath, string volumeGuidPath) =>
            _events.Add($"AddMountPoint:{mountPointPath}");

        public void RemoveMountPoint(string mountPointPath) =>
            _events.Add($"RemoveMountPoint:{mountPointPath}");
    }

    private sealed class FakeVolumeLockInspector : IVolumeLockInspector
    {
        public IReadOnlyList<OccupyingProcessInfo> LockedProcesses { get; set; } = Array.Empty<OccupyingProcessInfo>();
        public bool CanForceDismount { get; set; } = true;
        public IReadOnlyList<string> SafetyBlockers { get; set; } = Array.Empty<string>();

        public VolumeOccupancyReport InspectVolumeOccupancy(VolumeInfo volume)
        {
            return LockedProcesses.Count > 0
                ? new VolumeOccupancyReport(
                    volume.PrimaryDriveLetter ?? volume.VolumeGuidPath,
                    VolumeLockProbeStatus.InUse,
                    LockedProcesses,
                    "Locked in test",
                    VolumeGuidPath: volume.VolumeGuidPath,
                    MountPaths: volume.MountPaths,
                    CanForceDismount: CanForceDismount,
                    ForceDismountSafetyBlockers: SafetyBlockers)
                : new VolumeOccupancyReport(
                    volume.PrimaryDriveLetter ?? volume.VolumeGuidPath,
                    VolumeLockProbeStatus.Free,
                    Array.Empty<OccupyingProcessInfo>(),
                    null,
                    VolumeGuidPath: volume.VolumeGuidPath,
                    MountPaths: volume.MountPaths,
                    CanForceDismount: CanForceDismount,
                    ForceDismountSafetyBlockers: SafetyBlockers);
        }

        public IReadOnlyList<OccupyingProcessInfo> GetFileLockingProcesses(IReadOnlyList<string> filePaths) => LockedProcesses;
    }
}
