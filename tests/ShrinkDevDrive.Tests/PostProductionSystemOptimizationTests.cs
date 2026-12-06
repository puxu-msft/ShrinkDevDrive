using System.Collections.Concurrent;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text.Json;
using ShrinkDevDrive.Cli;
using ShrinkDevDrive.Core.InPlace;
using ShrinkDevDrive.Core.InPlace.ReFs;
using ShrinkDevDrive.Core.Ipc;
using ShrinkDevDrive.Core.Migration;
using ShrinkDevDrive.Core.VirtualDisk;
using ShrinkDevDrive.Core.Volume;
using ShrinkDevDrive.Core.Workflows;
using ShrinkDevDrive.Tests.Infrastructure;

namespace ShrinkDevDrive.Tests;

internal static class TestSuiteLockDirectoryIsolation
{
    private static readonly string IsolatedStateRoot = Path.Combine(
        Path.GetTempPath(),
        $"ShrinkDevDrive-TestState-{Environment.ProcessId}");
    private static readonly string IsolatedLocksDir = Path.Combine(IsolatedStateRoot, "locks");
    private static readonly string IsolatedActiveTxDir = Path.Combine(IsolatedStateRoot, "active-tx");

    [ModuleInitializer]
    internal static void Initialize()
    {
        CrossProcessTargetLease.ProcessDefaultLockDirectoryOverride = IsolatedLocksDir;
        FileIdentityHelper.ProcessDefaultActiveTransactionIndexDirectoryOverride = IsolatedActiveTxDir;
        Environment.SetEnvironmentVariable(FileIdentityHelper.TestStateDirectoryEnvVarName, IsolatedStateRoot);
        AppDomain.CurrentDomain.ProcessExit += (_, _) =>
        {
            try
            {
                if (Directory.Exists(IsolatedStateRoot))
                {
                    Directory.Delete(IsolatedStateRoot, recursive: true);
                }
            }
            catch
            {
                // Best-effort cleanup at test host exit.
            }
        };
    }
}

public sealed class PostProductionSystemOptimizationTests : IDisposable
{
    private readonly string _tempDir;

    public PostProductionSystemOptimizationTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"sdd-postprod-{Guid.NewGuid():N}");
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
            // Ignore temp cleanup errors.
        }
    }

    // =========================================================================
    // Optimization #1: Detach Heartbeat, Disk Offline + Compensation,
    //                  Eliminate Redundant Post-Detach PrePlan, Attach Retry & GetInfo Coalescing
    // =========================================================================

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void Opt1_VolumeService_SetDiskAttributesLayoutAndNonThrowingErrorPath()
    {
        Assert.Equal(40, Marshal.SizeOf<VolumeService.SetDiskAttributesNative>());
        Assert.Equal(0x0007C0F4u, VolumeService.IoctlDiskSetDiskAttributes);
        Assert.Equal(1UL, VolumeService.DiskAttributeOffline);
        Assert.Equal((nint)4, Marshal.OffsetOf<VolumeService.SetDiskAttributesNative>(nameof(VolumeService.SetDiskAttributesNative.Persist)));
        Assert.Equal((nint)8, Marshal.OffsetOf<VolumeService.SetDiskAttributesNative>(nameof(VolumeService.SetDiskAttributesNative.Attributes)));
        Assert.Equal((nint)16, Marshal.OffsetOf<VolumeService.SetDiskAttributesNative>(nameof(VolumeService.SetDiskAttributesNative.AttributesMask)));

        var volSvc = new VolumeService();
        var (offOk, offErr, offDiag) = volSvc.TrySetDiskOffline(999_999);
        Assert.False(offOk);
        Assert.True(offErr.HasValue);
        Assert.False(string.IsNullOrWhiteSpace(offDiag));

        var (onOk, onErr, onDiag) = volSvc.TrySetDiskOnline(999_999);
        Assert.False(onOk);
        Assert.True(onErr.HasValue);
        Assert.False(string.IsNullOrWhiteSpace(onDiag));
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void Opt1_DetachVhdx_EmitsHeartbeatProgressDuringSlowDetach_AndStopsAfterReturn()
    {
        var vhdxPath = Path.Combine(_tempDir, "slow-detach.vhdx");
        File.WriteAllBytes(vhdxPath, new byte[4096]);
        var volGuid = @"\\?\Volume{11111111-2222-3333-4444-555555555555}\";
        var events = new List<string>();
        using var heartbeatSeen = new ManualResetEventSlim(false);
        var vhdxStub = new SlowDetachStubVirtualDiskService(
            vhdxPath,
            @"\\.\PhysicalDrive9",
            detachDelayMs: 0,
            events: events,
            onDetach: () => heartbeatSeen.Wait(TimeSpan.FromSeconds(5)));
        var volStub = new DiskOfflineStubVolumeService(MakeReFsVolume(volGuid, @"E:\", 9), events);

        var orch = new ShrinkOrchestrator(
            vhdx: vhdxStub,
            volume: volStub,
            lockInspector: new CleanLockInspectorStub(),
            isAdministratorProvider: () => true)
        {
            DetachHeartbeatInterval = TimeSpan.FromMilliseconds(25)
        };

        var reported = new ConcurrentQueue<MigrationProgress>();
        var progress = new SyncProgress<MigrationProgress>(p =>
        {
            reported.Enqueue(p);
            if (p.CurrentRelativePath.Contains("elapsed", StringComparison.OrdinalIgnoreCase))
            {
                heartbeatSeen.Set();
            }
        });

        var result = orch.DetachVhdx(new DetachWorkflowOptions(vhdxPath, ForceDismount: true), progress);
        Assert.True(result.Detached);

        var countImmediatelyAfterDetach = reported.Count;
        Thread.Sleep(85);
        Assert.Equal(countImmediatelyAfterDetach, reported.Count);

        var messages = reported.Select(p => p.CurrentRelativePath).ToList();
        Assert.Contains(messages, m => m.Contains("waiting for Windows kernel/PnP flush", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(messages, m => m.Contains("elapsed", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(messages, m => m.Contains("Detached virtual disk", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void Opt1_ForceDismount_DiskOfflineOrder_FailureTolerance_AndCompensationRestoresDiskOnlineBeforeVolumes()
    {
        var vhdxPath = Path.Combine(_tempDir, "disk-offline-comp.vhdx");
        File.WriteAllBytes(vhdxPath, new byte[4096]);
        var volGuid = @"\\?\Volume{aaaa1111-2222-3333-4444-bbbb55555555}\";

        // Case A: Happy path ForceDismount calls FlushAndDismountVolumeTracked -> TrySetDiskOffline -> Detach
        {
            var events = new List<string>();
            var vhdxStub = new SlowDetachStubVirtualDiskService(vhdxPath, @"\\.\PhysicalDrive7", detachDelayMs: 0, events: events);
            var volStub = new DiskOfflineStubVolumeService(MakeReFsVolume(volGuid, @"E:\", 7), events);
            var orch = new ShrinkOrchestrator(vhdxStub, volStub, new CleanLockInspectorStub(), isAdministratorProvider: () => true);

            var res = orch.DetachVhdx(new DetachWorkflowOptions(vhdxPath, ForceDismount: true));
            Assert.True(res.Detached);

            var volOffIdx = events.IndexOf("FlushAndDismountVolumeTracked:True");
            var diskOffIdx = events.IndexOf("TrySetDiskOffline:7");
            var detachIdx = events.IndexOf("VerifiedHandle.Detach");
            Assert.True(volOffIdx >= 0 && diskOffIdx > volOffIdx && detachIdx > diskOffIdx,
                $"Expected volume dismount -> disk offline -> detach, got: {string.Join(" -> ", events)}");
            Assert.DoesNotContain("TrySetDiskOnline:7", events);
        }

        // Case B: TrySetDiskOffline failure must NOT block DetachVirtualDisk
        {
            var events = new List<string>();
            var vhdxStub = new SlowDetachStubVirtualDiskService(vhdxPath, @"\\.\PhysicalDrive7", detachDelayMs: 0, events: events);
            var volStub = new DiskOfflineStubVolumeService(MakeReFsVolume(volGuid, @"E:\", 7), events, failDiskOffline: true);
            var orch = new ShrinkOrchestrator(vhdxStub, volStub, new CleanLockInspectorStub(), isAdministratorProvider: () => true);

            var res = orch.DetachVhdx(new DetachWorkflowOptions(vhdxPath, ForceDismount: true));
            Assert.True(res.Detached);
            Assert.Contains("TrySetDiskOffline:7", events);
            Assert.Contains("VerifiedHandle.Detach", events);
            Assert.DoesNotContain("TrySetDiskOnline:7", events);
            Assert.Contains(res.Notes, n => n.Contains("offline before detach skipped", StringComparison.OrdinalIgnoreCase));
        }

        // Case C: Detach failure after TrySetDiskOffline succeeded MUST compensate by restoring Disk Online BEFORE Volume Online!
        {
            var events = new List<string>();
            var vhdxStub = new SlowDetachStubVirtualDiskService(vhdxPath, @"\\.\PhysicalDrive7", detachDelayMs: 0, events: events, failDetach: true);
            var volStub = new DiskOfflineStubVolumeService(MakeReFsVolume(volGuid, @"E:\", 7), events);
            var orch = new ShrinkOrchestrator(vhdxStub, volStub, new CleanLockInspectorStub(), isAdministratorProvider: () => true);

            var ex = Assert.Throws<InvalidOperationException>(() =>
                orch.DetachVhdx(new DetachWorkflowOptions(vhdxPath, ForceDismount: true)));
            Assert.Contains("DISK ONLINE restored", ex.Message, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("ONLINE restored", ex.Message, StringComparison.OrdinalIgnoreCase);

            var diskOnlineIdx = events.IndexOf("TrySetDiskOnline:7");
            var volOnlineIdx = events.IndexOf($"SetVolumeOnline:{volGuid}");
            Assert.True(diskOnlineIdx >= 0 && volOnlineIdx > diskOnlineIdx,
                $"Expected TrySetDiskOnline before SetVolumeOnline during compensation, got: {string.Join(" -> ", events)}");
        }
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Opt1_ExecuteReFsInPlaceShrink_AttachedSource_SkipsRedundantPostDetachPrePlan_RetriesAttachOnError32_AndCoalescesFinalGetInfo()
    {
        var vhdxPath = Path.Combine(_tempDir, "attached-inplace-opt1.vhdx");
        ReFsScanPerformanceTests.CreateSyntheticReFs314Vhdx(vhdxPath, totalContainers: 30);
        const ulong targetVirtualSize = 1536UL * 1024 * 1024; // 1.5 GiB

        var volGuid = @"\\?\Volume{22222222-3333-4444-5555-666666666666}\";
        var events = new List<string>();
        var realVhdx = new VirtualDiskService();
        var vhdxStub = new AttachedInPlaceTestVirtualDiskService(
            realVhdx,
            vhdxPath,
            @"\\.\PhysicalDrive8",
            events,
            transientSharingViolationsOnRwAttach: 2);
        var volStub = new AttachedInPlaceTestVolumeService(
            MakeReFsVolume(volGuid, @"E:\", 8),
            events,
            autoAttachEntry: new AutoAttachVirtualDiskEntry("k1", vhdxPath));
        var shrinker = new ReFsInPlaceShrinker();

        var orch = new ShrinkOrchestrator(
            vhdx: vhdxStub,
            volume: volStub,
            lockInspector: new CleanLockInspectorStub(),
            freeSpaceProvider: _ => 100UL * 1024 * 1024 * 1024,
            isAdministratorProvider: () => true,
            reFsInPlaceShrinker: shrinker)
        {
            DetachHeartbeatInterval = TimeSpan.FromMilliseconds(20),
            AttachSharingViolationRetryDelaysMs = [5, 10, 20]
        };

        var reported = new ConcurrentQueue<MigrationProgress>();
        var result = orch.Shrink(
            new ShrinkWorkflowOptions(
                VhdxPath: vhdxPath,
                TargetVirtualSizeBytes: targetVirtualSize,
                Strategy: ShrinkStrategy.ReFsInPlace,
                ForceDismount: true),
            progress: new SyncProgress<MigrationProgress>(p => reported.Enqueue(p)));

        Assert.Equal(ShrinkStrategy.ReFsInPlace, result.ExecutedStrategy);
        Assert.Equal(targetVirtualSize, result.VirtualSizeAfterBytes);

        // 1. Eliminated redundant post-detach prePlan full 13-tree scan:
        //    Only 1 InspectCore probe + 1 authoritative exclusive ShrinkVhdx audit (NOT 3!)
        Assert.Equal(2L, shrinker.ReadSnapshotInvocations);

        // 2. Final RW Attach retried transient ERROR_SHARING_VIOLATION (32) twice and succeeded on attempt #3!
        Assert.Equal(3, vhdxStub.RwAttachAttempts);
        Assert.Contains(result.Notes, n => n.Contains("ERROR_SHARING_VIOLATION (32)", StringComparison.OrdinalIgnoreCase));

        // 3. Final GetInfo coalesced: 1 initial Inspect GetInfo + 1 FinalizePostInPlaceMountAndAutoAttach GetInfo (wasAutoAttach=true),
        //    ZERO extra post-finalize GetInfo!
        Assert.Equal(2, vhdxStub.GetInfoCalls);

        // 4. Progress notifications cover detach and post-shrink remount phases
        var msgs = reported.Select(p => p.CurrentRelativePath).ToList();
        Assert.Contains(msgs, m => m.Contains("Detaching virtual disk", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(msgs, m => m.Contains("Re-attaching shrunk virtual disk", StringComparison.OrdinalIgnoreCase));

        // 5. Exhausting all 3 retries (4 total attempts) propagates Win32Exception(32)
        var vhdxAlwaysBusy = new AttachedInPlaceTestVirtualDiskService(
            realVhdx,
            vhdxPath,
            @"\\.\PhysicalDrive8",
            [],
            transientSharingViolationsOnRwAttach: 10);
        var busyOrch = new ShrinkOrchestrator(vhdx: vhdxAlwaysBusy, volume: volStub, lockInspector: new CleanLockInspectorStub())
        {
            AttachSharingViolationRetryDelaysMs = [1, 1, 1]
        };
        var exhaustedEx = Assert.Throws<Win32Exception>(() =>
            busyOrch.AttachWithSharingViolationRetry(vhdxPath, new VirtualDiskAttachOptions(ReadOnly: false)));
        Assert.Equal(32, exhaustedEx.NativeErrorCode);
        Assert.Equal(4, vhdxAlwaysBusy.RwAttachAttempts);
        Assert.True(ShrinkOrchestrator.IsTransientSharingViolation(new Win32Exception(32)));
        Assert.True(ShrinkOrchestrator.IsTransientSharingViolation(new IOException("busy", unchecked((int)0x80070020))));
        Assert.False(ShrinkOrchestrator.IsTransientSharingViolation(new Win32Exception(5)));
    }

    // =========================================================================
    // Optimization #2: CrossProcessTargetLease Lock Cleanup, Concurrency & Pruning
    // =========================================================================

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void Opt2_TestSuite_UsesIsolatedTempLockDirectory_NeverUserLocalAppData()
    {
        var localAppDataRoot = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "ShrinkDevDrive");
        var realLocalAppDataLocks = Path.Combine(localAppDataRoot, "locks");
        var realLocalAppDataActiveTx = Path.Combine(localAppDataRoot, "active-tx");
        var tempRoot = Path.GetFullPath(Path.GetTempPath());

        var effectiveLocks = CrossProcessTargetLease.GetDefaultLockDirectory();
        var effectiveActiveTx = FileIdentityHelper.GetActiveTransactionIndexDirectory();

        Assert.False(
            string.Equals(Path.GetFullPath(effectiveLocks), Path.GetFullPath(realLocalAppDataLocks), StringComparison.OrdinalIgnoreCase),
            $"Tests must use an isolated temp lock directory instead of '{realLocalAppDataLocks}'.");
        Assert.StartsWith(tempRoot, Path.GetFullPath(effectiveLocks), StringComparison.OrdinalIgnoreCase);

        Assert.False(
            string.Equals(Path.GetFullPath(effectiveActiveTx), Path.GetFullPath(realLocalAppDataActiveTx), StringComparison.OrdinalIgnoreCase),
            $"Tests must use an isolated temp active-tx directory instead of '{realLocalAppDataActiveTx}'.");
        Assert.StartsWith(tempRoot, Path.GetFullPath(effectiveActiveTx), StringComparison.OrdinalIgnoreCase);

        // Child-process state-dir env var must strictly reject paths outside %TEMP% or traversal segments.
        Assert.Null(FileIdentityHelper.TryResolveValidatedTempTestStateSubdirectory("locks", localAppDataRoot));
        Assert.Null(FileIdentityHelper.TryResolveValidatedTempTestStateSubdirectory("locks", tempRoot));
        Assert.Null(FileIdentityHelper.TryResolveValidatedTempTestStateSubdirectory("../escape", _tempDir));
        Assert.Equal(
            Path.Combine(Path.GetFullPath(_tempDir), "active-tx"),
            FileIdentityHelper.TryResolveValidatedTempTestStateSubdirectory("active-tx", _tempDir));
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Opt2_CrossProcessTargetLease_DeletesLockFileOnDispose_AndRetainsUntilForceRelease()
    {
        var lockDir = Path.Combine(_tempDir, "locks-dispose");
        var key = $"FID:TEST:{Guid.NewGuid():N}";

        Assert.True(CrossProcessTargetLease.TryAcquire([key], out var lease, out _, lockDir));
        Assert.NotNull(lease);
        var lockPath = Assert.Single(lease!.LockFilePaths);
        Assert.True(File.Exists(lockPath), "Lock file must exist while lease is active.");
        Assert.True(CrossProcessTargetLease.IsAnyKeyCurrentlyContended([key], lockDir));
        Assert.Throws<IOException>(() => new FileStream(lockPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None));

        lease.Dispose();
        Assert.False(File.Exists(lockPath), "Released lock file must be automatically deleted on Dispose.");
        Assert.False(CrossProcessTargetLease.IsAnyKeyCurrentlyContended([key], lockDir));

        // Immediate re-acquire must succeed cleanly
        Assert.True(CrossProcessTargetLease.TryAcquire([key], out var retainedLease, out _, lockDir));
        Assert.NotNull(retainedLease);
        retainedLease!.RetainOnUnknownTerminalState();
        retainedLease.Dispose();

        // Retained lease keeps lock file active and blocks concurrent acquisition
        Assert.True(File.Exists(lockPath), "Retained unknown-state lease must keep lock file until ForceRelease.");
        Assert.False(CrossProcessTargetLease.TryAcquire([key], out _, out _, lockDir));

        retainedLease.ForceRelease();
        Assert.False(File.Exists(lockPath), "ForceRelease must delete the lock file after releasing the handle.");
        Assert.True(CrossProcessTargetLease.TryAcquire([key], out var finalLease, out _, lockDir));
        finalLease!.Dispose();
        Assert.Empty(Directory.EnumerateFiles(lockDir, "lease-*.lock"));
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Opt2_CrossProcessTargetLease_HighConcurrencyMutualExclusion_ZeroOverlapAndZeroLeaks()
    {
        var lockDir = Path.Combine(_tempDir, "locks-concurrent");
        var key = $"FID:CONCURRENT:{Guid.NewGuid():N}";
        const int threadCount = 10;
        const int acquisitionsPerThread = 20;

        var activeInCriticalSection = 0;
        var maxConcurrentObserved = 0;
        var totalAcquired = 0;
        var errors = new ConcurrentQueue<Exception>();
        using var startBarrier = new ManualResetEventSlim(false);
        var threads = new Thread[threadCount];

        for (var t = 0; t < threadCount; t++)
        {
            using (ExecutionContext.SuppressFlow())
            {
                threads[t] = new Thread(() =>
                {
                    startBarrier.Wait();
                    var acquiredHere = 0;
                    var sw = System.Diagnostics.Stopwatch.StartNew();
                    while (acquiredHere < acquisitionsPerThread && sw.Elapsed < TimeSpan.FromSeconds(15))
                    {
                        try
                        {
                            if (CrossProcessTargetLease.TryAcquire([key], out var lease, out _, lockDir))
                            {
                                using (lease!)
                                {
                                    var now = Interlocked.Increment(ref activeInCriticalSection);
                                    int prevMax;
                                    while (now > (prevMax = Volatile.Read(ref maxConcurrentObserved)))
                                    {
                                        Interlocked.CompareExchange(ref maxConcurrentObserved, now, prevMax);
                                    }

                                    Thread.SpinWait(400);
                                    Interlocked.Decrement(ref activeInCriticalSection);
                                    Interlocked.Increment(ref totalAcquired);
                                    acquiredHere++;
                                }
                            }
                            else
                            {
                                Thread.Yield();
                            }
                        }
                        catch (Exception ex)
                        {
                            errors.Enqueue(ex);
                            return;
                        }
                    }
                });
                threads[t].Start();
            }
        }

        startBarrier.Set();
        foreach (var th in threads)
        {
            Assert.True(th.Join(TimeSpan.FromSeconds(20)), "Worker thread timed out.");
        }

        Assert.Empty(errors);
        Assert.Equal(threadCount * acquisitionsPerThread, totalAcquired);
        Assert.Equal(1, maxConcurrentObserved);
        Assert.Empty(Directory.EnumerateFiles(lockDir, "lease-*.lock"));
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Opt2_PruneStaleLockFiles_DeletesOldOrphans_PreservesRecentActiveAndUnknownStateBarriers()
    {
        var lockDir = Path.Combine(_tempDir, "locks-prune");
        var activeKey = $"FID:ACTIVE:{Guid.NewGuid():N}";
        var barrierKey = $"FID:BARRIER:{Guid.NewGuid():N}";

        // Acquire one real active lock (also initializes ACL-protected directory)
        Assert.True(CrossProcessTargetLease.TryAcquire([activeKey], out var activeLease, out _, lockDir));
        Assert.NotNull(activeLease);
        using (activeLease!)
        {
            var activeLockPath = Assert.Single(activeLease!.LockFilePaths);

            // Create 3 old orphaned lease-*.lock files (30 minutes old)
            var oldOrphans = new List<string>();
            var oldTime = DateTime.UtcNow.AddMinutes(-30);
            for (var i = 0; i < 3; i++)
            {
                var p = Path.Combine(lockDir, $"lease-{Guid.NewGuid():N}{Guid.NewGuid():N}.lock");
                File.WriteAllText(p, "orphan");
                File.SetCreationTimeUtc(p, oldTime);
                File.SetLastWriteTimeUtc(p, oldTime);
                oldOrphans.Add(p);
            }

            // Create 1 recent unheld lease-*.lock file within grace period
            var recentLock = Path.Combine(lockDir, $"lease-{Guid.NewGuid():N}{Guid.NewGuid():N}.lock");
            File.WriteAllText(recentLock, "recent");

            // Create 1 old .unknown-state.json barrier file (2 hours old) — MUST NEVER be pruned!
            var barrierPaths = CrossProcessTargetLease.RecordPersistentUnknownState(
                [barrierKey],
                "test unknown state barrier",
                lockDirectoryOverride: lockDir);
            var barrierPath = Assert.Single(barrierPaths);
            File.SetCreationTimeUtc(barrierPath, DateTime.UtcNow.AddHours(-2));
            File.SetLastWriteTimeUtc(barrierPath, DateTime.UtcNow.AddHours(-2));

            // Run PruneStaleLockFiles with 10-minute grace window
            var pruned = CrossProcessTargetLease.PruneStaleLockFiles(lockDir, minAge: TimeSpan.FromMinutes(10));
            Assert.Equal(3, pruned);
            Assert.All(oldOrphans, p => Assert.False(File.Exists(p), $"Expected stale orphan '{p}' to be pruned."));
            Assert.True(File.Exists(recentLock), "Recent lock file inside grace window must be preserved.");
            Assert.True(File.Exists(activeLockPath), "Actively held lock file must never be deleted.");
            Assert.True(File.Exists(barrierPath), ".unknown-state.json barrier must NEVER be touched by PruneStaleLockFiles.");

            // Even with minAge == Zero, active lock and .unknown-state.json MUST survive (only recentLock removed)
            var prunedZeroAge = CrossProcessTargetLease.PruneStaleLockFiles(lockDir, minAge: TimeSpan.Zero);
            Assert.Equal(1, prunedZeroAge);
            Assert.False(File.Exists(recentLock));
            Assert.True(File.Exists(activeLockPath));
            Assert.True(File.Exists(barrierPath));
            Assert.True(CrossProcessTargetLease.IsAnyKeyCurrentlyContended([activeKey], lockDir));
            Assert.True(CrossProcessTargetLease.TryGetPersistentUnknownState(barrierKey, out _, lockDir));
        }
    }

    // =========================================================================
    // Optimization #3: Live-Mounted Clean Unwritten Volume Flags & Warning
    // =========================================================================

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Opt3_InspectAndPlanShrink_AttachedCleanVhdxWithZeroPendingLog_ForcesLiveMountedFlagsAndWarning()
    {
        var vhdxPath = Path.Combine(_tempDir, "clean-mounted-unwritten.vhdx");
        ReFsScanPerformanceTests.CreateSyntheticReFs314Vhdx(vhdxPath, totalContainers: 30);
        const ulong targetVirtualSize = 1536UL * 1024 * 1024;
        var volGuid = @"\\?\Volume{33333333-4444-5555-6666-777777777777}\";
        var realVhdx = new VirtualDiskService();

        // 1. Detached baseline: clean VHDX with zero pending log -> IsCleanlyDismounted == true, IsLiveMountedSampling == false
        var detachedOrch = new ShrinkOrchestrator(
            vhdx: realVhdx,
            volume: new DiskOfflineStubVolumeService(MakeReFsVolume(volGuid, @"E:\", 5), []),
            lockInspector: new CleanLockInspectorStub(),
            freeSpaceProvider: _ => 100UL * 1024 * 1024 * 1024,
            isAdministratorProvider: () => false);

        var detachedInspect = detachedOrch.Inspect(vhdxPath);
        Assert.False(detachedInspect.WasAlreadyAttached);
        Assert.NotNull(detachedInspect.ReFsInPlaceSummary);
        Assert.False(detachedInspect.ReFsInPlaceSummary!.HasPendingVhdxLog);
        Assert.True(detachedInspect.ReFsInPlaceSummary.IsCleanlyDismounted);

        var detachedPlan = detachedOrch.PlanShrink(new ShrinkWorkflowOptions(vhdxPath, targetVirtualSize));
        Assert.NotNull(detachedPlan.InPlaceSummary);
        Assert.False(detachedPlan.InPlaceSummary!.IsLiveMountedSampling);
        Assert.DoesNotContain(detachedPlan.Warnings, w => w.Code == "LIVE_MOUNTED_SNAPSHOT_SAMPLING");

        // 2. Attached (online mounted, zero pending writes yet -> HasPendingVhdxLog == false):
        //    MUST force IsCleanlyDismounted == false, IsLiveMountedSampling == true, and emit LIVE_MOUNTED_SNAPSHOT_SAMPLING!
        var attachedVhdxStub = new AttachedInPlaceTestVirtualDiskService(realVhdx, vhdxPath, @"\\.\PhysicalDrive5", []);
        var attachedOrch = new ShrinkOrchestrator(
            vhdx: attachedVhdxStub,
            volume: new DiskOfflineStubVolumeService(MakeReFsVolume(volGuid, @"E:\", 5), []),
            lockInspector: new CleanLockInspectorStub(),
            freeSpaceProvider: _ => 100UL * 1024 * 1024 * 1024,
            isAdministratorProvider: () => true);

        var attachedInspect = attachedOrch.Inspect(vhdxPath);
        Assert.True(attachedInspect.WasAlreadyAttached);
        Assert.NotNull(attachedInspect.ReFsInPlaceSummary);
        Assert.False(attachedInspect.ReFsInPlaceSummary!.HasPendingVhdxLog);
        Assert.False(attachedInspect.ReFsInPlaceSummary.IsCleanlyDismounted,
            "Attached online volume MUST NEVER report IsCleanlyDismounted == true even when HasPendingVhdxLog == false.");

        var attachedPlan = attachedOrch.PlanShrink(new ShrinkWorkflowOptions(vhdxPath, targetVirtualSize));
        Assert.NotNull(attachedPlan.Inspection.ReFsInPlaceSummary);
        Assert.False(attachedPlan.Inspection.ReFsInPlaceSummary!.IsCleanlyDismounted);
        Assert.NotNull(attachedPlan.InPlaceSummary);
        Assert.True(attachedPlan.InPlaceSummary!.IsLiveMountedSampling,
            "Attached online volume MUST force IsLiveMountedSampling == true even when HasPendingVhdxLog == false.");
        Assert.Contains(attachedPlan.Warnings, w => w.Code == "LIVE_MOUNTED_SNAPSHOT_SAMPLING");
    }

    // =========================================================================
    // Optimization #4: Dry-Run LockReport Trimming, Deduplication & JSON Size Reduction
    // =========================================================================

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void Opt4_PlanShrinkAndPlanCompact_TrimLockReport_PreserveExactCounts_AndReduceDryRunJsonOver70Percent()
    {
        var vhdxPath = Path.Combine(_tempDir, "dryrun-trim.vhdx");
        File.WriteAllBytes(vhdxPath, new byte[4096]);
        var volGuid = @"\\?\Volume{44444444-5555-6666-7777-888888888888}\";
        var vol = MakeReFsVolume(volGuid, @"E:\", 6);

        // Build heavy realistic occupancy report: 166 uninspectable processes + 12 occupying processes with 20 paths & long cmdlines each
        var uninspectable = new List<UninspectableProcessInfo>(166);
        for (var i = 0; i < 166; i++)
        {
            var name = i == 150 ? "MsMpEng" : i == 160 ? "svchost" : $"sysproc{i:D3}";
            var services = i == 160 ? new[] { "WSearch", "SysMain" } : null;
            uninspectable.Add(new UninspectableProcessInfo(
                ProcessId: 1000 + i,
                ProcessName: name,
                Reason: "OpenProcess(PROCESS_DUP_HANDLE) denied at current privilege level (ERROR_ACCESS_DENIED)",
                FileHandleCount: 5 + (i % 40),
                ServiceNames: services));
        }

        var occupying = new List<OccupyingProcessInfo>(12);
        for (var i = 0; i < 12; i++)
        {
            var paths = Enumerable.Range(0, 20)
                .Select(k => $@"E:\repos\large-workspace-project-{i}\src\modules\submodule-{k}\bin\Release\net10.0-windows\artifact-{k}.dll")
                .ToList();
            occupying.Add(new OccupyingProcessInfo(
                ProcessId: 20000 + i,
                ProcessName: $"worker{i}",
                DisplayName: $"Dev Tool Worker #{i}",
                ExecutablePath: $@"C:\Program Files\DevTools\Tool{i}\bin\worker{i}.exe",
                DetectionSource: "KernelHandleTable",
                CommandLine: $"\"C:\\Program Files\\DevTools\\Tool{i}\\bin\\worker{i}.exe\" --workspace \"E:\\repos\\large-workspace-project-{i}\" --cache-dir \"E:\\cache\\node_modules\\@scope\\pkg-{i}\" " + new string('x', 320),
                SessionId: 1,
                IsSystemOrCritical: false,
                HandleCount: 20,
                OccupiedPaths: paths,
                TotalMatchedHandles: 20,
                HandleKinds: [VolumeHandleKind.OpenFile, VolumeHandleKind.CurrentWorkingDirectory],
                ServiceNames: null,
                CreationTimeFileTime: 133800000000000000L + i,
                OwnerSid: "S-1-5-21-1234567890-1234567890-1234567890-1001"));
        }

        var reasons = new List<VolumeOccupancyReason>
        {
            new("OPEN_FILE_HANDLES", "检测到打开的句柄", "共 12 个进程持有卷上文件句柄。", VolumeOccupancyReasonSeverity.Blocker),
            new("UNINSPECTABLE_ELEVATED_PROCESSES", "部分系统进程未检查", "存在 166 个未检系统进程。", VolumeOccupancyReasonSeverity.Warning)
        };

        var heavyVolReport = new VolumeOccupancyReport(
            TargetPath: @"E:\",
            LockProbeStatus: VolumeLockProbeStatus.InUse,
            OccupyingProcesses: occupying,
            DiagnosticMessage: "Volume in use by 12 processes (+166 uninspectable).",
            VolumeGuidPath: volGuid,
            NtDevicePath: @"\Device\HarddiskVolume9",
            MountPaths: [@"E:\"],
            Reasons: reasons,
            UninspectableProcessCount: 166,
            UninspectableProcesses: uninspectable,
            RequiresElevationForFullHandleScan: true,
            CanForceDismount: true,
            ForceDismountSafetyBlockers: []);

        var vhdxStub = new SlowDetachStubVirtualDiskService(vhdxPath, @"\\.\PhysicalDrive6", 0, [], virtualSizeBytes: 200UL * 1024 * 1024 * 1024);
        var volStub = new DiskOfflineStubVolumeService(vol, []);
        var inspectorStub = new HeavyLockInspectorStub(heavyVolReport);

        var orch = new ShrinkOrchestrator(
            vhdx: vhdxStub,
            volume: volStub,
            lockInspector: inspectorStub,
            freeSpaceProvider: _ => 500UL * 1024 * 1024 * 1024,
            isAdministratorProvider: () => true);

        var shrinkPlan = orch.PlanShrink(new ShrinkWorkflowOptions(vhdxPath, 100UL * 1024 * 1024 * 1024));
        var compactPlan = orch.PlanCompact(new CompactWorkflowOptions(vhdxPath));

        foreach (var lockReport in new[] { shrinkPlan.LockReport, compactPlan.LockReport })
        {
            Assert.NotNull(lockReport);
            Assert.Equal(166, lockReport!.UninspectableProcessCount);
            Assert.Equal(ShrinkOrchestrator.PlanSummaryMaxUninspectableProcesses, lockReport.UninspectableProcesses.Count);
            // Known suspects (MsMpEng / svchost) MUST be prioritized in the representative top-15 slice
            Assert.Contains(lockReport.UninspectableProcesses, u => u.ProcessName == "MsMpEng");
            Assert.Contains(lockReport.UninspectableProcesses, u => u.ProcessName == "svchost");

            var volEntry = Assert.Single(lockReport.Volumes);
            Assert.Equal(166, volEntry.UninspectableProcessCount);
            Assert.Null(volEntry.UninspectableProcesses);
            Assert.Null(volEntry.Reasons);
            Assert.Empty(volEntry.OccupyingProcesses);

            Assert.Equal(12, lockReport.OccupyingProcesses.Count);
            Assert.All(lockReport.OccupyingProcesses, p =>
            {
                Assert.True((p.OccupiedPaths?.Count ?? 0) <= 3);
                Assert.True((p.CommandLine?.Length ?? 0) <= 160);
            });
        }

        // Top-level plan.OccupyingProcesses retains all 12 entries with IDs/names/counts and capped top-3 OccupiedPaths
        // for CLI JSON contract compatibility, without duplicating heavy command lines or verbose metadata
        Assert.Equal(12, shrinkPlan.OccupyingProcesses.Count);
        Assert.All(shrinkPlan.OccupyingProcesses, p =>
        {
            Assert.NotNull(p.OccupiedPaths);
            Assert.True(p.OccupiedPaths!.Count <= 3);
            Assert.Null(p.CommandLine);
            Assert.True(p.ProcessId >= 20000);
        });

        // Dedicated InspectLocks remains untrimmed (all 166 details preserved)
        var fullLocks = orch.InspectLocks(vhdxPath);
        Assert.Equal(166, fullLocks.UninspectableProcessCount);
        Assert.Equal(166, fullLocks.UninspectableProcesses.Count);

        // Verify massive JSON reduction (>= 70%) compared against untrimmed ShrinkPlan containing duplicated OccupyingProcesses + 166 uninspectable
        var untrimmedPlan = shrinkPlan with
        {
            OccupyingProcesses = occupying,
            LockReport = fullLocks
        };
        var untrimmedBytes = JsonSerializer.SerializeToUtf8Bytes(new { dryRun = true, plan = untrimmedPlan }, CliOutputFormatter.JsonOptions).Length;
        var trimmedBytes = JsonSerializer.SerializeToUtf8Bytes(new { dryRun = true, plan = shrinkPlan }, CliOutputFormatter.JsonOptions).Length;
        var reductionRatio = 1.0 - (double)trimmedBytes / untrimmedBytes;
        Assert.True(reductionRatio >= 0.70,
            $"Expected >= 70% dry-run JSON size reduction, got {reductionRatio:P1} ({untrimmedBytes:N0} B -> {trimmedBytes:N0} B).");

        // Multi-volume TrimLockReportForPlanSummary preserves minimal PID-to-volume bindings without heavy paths/cmdlines
        var volBReport = heavyVolReport with { TargetPath = @"F:\", VolumeGuidPath = @"\\?\Volume{99999999-5555-6666-7777-888888888888}\" };
        var multiRaw = fullLocks with { Volumes = [heavyVolReport, volBReport] };
        var multiTrimmed = ShrinkOrchestrator.TrimLockReportForPlanSummary(multiRaw);
        Assert.Equal(2, multiTrimmed.Volumes.Count);
        Assert.All(multiTrimmed.Volumes, v =>
        {
            Assert.Equal(12, v.OccupyingProcesses.Count);
            Assert.All(v.OccupyingProcesses, p =>
            {
                Assert.Null(p.OccupiedPaths);
                Assert.Null(p.CommandLine);
            });
        });
    }

    // =========================================================================
    // Test helpers & lightweight stubs
    // =========================================================================

    private static VolumeInfo MakeReFsVolume(string volGuid, string mount, uint diskNumber) => new(
        VolumeGuidPath: volGuid,
        MountPaths: [mount],
        DiskNumber: diskNumber,
        DiskExtentStartOffsetBytes: 16L * 1024 * 1024,
        DiskExtentLengthBytes: 2L * 1024 * 1024 * 1024 - 32L * 1024 * 1024,
        FileSystem: "ReFS",
        Label: "DevDrive",
        VolumeSerialNumber: 0x12345678,
        ClusterSizeBytes: 4096,
        TotalBytes: 2UL * 1024 * 1024 * 1024,
        FreeBytes: 1800UL * 1024 * 1024,
        DevDrive: new DevDriveStatus(true, false, false, string.Empty));

    private sealed class SyncProgress<T>(Action<T> onReport) : IProgress<T>
    {
        public void Report(T value) => onReport(value);
    }

    private sealed class CleanLockInspectorStub : IVolumeLockInspector
    {
        public VolumeOccupancyReport InspectVolumeOccupancy(VolumeInfo volume) =>
            InspectVolumeOccupancy(volume, null, false, CancellationToken.None);

        public VolumeOccupancyReport InspectVolumeOccupancy(VolumeInfo volume, string? stagingDirectory) =>
            InspectVolumeOccupancy(volume, stagingDirectory, false, CancellationToken.None);

        public VolumeOccupancyReport InspectVolumeOccupancy(
            VolumeInfo volume,
            string? stagingDirectory,
            bool probeActiveVolumeLock,
            CancellationToken cancellationToken = default) => new(
                TargetPath: volume.PrimaryDriveLetter ?? volume.VolumeGuidPath,
                LockProbeStatus: VolumeLockProbeStatus.Free,
                OccupyingProcesses: [],
                DiagnosticMessage: null,
                VolumeGuidPath: volume.VolumeGuidPath,
                MountPaths: volume.MountPaths,
                Reasons: [],
                UninspectableProcessCount: 0,
                UninspectableProcesses: [],
                RequiresElevationForFullHandleScan: false,
                CanForceDismount: true,
                ForceDismountSafetyBlockers: []);

        public IReadOnlyList<OccupyingProcessInfo> GetFileLockingProcesses(IReadOnlyList<string> filePaths) => [];
    }

    private sealed class HeavyLockInspectorStub(VolumeOccupancyReport report) : IVolumeLockInspector
    {
        public VolumeOccupancyReport InspectVolumeOccupancy(VolumeInfo volume) => report;
        public VolumeOccupancyReport InspectVolumeOccupancy(VolumeInfo volume, string? stagingDirectory) => report;
        public VolumeOccupancyReport InspectVolumeOccupancy(
            VolumeInfo volume,
            string? stagingDirectory,
            bool probeActiveVolumeLock,
            CancellationToken cancellationToken = default) => report;
        public IReadOnlyList<OccupyingProcessInfo> GetFileLockingProcesses(IReadOnlyList<string> filePaths) => [];
    }

    private sealed class SlowDetachStubVirtualDiskService(
        string vhdxPath,
        string physicalPath,
        int detachDelayMs,
        List<string> events,
        bool failDetach = false,
        ulong virtualSizeBytes = 2UL * 1024 * 1024 * 1024,
        Action? onDetach = null) : IVirtualDiskService
    {
        private bool _attached = true;

        public VirtualDiskInfo GetInfo(string path) => new(
            path, VirtualDiskFormat.Vhdx, VirtualDiskAllocationType.Dynamic,
            virtualSizeBytes, 512UL * 1024 * 1024, 512UL * 1024 * 1024,
            32U * 1024 * 1024, 512, 4096, Guid.NewGuid(), Guid.NewGuid(), true, _attached, 0, null);

        public void CreateVhdx(VirtualDiskCreateOptions options) => throw new NotSupportedException();
        public string Attach(string path, VirtualDiskAttachOptions? options = null) { _attached = true; return physicalPath; }
        public void Detach(string path) { onDetach?.Invoke(); if (detachDelayMs > 0) Thread.Sleep(detachDelayMs); _attached = false; }
        public string? TryGetPhysicalPath(string path) => _attached ? physicalPath : null;
        public VirtualDiskAttachStatus GetAttachStatus(string path) =>
            _attached
                ? new VirtualDiskAttachStatus(VirtualDiskAttachQueryState.Attached, physicalPath)
                : new VirtualDiskAttachStatus(VirtualDiskAttachQueryState.Detached, null);

        public IVerifiedVirtualDiskHandle? OpenVerifiedAttachedHandle(string path)
        {
            if (!_attached) return null;
            events.Add("OpenVerifiedAttachedHandle");
            return new StubVerifiedHandle(this, vhdxPath, physicalPath, detachDelayMs, events, failDetach, onDetach);
        }

        public VirtualDiskCompactResult Compact(string path, bool zeroScan = true) => throw new NotSupportedException();
        public VirtualDiskResizeResult Resize(string path, ulong? newVirtualSizeBytes, bool resizeToSmallestSafe = false, bool allowUnsafeVirtualSize = false) => throw new NotSupportedException();

        private sealed class StubVerifiedHandle(
            SlowDetachStubVirtualDiskService owner,
            string vhdxPath,
            string physicalPath,
            int detachDelayMs,
            List<string> events,
            bool failDetach,
            Action? onDetach) : IVerifiedVirtualDiskHandle
        {
            public string VhdxPath => vhdxPath;
            public string PhysicalPath => physicalPath;
            public Guid VirtualDiskId => Guid.Empty;
            public Guid Identifier => Guid.Empty;

            public void Detach()
            {
                events.Add("VerifiedHandle.Detach");
                onDetach?.Invoke();
                if (detachDelayMs > 0)
                {
                    Thread.Sleep(detachDelayMs);
                }
                if (failDetach)
                {
                    throw new IOException("Simulated DetachVirtualDisk failure.");
                }
                owner._attached = false;
            }

            public VirtualDiskAttachStatus GetAttachStatus() => owner.GetAttachStatus(vhdxPath);
            public void Dispose() => events.Add("VerifiedHandle.Dispose");
        }
    }

    private sealed class DiskOfflineStubVolumeService(
        VolumeInfo volume,
        List<string> events,
        bool failDiskOffline = false) : IVolumeService
    {
        public uint ParseDiskNumber(string physicalDrivePath) => volume.DiskNumber ?? 0;
        public DiskLayoutInfo GetDiskLayout(uint diskNumber) => new(diskNumber, $@"\\.\PhysicalDrive{diskNumber}", PartitionTableStyle.Gpt, Guid.NewGuid(), 0, 0, []);
        public IReadOnlyList<VolumeInfo> EnumerateVolumesForDisk(uint diskNumber, bool queryDevDrive = true) => [volume];
        public VolumeInfo? GetVolumeInfo(string volumeOrRootPath, bool queryDevDrive = true) => volume;
        public DevDriveStatus QueryDevDriveStatus(string? volumePath = null) => new(true, false, false, string.Empty);
        public IReadOnlyList<AutoAttachVirtualDiskEntry> GetAutoAttachVirtualDisks() => [];
        public AutoAttachVirtualDiskEntry? FindAutoAttachEntry(string vhdxPath) => null;
        public int CleanupStaleAutoAttachEntries(string vhdxPath, Guid? activeVirtualDiskId = null) => 0;
        public VolumeInfo InitializePartitionAndFormat(FormatDiskRequest request, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public string ReTrimVolume(string volumeGuidOrDrivePath, CancellationToken cancellationToken = default) => string.Empty;
        public void FlushAndDismountVolume(string volumeGuidPath) => events.Add("FlushAndDismountVolume");

        public VolumeDismountState FlushAndDismountVolumeTracked(string volumeGuidPath, bool forceDismount = false, ForceDismountSafetyContext? safetyContext = null)
        {
            events.Add($"FlushAndDismountVolumeTracked:{forceDismount}");
            return new VolumeDismountState(volumeGuidPath, Flushed: true, Locked: !forceDismount, Dismounted: true, Offlined: forceDismount, DiskNumber: volume.DiskNumber, OriginalMountPaths: volume.MountPaths);
        }

        public (bool Succeeded, int? Win32ErrorCode, string? Diagnostic) TrySetDiskOffline(uint diskNumber)
        {
            events.Add($"TrySetDiskOffline:{diskNumber}");
            return failDiskOffline
                ? (false, 5, "Simulated disk offline access denied")
                : (true, null, null);
        }

        public (bool Succeeded, int? Win32ErrorCode, string? Diagnostic) TrySetDiskOnline(uint diskNumber)
        {
            events.Add($"TrySetDiskOnline:{diskNumber}");
            return (true, null, null);
        }

        public VolumeOnlineOutcome SetVolumeOnline(string volumeGuidPath)
        {
            events.Add($"SetVolumeOnline:{volumeGuidPath}");
            return new VolumeOnlineOutcome(volumeGuidPath, OnlineSucceeded: true);
        }

        public PartitionSupportedSizeRange GetPartitionSupportedSize(uint diskNumber, uint partitionNumber, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public void ResizePartition(uint diskNumber, uint partitionNumber, ulong newSizeBytes, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public void TrustDevDrive(string volumePath, bool forceDismount = false, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public void AddMountPoint(string mountPointPath, string volumeGuidPath) { }
        public void RemoveMountPoint(string mountPointPath) { }
    }

    private sealed class AttachedInPlaceTestVirtualDiskService(
        IVirtualDiskService realService,
        string vhdxPath,
        string physicalPath,
        List<string> events,
        int transientSharingViolationsOnRwAttach = 0) : IVirtualDiskService
    {
        private bool _attached = true;
        private int _remainingRwSharingViolations = transientSharingViolationsOnRwAttach;

        public int RwAttachAttempts { get; private set; }
        public int GetInfoCalls { get; private set; }

        public VirtualDiskInfo GetInfo(string path)
        {
            GetInfoCalls++;
            return realService.GetInfo(path);
        }

        public void CreateVhdx(VirtualDiskCreateOptions options) => realService.CreateVhdx(options);

        public string Attach(string path, VirtualDiskAttachOptions? options = null)
        {
            var readOnly = options?.ReadOnly == true;
            if (!readOnly)
            {
                RwAttachAttempts++;
                if (_remainingRwSharingViolations > 0)
                {
                    _remainingRwSharingViolations--;
                    throw new Win32Exception(32, "The process cannot access the file because it is being used by another process.");
                }
            }

            events.Add(readOnly ? "Attach:RO" : "Attach:RW");
            _attached = true;
            return physicalPath;
        }

        public void Detach(string path)
        {
            events.Add("Detach");
            _attached = false;
        }

        public string? TryGetPhysicalPath(string path) => _attached ? physicalPath : null;

        public VirtualDiskAttachStatus GetAttachStatus(string path) =>
            _attached
                ? new VirtualDiskAttachStatus(VirtualDiskAttachQueryState.Attached, physicalPath)
                : new VirtualDiskAttachStatus(VirtualDiskAttachQueryState.Detached, null);

        public IVerifiedVirtualDiskHandle? OpenVerifiedAttachedHandle(string path) =>
            _attached ? new FallbackVerifiedVirtualDiskHandle(this, vhdxPath, physicalPath) : null;

        public VirtualDiskCompactResult Compact(string path, bool zeroScan = true) => realService.Compact(path, zeroScan);
        public VirtualDiskResizeResult Resize(string path, ulong? newVirtualSizeBytes, bool resizeToSmallestSafe = false, bool allowUnsafeVirtualSize = false) =>
            realService.Resize(path, newVirtualSizeBytes, resizeToSmallestSafe, allowUnsafeVirtualSize);
    }

    private sealed class AttachedInPlaceTestVolumeService(
        VolumeInfo volume,
        List<string> events,
        AutoAttachVirtualDiskEntry? autoAttachEntry = null) : IVolumeService
    {
        public uint ParseDiskNumber(string physicalDrivePath) => volume.DiskNumber ?? 0;
        public DiskLayoutInfo GetDiskLayout(uint diskNumber) => new(diskNumber, $@"\\.\PhysicalDrive{diskNumber}", PartitionTableStyle.Gpt, Guid.NewGuid(), 0, 0, []);
        public IReadOnlyList<VolumeInfo> EnumerateVolumesForDisk(uint diskNumber, bool queryDevDrive = true) =>
            [volume with { TotalBytes = 1400UL * 1024 * 1024 }];
        public VolumeInfo? GetVolumeInfo(string volumeOrRootPath, bool queryDevDrive = true) => volume;
        public DevDriveStatus QueryDevDriveStatus(string? volumePath = null) => new(true, false, false, string.Empty);
        public IReadOnlyList<AutoAttachVirtualDiskEntry> GetAutoAttachVirtualDisks() =>
            autoAttachEntry is not null ? [autoAttachEntry] : [];
        public AutoAttachVirtualDiskEntry? FindAutoAttachEntry(string vhdxPath) => autoAttachEntry;
        public int CleanupStaleAutoAttachEntries(string vhdxPath, Guid? activeVirtualDiskId = null) => 0;
        public VolumeInfo InitializePartitionAndFormat(FormatDiskRequest request, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public string ReTrimVolume(string volumeGuidOrDrivePath, CancellationToken cancellationToken = default) => string.Empty;
        public void FlushAndDismountVolume(string volumeGuidPath) => events.Add("FlushAndDismountVolume");

        public VolumeDismountState FlushAndDismountVolumeTracked(string volumeGuidPath, bool forceDismount = false, ForceDismountSafetyContext? safetyContext = null)
        {
            events.Add($"FlushAndDismountVolumeTracked:{forceDismount}");
            return new VolumeDismountState(volumeGuidPath, Flushed: true, Locked: !forceDismount, Dismounted: true, Offlined: forceDismount, DiskNumber: volume.DiskNumber, OriginalMountPaths: volume.MountPaths);
        }

        public (bool Succeeded, int? Win32ErrorCode, string? Diagnostic) TrySetDiskOffline(uint diskNumber)
        {
            events.Add($"TrySetDiskOffline:{diskNumber}");
            return (true, null, null);
        }

        public (bool Succeeded, int? Win32ErrorCode, string? Diagnostic) TrySetDiskOnline(uint diskNumber)
        {
            events.Add($"TrySetDiskOnline:{diskNumber}");
            return (true, null, null);
        }

        public IReadOnlyList<VolumeOnlineOutcome> EnsureDiskVolumesOnlineChecked(
            uint diskNumber,
            IReadOnlyCollection<string>? expectedVolumeGuids,
            bool requireAtLeastOneVolume,
            IReadOnlyCollection<string>? expectedMountPaths) =>
            [new VolumeOnlineOutcome(volume.VolumeGuidPath, OnlineSucceeded: true)];

        public PartitionSupportedSizeRange GetPartitionSupportedSize(uint diskNumber, uint partitionNumber, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public void ResizePartition(uint diskNumber, uint partitionNumber, ulong newSizeBytes, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public void TrustDevDrive(string volumePath, bool forceDismount = false, CancellationToken cancellationToken = default) { }
        public void AddMountPoint(string mountPointPath, string volumeGuidPath) { }
        public void RemoveMountPoint(string mountPointPath) { }
    }
}
