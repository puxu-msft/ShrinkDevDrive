using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using ShrinkDevDrive.Core.Discovery;
using ShrinkDevDrive.Core.Ipc;
using ShrinkDevDrive.Core.Native;
using ShrinkDevDrive.Core.VirtualDisk;
using ShrinkDevDrive.Core.Volume;
using ShrinkDevDrive.Core.Workflows;
using ShrinkDevDrive.Tests.Infrastructure;

namespace ShrinkDevDrive.Tests;

/// <summary>
/// Round 3 Volume / VirtualDisk / ShrinkOrchestrator / VhdxTestSandbox hardening tests
/// covering R3-04, R3-05, R3-06, R3-08, SR-14, SR-15, SR-16, SR-17, SR-25, and SR-29.
/// </summary>
public sealed class Round3VolumeAndOrchestratorHardeningTests : IDisposable
{
    private readonly string _tempDir;

    public Round3VolumeAndOrchestratorHardeningTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"ShrinkDevDrive-R3T3-{Guid.NewGuid():N}");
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
        }
    }

    // -------------------------------------------------------------------------
    // R3-04: Active lock probe Free must NEVER blindly clear independent sources
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void R3_04_VolumeLockInspector_ActiveProbeFree_PreservesIndependentEvidence_AndOnlyClearsReverifiedVanishedTransientHandles()
    {
        var sysDriveRoot = Path.GetPathRoot(Environment.SystemDirectory)!;
        var probeGuid = VolumeLockInspector.TryGetVolumeGuidForPath(sysDriveRoot)
            ?? @"\\?\Volume{99999999-8888-7777-6666-555555555555}\";
        var probeVol = new VolumeInfo(
            VolumeGuidPath: probeGuid,
            MountPaths: [],
            DiskNumber: 9,
            DiskExtentStartOffsetBytes: 0,
            DiskExtentLengthBytes: 64L * 1024 * 1024,
            FileSystem: "ReFS",
            Label: "R304Probe",
            VolumeSerialNumber: 1,
            ClusterSizeBytes: 4096,
            TotalBytes: 64UL * 1024 * 1024,
            FreeBytes: 60UL * 1024 * 1024,
            DevDrive: null);

        var svchostKernelOnly = new IsolatedHandleMatchedProcess(
            ProcessId: 5460,
            ProcessName: "svchost",
            DisplayName: "svchost.exe",
            ExecutablePath: @"C:\Windows\System32\svchost.exe",
            CommandLine: null,
            CreationTimeFileTime: 133800000000000000L,
            OwnerSid: "S-1-5-18",
            Sources: ["KernelHandleTable"],
            MatchedPaths: [new IsolatedMatchedPathEntry(@"E:\transient.tmp", VolumeHandleKind.OpenFile, true, Source: "KernelHandleTable")]);

        var svchostKernelPlusPebCwd = new IsolatedHandleMatchedProcess(
            ProcessId: 5460,
            ProcessName: "svchost",
            DisplayName: "svchost.exe",
            ExecutablePath: @"C:\Windows\System32\svchost.exe",
            CommandLine: null,
            CreationTimeFileTime: 133800000000000000L,
            OwnerSid: "S-1-5-18",
            Sources: ["KernelHandleTable", "PebCwd"],
            MatchedPaths:
            [
                new IsolatedMatchedPathEntry(@"E:\transient.tmp", VolumeHandleKind.OpenFile, true, Source: "KernelHandleTable"),
                new IsolatedMatchedPathEntry(@"E:\work-cwd", VolumeHandleKind.CurrentWorkingDirectory, false, Source: "PebCwd")
            ]);

        var shellServices = new Dictionary<int, IReadOnlyList<string>> { [5460] = ["ShellHWDetection"] };

        // Case 1: Pure transient system KernelHandleTable vanishes on secondary same-source scan -> cleared cleanly!
        var case1Calls = 0;
        var inspectorCase1 = new VolumeLockInspector(
            mountedVirtualDisksProvider: () => Array.Empty<MountedVirtualDiskRecord>(),
            activePagefilePathsProvider: () => Array.Empty<string>(),
            activeServicesProvider: () => shellServices,
            isAdministratorProvider: () => true,
            useIsolatedHelperProcess: false,
            isolatedScanProvider: (_, _) => ++case1Calls == 1
                ? new IsolatedHandleScanResult([svchostKernelOnly], [], IsIncomplete: false, IncompleteReason: null)
                : new IsolatedHandleScanResult([], [], IsIncomplete: false, IncompleteReason: null),
            rootPagefileExclusiveProber: (_, _) => Array.Empty<string>(),
            volumeLockProber: (_, _, retryTransient) =>
            {
                Assert.True(retryTransient);
                return (VolumeLockProbeStatus.Free, null);
            },
            moduleScanProvider: null,
            restartManagerProvider: null);

        var rep1 = inspectorCase1.InspectVolumeOccupancy(probeVol, stagingDirectory: null, probeActiveVolumeLock: true);
        Assert.Equal(2, case1Calls);
        Assert.Equal(VolumeLockProbeStatus.Free, rep1.LockProbeStatus);
        Assert.False(rep1.IsInUse);
        Assert.Empty(rep1.OccupyingProcesses);
        Assert.Contains(rep1.Reasons!, r => r.Code == "TRANSIENT_SYSTEM_HANDLES_CLEARED");

        // Case 2 (Negative): Transient system KernelHandleTable vanishes on scan #2,
        // while independent PebCwd, ProcessExecutable, LoadedModule, and RestartManager evidence exist ->
        // ALL independent sources MUST remain 100% intact!
        var case2Calls = 0;
        var inspectorCase2 = new VolumeLockInspector(
            mountedVirtualDisksProvider: () => Array.Empty<MountedVirtualDiskRecord>(),
            activePagefilePathsProvider: () => Array.Empty<string>(),
            activeServicesProvider: () => new Dictionary<int, IReadOnlyList<string>>
            {
                [5460] = ["ShellHWDetection"],
                [6001] = ["SvcModule"],
                [6002] = ["SvcExe"],
                [6003] = ["SvcRm"]
            },
            isAdministratorProvider: () => true,
            useIsolatedHelperProcess: false,
            isolatedScanProvider: (_, _) => ++case2Calls == 1
                ? new IsolatedHandleScanResult([svchostKernelPlusPebCwd], [], IsIncomplete: false, IncompleteReason: null)
                : new IsolatedHandleScanResult([], [], IsIncomplete: false, IncompleteReason: null),
            rootPagefileExclusiveProber: (_, _) => Array.Empty<string>(),
            volumeLockProber: (_, _, retryTransient) =>
            {
                Assert.True(retryTransient);
                return (VolumeLockProbeStatus.Free, null);
            },
            moduleScanProvider: _ => new VolumeLockInspector.ModuleScanResult(
                Hits:
                [
                    new VolumeLockInspector.ModuleProcessHit(6001, "svcmod", null, @"C:\Windows\svcmod.exe", @"E:\bin\plugin.dll", VolumeHandleKind.LoadedModule, "LoadedModule"),
                    new VolumeLockInspector.ModuleProcessHit(6002, "svcexe", null, @"E:\bin\svcexe.exe", @"E:\bin\svcexe.exe", VolumeHandleKind.Executable, "ProcessExecutable")
                ],
                FailedProcessCount: 0,
                TruncatedProcessCount: 0,
                Diagnostics: []),
            restartManagerProvider: _ =>
            [
                new OccupyingProcessInfo(6003, "svcrm", "ServiceRM", @"C:\svcrm.exe", "RestartManager", IsSystemOrCritical: true, HandleCount: 1, TotalMatchedHandles: 1)
            ]);

        var rep2 = inspectorCase2.InspectVolumeOccupancy(probeVol, stagingDirectory: null, probeActiveVolumeLock: true);
        Assert.Equal(2, case2Calls);
        Assert.Equal(VolumeLockProbeStatus.Free, rep2.LockProbeStatus);
        Assert.True(rep2.IsInUse);
        Assert.Equal(4, rep2.OccupyingProcesses.Count);

        var retainedSvchost = Assert.Single(rep2.OccupyingProcesses, p => p.ProcessId == 5460);
        Assert.Contains("PebCwd", retainedSvchost.DetectionSource, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("KernelHandle", retainedSvchost.DetectionSource, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(@"E:\work-cwd", retainedSvchost.OccupiedPaths!, StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain(@"E:\transient.tmp", retainedSvchost.OccupiedPaths!, StringComparer.OrdinalIgnoreCase);

        Assert.Contains(rep2.OccupyingProcesses, p => p.ProcessId == 6001 && p.DetectionSource.Contains("LoadedModule", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(rep2.OccupyingProcesses, p => p.ProcessId == 6002 && p.DetectionSource.Contains("ProcessExecutable", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(rep2.OccupyingProcesses, p => p.ProcessId == 6003 && p.DetectionSource.Contains("RestartManager", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(rep2.Reasons!, r => r.Code == "ACTIVE_LOCK_PROBE_FREE_WITH_RETAINED_EVIDENCE");
        Assert.Contains("Free", rep2.DiagnosticMessage!, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("PebCwd", rep2.DiagnosticMessage!, StringComparison.OrdinalIgnoreCase);

        // Case 3 (Negative): Secondary same-source scan STILL observes the handle -> MUST NOT be removed!
        var case3Calls = 0;
        var inspectorCase3 = new VolumeLockInspector(
            mountedVirtualDisksProvider: () => Array.Empty<MountedVirtualDiskRecord>(),
            activePagefilePathsProvider: () => Array.Empty<string>(),
            activeServicesProvider: () => shellServices,
            isAdministratorProvider: () => true,
            useIsolatedHelperProcess: false,
            isolatedScanProvider: (_, _) =>
            {
                case3Calls++;
                return new IsolatedHandleScanResult([svchostKernelOnly], [], IsIncomplete: false, IncompleteReason: null);
            },
            rootPagefileExclusiveProber: (_, _) => Array.Empty<string>(),
            volumeLockProber: (_, _, _) => (VolumeLockProbeStatus.Free, null),
            moduleScanProvider: null,
            restartManagerProvider: null);

        var rep3 = inspectorCase3.InspectVolumeOccupancy(probeVol, stagingDirectory: null, probeActiveVolumeLock: true);
        Assert.Equal(2, case3Calls);
        Assert.True(rep3.IsInUse);
        Assert.Single(rep3.OccupyingProcesses, p => p.ProcessId == 5460);
        Assert.Contains(rep3.Reasons!, r => r.Code == "ACTIVE_LOCK_PROBE_FREE_WITH_RETAINED_EVIDENCE");

        // Case 4 (Negative): Non-system user process with active probe Free -> NEVER cleared and retryTransient == false!
        var userHit = new IsolatedHandleMatchedProcess(
            ProcessId: 12345,
            ProcessName: "notepad",
            DisplayName: "notepad.exe",
            ExecutablePath: @"C:\Windows\System32\notepad.exe",
            CommandLine: null,
            CreationTimeFileTime: 133800000000000001L,
            OwnerSid: "S-1-5-21-1-2-3-1001",
            Sources: ["KernelHandleTable"],
            MatchedPaths: [new IsolatedMatchedPathEntry(@"E:\user.txt", VolumeHandleKind.OpenFile, true, Source: "KernelHandleTable")]);
        var case4Calls = 0;
        bool? retrySeenForUser = null;
        var inspectorCase4 = new VolumeLockInspector(
            mountedVirtualDisksProvider: () => Array.Empty<MountedVirtualDiskRecord>(),
            activePagefilePathsProvider: () => Array.Empty<string>(),
            activeServicesProvider: () => new Dictionary<int, IReadOnlyList<string>>(),
            isAdministratorProvider: () => true,
            useIsolatedHelperProcess: false,
            isolatedScanProvider: (_, _) =>
            {
                case4Calls++;
                return new IsolatedHandleScanResult([userHit], [], IsIncomplete: false, IncompleteReason: null);
            },
            rootPagefileExclusiveProber: (_, _) => Array.Empty<string>(),
            volumeLockProber: (_, _, retryTransient) =>
            {
                retrySeenForUser = retryTransient;
                return (VolumeLockProbeStatus.Free, null);
            },
            moduleScanProvider: null,
            restartManagerProvider: null);

        var rep4 = inspectorCase4.InspectVolumeOccupancy(probeVol, stagingDirectory: null, probeActiveVolumeLock: true);
        Assert.False(retrySeenForUser);
        Assert.Equal(1, case4Calls);
        Assert.True(rep4.IsInUse);
        Assert.Single(rep4.OccupyingProcesses, p => p.ProcessId == 12345);
    }

    // -------------------------------------------------------------------------
    // R3-05: Atomic CAS abandoned-slot reservation + unique WorkerSlot disposal
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public async Task R3_05_SharedHandleQueryBudget_AtomicReservationEnforcesHardCapUnderConcurrency_AndDisposesWaitHandlesOnce()
    {
        // 1. 16 concurrent partitions hammering wedged queries with maxAbandonedWorkers = 3 ->
        //    STRICTLY at most 3 abandoned workers and 3 spawned threads!
        const int maxAbandoned = 3;
        const int partitionCount = 16;
        using var startBarrier = new Barrier(partitionCount);
        using var unblockWedged = new ManualResetEventSlim(false);
        var closedHandles = new ConcurrentBag<nint>();
        var sharedBudget = new SharedHandleQueryBudget(totalBudgetMs: 10000, maxAbandonedWorkers: maxAbandoned);

        var queriers = Enumerable.Range(0, partitionCount)
            .Select(_ => new BoundedAtomicObjectNameQuerier(
                perHandleTimeoutMs: 40,
                customQuery: (_, _) =>
                {
                    unblockWedged.Wait(3000);
                    return (true, @"\Device\NamedPipe\Stuck", false);
                },
                customHandleCloser: h => closedHandles.Add(h),
                sharedBudget: sharedBudget))
            .ToArray();

        try
        {
            var tasks = Enumerable.Range(0, partitionCount)
                .Select(i => Task.Factory.StartNew(() =>
                {
                    startBarrier.SignalAndWait(5000);
                    return queriers[i].TryQuery((nint)(0x5000 + i));
                }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default))
                .ToArray();

            var outcomes = await Task.WhenAll(tasks);

            Assert.Equal(maxAbandoned, sharedBudget.AbandonedWorkers);
            Assert.Equal(maxAbandoned, sharedBudget.ReservedOrAbandonedSlots);
            Assert.Equal(maxAbandoned, sharedBudget.SpawnedWorkers);
            Assert.Equal(maxAbandoned, outcomes.Count(o => o.TimedOut));
            Assert.Equal(partitionCount - maxAbandoned, outcomes.Count(o => !o.TimedOut && o.BudgetExhausted));
        }
        finally
        {
            foreach (var q in queriers) q.Dispose();
            unblockWedged.Set();
        }

        Assert.True(VhdxTestSandbox.WaitUntil(() => closedHandles.Count == maxAbandoned, timeoutMs: 2500, pollIntervalMs: 15));
        Assert.Equal(maxAbandoned, closedHandles.Count);

        // 2. Normal fast concurrent queries across 8 partitions with maxAbandonedWorkers = 2 MUST all succeed
        //    (slots are returned atomically upon normal completion with zero false BudgetExhausted!).
        var fastBudget = new SharedHandleQueryBudget(totalBudgetMs: 5000, maxAbandonedWorkers: 2);
        var fastTasks = Enumerable.Range(0, 8)
            .Select(p => Task.Run(() =>
            {
                using var q = new BoundedAtomicObjectNameQuerier(
                    perHandleTimeoutMs: 200,
                    customQuery: (h, _) => (true, $@"\Device\HarddiskVolume5\fast-{p}-{(long)h}.txt", false),
                    sharedBudget: fastBudget);
                for (var i = 0; i < 40; i++)
                {
                    var res = q.TryQuery((nint)(0x7000 + i));
                    Assert.True(res.Success);
                    Assert.False(res.TimedOut);
                    Assert.False(res.BudgetExhausted);
                }
            }))
            .ToArray();

        await Task.WhenAll(fastTasks);
        Assert.Equal(0, fastBudget.AbandonedWorkers);
        Assert.Equal(0, fastBudget.ReservedOrAbandonedSlots);

        // 3. Unique WorkerSlot disposal ownership across Join timeout boundary (> 150ms):
        //    worker pauses in finally past caller's Join(150), yet wait handles are STILL disposed EXACTLY ONCE!
        using var workerEnteredFinally = new ManualResetEventSlim(false);
        using var allowWorkerFinishFinally = new ManualResetEventSlim(false);
        var querierJoinRace = new BoundedAtomicObjectNameQuerier(
            perHandleTimeoutMs: 200,
            totalBudgetMs: 5000,
            maxAbandonedWorkers: 2,
            customQuery: (_, _) => (true, @"\Device\HarddiskVolume5\ok.txt", false),
            onWorkerBeforeExitFinally: () =>
            {
                workerEnteredFinally.Set();
                allowWorkerFinishFinally.Wait(3000);
            });

        var okOutcome = querierJoinRace.TryQuery((nint)0x8001);
        Assert.True(okOutcome.Success);
        Assert.Equal(1, querierJoinRace.SpawnedWorkers);

        // Dispose() signals worker stop -> worker enters finally and blocks past 150ms Join -> Dispose() returns.
        querierJoinRace.Dispose();
        Assert.True(workerEnteredFinally.Wait(2000));
        // Before worker exits finally, wait handles are NOT prematurely disposed.
        Assert.Equal(0, querierJoinRace.DisposedWaitHandleSlotCount);

        // Once worker finishes finally, worker uniquely disposes the wait handles exactly once!
        allowWorkerFinishFinally.Set();
        Assert.True(VhdxTestSandbox.WaitUntil(() => querierJoinRace.DisposedWaitHandleSlotCount == 1, timeoutMs: 2000, pollIntervalMs: 10));
        Assert.Equal(1, querierJoinRace.DisposedWaitHandleSlotCount);
    }

    // -------------------------------------------------------------------------
    // SR-16: Startup timeout cleanup confirms WaitForExit and propagates unconfirmed status
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void Sr16_IsolatedHelper_StartupTimeoutCleanup_PropagatesUnconfirmedWaitForExit_AndNeverDiscardsOutcome()
    {
        // 1. Late startup settles within cleanup window, but WaitForExit fails -> HelperTerminationUnconfirmed=true + IsIncomplete=true!
        var disposed1 = false;
        var unconfirmedRes = IsolatedHandleScannerClient.HandleStartupTimeoutCore(
            startTask: Task.FromResult(true),
            getHelperPid: () => 5555,
            terminateAndConfirmExit: waitMs => (false, $"WaitForExit({waitMs} ms) timed out; process HasExited is still false"),
            disposeProcess: () => disposed1 = true,
            triggerDescription: "exceeded unified hard deadline (200 ms) during startup",
            terminationWaitMs: 150);

        Assert.True(disposed1);
        Assert.True(unconfirmedRes.IsIncomplete);
        Assert.True(unconfirmedRes.HelperTerminationUnconfirmed);
        Assert.Equal(5555, unconfirmedRes.HelperProcessId);
        Assert.Contains("WaitForExit", unconfirmedRes.IncompleteReason, StringComparison.OrdinalIgnoreCase);

        // 2. Late startup settles within cleanup window and exit IS confirmed -> HelperTerminationUnconfirmed=false, IsIncomplete=true!
        var disposed2 = false;
        var confirmedRes = IsolatedHandleScannerClient.HandleStartupTimeoutCore(
            startTask: Task.FromResult(true),
            getHelperPid: () => 5556,
            terminateAndConfirmExit: _ => (true, null),
            disposeProcess: () => disposed2 = true,
            triggerDescription: "was cancelled during startup",
            terminationWaitMs: 150);

        Assert.True(disposed2);
        Assert.True(confirmedRes.IsIncomplete);
        Assert.False(confirmedRes.HelperTerminationUnconfirmed);
        Assert.Equal(5556, confirmedRes.HelperProcessId);

        // 3. Startup stays wedged past cleanup window -> returns HelperTerminationUnconfirmed=true immediately,
        //    and when late startup later completes with unconfirmed exit, result is observed & recorded (NOT discarded)!
        var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var lateCleanupDone = new ManualResetEventSlim(false);
        (int? Pid, bool Confirmed, string? Detail) lateOutcome = default;
        var disposed3 = false;

        var wedgedRes = IsolatedHandleScannerClient.HandleStartupTimeoutCore(
            startTask: tcs.Task,
            getHelperPid: () => 5557,
            terminateAndConfirmExit: _ => (false, "late-exit-timeout"),
            disposeProcess: () => disposed3 = true,
            triggerDescription: "exceeded unified hard deadline (100 ms) during startup",
            terminationWaitMs: 60,
            onDeferredLateCleanupCompleted: (pid, ok, detail) =>
            {
                lateOutcome = (pid, ok, detail);
                lateCleanupDone.Set();
            });

        Assert.True(wedgedRes.IsIncomplete);
        Assert.True(wedgedRes.HelperTerminationUnconfirmed);

        tcs.SetResult(true);
        Assert.True(lateCleanupDone.Wait(10_000));
        Assert.True(disposed3);
        Assert.Equal(5557, lateOutcome.Pid);
        Assert.False(lateOutcome.Confirmed);
        Assert.Equal("late-exit-timeout", lateOutcome.Detail);
        Assert.Contains(
            IsolatedHandleScannerClient.GetDeferredUnconfirmedTerminationsSnapshot(),
            entry => entry.Contains("PID=5557", StringComparison.Ordinal) && entry.Contains("late-exit-timeout", StringComparison.Ordinal));

        // 4. EvaluateProcessTerminationOutcome MUST reject WaitForExit=false even if HasExited later flipped true!
        var (evalOk, evalDetail) = IsolatedHandleScannerClient.EvaluateProcessTerminationOutcome(
            hasExitedBeforeKill: false,
            killException: null,
            waitForExitReturnedTrue: false,
            waitException: null,
            hasExitedAfterWait: true,
            waitExitMs: 500);
        Assert.False(evalOk);
        Assert.Contains("WaitForExit(500 ms) timed out", evalDetail, StringComparison.OrdinalIgnoreCase);

        // 5. VolumeLockInspector propagates HelperTerminationUnconfirmed => IsScanIncomplete=true even if IsIncomplete=false!
        var sysDriveRoot = Path.GetPathRoot(Environment.SystemDirectory)!;
        var volInfo = new VolumeService().GetVolumeInfo(sysDriveRoot, queryDevDrive: false)! with { MountPaths = [] };
        var inspector = new VolumeLockInspector(
            mountedVirtualDisksProvider: () => [],
            activePagefilePathsProvider: () => [],
            activeServicesProvider: () => new Dictionary<int, IReadOnlyList<string>>(),
            isAdministratorProvider: () => false,
            useIsolatedHelperProcess: false,
            isolatedScanProvider: (_, _) => new IsolatedHandleScanResult(
                [], [], IsIncomplete: false, IncompleteReason: "Helper exit unconfirmed", HelperProcessId: 9999, HelperTerminationUnconfirmed: true));
        var report = inspector.InspectVolumeOccupancy(volInfo);
        Assert.True(report.IsScanIncomplete);
        Assert.Contains(report.Reasons!, r => r.Code == "HELPER_TERMINATION_UNCONFIRMED");
    }

    // -------------------------------------------------------------------------
    // R3-08: Parallel module scan propagates failures & second-buffer truncation
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void R3_08_ParallelModuleScan_PropagatesEnumFailureAndSecondBufferTruncationToIsScanIncomplete()
    {
        var ptrSize = (uint)nint.Size;

        // 1. First K32EnumProcessModulesEx failure on alive process -> Failed=true
        var fail1 = VolumeLockInspector.EvaluateProcessModuleBuffer(
            pid: 1001,
            initialCapacity: 8,
            maxModulesCap: 128,
            enumModules: _ => new VolumeLockInspector.ModuleEnumCallResult(false, 0, Win32ErrorCode: 299),
            isProcessExited: () => false,
            out _);
        Assert.True(fail1.Failed);
        Assert.False(fail1.Truncated);
        Assert.Contains("299", fail1.Diagnostic, StringComparison.Ordinal);

        // 2. First failure on already-exited process -> benign (Failed=false)
        var exited = VolumeLockInspector.EvaluateProcessModuleBuffer(
            pid: 1002,
            initialCapacity: 8,
            maxModulesCap: 128,
            enumModules: _ => new VolumeLockInspector.ModuleEnumCallResult(false, 0, Win32ErrorCode: 299),
            isProcessExited: () => true,
            out _);
        Assert.False(exited.Failed);
        Assert.False(exited.Truncated);

        // 3. Second K32EnumProcessModulesEx failure after resize -> Failed=true
        var retryCall = 0;
        var fail2 = VolumeLockInspector.EvaluateProcessModuleBuffer(
            pid: 1003,
            initialCapacity: 8,
            maxModulesCap: 128,
            enumModules: cap => ++retryCall == 1
                ? new VolumeLockInspector.ModuleEnumCallResult(true, 16 * ptrSize, 0)
                : new VolumeLockInspector.ModuleEnumCallResult(false, 0, Win32ErrorCode: 5),
            isProcessExited: () => false,
            out _);
        Assert.True(fail2.Failed);
        Assert.Contains("retry failed", fail2.Diagnostic, StringComparison.OrdinalIgnoreCase);

        // 4. Second buffer STILL insufficient (modules grew between call 1 & call 2) -> Truncated=true!
        var growCall = 0;
        var truncSecond = VolumeLockInspector.EvaluateProcessModuleBuffer(
            pid: 1004,
            initialCapacity: 8,
            maxModulesCap: 128,
            enumModules: cap => ++growCall == 1
                ? new VolumeLockInspector.ModuleEnumCallResult(true, 16 * ptrSize, 0)
                : new VolumeLockInspector.ModuleEnumCallResult(true, 24 * ptrSize, 0),
            isProcessExited: () => false,
            out _);
        Assert.False(truncSecond.Failed);
        Assert.True(truncSecond.Truncated);
        Assert.Equal(16, truncSecond.CountToInspect);
        Assert.Contains("grew past second buffer", truncSecond.Diagnostic, StringComparison.OrdinalIgnoreCase);

        // 5. Module count exceeds cap -> Truncated=true!
        var truncCap = VolumeLockInspector.EvaluateProcessModuleBuffer(
            pid: 1005,
            initialCapacity: 8,
            maxModulesCap: 64,
            enumModules: _ => new VolumeLockInspector.ModuleEnumCallResult(true, 200 * ptrSize, 0),
            isProcessExited: () => false,
            out _);
        Assert.False(truncCap.Failed);
        Assert.True(truncCap.Truncated);
        Assert.Equal(8, truncCap.CountToInspect);
        Assert.Contains("exceeded cap", truncCap.Diagnostic, StringComparison.OrdinalIgnoreCase);

        // 6. Propagation into VolumeOccupancyReport.IsScanIncomplete and Reasons!
        var sysDriveRoot = Path.GetPathRoot(Environment.SystemDirectory)!;
        var volInfo = new VolumeService().GetVolumeInfo(sysDriveRoot, queryDevDrive: false)! with { MountPaths = [] };
        var inspector = new VolumeLockInspector(
            mountedVirtualDisksProvider: () => [],
            activePagefilePathsProvider: () => [],
            activeServicesProvider: () => new Dictionary<int, IReadOnlyList<string>>(),
            isAdministratorProvider: () => true,
            useIsolatedHelperProcess: false,
            isolatedScanProvider: (_, _) => new IsolatedHandleScanResult([], [], IsIncomplete: false, IncompleteReason: null),
            rootPagefileExclusiveProber: null,
            volumeLockProber: null,
            moduleScanProvider: _ => new VolumeLockInspector.ModuleScanResult(
                Hits: [],
                FailedProcessCount: 2,
                TruncatedProcessCount: 1,
                Diagnostics: ["PID 1003: retry failed", "PID 1004: grew past second buffer"]),
            restartManagerProvider: null);

        var report = inspector.InspectVolumeOccupancy(volInfo);
        Assert.True(report.IsScanIncomplete);
        Assert.Contains("failedProcesses=2", report.ScanIncompleteReason, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("truncatedProcesses=1", report.ScanIncompleteReason, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(report.Reasons!, r => r.Code == "MODULE_SCAN_INCOMPLETE");
        Assert.Contains(report.Reasons!, r => r.Code == "HANDLE_SCAN_INCOMPLETE");
    }

    // -------------------------------------------------------------------------
    // SR-29: Validate returnLength >= requiredHeaderBytes BEFORE dereferencing
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void Sr29_KernelBufferParsers_ValidateReturnLengthBeforeDereferencingBufferHeader()
    {
        // Use a non-null unmapped poison address: ANY premature dereference before returnLength check
        // would crash with AccessViolationException!
        var poisonPtr = (nint)0x1234;
        var handleHeaderSize = nint.Size * 2;
        var entrySize = Marshal.SizeOf<NtDllNative.SystemHandleTableEntryInfoEx>();
        var ustrHeaderSize = (uint)Marshal.SizeOf<NtDllNative.UnicodeString>();

        // 1. Handle snapshot count parser rejects returnLength == 0, < headerSize, > allocated WITHOUT dereferencing!
        Assert.False(VolumeLockInspector.TryReadValidatedHandleSnapshotCount(poisonPtr, 4096, returnLength: 0, handleHeaderSize, entrySize, out var c0, out var e0));
        Assert.Equal(0UL, c0);
        Assert.Contains("returnLength == 0", e0, StringComparison.OrdinalIgnoreCase);

        Assert.False(VolumeLockInspector.TryReadValidatedHandleSnapshotCount(poisonPtr, 4096, returnLength: (uint)(handleHeaderSize - 1), handleHeaderSize, entrySize, out var c1, out var e1));
        Assert.Equal(0UL, c1);
        Assert.Contains("smaller than required header size", e1, StringComparison.OrdinalIgnoreCase);

        Assert.False(VolumeLockInspector.TryReadValidatedHandleSnapshotCount(poisonPtr, 4096, returnLength: 8192, handleHeaderSize, entrySize, out var c2, out var e2));
        Assert.Equal(0UL, c2);
        Assert.Contains("exceeded allocated buffer capacity", e2, StringComparison.OrdinalIgnoreCase);

        // 2. UNICODE_STRING header parser rejects returnLength == 0, < sizeof(UNICODE_STRING), > allocated WITHOUT dereferencing!
        Assert.False(VolumeLockInspector.TryReadValidatedNtUnicodeString(poisonPtr, 1024, returnLength: 0, out _, out _));
        Assert.False(VolumeLockInspector.TryReadValidatedNtUnicodeString(poisonPtr, 1024, returnLength: ustrHeaderSize - 1, out _, out _));
        Assert.False(VolumeLockInspector.TryReadValidatedNtUnicodeString(poisonPtr, 1024, returnLength: 2048, out _, out _));

        // 3. Valid real unmanaged buffers succeed cleanly!
        var snapBuf = Marshal.AllocHGlobal(handleHeaderSize + entrySize * 2);
        try
        {
            Marshal.WriteIntPtr(snapBuf, 0, (nint)2);
            Assert.True(VolumeLockInspector.TryReadValidatedHandleSnapshotCount(
                snapBuf,
                (uint)(handleHeaderSize + entrySize * 2),
                (uint)(handleHeaderSize + entrySize * 2),
                handleHeaderSize,
                entrySize,
                out var validCount,
                out var validErr));
            Assert.Equal(2UL, validCount);
            Assert.Null(validErr);
        }
        finally
        {
            Marshal.FreeHGlobal(snapBuf);
        }

        const uint ustrBufSize = 128;
        var ustrBuf = Marshal.AllocHGlobal((int)ustrBufSize);
        try
        {
            var payloadPtr = nint.Add(ustrBuf, (int)ustrHeaderSize);
            var textBytes = System.Text.Encoding.Unicode.GetBytes("File");
            Marshal.Copy(textBytes, 0, payloadPtr, textBytes.Length);
            var ustr = new NtDllNative.UnicodeString
            {
                Length = (ushort)textBytes.Length,
                MaximumLength = (ushort)(textBytes.Length + 2),
                Buffer = payloadPtr
            };
            Marshal.StructureToPtr(ustr, ustrBuf, false);

            var validReturnLen = ustrHeaderSize + (uint)textBytes.Length;
            Assert.True(VolumeLockInspector.TryReadValidatedNtUnicodeString(ustrBuf, ustrBufSize, validReturnLen, out var parsedUstr, out var parsedChars));
            Assert.Equal(4, parsedChars);
            Assert.Equal("File", Marshal.PtrToStringUni(parsedUstr.Buffer, parsedChars));

            // Truncated returnLength (1 byte short of payload end) MUST fail!
            Assert.False(VolumeLockInspector.TryReadValidatedNtUnicodeString(ustrBuf, ustrBufSize, validReturnLen - 1, out _, out _));
        }
        finally
        {
            Marshal.FreeHGlobal(ustrBuf);
        }
    }

    // -------------------------------------------------------------------------
    // R3-06: VhdxTestSandbox wait helpers throw TimeoutException with diagnostics
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void R3_06_VhdxTestSandbox_WaitHelpers_ThrowDiagnosticTimeoutException_AndTryWaitReturnsBool()
    {
        // 1. WaitForDiskReadyCore timeout throws TimeoutException with path + Win32 error
        var diskEx = Assert.Throws<TimeoutException>(() =>
            VhdxTestSandbox.WaitForDiskReadyCore(
                @"\\.\PhysicalDrive99",
                probeDiskReady: _ => (false, 2),
                parseDiskNumber: _ => 99,
                timeoutMs: 60,
                pollIntervalMs: 10));
        Assert.Contains("PhysicalDrive99", diskEx.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("lastWin32Error=2", diskEx.Message, StringComparison.OrdinalIgnoreCase);

        // 2. WaitForVolumeReadyCore timeout with unmounted empty-FS volume MUST throw TimeoutException (NEVER blind .First()!)
        var expectedGuid = @"\\?\Volume{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}\";
        var unmountedVol = new VolumeInfo(
            VolumeGuidPath: @"\\?\Volume{11111111-1111-1111-1111-111111111111}\",
            MountPaths: [],
            DiskNumber: 12,
            DiskExtentStartOffsetBytes: 0,
            DiskExtentLengthBytes: 1024,
            FileSystem: "",
            Label: "",
            VolumeSerialNumber: 0,
            ClusterSizeBytes: 0,
            TotalBytes: 0,
            FreeBytes: 0,
            DevDrive: null);
        var volEx = Assert.Throws<TimeoutException>(() =>
            VhdxTestSandbox.WaitForVolumeReadyCore(
                diskNumber: 12,
                enumerateVolumes: _ => [unmountedVol],
                expectedVolumeGuid: expectedGuid,
                timeoutMs: 60,
                pollIntervalMs: 10));
        Assert.Contains(expectedGuid, volEx.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("11111111-1111-1111-1111-111111111111", volEx.Message, StringComparison.OrdinalIgnoreCase);

        // 3. WaitForMountPointReadyCore timeout throws TimeoutException with expected GUID + observed state
        var mpEx = Assert.Throws<TimeoutException>(() =>
            VhdxTestSandbox.WaitForMountPointReadyCore(
                @"C:\Temp\mnt-timeout",
                probeMountPoint: _ => (true, @"\\?\Volume{22222222-2222-2222-2222-222222222222}\", "ReFS", 0),
                expectedVolumeGuid: expectedGuid,
                timeoutMs: 60,
                pollIntervalMs: 10));
        Assert.Contains(expectedGuid, mpEx.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("22222222-2222-2222-2222-222222222222", mpEx.Message, StringComparison.OrdinalIgnoreCase);

        // 4. DetachAndWaitCore timeout throws TimeoutException with attach state & physical path
        var detachEx = Assert.Throws<TimeoutException>(() =>
            VhdxTestSandbox.DetachAndWaitCore(
                @"C:\Temp\stuck.vhdx",
                getAttachStatus: _ => new VirtualDiskAttachStatus(VirtualDiskAttachQueryState.Attached, @"\\.\PhysicalDrive8"),
                detach: _ => { },
                canOpenDetachedFile: _ => (true, null),
                timeoutMs: 60,
                pollIntervalMs: 10));
        Assert.Contains("stuck.vhdx", detachEx.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("PhysicalDrive8", detachEx.Message, StringComparison.OrdinalIgnoreCase);

        // 5. TryWaitForReFsFreeSpaceCommitCore returns false + observedFreeBytes; WaitForReFsFreeSpaceCommitCore throws!
        var tryOk = VhdxTestSandbox.TryWaitForReFsFreeSpaceCommitCore(
            @"C:\Temp\refs-mnt\",
            freeBytesBeforeDelete: 1000,
            expectedReclaimedBytes: 1000,
            queryFreeBytes: _ => 1100,
            out var observedFree,
            timeoutMs: 60,
            pollIntervalMs: 10);
        Assert.False(tryOk);
        Assert.Equal(1100UL, observedFree);

        var freeEx = Assert.Throws<TimeoutException>(() =>
            VhdxTestSandbox.WaitForReFsFreeSpaceCommitCore(
                @"C:\Temp\refs-mnt\",
                freeBytesBeforeDelete: 1000,
                expectedReclaimedBytes: 1000,
                queryFreeBytes: _ => 1100,
                timeoutMs: 60,
                pollIntervalMs: 10));
        Assert.Contains("1,100", freeEx.Message, StringComparison.OrdinalIgnoreCase);
    }

    // -------------------------------------------------------------------------
    // SR-14: Verify full expected volume set BEFORE ANY ONLINE + verify mount point
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void Sr14_EnsureDiskVolumesOnline_VerifiesFullExpectedSetBeforeAnyOnline_AndVerifiesMountPoints()
    {
        const string vol1 = @"\\?\Volume{11111111-1111-1111-1111-111111111111}\";
        const string vol2 = @"\\?\Volume{22222222-2222-2222-2222-222222222222}\";
        const string volForeign = @"\\?\Volume{99999999-9999-9999-9999-999999999999}\";

        // 1. Disk-number reuse: disk 7 hosts volForeign instead of expected vol1 -> 0 IOCTL_VOLUME_ONLINE calls!
        var onlineCallsReuse = 0;
        var reuseOutcomes = VolumeService.EnsureDiskVolumesOnlineCore(
            diskNumber: 7,
            enumerateSystemVolumes: () => [volForeign],
            queryExtents: _ => new VolumeService.VolumeExtentQueryOutcome(true, [new Kernel32Native.DiskExtent { DiskNumber = 7 }]),
            setVolumeOnline: g => { onlineCallsReuse++; return new VolumeOnlineOutcome(g, true); },
            expectedVolumeGuids: [vol1]);
        Assert.Equal(0, onlineCallsReuse);
        Assert.Contains(reuseOutcomes, o => o.VolumeGuidPath == volForeign && !o.OnlineSucceeded && o.Diagnostic!.Contains("disk-number reuse", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(reuseOutcomes, o => o.VolumeGuidPath == vol1 && !o.OnlineSucceeded);

        // 2. Unexpected extra foreign volume alongside expected vol1 on disk 7 -> 0 IOCTL_VOLUME_ONLINE calls!
        var onlineCallsExtra = 0;
        var extraOutcomes = VolumeService.EnsureDiskVolumesOnlineCore(
            diskNumber: 7,
            enumerateSystemVolumes: () => [vol1, volForeign],
            queryExtents: _ => new VolumeService.VolumeExtentQueryOutcome(true, [new Kernel32Native.DiskExtent { DiskNumber = 7 }]),
            setVolumeOnline: g => { onlineCallsExtra++; return new VolumeOnlineOutcome(g, true); },
            expectedVolumeGuids: [vol1]);
        Assert.Equal(0, onlineCallsExtra);
        Assert.All(extraOutcomes, o => Assert.False(o.OnlineSucceeded));

        // 3. Exact expected set [vol1, vol2] verified -> BOTH onlined, THEN original mount point verified!
        var onlinedList = new List<string>();
        var mountChecks = new List<string>();
        var mountFailOutcomes = VolumeService.EnsureDiskVolumesOnlineCore(
            diskNumber: 7,
            enumerateSystemVolumes: () => [vol1, vol2],
            queryExtents: _ => new VolumeService.VolumeExtentQueryOutcome(true, [new Kernel32Native.DiskExtent { DiskNumber = 7 }]),
            setVolumeOnline: g => { onlinedList.Add(g); return new VolumeOnlineOutcome(g, true); },
            expectedVolumeGuids: [vol1, vol2],
            requireAtLeastOneVolume: true,
            expectedMountPaths: [@"E:\"],
            verifyMountPointAccessible: (mp, verifiedVols) =>
            {
                mountChecks.Add(mp);
                Assert.Contains(vol1, verifiedVols);
                Assert.Contains(vol2, verifiedVols);
                return (false, "Mount point E:\\ failed GetVolumeInformationW");
            });
        Assert.Equal([vol1, vol2], onlinedList);
        Assert.Equal([@"E:\"], mountChecks);
        Assert.Contains(mountFailOutcomes, o => o.VolumeGuidPath == @"E:\" && !o.OnlineSucceeded && o.Diagnostic!.Contains("GetVolumeInformationW", StringComparison.OrdinalIgnoreCase));

        // 4. Exact expected set + mount point accessible -> all outcomes succeed!
        var okOutcomes = VolumeService.EnsureDiskVolumesOnlineCore(
            diskNumber: 7,
            enumerateSystemVolumes: () => [vol1, vol2],
            queryExtents: _ => new VolumeService.VolumeExtentQueryOutcome(true, [new Kernel32Native.DiskExtent { DiskNumber = 7 }]),
            setVolumeOnline: g => new VolumeOnlineOutcome(g, true),
            expectedVolumeGuids: [vol1, vol2],
            requireAtLeastOneVolume: true,
            expectedMountPaths: [@"E:\"],
            verifyMountPointAccessible: (_, _) => (true, null));
        Assert.Equal(2, okOutcomes.Count);
        Assert.All(okOutcomes, o => Assert.True(o.OnlineSucceeded));

        // 5. ShrinkOrchestrator compensation after detach failure invokes SetVolumeOnline AND verifies original mount point!
        var vhdxPath = Path.Combine(_tempDir, "sr14-comp-mp.vhdx");
        File.WriteAllBytes(vhdxPath, new byte[4096]);
        var compVol = MakeVolume(vol1, @"E:\", 7);
        var compVolStub = new TrackingVolumeService([compVol], [], failMountVerification: true);
        var compVhdxStub = new PinnedHandleStubVirtualDiskService(vhdxPath, @"\\.\PhysicalDrive7", [], throwOnDetach: true);
        var compOrch = new ShrinkOrchestrator(compVhdxStub, compVolStub, new SimpleCleanLockInspector([]), isAdministratorProvider: () => true);

        var compEx = Assert.Throws<InvalidOperationException>(() =>
            compOrch.DetachVhdx(new DetachWorkflowOptions(vhdxPath, ForceDismount: true)));
        Assert.Contains("mount point verification failed", compEx.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(@"E:\", compVolStub.VerifiedMountPoints);
    }

    // -------------------------------------------------------------------------
    // SR-17: Same-handle extent check before dismount/offline + pinned VHD handle
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void Sr17_VolumeDismountVerifiesExtentOnSameOpenHandle_AndOrchestratorHoldsVerifiedVirtualDiskHandleUntilDetach()
    {
        const string volGuid = @"\\?\Volume{33333333-3333-3333-3333-333333333333}\";

        // 1. Same-handle verification: ALL IOCTLs receive the EXACT same open handle instance!
        var handleToken = new DummyDisposableHandle("H-VOL-1");
        var seenHandles = new List<(string Op, DummyDisposableHandle Handle)>();
        var state = VolumeService.ExecuteVerifiedDismountOnOpenHandleCore(
            volumeGuidPath: volGuid,
            forceDismount: true,
            safetyContext: new ForceDismountSafetyContext(ExpectedDiskNumber: 7, ExpectedExtentStartOffsetBytes: 1048576, ExpectedExtentLengthBytes: 4096),
            openHandle: () => handleToken,
            queryExtentsOnHandle: h =>
            {
                seenHandles.Add(("QueryExtents", h));
                return new VolumeService.VolumeExtentQueryOutcome(true, [new Kernel32Native.DiskExtent { DiskNumber = 7, StartingOffset = 1048576, ExtentLength = 4096 }]);
            },
            runForceDismountGuardrails: (h, _) => seenHandles.Add(("Guardrails", h)),
            flushOnHandle: h => seenHandles.Add(("Flush", h)),
            lockOnHandle: h => { seenHandles.Add(("Lock", h)); return (true, 0); },
            unlockOnHandle: h => seenHandles.Add(("Unlock", h)),
            dismountOnHandle: h => seenHandles.Add(("Dismount", h)),
            offlineOnHandle: h => seenHandles.Add(("Offline", h)),
            originalMountPaths: [@"E:\"]);

        Assert.True(state.Offlined);
        Assert.Equal(7u, state.DiskNumber);
        Assert.Equal([@"E:\"], state.OriginalMountPaths);
        Assert.True(handleToken.Disposed);
        Assert.All(seenHandles, entry => Assert.Same(handleToken, entry.Handle));
        Assert.Equal(["QueryExtents", "Guardrails", "Flush", "Lock", "QueryExtents", "Dismount", "Offline"], seenHandles.Select(s => s.Op).ToList());

        // 2. Disk-number mismatch on open handle MUST abort BEFORE Flush / Lock / Dismount / Offline (both gentle & force)!
        foreach (var force in new[] { false, true })
        {
            var mutatingCalls = 0;
            var mismatchEx = Assert.Throws<InvalidOperationException>(() =>
                VolumeService.ExecuteVerifiedDismountOnOpenHandleCore(
                    volumeGuidPath: volGuid,
                    forceDismount: force,
                    safetyContext: new ForceDismountSafetyContext(ExpectedDiskNumber: 7),
                    openHandle: () => new DummyDisposableHandle("H-MISMATCH"),
                    queryExtentsOnHandle: _ => new VolumeService.VolumeExtentQueryOutcome(true, [new Kernel32Native.DiskExtent { DiskNumber = 2 }]),
                    runForceDismountGuardrails: (_, _) => mutatingCalls++,
                    flushOnHandle: _ => mutatingCalls++,
                    lockOnHandle: _ => { mutatingCalls++; return (true, 0); },
                    unlockOnHandle: _ => mutatingCalls++,
                    dismountOnHandle: _ => mutatingCalls++,
                    offlineOnHandle: _ => mutatingCalls++));
            Assert.Equal(0, mutatingCalls);
            Assert.Contains("expected virtual disk 7", mismatchEx.Message, StringComparison.OrdinalIgnoreCase);
        }

        // 3. ShrinkOrchestrator pins ONE IVerifiedVirtualDiskHandle across guardrails & dismount until Detach!
        var vhdxPath = Path.Combine(_tempDir, "sr17-pinned.vhdx");
        File.WriteAllBytes(vhdxPath, new byte[4096]);
        var events = new List<string>();
        var pinnedVhdx = new PinnedHandleStubVirtualDiskService(vhdxPath, @"\\.\PhysicalDrive7", events);
        var vol = MakeVolume(volGuid, @"E:\", 7);
        var volStub = new TrackingVolumeService([vol], events, assertDiskHandleStillPinned: () =>
        {
            Assert.NotNull(pinnedVhdx.ActiveHandle);
            Assert.False(pinnedVhdx.ActiveHandle!.IsDisposed, "Verified virtual disk handle MUST remain open across volume dismount!");
        });

        var orch = new ShrinkOrchestrator(
            vhdx: pinnedVhdx,
            volume: volStub,
            lockInspector: new SimpleCleanLockInspector(events),
            isAdministratorProvider: () => true);

        var detachRes = orch.DetachVhdx(new DetachWorkflowOptions(vhdxPath, ForceDismount: true));
        Assert.True(detachRes.Detached);
        Assert.Equal(0, pinnedVhdx.RawPathDetachCallCount);
        Assert.NotNull(pinnedVhdx.ActiveHandle);
        Assert.True(pinnedVhdx.ActiveHandle!.DetachCalled);
        Assert.True(pinnedVhdx.ActiveHandle!.IsDisposed);

        var openIdx = events.IndexOf("OpenVerifiedAttachedHandle");
        var dismountIdx = events.IndexOf("FlushAndDismountVolumeTracked");
        var pinnedDetachIdx = events.IndexOf("VerifiedHandle.Detach");
        var disposeIdx = events.IndexOf("VerifiedHandle.Dispose");
        Assert.True(openIdx >= 0 && dismountIdx > openIdx && pinnedDetachIdx > dismountIdx && disposeIdx > pinnedDetachIdx,
            $"Unexpected lifecycle order: {string.Join(" -> ", events)}");
    }

    // -------------------------------------------------------------------------
    // SR-15: Non-empty BoundVolumeGuidPaths & explicit requestor SID/session
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr15_ProcessTermination_RejectsEmptyOrDriftedBoundVolumes_AndRequiresExplicitRequestorIdentity()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr15-strict.vhdx");
        File.WriteAllBytes(vhdxPath, new byte[4096]);

        var currentSid = ProcessSafetyGuard.TryGetCurrentUserOwnerSid();
        var currentSession = ProcessSafetyGuard.TryGetCurrentProcessSessionId();
        Assert.False(string.IsNullOrWhiteSpace(currentSid));
        Assert.True(currentSession is > 0);

        using var child = Process.Start(new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.SystemDirectory, "cmd.exe"),
            Arguments = "/c ping -n 30 127.0.0.1 >nul",
            UseShellExecute = false,
            CreateNoWindow = true
        })!;

        try
        {
            Thread.Sleep(200);
            var realCreation = ProcessSafetyGuard.TryGetProcessCreationTimeFileTime(child.Id);
            Assert.True(realCreation is > 0);

            var volA = @"\\?\Volume{aaaaaaaa-1111-1111-1111-111111111111}\";
            var volForeign = @"\\?\Volume{ffffffff-ffff-ffff-ffff-ffffffffffff}\";
            var occChild = new OccupyingProcessInfo(
                child.Id, "cmd", "cmd.exe", null, "KernelHandleTable",
                IsSystemOrCritical: false, HandleCount: 1, TotalMatchedHandles: 1,
                CreationTimeFileTime: realCreation);

            var lockStub = new FixedVolumeLockInspector(volA, [occChild]);
            var volStub = new TrackingVolumeService([MakeVolume(volA, @"E:\", 7)], []);
            var vhdxStub = new PinnedHandleStubVirtualDiskService(vhdxPath, @"\\.\PhysicalDrive7", []);

            var orch = new ShrinkOrchestrator(
                vhdx: vhdxStub,
                volume: volStub,
                lockInspector: lockStub,
                isAdministratorProvider: () => true);

            // 1. Empty/null BoundVolumeGuidPaths MUST throw BOUND_VOLUME_GUIDS_REQUIRED (NEVER skip volume check!)
            var emptyBoundEx = Assert.Throws<ArgumentException>(() =>
                orch.DetachVhdx(new DetachWorkflowOptions(
                    vhdxPath,
                    ForceDismount: true,
                    TerminateUserProcesses: true,
                    ProcessTargetsToTerminate: [new TerminateProcessTarget(child.Id, realCreation!.Value, "cmd", RequestorOwnerSid: currentSid, RequestorSessionId: currentSession)],
                    BoundVolumeGuidPaths: Array.Empty<string>())));
            Assert.Contains("BOUND_VOLUME_GUIDS_REQUIRED", emptyBoundEx.Message, StringComparison.OrdinalIgnoreCase);
            Assert.False(child.HasExited);

            // 2. Foreign/drifted BoundVolumeGuidPaths MUST throw BOUND_VOLUME_MISMATCH!
            var driftEx = Assert.Throws<InvalidOperationException>(() =>
                orch.DetachVhdx(new DetachWorkflowOptions(
                    vhdxPath,
                    ForceDismount: true,
                    TerminateUserProcesses: true,
                    ProcessTargetsToTerminate: [new TerminateProcessTarget(child.Id, realCreation!.Value, "cmd", RequestorOwnerSid: currentSid, RequestorSessionId: currentSession)],
                    BoundVolumeGuidPaths: [volForeign])));
            Assert.Contains("BOUND_VOLUME_MISMATCH", driftEx.Message, StringComparison.OrdinalIgnoreCase);
            Assert.False(child.HasExited);

            // 3. Valid BoundVolumeGuidPaths, but MISSING explicit requestor Owner SID / Session ID ->
            //    MUST REFUSE (fail-closed; NEVER silently fall back to executing process SID!)
            var missingIdentityOutcome = orch.TerminateOccupyingProcess(
                vhdxPath,
                new TerminateProcessTarget(child.Id, realCreation!.Value, "cmd", BoundVolumeGuidPaths: [volA]));
            Assert.False(missingIdentityOutcome.Terminated);
            Assert.Contains("explicit requesting user Owner SID", missingIdentityOutcome.StatusMessage, StringComparison.OrdinalIgnoreCase);
            Assert.False(child.HasExited);

            // 4. Direct ProcessSafetyGuard with requireExplicitCallerIdentity: true also refuses missing identity & conflicts!
            var liveDict = new Dictionary<int, OccupyingProcessInfo> { [child.Id] = occChild };
            var okScm = new ServiceProcessMapResult(true, new Dictionary<int, IReadOnlyList<string>>());
            var directMissing = ProcessSafetyGuard.TryTerminateVerifiedProcess(
                new TerminateProcessTarget(child.Id, realCreation.Value, "cmd"),
                liveDict,
                serviceMapResult: okScm,
                requireExplicitCallerIdentity: true);
            Assert.False(directMissing.Terminated);
            Assert.False(child.HasExited);

            var directConflict = ProcessSafetyGuard.TryTerminateVerifiedProcess(
                new TerminateProcessTarget(child.Id, realCreation.Value, "cmd", RequestorOwnerSid: currentSid, RequestorSessionId: currentSession),
                liveDict,
                serviceMapResult: okScm,
                callerOwnerSid: "S-1-5-21-1-2-3-9999",
                callerSessionId: currentSession,
                requireExplicitCallerIdentity: true);
            Assert.False(directConflict.Terminated);
            Assert.Contains("conflicting requesting user SIDs", directConflict.StatusMessage, StringComparison.OrdinalIgnoreCase);
            Assert.False(child.HasExited);

            // 5. Valid non-empty BoundVolumeGuidPaths + explicit requestor SID & session terminates cleanly!
            var okRes = orch.DetachVhdx(new DetachWorkflowOptions(
                vhdxPath,
                ForceDismount: true,
                TerminateUserProcesses: true,
                ProcessTargetsToTerminate: [new TerminateProcessTarget(child.Id, realCreation.Value, "cmd", RequestorOwnerSid: currentSid, RequestorSessionId: currentSession)],
                BoundVolumeGuidPaths: [volA]));
            var term = Assert.Single(okRes.TerminatedProcesses);
            Assert.True(term.Terminated, term.StatusMessage);
            Assert.True(child.HasExited);
        }
        finally
        {
            try { if (!child.HasExited) child.Kill(entireProcessTree: true); child.WaitForExit(2000); } catch { }
        }
    }

    // -------------------------------------------------------------------------
    // SR-25: NTFS post-failure check uses GetAttachStatus tri-state + stable IDs
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void Sr25_NtfsPostFailureCheck_UsesGetAttachStatusTriState_AndVerifiesStableDiskPartitionIdentity()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr25-tristate.vhdx");
        File.WriteAllBytes(vhdxPath, new byte[4096]);

        var diskId = Guid.NewGuid();
        var foreignDiskId = Guid.NewGuid();
        var partId = Guid.NewGuid();
        var foreignPartId = Guid.NewGuid();
        var vhdId = Guid.NewGuid();
        var ntfsVol = MakeVolume(@"\\?\Volume{44444444-4444-4444-4444-444444444444}\", @"N:\", 9, fileSystem: "NTFS", totalBytes: 20UL * 1024 * 1024 * 1024);

        // Case 1: GetAttachStatus transitions to QueryFailed after ResizePartition failure ->
        //         MUST NEVER report Detached / attached=False, MUST report QueryFailed + RecoveryRequired!
        var queryFailVhdx = new NtfsTriStateStubVirtualDiskService(
            vhdId,
            virtualSizeBytes: 20UL * 1024 * 1024 * 1024,
            postFailureStatus: new VirtualDiskAttachStatus(VirtualDiskAttachQueryState.QueryFailed, null, 5, "Access denied querying attach status"));
        var vol1 = new NtfsIdentityStubVolumeService(
            ntfsVol,
            initialLayout: MakeLayout(9, diskId, partId, 20L * 1024 * 1024 * 1024),
            postFailureLayout: MakeLayout(9, diskId, partId, 10L * 1024 * 1024 * 1024),
            onResizePartition: () => queryFailVhdx.SwitchToPostFailureStatus());
        var orch1 = new ShrinkOrchestrator(queryFailVhdx, vol1, new SimpleCleanLockInspector([]), isAdministratorProvider: () => true);

        var ex1 = Assert.Throws<InvalidOperationException>(() =>
            orch1.Shrink(new ShrinkWorkflowOptions(vhdxPath, 10UL * 1024 * 1024 * 1024, Strategy: ShrinkStrategy.NativeNtfsInPlace, AllowRebuildFallbackForNtfs: true)));
        Assert.True(TerminalStateMetadata.TryGet(ex1, out var state1, out var code1));
        Assert.Equal(WorkerTerminalState.RecoveryRequired, state1);
        Assert.Equal("NTFS_INPLACE_INTERRUPTED", code1);
        Assert.Contains("RecoveryRequired", ex1.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("QueryFailed", ex1.Message, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("attachStatus=Detached", ex1.Message, StringComparison.OrdinalIgnoreCase);

        // Case 2: Disk number reused by a foreign disk (DiskId mismatch) -> MUST refuse foreign read-back & report RecoveryRequired!
        var attachedVhdx2 = new NtfsTriStateStubVirtualDiskService(
            vhdId,
            virtualSizeBytes: 20UL * 1024 * 1024 * 1024,
            postFailureStatus: new VirtualDiskAttachStatus(VirtualDiskAttachQueryState.Attached, @"\\.\PhysicalDrive9"));
        var vol2 = new NtfsIdentityStubVolumeService(
            ntfsVol,
            initialLayout: MakeLayout(9, diskId, partId, 20L * 1024 * 1024 * 1024),
            postFailureLayout: MakeLayout(9, foreignDiskId, partId, 20L * 1024 * 1024 * 1024));
        var orch2 = new ShrinkOrchestrator(attachedVhdx2, vol2, new SimpleCleanLockInspector([]), isAdministratorProvider: () => true);

        var ex2 = Assert.Throws<InvalidOperationException>(() =>
            orch2.Shrink(new ShrinkWorkflowOptions(vhdxPath, 10UL * 1024 * 1024 * 1024, Strategy: ShrinkStrategy.NativeNtfsInPlace, AllowRebuildFallbackForNtfs: true)));
        Assert.True(TerminalStateMetadata.TryGet(ex2, out var state2, out _));
        Assert.Equal(WorkerTerminalState.RecoveryRequired, state2);
        Assert.Contains("unknown (disk identity mismatch", ex2.Message, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("]: unchanged at", ex2.Message, StringComparison.OrdinalIgnoreCase);

        // Case 3: Same DiskId but PartitionId changed -> MUST refuse partition size read-back & report RecoveryRequired!
        var vol3 = new NtfsIdentityStubVolumeService(
            ntfsVol,
            initialLayout: MakeLayout(9, diskId, partId, 20L * 1024 * 1024 * 1024),
            postFailureLayout: MakeLayout(9, diskId, foreignPartId, 20L * 1024 * 1024 * 1024));
        var orch3 = new ShrinkOrchestrator(attachedVhdx2, vol3, new SimpleCleanLockInspector([]), isAdministratorProvider: () => true);

        var ex3 = Assert.Throws<InvalidOperationException>(() =>
            orch3.Shrink(new ShrinkWorkflowOptions(vhdxPath, 10UL * 1024 * 1024 * 1024, Strategy: ShrinkStrategy.NativeNtfsInPlace, AllowRebuildFallbackForNtfs: true)));
        Assert.True(TerminalStateMetadata.TryGet(ex3, out var state3, out _));
        Assert.Equal(WorkerTerminalState.RecoveryRequired, state3);
        Assert.Contains("stable partition identity mismatch", ex3.Message, StringComparison.OrdinalIgnoreCase);

        // Case 4: Matching stable DiskId + PartitionId + StartingOffset with shrunk size -> honestly reports committed + RecoveryRequired!
        var vol4 = new NtfsIdentityStubVolumeService(
            ntfsVol,
            initialLayout: MakeLayout(9, diskId, partId, 20L * 1024 * 1024 * 1024),
            postFailureLayout: MakeLayout(9, diskId, partId, 10L * 1024 * 1024 * 1024));
        var orch4 = new ShrinkOrchestrator(attachedVhdx2, vol4, new SimpleCleanLockInspector([]), isAdministratorProvider: () => true);

        var ex4 = Assert.Throws<InvalidOperationException>(() =>
            orch4.Shrink(new ShrinkWorkflowOptions(vhdxPath, 10UL * 1024 * 1024 * 1024, Strategy: ShrinkStrategy.NativeNtfsInPlace, AllowRebuildFallbackForNtfs: true)));
        Assert.True(TerminalStateMetadata.TryGet(ex4, out var state4, out _));
        Assert.Equal(WorkerTerminalState.RecoveryRequired, state4);
        Assert.Contains("committed", ex4.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("attachStatus=Attached", ex4.Message, StringComparison.OrdinalIgnoreCase);
    }

    // -------------------------------------------------------------------------
    // Test helpers & focused doubles
    // -------------------------------------------------------------------------

    private static VolumeInfo MakeVolume(
        string guid,
        string mount,
        uint diskNum,
        string fileSystem = "ReFS",
        ulong totalBytes = 4UL * 1024 * 1024 * 1024) => new(
        VolumeGuidPath: guid,
        MountPaths: string.IsNullOrEmpty(mount) ? [] : [mount],
        DiskNumber: diskNum,
        DiskExtentStartOffsetBytes: 16L * 1024 * 1024,
        DiskExtentLengthBytes: (long)totalBytes,
        FileSystem: fileSystem,
        Label: "TestVol",
        VolumeSerialNumber: 1,
        ClusterSizeBytes: 4096,
        TotalBytes: totalBytes,
        FreeBytes: totalBytes / 2,
        DevDrive: null);

    private static DiskLayoutInfo MakeLayout(uint diskNum, Guid diskId, Guid partId, long partLengthBytes) => new(
        DiskNumber: diskNum,
        PhysicalPath: $@"\\.\PhysicalDrive{diskNum}",
        Style: PartitionTableStyle.Gpt,
        DiskId: diskId,
        UsableStartOffsetBytes: 1024 * 1024,
        UsableLengthBytes: partLengthBytes + 64L * 1024 * 1024,
        Partitions:
        [
            new PartitionInfo(1, PartitionTableStyle.Gpt, 16L * 1024 * 1024, partLengthBytes, Guid.NewGuid(), partId, "Basic data partition")
        ]);

    private sealed class DummyDisposableHandle(string name) : IDisposable
    {
        public string Name { get; } = name;
        public bool Disposed { get; private set; }
        public void Dispose() => Disposed = true;
    }

    private sealed class PinnedHandleStubVirtualDiskService(string vhdxPath, string physicalPath, List<string> events, bool throwOnDetach = false) : IVirtualDiskService
    {
        private bool _detached;
        public int RawPathDetachCallCount { get; private set; }
        public TrackedVerifiedHandle? ActiveHandle { get; private set; }

        public VirtualDiskInfo GetInfo(string path) => new(
            path, VirtualDiskFormat.Vhdx, VirtualDiskAllocationType.Dynamic,
            4UL * 1024 * 1024 * 1024, 2UL * 1024 * 1024 * 1024, 4096, 32 * 1024 * 1024, 512, 4096,
            Guid.NewGuid(), Guid.NewGuid(), true, !_detached, 0, null);
        public void CreateVhdx(VirtualDiskCreateOptions options) => throw new NotSupportedException();
        public string Attach(string path, VirtualDiskAttachOptions? options = null) { _detached = false; return physicalPath; }
        public void Detach(string path)
        {
            RawPathDetachCallCount++;
            _detached = true;
            events.Add("RawPath.Detach");
        }
        public string? TryGetPhysicalPath(string path) => _detached ? null : physicalPath;
        public VirtualDiskAttachStatus GetAttachStatus(string path) =>
            _detached
                ? new VirtualDiskAttachStatus(VirtualDiskAttachQueryState.Detached, null)
                : new VirtualDiskAttachStatus(VirtualDiskAttachQueryState.Attached, physicalPath);
        public IVerifiedVirtualDiskHandle? OpenVerifiedAttachedHandle(string path)
        {
            events.Add("OpenVerifiedAttachedHandle");
            if (_detached) return null;
            ActiveHandle = new TrackedVerifiedHandle(this, vhdxPath, physicalPath, events, throwOnDetach);
            return ActiveHandle;
        }
        public VirtualDiskCompactResult Compact(string path, bool zeroScan = true) => throw new NotSupportedException();
        public VirtualDiskResizeResult Resize(string path, ulong? newVirtualSizeBytes, bool resizeToSmallestSafe = false, bool allowUnsafeVirtualSize = false) => throw new NotSupportedException();

        public sealed class TrackedVerifiedHandle(
            PinnedHandleStubVirtualDiskService owner,
            string vhdxPath,
            string physicalPath,
            List<string> events,
            bool throwOnDetach = false) : IVerifiedVirtualDiskHandle
        {
            public string VhdxPath { get; } = vhdxPath;
            public string PhysicalPath { get; } = physicalPath;
            public Guid VirtualDiskId { get; } = Guid.NewGuid();
            public Guid Identifier { get; } = Guid.NewGuid();
            public bool DetachCalled { get; private set; }
            public bool IsDisposed { get; private set; }

            public void Detach()
            {
                ObjectDisposedException.ThrowIf(IsDisposed, this);
                DetachCalled = true;
                events.Add("VerifiedHandle.Detach");
                if (throwOnDetach)
                {
                    throw new IOException("Simulated DetachVirtualDisk failure on pinned handle");
                }
                owner._detached = true;
            }

            public VirtualDiskAttachStatus GetAttachStatus()
            {
                ObjectDisposedException.ThrowIf(IsDisposed, this);
                return owner.GetAttachStatus(VhdxPath);
            }

            public void Dispose()
            {
                if (IsDisposed) return;
                IsDisposed = true;
                events.Add("VerifiedHandle.Dispose");
            }
        }
    }

    private sealed class TrackingVolumeService(
        IReadOnlyList<VolumeInfo> volumes,
        List<string> events,
        Action? assertDiskHandleStillPinned = null,
        bool failMountVerification = false) : IVolumeService
    {
        public List<string> VerifiedMountPoints { get; } = [];
        public uint ParseDiskNumber(string physicalDrivePath) => volumes.FirstOrDefault()?.DiskNumber ?? 0;
        public DiskLayoutInfo GetDiskLayout(uint diskNumber) => new(diskNumber, $@"\\.\PhysicalDrive{diskNumber}", PartitionTableStyle.Gpt, Guid.NewGuid(), 0, 0, []);
        public IReadOnlyList<VolumeInfo> EnumerateVolumesForDisk(uint diskNumber, bool queryDevDrive = true) => volumes;
        public VolumeInfo? GetVolumeInfo(string volumeOrRootPath, bool queryDevDrive = true) => volumes.FirstOrDefault();
        public DevDriveStatus QueryDevDriveStatus(string? volumePath = null) => new(true, false, false, "");
        public IReadOnlyList<AutoAttachVirtualDiskEntry> GetAutoAttachVirtualDisks() => [];
        public AutoAttachVirtualDiskEntry? FindAutoAttachEntry(string vhdxPath) => null;
        public int CleanupStaleAutoAttachEntries(string vhdxPath, Guid? activeVirtualDiskId = null) => 0;
        public VolumeInfo InitializePartitionAndFormat(FormatDiskRequest request, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public string ReTrimVolume(string volumeGuidOrDrivePath, CancellationToken cancellationToken = default) => "";
        public void FlushAndDismountVolume(string volumeGuidPath) { }
        public void FlushAndDismountVolume(string volumeGuidPath, bool forceDismount) { }
        public VolumeDismountState FlushAndDismountVolumeTracked(string volumeGuidPath, bool forceDismount = false, ForceDismountSafetyContext? safetyContext = null)
        {
            assertDiskHandleStillPinned?.Invoke();
            events.Add("FlushAndDismountVolumeTracked");
            return new VolumeDismountState(volumeGuidPath, true, true, true, forceDismount, safetyContext?.ExpectedDiskNumber);
        }
        public (bool Accessible, string? Diagnostic) VerifyVolumeMountPointAccessible(string mountPointPath, string expectedVolumeGuidPath)
        {
            VerifiedMountPoints.Add(mountPointPath);
            return failMountVerification
                ? (false, $"Simulated mount point '{mountPointPath}' inaccessible after ONLINE")
                : (true, null);
        }
        public PartitionSupportedSizeRange GetPartitionSupportedSize(uint diskNumber, uint partitionNumber, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public void ResizePartition(uint diskNumber, uint partitionNumber, ulong newSizeBytes, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public void TrustDevDrive(string volumePath, bool forceDismount = false, CancellationToken cancellationToken = default) { }
        public void AddMountPoint(string mountPointPath, string volumeGuidPath) { }
        public void RemoveMountPoint(string mountPointPath) { }
    }

    private sealed class SimpleCleanLockInspector(List<string> events) : IVolumeLockInspector
    {
        public VolumeOccupancyReport InspectVolumeOccupancy(VolumeInfo volume)
        {
            events.Add("InspectVolumeOccupancy");
            return new VolumeOccupancyReport(
                TargetPath: volume.PrimaryDriveLetter ?? volume.VolumeGuidPath,
                LockProbeStatus: VolumeLockProbeStatus.Free,
                OccupyingProcesses: [],
                DiagnosticMessage: null,
                VolumeGuidPath: volume.VolumeGuidPath,
                CanForceDismount: true,
                ForceDismountSafetyBlockers: []);
        }
        public IReadOnlyList<OccupyingProcessInfo> GetFileLockingProcesses(IReadOnlyList<string> filePaths) => [];
    }

    private sealed class FixedVolumeLockInspector(string volGuid, IReadOnlyList<OccupyingProcessInfo> procs) : IVolumeLockInspector
    {
        public VolumeOccupancyReport InspectVolumeOccupancy(VolumeInfo volume) => new(
            TargetPath: volume.PrimaryDriveLetter ?? volume.VolumeGuidPath,
            LockProbeStatus: procs.Count > 0 ? VolumeLockProbeStatus.InUse : VolumeLockProbeStatus.Free,
            OccupyingProcesses: string.Equals(volume.VolumeGuidPath, volGuid, StringComparison.OrdinalIgnoreCase) ? procs : [],
            DiagnosticMessage: null,
            VolumeGuidPath: volume.VolumeGuidPath,
            CanForceDismount: true,
            ForceDismountSafetyBlockers: []);
        public IReadOnlyList<OccupyingProcessInfo> GetFileLockingProcesses(IReadOnlyList<string> filePaths) => [];
    }

    private sealed class NtfsTriStateStubVirtualDiskService(
        Guid vhdId,
        ulong virtualSizeBytes,
        VirtualDiskAttachStatus postFailureStatus) : IVirtualDiskService
    {
        private bool _inPostFailure;
        public void SwitchToPostFailureStatus() => _inPostFailure = true;

        public VirtualDiskInfo GetInfo(string path) => new(
            path, VirtualDiskFormat.Vhdx, VirtualDiskAllocationType.Dynamic,
            virtualSizeBytes, virtualSizeBytes / 2, 4096, 32 * 1024 * 1024, 512, 4096,
            vhdId, vhdId, true, !_inPostFailure || postFailureStatus.IsConfirmedAttached, 0, null);
        public void CreateVhdx(VirtualDiskCreateOptions options) => throw new NotSupportedException();
        public string Attach(string path, VirtualDiskAttachOptions? options = null) => @"\\.\PhysicalDrive9";
        public void Detach(string path) { }
        public string? TryGetPhysicalPath(string path)
        {
            var st = GetAttachStatus(path);
            return st.IsConfirmedAttached ? st.PhysicalPath : null;
        }
        public VirtualDiskAttachStatus GetAttachStatus(string path) =>
            _inPostFailure
                ? postFailureStatus
                : new VirtualDiskAttachStatus(VirtualDiskAttachQueryState.Attached, @"\\.\PhysicalDrive9");
        public VirtualDiskCompactResult Compact(string path, bool zeroScan = true) => throw new NotSupportedException();
        public VirtualDiskResizeResult Resize(string path, ulong? newVirtualSizeBytes, bool resizeToSmallestSafe = false, bool allowUnsafeVirtualSize = false) => throw new NotSupportedException();
    }

    private sealed class NtfsIdentityStubVolumeService(
        VolumeInfo vol,
        DiskLayoutInfo initialLayout,
        DiskLayoutInfo postFailureLayout,
        Action? onResizePartition = null) : IVolumeService
    {
        private bool _resized;
        public uint ParseDiskNumber(string physicalDrivePath) => 9;
        public DiskLayoutInfo GetDiskLayout(uint diskNumber) => _resized ? postFailureLayout : initialLayout;
        public IReadOnlyList<VolumeInfo> EnumerateVolumesForDisk(uint diskNumber, bool queryDevDrive = true) => [vol];
        public VolumeInfo? GetVolumeInfo(string volumeOrRootPath, bool queryDevDrive = true) => vol;
        public DevDriveStatus QueryDevDriveStatus(string? volumePath = null) => new(true, false, false, "");
        public IReadOnlyList<AutoAttachVirtualDiskEntry> GetAutoAttachVirtualDisks() => [];
        public AutoAttachVirtualDiskEntry? FindAutoAttachEntry(string vhdxPath) => null;
        public int CleanupStaleAutoAttachEntries(string vhdxPath, Guid? activeVirtualDiskId = null) => 0;
        public VolumeInfo InitializePartitionAndFormat(FormatDiskRequest request, CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("RebuildAndMigrate fallback MUST NEVER execute after ResizePartition!");
        public string ReTrimVolume(string volumeGuidOrDrivePath, CancellationToken cancellationToken = default) => "";
        public void FlushAndDismountVolume(string volumeGuidPath) { }
        public VolumeDismountState FlushAndDismountVolumeTracked(string volumeGuidPath, bool forceDismount = false, ForceDismountSafetyContext? safetyContext = null) =>
            throw new IOException("Simulated failure after ResizePartition");
        public PartitionSupportedSizeRange GetPartitionSupportedSize(uint diskNumber, uint partitionNumber, CancellationToken cancellationToken = default) =>
            new(5UL * 1024 * 1024 * 1024, 20UL * 1024 * 1024 * 1024);
        public void ResizePartition(uint diskNumber, uint partitionNumber, ulong newSizeBytes, CancellationToken cancellationToken = default)
        {
            _resized = true;
            onResizePartition?.Invoke();
        }
        public void TrustDevDrive(string volumePath, bool forceDismount = false, CancellationToken cancellationToken = default) { }
        public void AddMountPoint(string mountPointPath, string volumeGuidPath) { }
        public void RemoveMountPoint(string mountPointPath) { }
    }
}
