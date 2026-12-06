using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using ShrinkDevDrive.Core.Discovery;
using ShrinkDevDrive.Core.Native;
using ShrinkDevDrive.Core.Volume;
using ShrinkDevDrive.Tests.Infrastructure;

namespace ShrinkDevDrive.Tests;

/// <summary>
/// Targeted Round 2 Track C regression tests covering R2-08, SR-14, SR-15, SR-16, SR-17, SR-27, and SR-29.
/// </summary>
public sealed class Round2TrackCFixTests : IDisposable
{
    private readonly string _tempDir;

    public Round2TrackCFixTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"ShrinkDevDrive-R2C-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                foreach (var dir in Directory.EnumerateDirectories(_tempDir, "*", SearchOption.AllDirectories))
                {
                    try
                    {
                        if ((File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0)
                        {
                            Directory.Delete(dir, recursive: false);
                        }
                    }
                    catch
                    {
                    }
                }
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch
        {
        }
    }

    // -------------------------------------------------------------------------
    // R2-08: Request generation binding & prior response drain prevent stale wakeups
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public async Task R2_08_BoundedQuerier_DrainsDelayedCompletionSignal_AndNeverFalseTimeoutsNextQuery()
    {
        // Reproduces the exact R2-08 race window:
        //   1. Query #1 completes and transitions Running -> Completed BEFORE caller times out.
        //   2. Worker pauses right BEFORE _responseReady.Set() until caller's WaitOne times out and hits CAS.
        //   3. Caller sees StateCompleted, drains Query #1's delayed _responseReady.Set(), then runs Query #2.
        //   4. Query #2 MUST succeed with 0 abandoned workers (no stale wakeup!).
        var gen1PausedBeforeSignal = new ManualResetEventSlim(false);
        var allowGen1Signal = new ManualResetEventSlim(false);
        var queryCount = 0;

        using var querier = new BoundedAtomicObjectNameQuerier(
            perHandleTimeoutMs: 120,
            totalBudgetMs: 5000,
            maxAbandonedWorkers: 2,
            customQuery: (h, _) =>
            {
                var n = Interlocked.Increment(ref queryCount);
                if (n == 2)
                {
                    // Take slightly longer than instant so any stale event from Gen 1 would have falsely woken Gen 2!
                    Thread.Sleep(20);
                }
                return (true, $@"\Device\HarddiskVolume5\item-{n}.txt", false);
            },
            onWorkerBeforeSignalResponse: gen =>
            {
                if (gen == 1)
                {
                    gen1PausedBeforeSignal.Set();
                    allowGen1Signal.Wait(2000);
                }
            },
            responseDrainTimeoutMs: 1000);

        // Release Gen 1's delayed _responseReady.Set() AFTER Gen 1's perHandleTimeoutMs (120ms) has elapsed,
        // forcing caller into the CAS(StateCompleted) race branch! Use LongRunning so parallel xUnit tests
        // cannot starve the releaser on 4-core CI runners.
        var releaser = Task.Factory.StartNew(() =>
        {
            if (gen1PausedBeforeSignal.Wait(5000))
            {
                Thread.Sleep(180);
                allowGen1Signal.Set();
            }
        }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);

        var r1 = querier.TryQuery((nint)0x3001);
        Assert.True(r1.Success);
        Assert.False(r1.TimedOut);
        Assert.Equal(@"\Device\HarddiskVolume5\item-1.txt", r1.ObjectName);
        Assert.Equal(0, querier.AbandonedWorkers);

        // Query #2 on the SAME slot must NOT be falsely woken/abandoned!
        var r2 = querier.TryQuery((nint)0x3002);
        Assert.True(r2.Success);
        Assert.False(r2.TimedOut);
        Assert.Equal(@"\Device\HarddiskVolume5\item-2.txt", r2.ObjectName);
        Assert.Equal(0, querier.AbandonedWorkers);
        Assert.Equal(1, querier.SpawnedWorkers);

        await releaser;
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void R2_08_BoundedQuerier_RetiresSlotWhenPriorResponseSignalCannotBeDrainedWithinWindow()
    {
        // Even if the worker stalls past responseDrainTimeoutMs between CAS(StateCompleted) and Set(),
        // the caller MUST retire that slot and allocate a fresh clean slot for Query #2 instead of risking a stale wakeup!
        var allowGen1Signal = new ManualResetEventSlim(false);
        var queryCount = 0;

        using var querier = new BoundedAtomicObjectNameQuerier(
            perHandleTimeoutMs: 120,
            totalBudgetMs: 5000,
            maxAbandonedWorkers: 2,
            customQuery: (_, _) =>
            {
                var n = Interlocked.Increment(ref queryCount);
                if (n == 2)
                {
                    Thread.Sleep(20);
                }
                return (true, $@"\Device\HarddiskVolume5\retire-{n}.txt", false);
            },
            onWorkerBeforeSignalResponse: gen =>
            {
                if (gen == 1)
                {
                    allowGen1Signal.Wait(2000);
                }
            },
            responseDrainTimeoutMs: 60);

        try
        {
            var r1 = querier.TryQuery((nint)0x4001);
            Assert.True(r1.Success);
            Assert.False(r1.TimedOut);

            // Release old Gen 1 worker concurrently with Query #2 -> must NOT affect Query #2 on fresh slot!
            allowGen1Signal.Set();
            var r2 = querier.TryQuery((nint)0x4002);
            Assert.True(r2.Success);
            Assert.False(r2.TimedOut);
            Assert.Equal(@"\Device\HarddiskVolume5\retire-2.txt", r2.ObjectName);
            Assert.Equal(0, querier.AbandonedWorkers);
            Assert.Equal(2, querier.SpawnedWorkers);
        }
        finally
        {
            allowGen1Signal.Set();
        }
    }

    // -------------------------------------------------------------------------
    // SR-16: Unified deadline across Start+stdin+stdout, termination confirmation, no unisolated fallback
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr16_IsolatedHelper_MissingOrFailingHelper_NeverFallsBackToInProcessAndReportsIncomplete()
    {
        var req = new IsolatedHandleScanRequest(
            NtDevicePath: @"\Device\HarddiskVolume5",
            DisplayRoot: @"E:\",
            MountPaths: [@"E:\"]);

        // 1. Missing helper executable -> explicit HelperUnavailable + IsIncomplete (never returns null for silent fallback!)
        var missingPath = Path.Combine(_tempDir, "nonexistent-helper.exe");
        var missingRes = IsolatedHandleScannerClient.TryRunInIsolatedHelper(req, helperExePath: missingPath);
        Assert.True(missingRes.IsIncomplete);
        Assert.True(missingRes.HelperUnavailable);
        Assert.Contains("not found", missingRes.IncompleteReason, StringComparison.OrdinalIgnoreCase);

        // 2. Unstartable helper file (non-PE .bin file -> CreateProcess fails with ERROR_BAD_EXE_FORMAT immediately
        //    without triggering Windows 16-bit .exe AppCompat dialogs) -> explicit HelperUnavailable + IsIncomplete
        var badExe = Path.Combine(_tempDir, "not-an-exe.bin");
        File.WriteAllText(badExe, "not a valid PE image");
        var badStartRes = IsolatedHandleScannerClient.TryRunInIsolatedHelper(req, helperExePath: badExe);
        Assert.True(badStartRes.IsIncomplete);
        Assert.True(badStartRes.HelperUnavailable);
        Assert.Contains("failed to start", badStartRes.IncompleteReason, StringComparison.OrdinalIgnoreCase);

        // 3. VolumeLockInspector with an unavailable/null isolated scan provider MUST NOT fall back to in-process native scan!
        var root = Path.GetPathRoot(_tempDir)!;
        var volInfo = new VolumeService().GetVolumeInfo(root, queryDevDrive: false);
        Assert.NotNull(volInfo);

        var providerCalled = false;
        var inspector = new VolumeLockInspector(
            mountedVirtualDisksProvider: () => [],
            activePagefilePathsProvider: () => [],
            activeServicesProvider: () => new Dictionary<int, IReadOnlyList<string>>(),
            isAdministratorProvider: () => false,
            useIsolatedHelperProcess: true,
            isolatedScanProvider: (_, _) =>
            {
                providerCalled = true;
                return null; // Simulate unavailable helper
            });

        var report = inspector.InspectVolumeOccupancy(volInfo!);
        Assert.True(providerCalled);
        Assert.True(report.IsScanIncomplete);
        Assert.Contains("refusing unisolated in-process", report.ScanIncompleteReason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr16_IsolatedHelper_UnifiedDeadlineBoundsStalledStdinIo_AndEvaluatesUnconfirmedTermination()
    {
        // Build a large request (> 128 KB MountPaths) so synchronous stdin.Write would deadlock if a stalled child never reads stdin!
        var largeMounts = Enumerable.Range(0, 2000)
            .Select(i => $@"E:\very-long-mount-point-padding-segment-{i:D4}\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\")
            .ToList();
        var req = new IsolatedHandleScanRequest(
            NtDevicePath: @"\Device\HarddiskVolume5",
            DisplayRoot: @"E:\",
            MountPaths: largeMounts,
            TotalBudgetMs: 100);

        // Launch a real system process (waitfor/timeout/cmd.exe) that ignores --internal-handle-scan and never reads stdin.
        // Actually use cmd.exe /c via a small .cmd? Wait: ProcessStartInfo with UseShellExecute=false runs native EXEs;
        // findstr/ping or powershell.exe works directly, and powershell.exe ignores unknown flag and reads/blocks or exits.
        // Best deterministic stalling native EXE: Windows timeout.exe or ping.exe or powershell.exe.
        // Actually cmd.exe with UseShellExecute=false receives ["--internal-handle-scan"], enters interactive prompt waiting for stdin,
        // or better: ping.exe -t? No, TryRunInIsolatedHelper passes only ["--internal-handle-scan"].
        // Use a tiny .cmd wrapper? No, UseShellExecute=false cannot execute .cmd directly, only PE executables.
        // `cmd.exe --internal-handle-scan` starts interactive cmd.exe waiting on stdin/blocking until closed, wait - if we want a process
        // that NEVER reads stdin and sleeps, `choice.exe` or `pause`? Let's test cancellation + hard timeout with `cmd.exe` or `powershell.exe`
        // AND test EvaluateProcessTerminationOutcome directly for the unconfirmed WaitForExit=false branch!
        var sw = Stopwatch.StartNew();
        var result = IsolatedHandleScannerClient.TryRunInIsolatedHelper(
            req,
            helperExePath: VolumeService.GetTrustedPowerShellPath(),
            hardTimeoutOverrideMs: 200,
            terminationWaitMs: 1500);
        sw.Stop();

        Assert.True(result.IsIncomplete);
        Assert.True(sw.ElapsedMilliseconds < 4000, $"Unified deadline should have terminated helper promptly, took {sw.ElapsedMilliseconds} ms.");

        // Unit verification of termination confirmation logic: WaitForExit == false & HasExited == false MUST report unconfirmed!
        var (confirmedFail, detailFail) = IsolatedHandleScannerClient.EvaluateProcessTerminationOutcome(
            hasExitedBeforeKill: false,
            killException: null,
            waitForExitReturnedTrue: false,
            waitException: null,
            hasExitedAfterWait: false,
            waitExitMs: 1500);
        Assert.False(confirmedFail);
        Assert.Contains("timed out", detailFail, StringComparison.OrdinalIgnoreCase);

        var (confirmedKillErr, detailKillErr) = IsolatedHandleScannerClient.EvaluateProcessTerminationOutcome(
            hasExitedBeforeKill: false,
            killException: new Win32Exception(5, "Access denied"),
            waitForExitReturnedTrue: false,
            waitException: null,
            hasExitedAfterWait: false,
            waitExitMs: 1500);
        Assert.False(confirmedKillErr);
        Assert.Contains("Kill failed", detailKillErr, StringComparison.OrdinalIgnoreCase);

        var (confirmedOk, detailOk) = IsolatedHandleScannerClient.EvaluateProcessTerminationOutcome(
            hasExitedBeforeKill: false,
            killException: null,
            waitForExitReturnedTrue: true,
            waitException: null,
            hasExitedAfterWait: true,
            waitExitMs: 1500);
        Assert.True(confirmedOk);
        Assert.Null(detailOk);

        // Verify VolumeLockInspector propagates HelperTerminationUnconfirmed into IsScanIncomplete + reason code!
        var root = Path.GetPathRoot(_tempDir)!;
        var volInfo = new VolumeService().GetVolumeInfo(root, queryDevDrive: false)!;
        var inspector = new VolumeLockInspector(
            mountedVirtualDisksProvider: () => [],
            activePagefilePathsProvider: () => [],
            activeServicesProvider: () => new Dictionary<int, IReadOnlyList<string>>(),
            isAdministratorProvider: () => false,
            isolatedScanProvider: (_, _) => new IsolatedHandleScanResult(
                [],
                [],
                IsIncomplete: true,
                IncompleteReason: "Helper termination unconfirmed (HelperTerminationUnconfirmed).",
                HelperProcessId: 42424,
                HelperTerminationUnconfirmed: true));
        var report = inspector.InspectVolumeOccupancy(volInfo);
        Assert.True(report.IsScanIncomplete);
        Assert.Contains(report.Reasons!, r => r.Code == "HELPER_TERMINATION_UNCONFIRMED");
    }

    // -------------------------------------------------------------------------
    // SR-14: Volume enumeration error check, zero-hit vs failure, RunProcess termination confirmation
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void Sr14_VolumeEnumeration_OnlyTreatsErrorNoMoreFilesAsNormalEnd_AndEnsureOnlineRejectsZeroHitAndMissingExpected()
    {
        const int errorNoMoreFiles = 18;
        const int errorAccessDenied = 5;
        const string vol1 = @"\\?\Volume{11111111-1111-1111-1111-111111111111}\";
        const string vol2 = @"\\?\Volume{22222222-2222-2222-2222-222222222222}\";

        // 1. FindNextVolumeW ending with ERROR_NO_MORE_FILES (18) succeeds cleanly
        var stepOk = 0;
        var okList = VolumeService.CollectEnumeratedVolumeGuidsOrThrow(
            findFirst: () => (true, vol1, 0),
            findNext: () => ++stepOk == 1 ? (true, vol2, 0) : (false, null, errorNoMoreFiles));
        Assert.Equal([vol1, vol2], okList);

        // 2. FindNextVolumeW ending with any error != 18 MUST throw Win32Exception!
        var exEnum = Assert.Throws<Win32Exception>(() =>
            VolumeService.CollectEnumeratedVolumeGuidsOrThrow(
                findFirst: () => (true, vol1, 0),
                findNext: () => (false, null, errorAccessDenied)));
        Assert.Equal(errorAccessDenied, exEnum.NativeErrorCode);

        // 3. EnsureDiskVolumesOnlineCore: zero-hit on expected disk MUST NOT return empty success!
        var zeroHitOutcomes = VolumeService.EnsureDiskVolumesOnlineCore(
            diskNumber: 7,
            enumerateSystemVolumes: () => [vol1],
            queryExtents: _ => new VolumeService.VolumeExtentQueryOutcome(
                Succeeded: true,
                Extents: [new Kernel32Native.DiskExtent { DiskNumber = 0 }]),
            setVolumeOnline: g => new VolumeOnlineOutcome(g, true),
            expectedVolumeGuids: null,
            requireAtLeastOneVolume: true);
        var zeroHitFail = Assert.Single(zeroHitOutcomes);
        Assert.False(zeroHitFail.OnlineSucceeded);
        Assert.Contains("No volumes were discovered on disk 7", zeroHitFail.Diagnostic, StringComparison.OrdinalIgnoreCase);

        // 4. Non-benign extent query error (e.g., ERROR_ACCESS_DENIED) MUST NOT be silently ignored!
        var extentErrOutcomes = VolumeService.EnsureDiskVolumesOnlineCore(
            diskNumber: 7,
            enumerateSystemVolumes: () => [vol1, vol2],
            queryExtents: g => g == vol1
                ? new VolumeService.VolumeExtentQueryOutcome(true, [new Kernel32Native.DiskExtent { DiskNumber = 7 }])
                : new VolumeService.VolumeExtentQueryOutcome(false, [], Win32ErrorCode: errorAccessDenied, Diagnostic: "Access denied", IsBenignNonDiskVolume: false),
            setVolumeOnline: g => new VolumeOnlineOutcome(g, true),
            expectedVolumeGuids: null,
            requireAtLeastOneVolume: true);
        Assert.Contains(extentErrOutcomes, o => o.VolumeGuidPath == vol1 && o.OnlineSucceeded);
        Assert.Contains(extentErrOutcomes, o => o.VolumeGuidPath == vol2 && !o.OnlineSucceeded && o.Win32ErrorCode == errorAccessDenied);

        // 5. Missing expected volume GUID MUST abort BEFORE issuing ANY IOCTL_VOLUME_ONLINE (SR-14)!
        var missingExpectedOnlineCalls = 0;
        var missingExpectedOutcomes = VolumeService.EnsureDiskVolumesOnlineCore(
            diskNumber: 7,
            enumerateSystemVolumes: () => [vol1],
            queryExtents: _ => new VolumeService.VolumeExtentQueryOutcome(true, [new Kernel32Native.DiskExtent { DiskNumber = 7 }]),
            setVolumeOnline: g =>
            {
                missingExpectedOnlineCalls++;
                return new VolumeOnlineOutcome(g, true);
            },
            expectedVolumeGuids: [vol1, vol2],
            requireAtLeastOneVolume: true);
        Assert.Equal(0, missingExpectedOnlineCalls);
        Assert.DoesNotContain(missingExpectedOutcomes, o => o.OnlineSucceeded);
        Assert.Contains(missingExpectedOutcomes, o => o.VolumeGuidPath == vol2 && !o.OnlineSucceeded && o.Diagnostic!.Contains("not discovered/ready", StringComparison.OrdinalIgnoreCase));

        // 6. RunProcess termination guard MUST throw TimeoutException when child process tree exit is unconfirmed!
        var cancelEx = new OperationCanceledException("cancelled");
        var termEx = Assert.Throws<TimeoutException>(() =>
            VolumeService.EnsureChildProcessTerminationConfirmedOrThrow(
                "powershell.exe",
                childPid: 9999,
                confirmedExited: false,
                terminationError: "WaitForExit(5000 ms) timed out",
                waitTimeoutMs: 5000,
                triggerException: cancelEx));
        Assert.Same(cancelEx, termEx.InnerException);
        Assert.Contains("may still be running", termEx.Message, StringComparison.OrdinalIgnoreCase);

        // Confirmed exit does not throw
        VolumeService.EnsureChildProcessTerminationConfirmedOrThrow("powershell.exe", 9999, true, null, 5000, cancelEx);
    }

    // -------------------------------------------------------------------------
    // SR-15: Default same-user owner SID & interactive session boundary enforcement
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr15_ProcessSafetyGuard_EnforcesDefaultCallerOwnerSidAndSessionBoundary()
    {
        var currentSid = ProcessSafetyGuard.TryGetCurrentUserOwnerSid();
        var currentSession = ProcessSafetyGuard.TryGetCurrentProcessSessionId();
        Assert.False(string.IsNullOrWhiteSpace(currentSid));
        Assert.True(currentSession is > 0);

        // Pure boundary unit checks
        Assert.True(ProcessSafetyGuard.EvaluateOwnerAndSessionBoundary("node", 100, currentSid, currentSession, currentSid, currentSession).Allowed);
        Assert.False(ProcessSafetyGuard.EvaluateOwnerAndSessionBoundary("node", 100, "S-1-5-21-1-2-3-1002", currentSession, currentSid, currentSession).Allowed);
        Assert.False(ProcessSafetyGuard.EvaluateOwnerAndSessionBoundary("node", 100, currentSid, currentSession!.Value + 1, currentSid, currentSession).Allowed);
        Assert.False(ProcessSafetyGuard.EvaluateOwnerAndSessionBoundary("node", 100, currentSid, 0, currentSid, currentSession).Allowed);
        Assert.False(ProcessSafetyGuard.EvaluateOwnerAndSessionBoundary("node", 100, currentSid, currentSession, callerOwnerSid: null, currentSession).Allowed);
        Assert.False(ProcessSafetyGuard.EvaluateOwnerAndSessionBoundary("node", 100, currentSid, currentSession, currentSid, callerSessionId: null).Allowed);
        Assert.False(ProcessSafetyGuard.EvaluateOwnerAndSessionBoundary("svc", 100, "S-1-5-18", currentSession, "S-1-5-18", currentSession).Allowed);

        // Real child process: mismatched callerOwnerSid OR mismatched callerSessionId MUST be refused and keep child alive!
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
            var creation = ProcessSafetyGuard.TryGetProcessCreationTimeFileTime(child.Id);
            Assert.True(creation is > 0);

            var liveOcc = new Dictionary<int, OccupyingProcessInfo>
            {
                [child.Id] = new OccupyingProcessInfo(child.Id, "cmd", null, null, "KernelHandleTable", CreationTimeFileTime: creation)
            };
            var okScm = new ServiceProcessMapResult(true, new Dictionary<int, IReadOnlyList<string>>());
            var target = new TerminateProcessTarget(child.Id, creation!.Value, "cmd");

            // Different user SID -> REFUSED
            var crossUser = ProcessSafetyGuard.TryTerminateVerifiedProcess(
                target,
                liveOcc,
                serviceMapResult: okScm,
                callerOwnerSid: "S-1-5-21-999999999-888888888-777777777-1099");
            Assert.False(crossUser.Terminated);
            Assert.Contains("different user SID", crossUser.StatusMessage, StringComparison.OrdinalIgnoreCase);
            Assert.False(child.HasExited);

            // Different interactive session -> REFUSED
            var crossSession = ProcessSafetyGuard.TryTerminateVerifiedProcess(
                target,
                liveOcc,
                serviceMapResult: okScm,
                callerSessionId: currentSession.Value + 1);
            Assert.False(crossSession.Terminated);
            Assert.Contains("cross-session", crossSession.StatusMessage, StringComparison.OrdinalIgnoreCase);
            Assert.False(child.HasExited);

            // Default (callerOwnerSid=null, callerSessionId=null) binds to current user SID & session and succeeds for own child!
            var sameUserDefault = ProcessSafetyGuard.TryTerminateVerifiedProcess(
                target,
                liveOcc,
                serviceMapResult: okScm);
            Assert.True(sameUserDefault.Terminated, sameUserDefault.StatusMessage);
            Assert.True(child.HasExited);
        }
        finally
        {
            try { if (!child.HasExited) child.Kill(entireProcessTree: true); } catch { }
        }
    }

    // -------------------------------------------------------------------------
    // SR-17: Volume-GUID deep path junction penetration + CIM failure vs empty + fail-closed Unresolved
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr17_ResolveUnderlyingVolume_PenetratesVolumeGuidPrefixedDeepJunction_AndFailsClosedOnDanglingReparse()
    {
        var tempVol = VolumeLockInspector.ResolveUnderlyingVolumeForPath(_tempDir);
        Assert.True(tempVol.Succeeded && !string.IsNullOrEmpty(tempVol.VolumeGuidPath));

        var appBaseDir = AppContext.BaseDirectory.TrimEnd('\\');
        var appBaseVol = VolumeLockInspector.ResolveUnderlyingVolumeForPath(appBaseDir);
        Assert.True(appBaseVol.Succeeded && !string.IsNullOrEmpty(appBaseVol.VolumeGuidPath));

        // 1. Create a real NTFS junction under _tempDir pointing to appBaseDir (which is on a different volume when temp=C: & repo=E:!)
        var junctionPath = Path.Combine(_tempDir, "guid-deep-junc");
        using (var mklink = Process.Start(new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.SystemDirectory, "cmd.exe"),
            Arguments = $"/c mklink /J \"{junctionPath}\" \"{appBaseDir}\"",
            UseShellExecute = false,
            CreateNoWindow = true
        })!)
        {
            mklink.WaitForExit(5000);
            Assert.Equal(0, mklink.ExitCode);
        }

        var tempRoot = Path.GetPathRoot(_tempDir)!;
        var relativeJunction = Path.GetRelativePath(tempRoot, junctionPath);
        var guidPrefixedDeepPath = $"{tempVol.VolumeGuidPath}{relativeJunction}\\uncreated-subdir\\nested.vhdx";

        var resolvedDeep = VolumeLockInspector.ResolveUnderlyingVolumeForPath(guidPrefixedDeepPath);
        Assert.True(resolvedDeep.Succeeded, resolvedDeep.ErrorMessage);
        Assert.Equal(appBaseVol.VolumeGuidPath, resolvedDeep.VolumeGuidPath, StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain("guid-deep-junc", resolvedDeep.ResolvedTargetPath ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        // 2. Dangling junction under \\?\Volume{GUID}\ MUST fail closed (Succeeded == false) rather than returning host volume!
        var danglingTarget = Path.Combine(_tempDir, "to-be-deleted-target");
        var danglingJunction = Path.Combine(_tempDir, "dangling-junc");
        Directory.CreateDirectory(danglingTarget);
        using (var mklink2 = Process.Start(new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.SystemDirectory, "cmd.exe"),
            Arguments = $"/c mklink /J \"{danglingJunction}\" \"{danglingTarget}\"",
            UseShellExecute = false,
            CreateNoWindow = true
        })!)
        {
            mklink2.WaitForExit(5000);
            Assert.Equal(0, mklink2.ExitCode);
        }
        Directory.Delete(danglingTarget);

        var danglingGuidPath = $"{tempVol.VolumeGuidPath}{Path.GetRelativePath(tempRoot, danglingJunction)}\\child.vhdx";
        var danglingRes = VolumeLockInspector.ResolveUnderlyingVolumeForPath(danglingGuidPath);
        Assert.False(danglingRes.Succeeded);
        Assert.Null(danglingRes.VolumeGuidPath);
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void Sr17_CimProbeDistinguishesZeroHitFromFailure_AndForceDismountFailsClosedOnUnresolvedPagefileOrNestedVhdx()
    {
        // 1. VhdxDiscoveryService.ParseMountedVirtualDisksProcessOutput: zero hits vs failures
        var zeroHits = VhdxDiscoveryService.ParseMountedVirtualDisksProcessOutput(0, "[]", "");
        Assert.True(zeroHits.Succeeded);
        Assert.Empty(zeroHits.Records);
        Assert.Null(zeroHits.Error);

        var nonZeroExit = VhdxDiscoveryService.ParseMountedVirtualDisksProcessOutput(1, "", "WMI provider unavailable");
        Assert.False(nonZeroExit.Succeeded);
        Assert.Contains("exited with code 1", nonZeroExit.Error, StringComparison.OrdinalIgnoreCase);

        var emptyOut = VhdxDiscoveryService.ParseMountedVirtualDisksProcessOutput(0, "   ", "");
        Assert.False(emptyOut.Succeeded);
        Assert.Contains("empty or null", emptyOut.Error, StringComparison.OrdinalIgnoreCase);

        var nullOut = VhdxDiscoveryService.ParseMountedVirtualDisksProcessOutput(0, "null", "");
        Assert.False(nullOut.Succeeded);

        var badJson = VhdxDiscoveryService.ParseMountedVirtualDisksProcessOutput(0, "{broken-json", "");
        Assert.False(badJson.Succeeded);
        Assert.Contains("parse", badJson.Error, StringComparison.OrdinalIgnoreCase);

        var validObj = VhdxDiscoveryService.ParseMountedVirtualDisksProcessOutput(
            0,
            """{"Number":2,"Location":"D:\\DD.vhdx","FriendlyName":"Msft Virtual Disk","Size":1073741824,"IsOffline":false}""",
            "");
        Assert.True(validObj.Succeeded);
        var disk = Assert.Single(validObj.Records);
        Assert.Equal(2u, disk.DiskNumber);
        Assert.Equal(@"D:\DD.vhdx", disk.LocationPath);

        // 2. EvaluateForceDismountSafety MUST fail closed when ANY pagefile or nested VHDX path is Unresolved!
        const string targetGuid = @"\\?\Volume{aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa}\";
        const string otherGuid = @"\\?\Volume{bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb}\";

        var unresolvedPagefile = VolumeLockInspector.EvaluateForceDismountSafety(
            volumeGuidPath: targetGuid,
            mountPaths: [@"E:\"],
            ntDevicePath: @"\Device\HarddiskVolume5",
            systemRootPath: @"C:\Windows\System32",
            currentProcessPath: @"D:\Tools\app.exe",
            stagingDirectory: @"D:\Staging",
            activePagefilePaths: [@"X:\pagefile.sys"],
            nestedMountedVhdxPaths: [],
            resolvePathVolumeGuid: p => p.StartsWith("X:", StringComparison.OrdinalIgnoreCase) ? null : otherGuid);
        Assert.False(unresolvedPagefile.CanForceDismount);
        Assert.Contains(unresolvedPagefile.SafetyReasons, r => r.Code == "SAFETY_PAGEFILE_PATH_UNRESOLVED");

        var unresolvedNested = VolumeLockInspector.EvaluateForceDismountSafety(
            volumeGuidPath: targetGuid,
            mountPaths: [@"E:\"],
            ntDevicePath: @"\Device\HarddiskVolume5",
            systemRootPath: @"C:\Windows\System32",
            currentProcessPath: @"D:\Tools\app.exe",
            stagingDirectory: @"D:\Staging",
            activePagefilePaths: [@"C:\pagefile.sys"],
            nestedMountedVhdxPaths: [@"Z:\broken-link\nested.vhdx"],
            resolvePathVolumeGuid: p => p.StartsWith("Z:", StringComparison.OrdinalIgnoreCase) ? null : otherGuid);
        Assert.False(unresolvedNested.CanForceDismount);
        Assert.Contains(unresolvedNested.SafetyReasons, r => r.Code == "SAFETY_NESTED_VHDX_PATH_UNRESOLVED");
    }

    // -------------------------------------------------------------------------
    // SR-27: Passive diagnostic zero exclusive pagefile probe + Temporary privilege restore verification
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr27_PassiveModeSkipsExclusivePagefileProbe_WhileActiveModeRunsIt()
    {
        var root = Path.GetPathRoot(_tempDir)!;
        var volInfo = new VolumeService().GetVolumeInfo(root, queryDevDrive: false)!;
        var exclusiveProbeCalls = 0;

        var inspector = new VolumeLockInspector(
            mountedVirtualDisksProvider: () => [],
            activePagefilePathsProvider: () => [],
            activeServicesProvider: () => new Dictionary<int, IReadOnlyList<string>>(),
            isAdministratorProvider: () => false,
            isolatedScanProvider: (_, _) => new IsolatedHandleScanResult([], [], IsIncomplete: false, IncompleteReason: null),
            rootPagefileExclusiveProber: (_, _) =>
            {
                Interlocked.Increment(ref exclusiveProbeCalls);
                return Array.Empty<string>();
            });

        // Default passive mode (probeActiveVolumeLock: false) MUST NEVER invoke exclusive FileShare.None pagefile probe!
        var passive = inspector.InspectVolumeOccupancy(volInfo, stagingDirectory: null, probeActiveVolumeLock: false);
        Assert.Equal(0, exclusiveProbeCalls);
        Assert.True(passive.IsPassiveMode);
        Assert.Contains(passive.Reasons!, r => r.Code == "PASSIVE_DIAGNOSTIC_BOUNDARY");

        // Explicit active mode (probeActiveVolumeLock: true) DOES invoke it and marks IsPassiveMode == false
        var active = inspector.InspectVolumeOccupancy(volInfo, stagingDirectory: null, probeActiveVolumeLock: true);
        Assert.Equal(1, exclusiveProbeCalls);
        Assert.False(active.IsPassiveMode);
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void Sr27_TemporaryPrivilegeScope_TracksRestoreFailure_AndBlocksEnsureHardenedOrThrow()
    {
        using var _ = PrivilegeManager.BeginIsolatedTemporaryPrivilegeTestScope();
        {
            // 1. Clean acquire + clean restore + verified disabled -> HasUnrestoredTemporaryPrivilege stays false
            var enabledInToken = false;
            var okScope = PrivilegeManager.AcquireTemporaryPrivilegeScopeCore(
                AdvApi32Native.SeDebugPrivilege,
                out var acquired1,
                queryPrivileges: () => new TokenPrivilegesQueryResult(true, [new TokenPrivilegeInfo(AdvApi32Native.SeDebugPrivilege, enabledInToken, false)]),
                enablePrivilege: _ => { enabledInToken = true; return true; },
                disablePrivilege: _ => { enabledInToken = false; return true; });
            Assert.True(acquired1);
            okScope.Dispose();
            Assert.True(okScope.RestoreAttempted);
            Assert.True(okScope.RestoreSucceeded);
            Assert.False(PrivilegeManager.HasUnrestoredTemporaryPrivilege);

            // 2. AdjustTokenPrivileges restore returns false -> marks HasUnrestoredTemporaryPrivilege and blocks EnsureHardenedOrThrow!
            var failScope = PrivilegeManager.AcquireTemporaryPrivilegeScopeCore(
                AdvApi32Native.SeDebugPrivilege,
                out var acquired2,
                queryPrivileges: () => new TokenPrivilegesQueryResult(true, [new TokenPrivilegeInfo(AdvApi32Native.SeDebugPrivilege, false, false)]),
                enablePrivilege: _ => true,
                disablePrivilege: _ => false);
            Assert.True(acquired2);
            failScope.Dispose();

            Assert.True(failScope.RestoreAttempted);
            Assert.False(failScope.RestoreSucceeded);
            Assert.False(string.IsNullOrWhiteSpace(failScope.RestoreFailureReason));
            Assert.True(PrivilegeManager.HasUnrestoredTemporaryPrivilege);
            Assert.Contains(AdvApi32Native.SeDebugPrivilege, PrivilegeManager.UnrestoredTemporaryPrivileges);

            // Even with an otherwise-clean PrivilegeHardeningReport, EnsureHardenedOrThrow MUST refuse process reuse!
            var otherwiseClean = new PrivilegeHardeningReport(
                IsAdministrator: true,
                RetainedPrivileges: [AdvApi32Native.SeBackupPrivilege],
                RemovedPrivileges: [],
                FailedToRemovePrivileges: [],
                QuerySucceeded: true,
                EnforcementVerified: true,
                UnexpectedRetainedPrivileges: []);
            var ex = Assert.Throws<InvalidOperationException>(() => PrivilegeManager.EnsureHardenedOrThrow(otherwiseClean));
            Assert.Contains("temporary privilege", ex.Message, StringComparison.OrdinalIgnoreCase);

            // And HardenProcessPrivileges MUST also mark EnforcementVerified == false while tainted!
            var liveReport = PrivilegeManager.HardenProcessPrivileges(
                new HashSet<string>(PrivilegeManager.GetTokenPrivileges().Select(p => p.Name), StringComparer.OrdinalIgnoreCase));
            Assert.False(liveReport.IsFullyHardened);
            Assert.Contains("unrestoredTemporaryPrivileges", liveReport.FailureReason, StringComparison.OrdinalIgnoreCase);

            // 3. Post-restore verification catches privilege still enabled even if disablePrivilege returned true!
            PrivilegeManager.ResetUnrestoredTemporaryPrivilegeStateForTests();
            var queryCall = 0;
            var staleEnabledScope = PrivilegeManager.AcquireTemporaryPrivilegeScopeCore(
                AdvApi32Native.SeDebugPrivilege,
                out var acquired3,
                queryPrivileges: () => ++queryCall == 1
                    ? new TokenPrivilegesQueryResult(true, [new TokenPrivilegeInfo(AdvApi32Native.SeDebugPrivilege, false, false)])
                    : new TokenPrivilegesQueryResult(true, [new TokenPrivilegeInfo(AdvApi32Native.SeDebugPrivilege, true, false)]),
                enablePrivilege: _ => true,
                disablePrivilege: _ => true);
            Assert.True(acquired3);
            staleEnabledScope.Dispose();
            Assert.False(staleEnabledScope.RestoreSucceeded);
            Assert.True(PrivilegeManager.HasUnrestoredTemporaryPrivilege);
        }
    }

    // -------------------------------------------------------------------------
    // SR-29: Strict returnLength == 0 rejection, QueryObjectTypeName bounds, Cross-bitness propagation
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void Sr29_KernelBuffersRejectZeroReturnLengthAndOutOfRangeUnicodeString_AndPropagatesCrossBitness()
    {
        // 1. NtQuerySystemInformation STATUS_SUCCESS with returnLength == 0 MUST fail (never parse allocated capacity!)
        Assert.False(VolumeLockInspector.TryValidateHandleSnapshotBounds(
            allocatedBufferSize: 8192,
            returnLength: 0,
            headerSize: 16,
            entrySize: 40,
            reportedHandleCount: 10,
            out var zeroSafeCount,
            out var zeroErr));
        Assert.Equal(0UL, zeroSafeCount);
        Assert.Contains("returnLength == 0", zeroErr, StringComparison.OrdinalIgnoreCase);

        // returnLength > allocatedBufferSize MUST also fail!
        Assert.False(VolumeLockInspector.TryValidateHandleSnapshotBounds(
            allocatedBufferSize: 4096,
            returnLength: 8192,
            headerSize: 16,
            entrySize: 40,
            reportedHandleCount: 10,
            out var overSafeCount,
            out var overErr));
        Assert.Equal(0UL, overSafeCount);
        Assert.Contains("exceeded allocated", overErr, StringComparison.OrdinalIgnoreCase);

        // 2. TryValidateNtUnicodeStringBuffer (used by QueryObjectTypeName & ObjectNameInformation) strictly bounds by returnLength
        var basePtr = (nint)0x1000_0000;
        var headerBytes = (uint)Marshal.SizeOf<NtDllNative.UnicodeString>();

        // Valid: buffer inside [base + header, base + returnLength]
        var validUstr = new NtDllNative.UnicodeString
        {
            Length = 8,
            MaximumLength = 10,
            Buffer = nint.Add(basePtr, (int)headerBytes + 32)
        };
        Assert.True(VolumeLockInspector.TryValidateNtUnicodeStringBuffer(basePtr, 1024, 128, validUstr, out var chars));
        Assert.Equal(4, chars);

        // Invalid: falls inside allocated 1024 B, but PAST returnLength (128 B)!
        var pastReturnLen = new NtDllNative.UnicodeString
        {
            Length = 8,
            MaximumLength = 10,
            Buffer = nint.Add(basePtr, 124) // 124 + 8 = 132 > 128!
        };
        Assert.False(VolumeLockInspector.TryValidateNtUnicodeStringBuffer(basePtr, 1024, 128, pastReturnLen, out _));

        // Invalid: returnLength == 0
        Assert.False(VolumeLockInspector.TryValidateNtUnicodeStringBuffer(basePtr, 1024, 0, validUstr, out _));

        // Invalid: returnLength > allocatedBytes
        Assert.False(VolumeLockInspector.TryValidateNtUnicodeStringBuffer(basePtr, 128, 256, validUstr, out _));

        // Invalid: Buffer overlaps UNICODE_STRING header itself
        var overlapsHeader = new NtDllNative.UnicodeString
        {
            Length = 8,
            MaximumLength = 10,
            Buffer = nint.Add(basePtr, 4)
        };
        Assert.False(VolumeLockInspector.TryValidateNtUnicodeStringBuffer(basePtr, 1024, 128, overlapsHeader, out _));

        // 3. Cross-bitness detection & propagation into VolumeOccupancyReport
        Assert.True(VolumeLockInspector.IsNativeX64TargetProcess(true, true, Kernel32Native.ImageFileMachineUnknown, Kernel32Native.ImageFileMachineAmd64));
        Assert.False(VolumeLockInspector.IsNativeX64TargetProcess(true, true, 0x014c /* x86 WOW64 */, Kernel32Native.ImageFileMachineAmd64));
        Assert.False(VolumeLockInspector.IsNativeX64TargetProcess(true, false, 0, Kernel32Native.ImageFileMachineAmd64));
        Assert.False(VolumeLockInspector.IsNativeX64TargetProcess(false, true, 0, Kernel32Native.ImageFileMachineAmd64));

        var cbReason = VolumeLockInspector.FormatCrossBitnessIncompleteReason([(1234, "wow64app")]);
        Assert.Contains("wow64app (PID 1234)", cbReason, StringComparison.Ordinal);

        var root = Path.GetPathRoot(_tempDir)!;
        var volInfo = new VolumeService().GetVolumeInfo(root, queryDevDrive: false)!;
        var inspector = new VolumeLockInspector(
            mountedVirtualDisksProvider: () => [],
            activePagefilePathsProvider: () => [],
            activeServicesProvider: () => new Dictionary<int, IReadOnlyList<string>>(),
            isAdministratorProvider: () => false,
            isolatedScanProvider: (_, _) => new IsolatedHandleScanResult(
                [],
                [],
                IsIncomplete: true,
                IncompleteReason: cbReason,
                CrossBitnessProcessCount: 1));
        var report = inspector.InspectVolumeOccupancy(volInfo);
        Assert.True(report.IsScanIncomplete);
        Assert.Equal(1, report.CrossBitnessProcessCount);
        Assert.Contains("wow64app (PID 1234)", report.ScanIncompleteReason, StringComparison.Ordinal);
        Assert.Contains(report.Reasons!, r => r.Code == "CROSS_BITNESS_PARTIAL_ATTRIBUTION");
        Assert.Contains(report.Reasons!, r => r.Code == "HANDLE_SCAN_INCOMPLETE");
    }
}
