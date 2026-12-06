using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using ShrinkDevDrive.App;
using ShrinkDevDrive.App.Bridge;
using ShrinkDevDrive.Core.InPlace;
using ShrinkDevDrive.Core.Ipc;
using ShrinkDevDrive.Core.Migration;
using ShrinkDevDrive.Core.Native;
using ShrinkDevDrive.Core.VirtualDisk;
using ShrinkDevDrive.Core.Volume;
using ShrinkDevDrive.Core.Workflows;
using ShrinkDevDrive.Tests.Infrastructure;
using Xunit;

namespace ShrinkDevDrive.Tests;

/// <summary>
/// Targeted Wave 2 security, volume-compensation, IPC lifecycle, swap-journal, PowerShell binding,
/// recovery-manifest, and WebView2/bridge hardening tests covering SR-14 through SR-29.
/// </summary>
public sealed class Wave2SecurityAndHardeningTests : IDisposable
{
    private readonly string _tempDir;

    public Wave2SecurityAndHardeningTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"ShrinkDevDrive-W2-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                // Remove any NTFS directory junctions first so recursive Directory.Delete succeeds cleanly.
                foreach (var dir in Directory.EnumerateDirectories(_tempDir, "*", SearchOption.AllDirectories))
                {
                    try
                    {
                        var attrs = File.GetAttributes(dir);
                        if ((attrs & FileAttributes.ReparsePoint) != 0)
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
    // SR-14: Tracked OFFLINE State, Multi-Volume Failure Compensation, and QueryFailed vs Detached
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void Sr14_DismountCompensation_RestoresOfflinedVolumesOnSecondFailureOrDetachFailure_AndRejectsQueryFailed()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr14-comp.vhdx");
        File.WriteAllBytes(vhdxPath, new byte[4096]);

        var vol1Guid = @"\\?\Volume{11111111-1111-1111-1111-111111111111}\";
        var vol2Guid = @"\\?\Volume{22222222-2222-2222-2222-222222222222}\";
        var vol1 = MakeVolume(vol1Guid, @"Q:\", 7);
        var vol2 = MakeVolume(vol2Guid, @"R:\", 7);

        // 1. Second volume throws IOCTL_VOLUME_OFFLINE error after first volume was offlined ->
        //    orchestrator MUST call SetVolumeOnline on vol1 as compensation!
        var stubVol = new CompensatingStubVolumeService([vol1, vol2], failOnVolumeGuid: vol2Guid);
        var stubVhdx = new StubVhdxStatusService(new VirtualDiskAttachStatus(VirtualDiskAttachQueryState.Attached, @"\\.\PhysicalDrive7"));
        var stubLock = new StubLockInspector(canForce: true, occupiers: []);
        var orchestrator = new ShrinkOrchestrator(stubVhdx, stubVol, stubLock, isAdministratorProvider: () => true);

        var ex = Assert.Throws<InvalidOperationException>(() =>
            orchestrator.DetachVhdx(new DetachWorkflowOptions(vhdxPath, ForceDismount: true)));
        Assert.Contains("ONLINE restored", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal([vol1Guid], stubVol.OnlinedVolumes);

        // 2. DetachVirtualDisk fails after BOTH volumes were offlined -> BOTH vol1 & vol2 MUST be compensated online!
        var stubVol2 = new CompensatingStubVolumeService([vol1, vol2], failOnVolumeGuid: null);
        var stubVhdxFailDetach = new StubVhdxStatusService(
            new VirtualDiskAttachStatus(VirtualDiskAttachQueryState.Attached, @"\\.\PhysicalDrive7"),
            throwOnDetach: true);
        var orch2 = new ShrinkOrchestrator(stubVhdxFailDetach, stubVol2, stubLock, isAdministratorProvider: () => true);

        var ex2 = Assert.Throws<InvalidOperationException>(() =>
            orch2.DetachVhdx(new DetachWorkflowOptions(vhdxPath, ForceDismount: true)));
        Assert.Contains("ONLINE restored", ex2.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(vol1Guid, stubVol2.OnlinedVolumes);
        Assert.Contains(vol2Guid, stubVol2.OnlinedVolumes);

        // 3. GetAttachStatus == QueryFailed MUST NOT be misreported as "already detached"!
        var stubVhdxQueryFail = new StubVhdxStatusService(
            new VirtualDiskAttachStatus(VirtualDiskAttachQueryState.QueryFailed, null, 5, "Access denied querying physical path"));
        var orch3 = new ShrinkOrchestrator(stubVhdxQueryFail, stubVol2, stubLock, isAdministratorProvider: () => true);

        var ex3 = Assert.Throws<InvalidOperationException>(() =>
            orch3.DetachVhdx(new DetachWorkflowOptions(vhdxPath, ForceDismount: false)));
        Assert.Contains("Cannot determine attach state", ex3.Message, StringComparison.OrdinalIgnoreCase);
    }

    // -------------------------------------------------------------------------
    // SR-15: PID + CreationTime + Volume Occupancy Binding, SCM Fail-Closed, Safety Before Side Effects
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr15_ProcessTermination_RejectsPidReuse_MissingCreationTime_ScmFailure_AndRunsSafetyBeforeSideEffects()
    {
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
            Assert.True(realCreation is > 0, "Expected valid process creation FILETIME for spawned child.");

            var liveOccupiers = new Dictionary<int, OccupyingProcessInfo>
            {
                [child.Id] = new OccupyingProcessInfo(
                    child.Id,
                    "cmd",
                    null,
                    null,
                    "KernelHandleTable",
                    CreationTimeFileTime: realCreation)
            };
            var okScm = new ServiceProcessMapResult(true, new Dictionary<int, IReadOnlyList<string>>());
            var failedScm = new ServiceProcessMapResult(false, new Dictionary<int, IReadOnlyList<string>>(), "Simulated SCM access denied");

            // 1. Bare PID (CreationTimeFileTime == 0) MUST be refused
            var bareRes = ProcessSafetyGuard.TryTerminateVerifiedProcess(
                new TerminateProcessTarget(child.Id, 0, "cmd"), liveOccupiers, serviceMapResult: okScm);
            Assert.False(bareRes.Terminated);
            Assert.False(child.HasExited);

            // 2. PID reuse simulation (different CreationTimeFileTime) MUST be refused
            var reusedRes = ProcessSafetyGuard.TryTerminateVerifiedProcess(
                new TerminateProcessTarget(child.Id, realCreation!.Value + 99999, "cmd"), liveOccupiers, serviceMapResult: okScm);
            Assert.False(reusedRes.Terminated);
            Assert.Contains("mismatch", reusedRes.StatusMessage, StringComparison.OrdinalIgnoreCase);
            Assert.False(child.HasExited);

            // 3. SCM failure MUST fail closed and keep child alive
            var scmRes = ProcessSafetyGuard.TryTerminateVerifiedProcess(
                new TerminateProcessTarget(child.Id, realCreation.Value, "cmd"), liveOccupiers, serviceMapResult: failedScm);
            Assert.False(scmRes.Terminated);
            Assert.Contains("fail-closed", scmRes.StatusMessage, StringComparison.OrdinalIgnoreCase);
            Assert.False(child.HasExited);

            // 4. Process no longer holding target volume MUST be refused
            var notOccRes = ProcessSafetyGuard.TryTerminateVerifiedProcess(
                new TerminateProcessTarget(child.Id, realCreation.Value, "cmd"),
                new Dictionary<int, OccupyingProcessInfo>(),
                serviceMapResult: okScm);
            Assert.False(notOccRes.Terminated);
            Assert.Contains("no longer holding", notOccRes.StatusMessage, StringComparison.OrdinalIgnoreCase);
            Assert.False(child.HasExited);

            // 5. DetachVhdx MUST enforce ForceDismount safety guardrails BEFORE any process termination side effects!
            var vhdxPath = Path.Combine(_tempDir, "sr15-guard.vhdx");
            File.WriteAllBytes(vhdxPath, new byte[4096]);
            var vol = MakeVolume(@"\\?\Volume{33333333-3333-3333-3333-333333333333}\", @"C:\", 0);
            var unsafeLock = new StubLockInspector(canForce: false, occupiers: [liveOccupiers[child.Id]], safetyBlockers: ["Protected system volume"]);
            var orch = new ShrinkOrchestrator(
                new StubVhdxStatusService(new VirtualDiskAttachStatus(VirtualDiskAttachQueryState.Attached, @"\\.\PhysicalDrive0")),
                new CompensatingStubVolumeService([vol], failOnVolumeGuid: null),
                unsafeLock,
                isAdministratorProvider: () => true);

            Assert.Throws<InvalidOperationException>(() =>
                orch.DetachVhdx(new DetachWorkflowOptions(
                    vhdxPath,
                    ForceDismount: true,
                    ProcessTargetsToTerminate: [new TerminateProcessTarget(child.Id, realCreation.Value, "cmd")])));
            Assert.False(child.HasExited, "Process MUST NOT be terminated when ForceDismount safety guardrails reject the target!");

            // 6. Exact verified (PID, CreationTimeFileTime, live occupier, SCM OK) terminates cleanly on single handle!
            var okRes = ProcessSafetyGuard.TryTerminateVerifiedProcess(
                new TerminateProcessTarget(child.Id, realCreation.Value, "cmd"), liveOccupiers, serviceMapResult: okScm);
            Assert.True(okRes.Terminated, okRes.StatusMessage);
            Assert.True(child.HasExited);
        }
        finally
        {
            try { if (!child.HasExited) child.Kill(entireProcessTree: true); } catch { }
        }
    }

    // -------------------------------------------------------------------------
    // SR-16 & SR-29: Bounded Atomic Handle Querier (Zero Handle Leak / Hard Cap)
    //                + Snapshot Bounds & Remote UNICODE_STRING Validation
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void Sr16_Sr29_BoundedAtomicObjectNameQuerier_EnforcesCapAndZeroHandleLeak_AndValidatesKernelBounds()
    {
        using var unblockGate = new ManualResetEventSlim(false);
        var closedHandles = new ConcurrentBag<nint>();

        using (var querier = new BoundedAtomicObjectNameQuerier(
            perHandleTimeoutMs: 30,
            totalBudgetMs: 5000,
            maxAbandonedWorkers: 2,
            customQuery: (h, _) =>
            {
                // Simulate wedged kernel pipe IRP
                unblockGate.Wait(2000);
                return (true, @"\Device\NamedPipe\Stuck", false);
            },
            customHandleCloser: h => closedHandles.Add(h)))
        {
            var r1 = querier.TryQuery((nint)0x1001);
            Assert.True(r1.TimedOut);
            Assert.Equal(1, querier.AbandonedWorkers);

            var r2 = querier.TryQuery((nint)0x1002);
            Assert.True(r2.TimedOut);
            Assert.Equal(2, querier.AbandonedWorkers);
            Assert.True(querier.IsBudgetExhausted);

            // Third query MUST immediately return BudgetExhausted without spawning any 3rd thread!
            var r3 = querier.TryQuery((nint)0x1003);
            Assert.True(r3.BudgetExhausted);
            Assert.False(r3.TimedOut);
            Assert.Equal(2, querier.SpawnedWorkers);
        }

        // Release wedged workers and confirm EVERY abandoned handle is closed exactly once (zero leak, zero double-close!)
        unblockGate.Set();
        var deadline = Environment.TickCount64 + 2000;
        while (closedHandles.Count < 2 && Environment.TickCount64 < deadline)
        {
            Thread.Sleep(20);
        }
        var closedList = closedHandles.OrderBy(x => (long)x).ToList();
        Assert.Equal([(nint)0x1001, (nint)0x1002], closedList);

        // SR-29: Snapshot bounds checks reject overflow, out-of-range counts, and undersized headers
        Assert.False(VolumeLockInspector.TryValidateHandleSnapshotBounds(4096, 4096, 16, 40, ulong.MaxValue, out _, out _));
        Assert.False(VolumeLockInspector.TryValidateHandleSnapshotBounds(4096, 4096, 16, 40, 200, out var clamped, out var err));
        Assert.Equal(102UL, clamped); // (4096 - 16) / 40 = 102
        Assert.NotNull(err);
        Assert.False(VolumeLockInspector.TryValidateHandleSnapshotBounds(4096, 8, 16, 40, 1, out _, out _));
        Assert.True(VolumeLockInspector.TryValidateHandleSnapshotBounds(4096, 4096, 16, 40, 100, out var okCount, out var okErr));
        Assert.Equal(100UL, okCount);
        Assert.Null(okErr);

        // SR-29: Remote UNICODE_STRING header validation
        Assert.False(VolumeLockInspector.IsValidRemoteUnicodeStringHeader(lengthBytes: 20, maxLengthBytes: 10, remoteBufPtr: (nint)0x200000)); // Length > MaxLength
        Assert.False(VolumeLockInspector.IsValidRemoteUnicodeStringHeader(lengthBytes: 11, maxLengthBytes: 20, remoteBufPtr: (nint)0x200000)); // Odd length
        Assert.False(VolumeLockInspector.IsValidRemoteUnicodeStringHeader(lengthBytes: 10, maxLengthBytes: 20, remoteBufPtr: nint.Zero));        // Null pointer
        Assert.False(VolumeLockInspector.IsValidRemoteUnicodeStringHeader(lengthBytes: 10, maxLengthBytes: 20, remoteBufPtr: unchecked((nint)0xFFFF_8000_0000_0000UL))); // Kernel address
        Assert.True(VolumeLockInspector.IsValidRemoteUnicodeStringHeader(lengthBytes: 10, maxLengthBytes: 20, remoteBufPtr: (nint)0x200000));
    }

    // -------------------------------------------------------------------------
    // SR-17: Handle-Penetrating Junction Resolution, Child-Mount Non-Collision, Fail-Closed Probes
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr17_ForceDismountSafety_PenetratesRealJunction_DistinguishesChildMount_AndFailsClosed()
    {
        var realTargetDir = Path.Combine(_tempDir, "real-target");
        var junctionDir = Path.Combine(_tempDir, "junction-link");
        Directory.CreateDirectory(realTargetDir);

        // Create a real NTFS directory junction (requires no elevation!)
        using (var mklink = Process.Start(new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.SystemDirectory, "cmd.exe"),
            Arguments = $"/c mklink /J \"{junctionDir}\" \"{realTargetDir}\"",
            UseShellExecute = false,
            CreateNoWindow = true
        })!)
        {
            mklink.WaitForExit(5000);
            Assert.Equal(0, mklink.ExitCode);
        }

        // ResolveUnderlyingVolumeForPath MUST penetrate the junction AND uncreated child paths under it!
        var realVol = VolumeLockInspector.ResolveUnderlyingVolumeForPath(realTargetDir);
        var juncVol = VolumeLockInspector.ResolveUnderlyingVolumeForPath(junctionDir);
        var uncreatedUnderJunc = VolumeLockInspector.ResolveUnderlyingVolumeForPath(Path.Combine(junctionDir, "future-staging", "sub"));
        Assert.True(realVol.Succeeded && !string.IsNullOrEmpty(realVol.VolumeGuidPath));
        Assert.True(juncVol.Succeeded);
        Assert.True(uncreatedUnderJunc.Succeeded);
        Assert.Equal(realVol.VolumeGuidPath, juncVol.VolumeGuidPath, StringComparer.OrdinalIgnoreCase);
        Assert.Equal(realVol.VolumeGuidPath, uncreatedUnderJunc.VolumeGuidPath, StringComparer.OrdinalIgnoreCase);

        const string hostVolGuid = @"\\?\Volume{aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa}\";
        const string childVolGuid = @"\\?\Volume{bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb}\";
        const string sysVolGuid = @"\\?\Volume{cccccccc-cccc-cccc-cccc-cccccccccccc}\";

        // 1. Child volume mounted under a directory on target (E:\mounts\child\staging) resolves to childVolGuid != hostVolGuid ->
        //    MUST NOT false-positive against hostVolGuid!
        var (canForceChildMount, blockersChild, _) = VolumeLockInspector.EvaluateForceDismountSafety(
            volumeGuidPath: hostVolGuid,
            mountPaths: [@"E:\"],
            ntDevicePath: @"\Device\HarddiskVolume5",
            systemRootPath: @"C:\Windows\System32",
            currentProcessPath: @"D:\Tools\app.exe",
            stagingDirectory: @"E:\mounts\child\staging",
            activePagefilePaths: [],
            nestedMountedVhdxPaths: [],
            resolvePathVolumeGuid: p => p.StartsWith(@"E:\mounts\child", StringComparison.OrdinalIgnoreCase)
                ? childVolGuid
                : sysVolGuid);
        Assert.True(canForceChildMount, string.Join("; ", blockersChild));

        // 2. Junction on C:\link-to-E\staging resolving to hostVolGuid MUST BE BLOCKED even though text prefix is C:\!
        var (canForceJuncHit, blockersJunc, _) = VolumeLockInspector.EvaluateForceDismountSafety(
            volumeGuidPath: hostVolGuid,
            mountPaths: [@"E:\"],
            ntDevicePath: @"\Device\HarddiskVolume5",
            systemRootPath: @"C:\Windows\System32",
            currentProcessPath: @"D:\Tools\app.exe",
            stagingDirectory: @"C:\link-to-E\staging",
            activePagefilePaths: [],
            nestedMountedVhdxPaths: [],
            resolvePathVolumeGuid: p => p.Contains("link-to-E", StringComparison.OrdinalIgnoreCase) ? hostVolGuid : sysVolGuid);
        Assert.False(canForceJuncHit);
        Assert.Contains(blockersJunc, b => b.Contains("暂存", StringComparison.OrdinalIgnoreCase));

        // 3. Any probe failure MUST fail closed (CanForceDismount == false)!
        var (canForcePfFail, _, _) = VolumeLockInspector.EvaluateForceDismountSafety(
            hostVolGuid, [@"E:\"], @"\Device\HarddiskVolume5", @"C:\Windows\System32", @"D:\Tools\app.exe",
            null, [], [], _ => sysVolGuid, activePagefilesProbeFailed: true);
        Assert.False(canForcePfFail);

        var (canForceNestedFail, _, _) = VolumeLockInspector.EvaluateForceDismountSafety(
            hostVolGuid, [@"E:\"], @"\Device\HarddiskVolume5", @"C:\Windows\System32", @"D:\Tools\app.exe",
            null, [], [], _ => sysVolGuid, nestedVhdxProbeFailed: true);
        Assert.False(canForceNestedFail);

        var (canForceUnknownId, _, _) = VolumeLockInspector.EvaluateForceDismountSafety(
            null, [], null, @"C:\Windows\System32", @"D:\Tools\app.exe",
            null, [], [], _ => sysVolGuid, targetVolumeIdentityUnknown: true);
        Assert.False(canForceUnknownId);
    }

    // -------------------------------------------------------------------------
    // SR-18: Overall IPC Cancel Deadline (Not Reset by Progress Flood) + Child Tree Kill
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public async Task Sr18_IpcOverallCancelDeadline_DoesNotResetOnProgressFlood_AndVolumeServiceKillsChildOnCancel()
    {
        // 1. Named pipe session where rogue worker floods progress events every 40ms and ignores Cancel ->
        //    RunServerSessionAsync MUST expire on the single overall 300ms grace deadline (NEVER reset!)
        //    and report TerminalState == Unknown + CANCEL_TERMINAL_UNKNOWN!
        var pipeName = PipeSecurityHelper.GeneratePipeName();
        var authToken = PipeSecurityHelper.GenerateAuthToken();
        using var server = PipeSecurityHelper.CreateRestrictedServerStream(pipeName);
        using var client = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);

        var connectServerTask = server.WaitForConnectionAsync();
        await client.ConnectAsync(5000);
        await connectServerTask;

        using var stopFlood = new CancellationTokenSource();
        var rogueWorkerTask = Task.Run(async () =>
        {
            using var wl = new SemaphoreSlim(1, 1);
            var clientNonce = IpcFrameCodec.GenerateNonceHex();
            var clientProof = IpcFrameCodec.ComputeClientAuthProof(authToken, clientNonce);
            await IpcFrameCodec.WriteFrameAsync(client, new IpcAuthFrame("auth", clientNonce, clientProof), wl);
            _ = await IpcFrameCodec.ReadFrameAsync<IpcEventFrame>(client); // auth_ok
            var req = await IpcFrameCodec.ReadFrameAsync<IpcRequestFrame>(client);
            // Flood progress events continuously without ever sending a terminal frame!
            for (var i = 0; i < 60 && !stopFlood.IsCancellationRequested; i++)
            {
                try
                {
                    await IpcFrameCodec.WriteFrameAsync(client, new IpcEventFrame(
                        Type: "progress",
                        RequestId: req!.RequestId,
                        Progress: new IpcProgressPayload("Flood", i, i, 100, 0, 0, 0, 0, string.Empty)), wl, stopFlood.Token);
                    await Task.Delay(40, stopFlood.Token);
                }
                catch
                {
                    break;
                }
            }
        });

        using var cancelCts = new CancellationTokenSource();
        Stopwatch? sw = null;
        var outcome = await WorkerIpcClient.RunServerSessionAsync(
            server,
            authToken,
            new IpcRequestFrame("req-flood", IpcCommand.Ping),
            onProgress: _ =>
            {
                if (!cancelCts.IsCancellationRequested)
                {
                    sw = Stopwatch.StartNew();
                    cancelCts.Cancel();
                }
            },
            cancellationToken: cancelCts.Token,
            cancelGraceTimeout: TimeSpan.FromMilliseconds(350));
        sw?.Stop();
        stopFlood.Cancel();
        try { await rogueWorkerTask; } catch { }

        Assert.False(outcome.Success);
        Assert.Equal("CANCEL_TERMINAL_UNKNOWN", outcome.ErrorCode);
        Assert.Equal(WorkerTerminalState.Unknown, outcome.TerminalState);
        Assert.NotNull(sw);
        Assert.True(sw!.ElapsedMilliseconds < 2500, $"Overall cancel deadline should NOT reset on progress flood; took {sw.ElapsedMilliseconds}ms.");

        // 2. VolumeService.RunProcess MUST terminate child process tree when CancellationToken fires!
        var markerFile = Path.Combine(_tempDir, "should-never-exist.txt");
        using var procCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(350));
        Assert.ThrowsAny<OperationCanceledException>(() =>
            VolumeService.RunProcess(
                VolumeService.GetTrustedPowerShellPath(),
                ["-NoProfile", "-NonInteractive", "-Command", $"Start-Sleep -Seconds 3; Set-Content -Path '{markerFile}' -Value 'SURVIVED'"],
                throwOnError: true,
                cancellationToken: procCts.Token));

        // Wait briefly to confirm the killed child NEVER ran the delayed write!
        await Task.Delay(700);
        Assert.False(File.Exists(markerFile), "Child PowerShell process should have been killed cleanly on cancellation!");
    }

    // -------------------------------------------------------------------------
    // SR-19: TransactionalSwapManager Pre-Move Intent, CRC Tamper Isolation, Mid-Move Reconciliation
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr19_TransactionalSwapManager_ReconcilesMidMoveCrash_AndIsolatesCorruptedSwapJournal()
    {
        var origPath = Path.Combine(_tempDir, "swap-orig.vhdx");
        var newPath = Path.Combine(_tempDir, "swap-orig.shrink-staging-1.vhdx");
        var backupPath = Path.Combine(_tempDir, "swap-orig.shrink-backup-1.vhdx");
        var journalPath = origPath + ".shrink-journal.json";

        File.WriteAllText(origPath, "ORIGINAL-VHDX-DATA");
        File.WriteAllText(newPath, "NEW-REPLACEMENT-DATA");
        var origId = FileIdentityHelper.TryGetFromPath(origPath);
        var newId = FileIdentityHelper.TryGetFromPath(newPath);

        // Simulate crash AFTER MoveFileSafe(orig -> backup) AND MoveFileSafe(new -> orig),
        // BEFORE State was updated from MovingNewToOriginal -> Swapped!
        File.Move(origPath, backupPath);
        File.Move(newPath, origPath);

        var midMoveJournal = new SwapJournal(
            OriginalPath: origPath,
            NewPath: newPath,
            BackupPath: backupPath,
            State: SwapTransactionState.MovingNewToOriginal,
            UpdatedUtc: DateTimeOffset.UtcNow,
            TransactionId: Guid.NewGuid(),
            OriginalVolumeSerial: origId.VolumeSerialNumber,
            OriginalFileIdLow: origId.FileIdLow,
            OriginalFileIdHigh: origId.FileIdHigh,
            NewVolumeSerial: newId.VolumeSerialNumber,
            NewFileIdLow: newId.FileIdLow,
            NewFileIdHigh: newId.FileIdHigh);
        TransactionalSwapManager.WriteJournalAtomic(journalPath, midMoveJournal);

        var recovery = new RecoveryService(new StubVhdxStatusService(new VirtualDiskAttachStatus(VirtualDiskAttachQueryState.Detached, null)));
        var scan = recovery.Scan(origPath);
        var dj = Assert.Single(scan.Journals);
        Assert.True(dj.NeedsRollback);
        Assert.False(dj.IsCorrupted);

        // RecoverOrRollback MUST move replacement back to newPath and restore original from backupPath!
        var mgr = new TransactionalSwapManager();
        var rolled = mgr.RecoverOrRollback(journalPath);
        Assert.Equal(SwapTransactionState.RolledBack, rolled.State);
        Assert.Equal("ORIGINAL-VHDX-DATA", File.ReadAllText(origPath));
        Assert.Equal("NEW-REPLACEMENT-DATA", File.ReadAllText(newPath));
        Assert.False(File.Exists(backupPath));

        // Tamper State field in journal JSON -> CRC-32C mismatch -> RecoveryService MUST surface IsCorrupted & NeedsManualReview (never skip!)
        var origJson = File.ReadAllText(journalPath);
        var tampered = origJson.Replace($"\"State\": {(int)SwapTransactionState.RolledBack}", $"\"State\": {(int)SwapTransactionState.Prepared}");
        Assert.NotEqual(origJson, tampered);
        File.WriteAllText(journalPath, tampered);
        var corruptScan = recovery.Scan(journalPath);
        var corruptItem = Assert.Single(corruptScan.Journals);
        Assert.True(corruptItem.IsCorrupted);
        Assert.True(corruptItem.NeedsManualReview);
        Assert.False(corruptItem.NeedsRollback);
    }

    // -------------------------------------------------------------------------
    // SR-21: Strict Single-VHDX Scope Isolation + Approved-Manifest Recovery Never Widens
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr21_RecoveryService_IsolatesSingleVhdxScope_AndApplyApprovedManifestNeverWidens()
    {
        var devVhdx = Path.Combine(_tempDir, "dev.vhdx");
        var dev2Vhdx = Path.Combine(_tempDir, "dev2.vhdx");
        File.WriteAllBytes(devVhdx, new byte[4096]);
        File.WriteAllBytes(dev2Vhdx, new byte[4096]);

        // Create swap journal, undo journal, and staging file belonging ONLY to sibling `dev2.vhdx`
        var dev2Journal = dev2Vhdx + ".shrink-journal.json";
        TransactionalSwapManager.WriteJournalAtomic(dev2Journal, new SwapJournal(
            dev2Vhdx,
            Path.Combine(_tempDir, "dev2.shrink-staging-1.vhdx"),
            Path.Combine(_tempDir, "dev2.shrink-backup-1.vhdx"),
            SwapTransactionState.Prepared,
            DateTimeOffset.UtcNow));
        var dev2Undo = dev2Vhdx + UndoJournal.DefaultFileExtension;
        using (var j = UndoJournal.Create(dev2Undo, 4096, targetVhdxPath: dev2Vhdx, targetFileIdentity: FileIdentityHelper.TryGetFromPath(dev2Vhdx)))
        {
            j.Flush();
        }
        var dev2Staging = Path.Combine(_tempDir, "dev2.shrink-staging-aaa.vhdx");
        File.WriteAllBytes(dev2Staging, new byte[1024]);

        var recovery = new RecoveryService(new StubVhdxStatusService(new VirtualDiskAttachStatus(VirtualDiskAttachQueryState.Detached, null)));

        // Scanning single file `dev.vhdx` MUST NOT pick up ANY sibling `dev2.vhdx` artifact!
        var singleScan = recovery.Scan(devVhdx);
        Assert.Equal(RecoveryScanScope.SingleVhdxFile, singleScan.Scope);
        Assert.Empty(singleScan.Journals);
        Assert.Empty(singleScan.UndoJournalsOrEmpty);
        Assert.Empty(singleScan.ResumeCheckpointsOrEmpty);
        Assert.Empty(singleScan.OrphanStagingFiles);

        // Approved-manifest recovery: approve ONLY stagingA, then drop brand-new stagingB before applying ->
        // stagingA deleted, unapproved stagingB untouched!
        var stagingA = Path.Combine(_tempDir, "dev.shrink-staging-approved.vhdx");
        var stagingB = Path.Combine(_tempDir, "dev.shrink-staging-unapproved.vhdx");
        File.WriteAllBytes(stagingA, new byte[512]);
        var manifest = new RecoveryApprovalManifest(ApprovedStagingFilePaths: [stagingA]);

        // New file appears AFTER user previewed/approved!
        File.WriteAllBytes(stagingB, new byte[512]);

        var res = recovery.ApplyApprovedManifest(manifest);
        Assert.Single(res.CleanedStagingFiles);
        Assert.False(File.Exists(stagingA));
        Assert.True(File.Exists(stagingB), "Unapproved staging file added after preview MUST NOT be deleted!");
    }

    // -------------------------------------------------------------------------
    // SR-23: Static PowerShell JSON Parameter Binding + Trusted System Paths
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr23_VolumeService_StaticPowerShellBinding_PreservesCurlyQuotesAndInjectionChars_AndUsesSystemDirectory()
    {
        var sysDir = Environment.SystemDirectory;
        Assert.StartsWith(sysDir, VolumeService.GetTrustedPowerShellPath(), StringComparison.OrdinalIgnoreCase);
        Assert.StartsWith(sysDir, VolumeService.GetTrustedFsutilPath(), StringComparison.OrdinalIgnoreCase);

        // ValidateVolumeTargetPath rejects control chars / malformed GUIDs and accepts valid forms
        Assert.Equal(@"E:\", VolumeService.ValidateVolumeTargetPath(@"E:\", "v"));
        Assert.Equal(@"\\?\Volume{11111111-1111-1111-1111-111111111111}\",
            VolumeService.ValidateVolumeTargetPath(@"\\?\Volume{11111111-1111-1111-1111-111111111111}\", "v"));
        Assert.Throws<ArgumentException>(() => VolumeService.ValidateVolumeTargetPath("E:\\\n;calc", "v"));
        Assert.Throws<ArgumentException>(() => VolumeService.ValidateVolumeTargetPath(@"\\?\Volume{not-a-guid}\", "v"));

        // Static PowerShell script reading JSON params preserves curly quotes, ASCII quotes, backticks & $() literally!
        const string hostileLabel = "Dev\u2018s \u201CDrive\u201D'; $(Write-Output PWNED) `n";
        const string staticEchoScript = """
            $ErrorActionPreference = 'Stop'
            $p = $env:SHRINKDEVDRIVE_PS_PARAMS | ConvertFrom-Json
            [PSCustomObject]@{
                label = [string]$p.label
                consoleCodePage = [Console]::OutputEncoding.CodePage
                outputCodePage = $OutputEncoding.CodePage
                preambleLength = [Console]::OutputEncoding.GetPreamble().Length
            } | ConvertTo-Json -Compress
            """;
        var paramJson = JsonSerializer.Serialize(new { label = hostileLabel });
        var run = VolumeService.RunStaticPowerShell(staticEchoScript, paramJson, CancellationToken.None);
        Assert.False(run.StdOut.StartsWith('\uFEFF'), "PowerShell UTF-8 stdout must not emit a UTF-8 BOM.");
        var trimmedOut = run.StdOut.Trim();
        Assert.StartsWith("{\"label\":", trimmedOut, StringComparison.Ordinal);
        using var doc = JsonDocument.Parse(trimmedOut);
        Assert.Equal(hostileLabel, doc.RootElement.GetProperty("label").GetString());
        Assert.Equal(65001, doc.RootElement.GetProperty("consoleCodePage").GetInt32());
        Assert.Equal(65001, doc.RootElement.GetProperty("outputCodePage").GetInt32());
        Assert.Equal(0, doc.RootElement.GetProperty("preambleLength").GetInt32());
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void Sr23_VolumeService_EncodeUtf8PowerShellScript_RejectsBlankAndPrependsUtf8NoBomPreamble()
    {
        Assert.Throws<ArgumentNullException>(() => VolumeService.EncodeUtf8PowerShellScript(null!));
        Assert.Throws<ArgumentException>(() => VolumeService.EncodeUtf8PowerShellScript("   "));

        const string body = "$ErrorActionPreference = 'Stop'\r\n'ok'";
        var encoded = VolumeService.EncodeUtf8PowerShellScript(body);
        var decoded = Encoding.Unicode.GetString(Convert.FromBase64String(encoded));

        Assert.Contains("[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)", decoded, StringComparison.Ordinal);
        Assert.Contains("$OutputEncoding = [Console]::OutputEncoding", decoded, StringComparison.Ordinal);
        Assert.EndsWith(body, decoded, StringComparison.Ordinal);
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public async Task Sr23_VolumeService_EncodeUtf8PowerShellScript_PreservesUnicodeJsonAndNoBom_UnderCp437OemCodePage()
    {
        const string unicodePayload = "Dev\u2018s \u201CDrive\u201D'; $(Write-Output PWNED) `n \u5F00\u53D1\u76D8\u5377\u6807 \U0001F680";
        const string script = """
            $ErrorActionPreference = 'Stop'
            $p = $env:SHRINKDEVDRIVE_PS_PARAMS | ConvertFrom-Json
            [PSCustomObject]@{
                label = [string]$p.label
                consoleCodePage = [Console]::OutputEncoding.CodePage
                outputCodePage = $OutputEncoding.CodePage
                preambleLength = [Console]::OutputEncoding.GetPreamble().Length
            } | ConvertTo-Json -Compress
            """;

        var encoded = VolumeService.EncodeUtf8PowerShellScript(script);
        var cmdPath = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        var psPath = VolumeService.GetTrustedPowerShellPath();

        var psi = new ProcessStartInfo
        {
            FileName = cmdPath,
            Arguments = $"/d /c \"chcp 437 >nul && \"{psPath}\" -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded}\"",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };
        psi.Environment["SHRINKDEVDRIVE_PS_PARAMS"] = JsonSerializer.Serialize(new { label = unicodePayload });

        using var proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start cmd.exe for CP437 regression test.");
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var stdOutTask = proc.StandardOutput.ReadToEndAsync(cts.Token);
        var stdErrTask = proc.StandardError.ReadToEndAsync(cts.Token);
        await proc.WaitForExitAsync(cts.Token);
        var stdOut = await stdOutTask;
        var stdErr = await stdErrTask;

        Assert.True(proc.ExitCode == 0, $"CP437 PowerShell exited with code {proc.ExitCode}. StdErr: {stdErr.Trim()} StdOut: {stdOut.Trim()}");
        Assert.False(stdOut.StartsWith('\uFEFF'), "CP437 PowerShell UTF-8 stdout must not emit a UTF-8 BOM.");

        using var doc = JsonDocument.Parse(stdOut.Trim());
        Assert.Equal(unicodePayload, doc.RootElement.GetProperty("label").GetString());
        Assert.Equal(65001, doc.RootElement.GetProperty("consoleCodePage").GetInt32());
        Assert.Equal(65001, doc.RootElement.GetProperty("outputCodePage").GetInt32());
        Assert.Equal(0, doc.RootElement.GetProperty("preambleLength").GetInt32());
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void VolumeService_StaticInitializeAndFormatScript_RetriesTransientStorageWmiErrorsAndFailsFastOnNonTransient()
    {
        // Execute the REAL StaticInitializeAndFormatScript inside Windows PowerShell 5.1 with in-memory cmdlet mocks
        // (zero disk I/O, zero real sleeps) to verify:
        // 1. Transient StorageWMI 2 / Unspecified Error / CmdletizationQuery_NotFound (No matching MSFT_Partition)
        //    are polled and retried up to 6 attempts with Update-HostStorageCache;
        // 2. Non-transient errors fail immediately on the first attempt without retrying.
        const string transientHarness = """
            $ErrorActionPreference = 'Stop'
            $script:formatCalls = 0
            $script:getPartCalls = 0
            $script:cacheUpdates = 0
            function Start-Sleep { param([int]$Milliseconds) }
            function Update-HostStorageCache { $script:cacheUpdates++ }
            function Get-Disk { param([uint32]$Number, $ErrorAction) [PSCustomObject]@{ Number = $Number; IsOffline = $false; IsReadOnly = $false; PartitionStyle = 'GPT' } }
            function Initialize-Disk { param([uint32]$Number, [string]$PartitionStyle) }
            function New-Partition { param([uint32]$DiskNumber, [switch]$UseMaximumSize, [switch]$AssignDriveLetter) [PSCustomObject]@{ DiskNumber = $DiskNumber; PartitionNumber = 2 } }
            function Get-Partition {
                param([uint32]$DiskNumber, [uint32]$PartitionNumber, $ErrorAction)
                $script:getPartCalls++
                # Attempt 1: disappear for 3 polls then reappear after Update-HostStorageCache
                if ($script:formatCalls -eq 1 -and $script:getPartCalls -le 3) { return $null }
                # Attempt 2: stay invisible across all 20 silent polls so -ErrorAction Stop throws CmdletizationQuery_NotFound
                if ($script:formatCalls -eq 2 -and $script:getPartCalls -le 25) {
                    if ($ErrorAction -eq 'Stop') {
                        Write-Error -Message 'No matching MSFT_Partition objects found by CIM query' -ErrorId 'CmdletizationQuery_NotFound,Get-Partition' -ErrorAction Stop
                    }
                    return $null
                }
                return [PSCustomObject]@{ DiskNumber = $DiskNumber; PartitionNumber = $PartitionNumber }
            }
            function Format-Volume {
                param($Partition, [string]$FileSystem, [bool]$Confirm, [switch]$Force, [switch]$DevDrive, [string]$NewFileSystemLabel, [uint32]$AllocationUnitSize)
                $script:formatCalls++
                if ($script:formatCalls -eq 1) {
                    Write-Error -Message "Unspecified Error`r`nElement not found." -ErrorId 'StorageWMI 2,Format-Volume' -ErrorAction Stop
                }
                if ($script:formatCalls -eq 2) {
                    Write-Error -Message 'Unspecified Error' -ErrorId 'StorageWMI 2,Format-Volume' -ErrorAction Stop
                }
                if ($script:formatCalls -eq 3) {
                    Write-Error -Message 'Volume not found' -ErrorId 'StorageWMI 2,Format-Volume' -ErrorAction Stop
                }
                return [PSCustomObject]@{ UniqueId = '\\?\Volume{11111111-2222-3333-4444-555555555555}\'; Path = '\\?\Volume{11111111-2222-3333-4444-555555555555}\'; DriveLetter = $null; FileSystem = $FileSystem }
            }
            $volJson = & ([scriptblock]::Create($env:SHRINKDEVDRIVE_TEST_TARGET_SCRIPT))
            [PSCustomObject]@{
                vol = ($volJson | ConvertFrom-Json)
                formatCalls = $script:formatCalls
                getPartCalls = $script:getPartCalls
                cacheUpdates = $script:cacheUpdates
            } | ConvertTo-Json -Compress
            """;

        var paramJson = JsonSerializer.Serialize(new
        {
            diskNumber = 9u,
            fileSystem = "ReFS",
            devDrive = false,
            label = "RetryTest",
            allocationUnitSize = 4096u,
            assignDriveLetter = false
        });

        var encodedTransient = VolumeService.EncodeUtf8PowerShellScript(transientHarness);
        var transientRun = VolumeService.RunProcess(
            VolumeService.GetTrustedPowerShellPath(),
            ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encodedTransient],
            throwOnError: true,
            environmentOverrides: new Dictionary<string, string>
            {
                ["SHRINKDEVDRIVE_PS_PARAMS"] = paramJson,
                ["SHRINKDEVDRIVE_TEST_TARGET_SCRIPT"] = VolumeService.StaticInitializeAndFormatScript
            });

        using (var doc = JsonDocument.Parse(transientRun.StdOut.Trim()))
        {
            Assert.Equal("ReFS", doc.RootElement.GetProperty("vol").GetProperty("FileSystem").GetString());
            Assert.Equal(4, doc.RootElement.GetProperty("formatCalls").GetInt32());
            Assert.True(doc.RootElement.GetProperty("cacheUpdates").GetInt32() >= 2,
                "Expected Update-HostStorageCache to be triggered during partition polling/retries.");
        }

        const string nonTransientHarness = """
            $ErrorActionPreference = 'Stop'
            $script:formatCalls = 0
            function Start-Sleep { param([int]$Milliseconds) }
            function Update-HostStorageCache { }
            function Get-Disk { param([uint32]$Number, $ErrorAction) [PSCustomObject]@{ Number = $Number; IsOffline = $false; IsReadOnly = $false; PartitionStyle = 'GPT' } }
            function Initialize-Disk { param([uint32]$Number, [string]$PartitionStyle) }
            function New-Partition { param([uint32]$DiskNumber, [switch]$UseMaximumSize, [switch]$AssignDriveLetter) [PSCustomObject]@{ DiskNumber = $DiskNumber; PartitionNumber = 2 } }
            function Get-Partition { param([uint32]$DiskNumber, [uint32]$PartitionNumber, $ErrorAction) [PSCustomObject]@{ DiskNumber = $DiskNumber; PartitionNumber = $PartitionNumber } }
            function Format-Volume {
                param($Partition, [string]$FileSystem, [bool]$Confirm, [switch]$Force, [switch]$DevDrive, [string]$NewFileSystemLabel, [uint32]$AllocationUnitSize)
                $script:formatCalls++
                Write-Error -Message 'Access is denied' -ErrorId 'PermissionDenied,Format-Volume' -ErrorAction Stop
            }
            $errMsg = $null
            try {
                & ([scriptblock]::Create($env:SHRINKDEVDRIVE_TEST_TARGET_SCRIPT)) | Out-Null
            } catch {
                $errMsg = $_.Exception.Message
            }
            [PSCustomObject]@{
                formatCalls = $script:formatCalls
                errMsg = $errMsg
            } | ConvertTo-Json -Compress
            """;

        var encodedNonTransient = VolumeService.EncodeUtf8PowerShellScript(nonTransientHarness);
        var nonTransientRun = VolumeService.RunProcess(
            VolumeService.GetTrustedPowerShellPath(),
            ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encodedNonTransient],
            throwOnError: true,
            environmentOverrides: new Dictionary<string, string>
            {
                ["SHRINKDEVDRIVE_PS_PARAMS"] = paramJson,
                ["SHRINKDEVDRIVE_TEST_TARGET_SCRIPT"] = VolumeService.StaticInitializeAndFormatScript
            });

        using (var doc = JsonDocument.Parse(nonTransientRun.StdOut.Trim()))
        {
            Assert.Equal(1, doc.RootElement.GetProperty("formatCalls").GetInt32());
            Assert.Contains("Access is denied", doc.RootElement.GetProperty("errMsg").GetString(), StringComparison.OrdinalIgnoreCase);
        }
    }

    // -------------------------------------------------------------------------
    // SR-25: NTFS In-Place Post-ResizePartition No-Fallback & Cancellation Propagation
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void Sr25_NtfsInPlaceShrink_RefusesRebuildFallbackAfterResizePartition_AndPropagatesCancellation()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr25-ntfs.vhdx");
        File.WriteAllBytes(vhdxPath, new byte[4096]);

        var ntfsVol = new VolumeInfo(
            VolumeGuidPath: @"\\?\Volume{44444444-4444-4444-4444-444444444444}\",
            MountPaths: [@"N:\"],
            DiskNumber: 9,
            DiskExtentStartOffsetBytes: 16L * 1024 * 1024,
            DiskExtentLengthBytes: 20L * 1024 * 1024 * 1024,
            FileSystem: "NTFS",
            Label: "NtfsDisk",
            VolumeSerialNumber: 1234,
            ClusterSizeBytes: 4096,
            TotalBytes: 20UL * 1024 * 1024 * 1024,
            FreeBytes: 15UL * 1024 * 1024 * 1024,
            DevDrive: null);

        // Case 1: OperationCanceledException during ReTrim AFTER ResizePartition -> MUST propagate OperationCanceledException, NEVER fall back to Rebuild!
        var volStub1 = new NtfsMutationTrackingVolumeService(ntfsVol, throwCancelOnReTrim: true, throwIoOnDismount: false);
        var vhdxStub1 = new StubVhdxStatusService(new VirtualDiskAttachStatus(VirtualDiskAttachQueryState.Attached, @"\\.\PhysicalDrive9"), virtualSizeBytes: 20UL * 1024 * 1024 * 1024);
        var orch1 = new ShrinkOrchestrator(vhdxStub1, volStub1, new StubLockInspector(true, []), isAdministratorProvider: () => true);

        Assert.Throws<OperationCanceledException>(() =>
            orch1.Shrink(new ShrinkWorkflowOptions(
                VhdxPath: vhdxPath,
                TargetVirtualSizeBytes: 10UL * 1024 * 1024 * 1024,
                Strategy: ShrinkStrategy.NativeNtfsInPlace,
                AllowRebuildFallbackForNtfs: true)));
        Assert.True(volStub1.ResizePartitionCalled);
        Assert.False(volStub1.InitializePartitionAndFormatCalled, "Cancellation MUST NEVER trigger RebuildAndMigrate fallback!");

        // Case 2: Dismount fails AFTER ResizePartition mutated the disk -> MUST report partial-commit state & NEVER fall back to Rebuild!
        var volStub2 = new NtfsMutationTrackingVolumeService(ntfsVol, throwCancelOnReTrim: false, throwIoOnDismount: true);
        var orch2 = new ShrinkOrchestrator(vhdxStub1, volStub2, new StubLockInspector(true, []), isAdministratorProvider: () => true);

        var postMutEx = Assert.Throws<InvalidOperationException>(() =>
            orch2.Shrink(new ShrinkWorkflowOptions(
                VhdxPath: vhdxPath,
                TargetVirtualSizeBytes: 10UL * 1024 * 1024 * 1024,
                Strategy: ShrinkStrategy.NativeNtfsInPlace,
                AllowRebuildFallbackForNtfs: true)));
        Assert.Contains("AFTER ResizePartition", postMutEx.Message, StringComparison.OrdinalIgnoreCase);
        Assert.False(volStub2.InitializePartitionAndFormatCalled, "Post-mutation failure MUST NEVER silently fall back to RebuildAndMigrate!");
    }

    // -------------------------------------------------------------------------
    // SR-26: Atomic DACL Token Single-Handle Consume, Reparse Rejection, RequestId Binding
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr26_PipeSecurityHelper_AtomicDaclSingleHandleConsume_RejectsReparsePoint()
    {
        var tokenDir = Path.Combine(_tempDir, "tokdir");
        var expectedToken = PipeSecurityHelper.GenerateAuthToken();
        var tokenPath = PipeSecurityHelper.CreateProtectedTokenFile(expectedToken, tokenDir);
        Assert.True(File.Exists(tokenPath));

        // Verify restricted DACL was applied atomically (inheritance disabled, only current user + Administrators)
        var acl = new FileInfo(tokenPath).GetAccessControl();
        Assert.True(acl.AreAccessRulesProtected);

        // Single-handle ConsumeTokenFile reads token AND deletes via FileDispositionInfo on close
        var consumed = PipeSecurityHelper.ConsumeTokenFile(tokenPath);
        Assert.Equal(expectedToken, consumed);
        Assert.False(File.Exists(tokenPath));
        Assert.Throws<UnauthorizedAccessException>(() => PipeSecurityHelper.ConsumeTokenFile(tokenPath));

        // Reparse point directory MUST be rejected!
        var realDir = Path.Combine(_tempDir, "tok-real");
        var juncDir = Path.Combine(_tempDir, "tok-junction");
        Directory.CreateDirectory(realDir);
        using (var mklink = Process.Start(new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.SystemDirectory, "cmd.exe"),
            Arguments = $"/c mklink /J \"{juncDir}\" \"{realDir}\"",
            UseShellExecute = false,
            CreateNoWindow = true
        })!)
        {
            mklink.WaitForExit(5000);
            Assert.Equal(0, mklink.ExitCode);
        }

        Assert.Throws<UnauthorizedAccessException>(() => PipeSecurityHelper.CreateProtectedTokenFile(expectedToken, juncDir));
    }

    // -------------------------------------------------------------------------
    // SR-27: Privilege Hardening Hard-Fail Gate + Passive Read-Only Lock Diagnostics
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void Sr27_PrivilegeManager_EnsureHardenedOrThrowRejectsFailures_AndDefaultLockScanIsPassive()
    {
        var queryFailed = new PrivilegeHardeningReport(true, [], [], [], QuerySucceeded: false, EnforcementVerified: false, FailureReason: "OpenProcessToken failed");
        Assert.False(queryFailed.IsFullyHardened);
        Assert.Throws<InvalidOperationException>(() => PrivilegeManager.EnsureHardenedOrThrow(queryFailed));

        var failedToRemove = new PrivilegeHardeningReport(true, [AdvApi32Native.SeDebugPrivilege], [], [AdvApi32Native.SeDebugPrivilege], QuerySucceeded: true, EnforcementVerified: false);
        Assert.False(failedToRemove.IsFullyHardened);
        Assert.Throws<InvalidOperationException>(() => PrivilegeManager.EnsureHardenedOrThrow(failedToRemove));

        var unexpectedRetained = new PrivilegeHardeningReport(true, [AdvApi32Native.SeDebugPrivilege], [], [], QuerySucceeded: true, EnforcementVerified: true, UnexpectedRetainedPrivileges: [AdvApi32Native.SeDebugPrivilege]);
        Assert.False(unexpectedRetained.IsFullyHardened);
        Assert.Throws<InvalidOperationException>(() => PrivilegeManager.EnsureHardenedOrThrow(unexpectedRetained));

        var clean = new PrivilegeHardeningReport(true, [AdvApi32Native.SeBackupPrivilege], [AdvApi32Native.SeDebugPrivilege], [], QuerySucceeded: true, EnforcementVerified: true, UnexpectedRetainedPrivileges: []);
        Assert.True(clean.IsFullyHardened);
        PrivilegeManager.EnsureHardenedOrThrow(clean); // Must not throw

        // Passive read-only lock inspection (default probeActiveVolumeLock: false) completes without touching FSCTL_LOCK_VOLUME
        var inspector = new VolumeLockInspector(
            mountedVirtualDisksProvider: () => [],
            activePagefilePathsProvider: () => [],
            activeServicesProvider: () => new Dictionary<int, IReadOnlyList<string>>(),
            isAdministratorProvider: () => false,
            useIsolatedHelperProcess: false);
        var dummyVol = MakeVolume(@"\\?\Volume{99999999-9999-9999-9999-999999999999}\", string.Empty, 99);
        var passive = inspector.InspectVolumeOccupancy(dummyVol);
        Assert.NotEqual(VolumeLockProbeStatus.InUse, passive.LockProbeStatus);
    }

    // -------------------------------------------------------------------------
    // SR-20, SR-24, SR-28: WebView2 Source Validation, Per-Target Lease, Duplicate ID, Snapshot Drift
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public async Task Sr20_Sr24_Sr28_WebView2Source_TargetOperationLease_DuplicateRequestId_AndSnapshotDrift()
    {
        // SR-28: Trusted document URI validation
        Assert.True(MainWindow.IsTrustedWebMessageSource("https://app.shrinkdevdrive.local/index.html"));
        Assert.True(MainWindow.IsTrustedWebMessageSource("https://app.shrinkdevdrive.local/"));
        Assert.False(MainWindow.IsTrustedWebMessageSource("http://app.shrinkdevdrive.local/index.html"));
        Assert.False(MainWindow.IsTrustedWebMessageSource("https://evil.example/index.html"));
        Assert.False(MainWindow.IsTrustedWebMessageSource("https://app.shrinkdevdrive.local/other.html"));
        Assert.False(MainWindow.IsTrustedWebMessageSource("about:blank"));
        Assert.False(MainWindow.IsTrustedWebMessageSource(null));

        var vhdxPath = Path.Combine(_tempDir, "sr20-24.vhdx");
        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 64UL * 1024 * 1024, Dynamic: true));

        var gate = new ManualResetEventSlim(false);
        var entered = new ManualResetEventSlim(false);
        var outbound = new ConcurrentBag<BridgeOutboundMessage>();
        var slowOrch = new BlockingStubOrchestrator(entered, gate);

        using var dispatcher = new AppBridgeDispatcher(
            postMessageJson: json => outbound.Add(JsonSerializer.Deserialize<BridgeOutboundMessage>(json, IpcFrameCodec.JsonOptions)!),
            nativeServices: new NoOpNativeServices(),
            orchestrator: slowOrch,
            vhdxService: new StubVhdxStatusService(new VirtualDiskAttachStatus(VirtualDiskAttachQueryState.Detached, null)));

        // SR-20: PlanCompact issues snapshotId; executing Compact with mutated ForceDismount MUST reject with CONFIRMATION_SNAPSHOT_DRIFT!
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("req-plan", "planCompact", IpcFrameCodec.SerializePayloadToElement(new BridgeCompactPayload(vhdxPath, ReTrimBeforeCompact: false, ForceDismount: false))),
            IpcFrameCodec.JsonOptions));
        var planResp = Assert.Single(outbound, m => m.RequestId == "req-plan");
        Assert.True(planResp.Ok, planResp.ErrorMessage);
        var snapId = planResp.Data!.Value.GetProperty("confirmationSnapshot").GetProperty("snapshotId").GetString();
        Assert.False(string.IsNullOrWhiteSpace(snapId));

        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("req-drift", "compact", IpcFrameCodec.SerializePayloadToElement(new BridgeCompactPayload(vhdxPath, ReTrimBeforeCompact: false, ForceDismount: true, ConfirmationSnapshotId: snapId))),
            IpcFrameCodec.JsonOptions));
        var driftResp = Assert.Single(outbound, m => m.RequestId == "req-drift");
        Assert.False(driftResp.Ok);
        Assert.Contains("CONFIRMATION_SNAPSHOT_DRIFT", driftResp.ErrorMessage, StringComparison.OrdinalIgnoreCase);

        // SR-24: Per-target exclusive operation lease + duplicate RequestId rejection!
        // First issue a valid terminateConfirmationSnapshot via inspectLocks (SR-20)
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("req-locks", "inspectLocks", IpcFrameCodec.SerializePayloadToElement(new BridgeInspectLocksPayload(vhdxPath))),
            IpcFrameCodec.JsonOptions));
        var locksResp = Assert.Single(outbound, m => m.RequestId == "req-locks");
        Assert.True(locksResp.Ok, locksResp.ErrorMessage);
        var termSnapId = locksResp.Data!.Value.GetProperty("terminateConfirmationSnapshots").GetProperty("12345:133500000000000000").GetProperty("snapshotId").GetString();
        Assert.False(string.IsNullOrWhiteSpace(termSnapId));

        var firstTask = dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("req-active", "terminateProcess", IpcFrameCodec.SerializePayloadToElement(new BridgeTerminateProcessPayload(vhdxPath, 12345, "133500000000000000", ExpectedProcessName: "proc", ConfirmationSnapshotId: termSnapId))),
            IpcFrameCodec.JsonOptions));
        Assert.True(entered.Wait(3000));
        Assert.True(dispatcher.HasActiveMutatingOperations);

        // Duplicate RequestId MUST be rejected cleanly!
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("req-active", "getTheme"),
            IpcFrameCodec.JsonOptions));
        var dupResp = Assert.Single(outbound, m => m.RequestId == "req-active" && m.ErrorCode == "DUPLICATE_REQUEST_ID");
        Assert.False(dupResp.Ok);

        // Overlapping mutating operation on the SAME VHDX MUST be rejected with TARGET_OPERATION_IN_PROGRESS!
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("req-overlap", "detach", IpcFrameCodec.SerializePayloadToElement(new BridgeDetachPayload(vhdxPath, ForceDismount: true))),
            IpcFrameCodec.JsonOptions));
        var overlapResp = Assert.Single(outbound, m => m.RequestId == "req-overlap");
        Assert.False(overlapResp.Ok);
        Assert.Equal("TARGET_OPERATION_IN_PROGRESS", overlapResp.ErrorCode);

        // Malformed cancel control frame MUST NOT crash dispatcher!
        await dispatcher.HandleRawMessageAsync(JsonSerializer.Serialize(
            new BridgeRequest("req-bad-cancel", "cancel", null),
            IpcFrameCodec.JsonOptions));
        var badCancelResp = Assert.Single(outbound, m => m.RequestId == "req-bad-cancel");
        Assert.False(badCancelResp.Ok);

        gate.Set();
        await firstTask;
        Assert.False(dispatcher.HasActiveMutatingOperations);
    }

    // -------------------------------------------------------------------------
    // Helpers & Stubs
    // -------------------------------------------------------------------------

    private static VolumeInfo MakeVolume(string guid, string mount, uint diskNum) => new(
        VolumeGuidPath: guid,
        MountPaths: string.IsNullOrEmpty(mount) ? [] : [mount],
        DiskNumber: diskNum,
        DiskExtentStartOffsetBytes: 16L * 1024 * 1024,
        DiskExtentLengthBytes: 4L * 1024 * 1024 * 1024,
        FileSystem: "ReFS",
        Label: "TestVol",
        VolumeSerialNumber: 1,
        ClusterSizeBytes: 4096,
        TotalBytes: 4UL * 1024 * 1024 * 1024,
        FreeBytes: 3UL * 1024 * 1024 * 1024,
        DevDrive: null);

    private sealed class StubVhdxStatusService(
        VirtualDiskAttachStatus status,
        bool throwOnDetach = false,
        ulong virtualSizeBytes = 4UL * 1024 * 1024 * 1024) : IVirtualDiskService
    {
        private bool _detached;
        public VirtualDiskInfo GetInfo(string vhdxPath) => new(
            vhdxPath, VirtualDiskFormat.Vhdx, VirtualDiskAllocationType.Dynamic,
            virtualSizeBytes, virtualSizeBytes / 2, 4096, 32 * 1024 * 1024, 512, 4096,
            Guid.NewGuid(), Guid.NewGuid(), true, status.IsConfirmedAttached && !_detached, 0, null);
        public void CreateVhdx(VirtualDiskCreateOptions options) => throw new NotSupportedException();
        public string Attach(string vhdxPath, VirtualDiskAttachOptions? options = null) => status.PhysicalPath ?? @"\\.\PhysicalDrive9";
        public void Detach(string vhdxPath)
        {
            if (throwOnDetach) throw new IOException("Simulated DetachVirtualDisk failure");
            _detached = true;
        }
        public string? TryGetPhysicalPath(string vhdxPath) => _detached ? null : status.PhysicalPath;
        public VirtualDiskAttachStatus GetAttachStatus(string vhdxPath) =>
            _detached ? new VirtualDiskAttachStatus(VirtualDiskAttachQueryState.Detached, null) : status;
        public VirtualDiskCompactResult Compact(string vhdxPath, bool zeroScan = true) => throw new NotSupportedException();
        public VirtualDiskResizeResult Resize(string vhdxPath, ulong? newVirtualSizeBytes, bool resizeToSmallestSafe = false, bool allowUnsafeVirtualSize = false) => throw new NotSupportedException();
    }

    private sealed class CompensatingStubVolumeService(IReadOnlyList<VolumeInfo> volumes, string? failOnVolumeGuid) : IVolumeService
    {
        public List<string> OnlinedVolumes { get; } = [];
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
            if (failOnVolumeGuid is not null && string.Equals(volumeGuidPath, failOnVolumeGuid, StringComparison.OrdinalIgnoreCase))
            {
                throw new IOException($"Simulated IOCTL_VOLUME_OFFLINE failure on {volumeGuidPath}");
            }
            return new VolumeDismountState(volumeGuidPath, true, false, true, forceDismount, safetyContext?.ExpectedDiskNumber);
        }
        public VolumeOnlineOutcome SetVolumeOnline(string volumeGuidPath)
        {
            OnlinedVolumes.Add(volumeGuidPath);
            return new VolumeOnlineOutcome(volumeGuidPath, true);
        }
        public PartitionSupportedSizeRange GetPartitionSupportedSize(uint diskNumber, uint partitionNumber, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public void ResizePartition(uint diskNumber, uint partitionNumber, ulong newSizeBytes, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public void TrustDevDrive(string volumePath, bool forceDismount = false, CancellationToken cancellationToken = default) { }
        public void AddMountPoint(string mountPointPath, string volumeGuidPath) { }
        public void RemoveMountPoint(string mountPointPath) { }
    }

    private sealed class NtfsMutationTrackingVolumeService(VolumeInfo vol, bool throwCancelOnReTrim, bool throwIoOnDismount) : IVolumeService
    {
        public bool ResizePartitionCalled { get; private set; }
        public bool InitializePartitionAndFormatCalled { get; private set; }

        public uint ParseDiskNumber(string physicalDrivePath) => 9;
        public DiskLayoutInfo GetDiskLayout(uint diskNumber) => new(
            diskNumber, @"\\.\PhysicalDrive9", PartitionTableStyle.Gpt, Guid.NewGuid(), 0, 20L * 1024 * 1024 * 1024,
            [new PartitionInfo(1, PartitionTableStyle.Gpt, 16 * 1024 * 1024, 20L * 1024 * 1024 * 1024, Guid.NewGuid(), Guid.NewGuid(), "Basic")]);
        public IReadOnlyList<VolumeInfo> EnumerateVolumesForDisk(uint diskNumber, bool queryDevDrive = true) => [vol];
        public VolumeInfo? GetVolumeInfo(string volumeOrRootPath, bool queryDevDrive = true) => vol;
        public DevDriveStatus QueryDevDriveStatus(string? volumePath = null) => new(true, false, false, "");
        public IReadOnlyList<AutoAttachVirtualDiskEntry> GetAutoAttachVirtualDisks() => [];
        public AutoAttachVirtualDiskEntry? FindAutoAttachEntry(string vhdxPath) => null;
        public int CleanupStaleAutoAttachEntries(string vhdxPath, Guid? activeVirtualDiskId = null) => 0;
        public VolumeInfo InitializePartitionAndFormat(FormatDiskRequest request, CancellationToken cancellationToken = default)
        {
            InitializePartitionAndFormatCalled = true;
            throw new InvalidOperationException("Should never be called!");
        }
        public string ReTrimVolume(string volumeGuidOrDrivePath, CancellationToken cancellationToken = default)
        {
            if (throwCancelOnReTrim) throw new OperationCanceledException("User cancelled during ReTrim");
            return "OK";
        }
        public void FlushAndDismountVolume(string volumeGuidPath) { }
        public VolumeDismountState FlushAndDismountVolumeTracked(string volumeGuidPath, bool forceDismount = false, ForceDismountSafetyContext? safetyContext = null)
        {
            if (throwIoOnDismount) throw new IOException("Simulated dismount failure after ResizePartition");
            return new VolumeDismountState(volumeGuidPath, true, true, true, forceDismount, 9);
        }
        public PartitionSupportedSizeRange GetPartitionSupportedSize(uint diskNumber, uint partitionNumber, CancellationToken cancellationToken = default) =>
            new(5UL * 1024 * 1024 * 1024, 20UL * 1024 * 1024 * 1024);
        public void ResizePartition(uint diskNumber, uint partitionNumber, ulong newSizeBytes, CancellationToken cancellationToken = default) =>
            ResizePartitionCalled = true;
        public void TrustDevDrive(string volumePath, bool forceDismount = false, CancellationToken cancellationToken = default) { }
        public void AddMountPoint(string mountPointPath, string volumeGuidPath) { }
        public void RemoveMountPoint(string mountPointPath) { }
    }

    private sealed class StubLockInspector(
        bool canForce,
        IReadOnlyList<OccupyingProcessInfo> occupiers,
        IReadOnlyList<string>? safetyBlockers = null) : IVolumeLockInspector
    {
        public VolumeOccupancyReport InspectVolumeOccupancy(VolumeInfo volume) => new(
            TargetPath: volume.PrimaryDriveLetter ?? volume.VolumeGuidPath,
            LockProbeStatus: occupiers.Count > 0 ? VolumeLockProbeStatus.InUse : VolumeLockProbeStatus.Free,
            OccupyingProcesses: occupiers,
            DiagnosticMessage: null,
            VolumeGuidPath: volume.VolumeGuidPath,
            CanForceDismount: canForce,
            ForceDismountSafetyBlockers: safetyBlockers ?? []);
        public IReadOnlyList<OccupyingProcessInfo> GetFileLockingProcesses(IReadOnlyList<string> filePaths) => [];
    }

    private sealed class BlockingStubOrchestrator(ManualResetEventSlim entered, ManualResetEventSlim gate) : IShrinkOrchestrator
    {
        public VhdxInspectionReport Inspect(string vhdxPath, bool attachReadOnlyIfDetached = false) => new(
            new VirtualDiskInfo(vhdxPath, VirtualDiskFormat.Vhdx, VirtualDiskAllocationType.Dynamic, 64UL * 1024 * 1024, 4UL * 1024 * 1024, 4UL * 1024 * 1024, 32 * 1024 * 1024, 512, 4096, Guid.NewGuid(), Guid.NewGuid(), true, false, 0, null),
            false, null, null, [], null);
        public VhdxLockInspectionReport InspectLocks(string vhdxOrVolumePath, string? stagingDirectory = null) => new(
            InputPath: vhdxOrVolumePath,
            VhdxPath: vhdxOrVolumePath,
            IsAttached: true,
            PhysicalDrivePath: @"\\.\PhysicalDrive9",
            IsAdministrator: true,
            HasElevatedHandleScanPrivilege: true,
            Volumes: [],
            OccupyingProcesses: [new OccupyingProcessInfo(12345, "proc", null, null, "Stub", CreationTimeFileTime: 133500000000000000L)],
            Reasons: [],
            UninspectableProcessCount: 0,
            UninspectableProcesses: [],
            RequiresElevationForFullHandleScan: false,
            AnyVolumeInUse: true,
            CanForceDismount: true,
            ForceDismountSafetyBlockers: []);
        public TerminatedProcessOutcome TerminateOccupyingProcess(string vhdxOrVolumePath, TerminateProcessTarget target, string? stagingDirectory = null, CancellationToken cancellationToken = default)
        {
            entered.Set();
            gate.Wait(cancellationToken);
            return new TerminatedProcessOutcome(target.ProcessId, target.ExpectedProcessName ?? "proc", false, "Released");
        }
        public DetachWorkflowResult DetachVhdx(DetachWorkflowOptions options, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public CompactPlan PlanCompact(CompactWorkflowOptions options, CancellationToken cancellationToken = default) => new(
            options.VhdxPath, Inspect(options.VhdxPath), options.ReTrimBeforeCompact, options.ZeroScan, false, [], [], [], ["Compact"], options.ForceDismount);
        public CompactWorkflowResult Compact(CompactWorkflowOptions options, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public ShrinkPlan PlanShrink(ShrinkWorkflowOptions options, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public ShrinkWorkflowResult Shrink(ShrinkWorkflowOptions options, IProgress<MigrationProgress>? progress = null, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public ShrinkWorkflowResult ResumeShrink(ResumeWorkflowOptions options, IProgress<MigrationProgress>? progress = null, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    private sealed class NoOpNativeServices : IAppNativeServices
    {
        public Task<string?> PickVhdxFileAsync(string? initialDirectory = null) => Task.FromResult<string?>(null);
        public Task<string?> PickDirectoryAsync(string? initialDirectory = null) => Task.FromResult<string?>(null);
        public void RevealInExplorer(string path) { }
        public string GetSystemTheme() => "light";
        public void ApplyTitleBarTheme(string theme) { }
    }
}
