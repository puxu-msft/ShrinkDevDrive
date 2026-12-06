using System.Collections.Concurrent;
using System.Diagnostics;
using ShrinkDevDrive.Core.Volume;
using ShrinkDevDrive.Tests.Infrastructure;

namespace ShrinkDevDrive.Tests;

public sealed class VolumeLockAndDetachTests : IDisposable
{
    private readonly string _tempDir;

    public VolumeLockAndDetachTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"ShrinkDevDrive-LockTest-{Guid.NewGuid():N}");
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
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void TryMatchAndTranslateNtPath_TranslatesExactPrefix_AndRejectsVolumeNumberPrefixCollision()
    {
        // 1. Standard deep file path on drive letter
        Assert.True(VolumeLockInspector.TryMatchAndTranslateNtPath(
            @"\Device\HarddiskVolume5\repos\ShrinkDevDrive\src\deep\file.cs",
            @"\Device\HarddiskVolume5",
            @"E:\",
            out var filePath,
            out var isRaw));
        Assert.Equal(@"E:\repos\ShrinkDevDrive\src\deep\file.cs", filePath);
        Assert.False(isRaw);

        // 2. Exact volume handle (\Device\HarddiskVolume5)
        Assert.True(VolumeLockInspector.TryMatchAndTranslateNtPath(
            @"\Device\HarddiskVolume5",
            @"\Device\HarddiskVolume5",
            @"E:",
            out var volPath,
            out var isRawVol));
        Assert.Equal(@"E:\", volPath);
        Assert.True(isRawVol);

        // 3. Prefix collision guard: HarddiskVolume5 MUST NOT match HarddiskVolume50!
        Assert.False(VolumeLockInspector.TryMatchAndTranslateNtPath(
            @"\Device\HarddiskVolume50\other.txt",
            @"\Device\HarddiskVolume5",
            @"E:\",
            out _,
            out _));

        // 4. Folder mount point & case-insensitivity
        Assert.True(VolumeLockInspector.TryMatchAndTranslateNtPath(
            @"\device\harddiskvolume12\a\b\c\d\data.bin",
            @"\Device\HarddiskVolume12\",
            @"C:\Temp\mnt",
            out var folderMountedPath,
            out var isRawFolder));
        Assert.Equal(@"C:\Temp\mnt\a\b\c\d\data.bin", folderMountedPath);
        Assert.False(isRawFolder);

        // 5. Root directory handle (\Device\HarddiskVolume5\) vs raw volume handle, multi-digit guard, and empty inputs
        Assert.True(VolumeLockInspector.TryMatchAndTranslateNtPath(
            @"\Device\HarddiskVolume5\",
            @"\Device\HarddiskVolume5",
            @"\\?\Volume{11111111-1111-1111-1111-111111111111}\",
            out var guidRootPath,
            out var isRawRootDir));
        Assert.Equal(@"\\?\Volume{11111111-1111-1111-1111-111111111111}\", guidRootPath);
        Assert.False(isRawRootDir);

        Assert.False(VolumeLockInspector.TryMatchAndTranslateNtPath(@"\Device\HarddiskVolume10\foo", @"\Device\HarddiskVolume1", @"E:\", out _, out _));
        Assert.False(VolumeLockInspector.TryMatchAndTranslateNtPath("", @"\Device\HarddiskVolume5", @"E:\", out _, out _));
        Assert.False(VolumeLockInspector.TryMatchAndTranslateNtPath(@"\Device\HarddiskVolume5\foo", "", @"E:\", out _, out _));
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void EvaluateForceDismountSafety_EnforcesFolderMountCollisionsGuidMatchesAndMultiBlockerAccumulation()
    {
        var targetGuid = @"\\?\Volume{33333333-3333-3333-3333-333333333333}\";

        // 1. Folder mount point collision: staging dir AND tool exe inside folder mount C:\Mount\DevDrive\
        var folderCollision = VolumeLockInspector.EvaluateForceDismountSafety(
            targetGuid,
            [@"C:\Mount\DevDrive\"],
            @"\Device\HarddiskVolume9",
            @"C:\Windows\System32",
            @"C:\Mount\DevDrive\bin\shrinkdevdrive.exe",
            @"C:\Mount\DevDrive\staging",
            [@"\??\C:\Mount\DevDrive\pagefile.sys"],
            [@"\??\C:\Mount\DevDrive\vms\child.vhdx"]);

        Assert.False(folderCollision.CanForceDismount);
        Assert.Contains(folderCollision.SafetyReasons, r => r.Code == "CURRENT_PROCESS_VOLUME");
        Assert.Contains(folderCollision.SafetyReasons, r => r.Code == "STAGING_DIRECTORY_VOLUME");
        Assert.Contains(folderCollision.SafetyReasons, r => r.Code == "ACTIVE_PAGEFILE");
        Assert.Contains(folderCollision.SafetyReasons, r => r.Code == "NESTED_VHDX_HOSTED");
        Assert.Equal(4, folderCollision.SafetyBlockers.Count);

        // 2. Volume GUID match via resolver catches system volume even when mountPaths is empty (GUID-only mount)
        var guidMatched = VolumeLockInspector.EvaluateForceDismountSafety(
            targetGuid,
            Array.Empty<string>(),
            @"\Device\HarddiskVolume3",
            @"C:\Windows\System32",
            @"D:\Tools\app.exe",
            @"D:\Staging",
            null,
            null,
            resolvePathVolumeGuid: p => p.StartsWith("C:", StringComparison.OrdinalIgnoreCase) ? targetGuid : null);

        Assert.False(guidMatched.CanForceDismount);
        Assert.Contains(guidMatched.SafetyReasons, r => r.Code == "SYSTEM_OR_BOOT_VOLUME");
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void ProcessSafetyGuard_ProtectsCriticalSystemServicesAndAncestorProcesses_AllowsOrdinaryUserProcesses()
    {
        var ancestors = new HashSet<int> { 1000, 2000, Environment.ProcessId };

        Assert.True(ProcessSafetyGuard.IsSystemOrCriticalProcess(0, "Idle", null, ancestors));
        Assert.True(ProcessSafetyGuard.IsSystemOrCriticalProcess(4, "System", null, ancestors));
        Assert.True(ProcessSafetyGuard.IsSystemOrCriticalProcess(Environment.ProcessId, "testhost", null, ancestors));
        Assert.True(ProcessSafetyGuard.IsSystemOrCriticalProcess(1000, "pwsh", null, ancestors));
        Assert.True(ProcessSafetyGuard.IsSystemOrCriticalProcess(500, "csrss", null, ancestors));
        Assert.True(ProcessSafetyGuard.IsSystemOrCriticalProcess(501, "lsass.exe", null, ancestors));
        Assert.True(ProcessSafetyGuard.IsSystemOrCriticalProcess(502, "wininit", null, ancestors));
        Assert.True(ProcessSafetyGuard.IsSystemOrCriticalProcess(503, "services", null, ancestors));
        Assert.True(ProcessSafetyGuard.IsSystemOrCriticalProcess(504, "smss", null, ancestors));
        Assert.True(ProcessSafetyGuard.IsSystemOrCriticalProcess(505, "dwm", null, ancestors));
        Assert.True(ProcessSafetyGuard.IsSystemOrCriticalProcess(506, "explorer", null, ancestors));
        Assert.True(ProcessSafetyGuard.IsSystemOrCriticalProcess(600, "customhost", ["WSearch (Windows Search)"], ancestors));

        // Ordinary user process is allowed (pass explicit synthetic selfPid so test never collides with a real testhost PID 4242/8888)
        Assert.False(ProcessSafetyGuard.IsSystemOrCriticalProcess(4242, "node", null, ancestors, currentProcessId: 999999));
        Assert.False(ProcessSafetyGuard.IsSystemOrCriticalProcess(8888, "pwsh.exe", null, ancestors, currentProcessId: 999999));

        // Direct termination attempts on System (PID 4) and self MUST be refused without throwing
        var sysOutcome = ProcessSafetyGuard.TryTerminateUserProcess(4);
        Assert.False(sysOutcome.Terminated);
        Assert.Contains("Refused", sysOutcome.StatusMessage, StringComparison.OrdinalIgnoreCase);

        var selfOutcome = ProcessSafetyGuard.TryTerminateUserProcess(Environment.ProcessId);
        Assert.False(selfOutcome.Terminated);
        Assert.Contains("Refused", selfOutcome.StatusMessage, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void EvaluateForceDismountSafety_BlocksSystemToolStagingPagefileAndNestedVhdx_AllowsCleanDevDrive()
    {
        // 1. System volume C:\ -> blocked
        var sys = VolumeLockInspector.EvaluateForceDismountSafety(
            @"\\?\Volume{11111111-1111-1111-1111-111111111111}\",
            [@"C:\"],
            @"\Device\HarddiskVolume3",
            @"C:\Windows\System32",
            @"D:\ShrinkDevDrive\shrinkdevdrive.exe",
            @"D:\Staging",
            null,
            null);
        Assert.False(sys.CanForceDismount);
        Assert.Contains(sys.SafetyReasons, r => r.Code == "SYSTEM_OR_BOOT_VOLUME");

        // 2. Current process executable on target volume -> blocked
        var selfVol = VolumeLockInspector.EvaluateForceDismountSafety(
            @"\\?\Volume{22222222-2222-2222-2222-222222222222}\",
            [@"E:\"],
            @"\Device\HarddiskVolume5",
            @"C:\Windows\System32",
            @"E:\tools\shrinkdevdrive.exe",
            @"D:\Staging",
            null,
            null);
        Assert.False(selfVol.CanForceDismount);
        Assert.Contains(selfVol.SafetyReasons, r => r.Code == "CURRENT_PROCESS_VOLUME");

        // 3. Staging directory on target volume -> blocked
        var stagingVol = VolumeLockInspector.EvaluateForceDismountSafety(
            @"\\?\Volume{22222222-2222-2222-2222-222222222222}\",
            [@"E:\"],
            @"\Device\HarddiskVolume5",
            @"C:\Windows\System32",
            @"D:\ShrinkDevDrive\shrinkdevdrive.exe",
            @"E:\tmp-staging",
            null,
            null);
        Assert.False(stagingVol.CanForceDismount);
        Assert.Contains(stagingVol.SafetyReasons, r => r.Code == "STAGING_DIRECTORY_VOLUME");

        // 4. Active pagefile on target volume -> blocked
        var pagefileVol = VolumeLockInspector.EvaluateForceDismountSafety(
            @"\\?\Volume{22222222-2222-2222-2222-222222222222}\",
            [@"E:\"],
            @"\Device\HarddiskVolume5",
            @"C:\Windows\System32",
            @"D:\ShrinkDevDrive\shrinkdevdrive.exe",
            @"D:\Staging",
            [@"E:\pagefile.sys"],
            null);
        Assert.False(pagefileVol.CanForceDismount);
        Assert.Contains(pagefileVol.SafetyReasons, r => r.Code == "ACTIVE_PAGEFILE");

        // 5. Nested mounted VHDX on target volume -> blocked
        var nestedVol = VolumeLockInspector.EvaluateForceDismountSafety(
            @"\\?\Volume{22222222-2222-2222-2222-222222222222}\",
            [@"E:\"],
            @"\Device\HarddiskVolume5",
            @"C:\Windows\System32",
            @"D:\ShrinkDevDrive\shrinkdevdrive.exe",
            @"D:\Staging",
            null,
            [@"E:\vms\nested.vhdx"]);
        Assert.False(nestedVol.CanForceDismount);
        Assert.Contains(nestedVol.SafetyReasons, r => r.Code == "NESTED_VHDX_HOSTED");

        // 6. Clean Dev Drive E:\ -> allowed!
        var clean = VolumeLockInspector.EvaluateForceDismountSafety(
            @"\\?\Volume{22222222-2222-2222-2222-222222222222}\",
            [@"E:\"],
            @"\Device\HarddiskVolume5",
            @"C:\Windows\System32",
            @"D:\ShrinkDevDrive\shrinkdevdrive.exe",
            @"D:\Staging",
            [@"C:\pagefile.sys"],
            [@"D:\DD.vhdx"]);
        Assert.True(clean.CanForceDismount);
        Assert.Empty(clean.SafetyBlockers);
        Assert.Empty(clean.SafetyReasons);
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public async Task VolumeLockInspector_KernelHandleTableDetectsDeepLevel4FileHandleAndChildProcessCwd()
    {
        // Create a 4-level deep directory & file under %TEMP% (beyond old 2-level / 64-file Restart Manager sampling).
        var deepDir = Path.Combine(_tempDir, "lvl1", "lvl2", "lvl3", "lvl4");
        Directory.CreateDirectory(deepDir);
        var deepFile = Path.Combine(deepDir, "kernel-deep-handle.dat");
        File.WriteAllText(deepFile, "deep-handle-content");

        var root = Path.GetPathRoot(deepFile)!;
        var volService = new VolumeService();
        var volInfo = volService.GetVolumeInfo(root, queryDevDrive: false);
        Assert.NotNull(volInfo);

        // Launch a short-lived PowerShell child process whose CWD is deepDir AND which holds an open FileStream to deepFile.
        var escapedFile = deepFile.Replace("'", "''");
        var psScript = $"$fs = [System.IO.File]::Open('{escapedFile}', [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::ReadWrite); Write-Output 'READY'; [Console]::In.ReadLine() | Out-Null; $fs.Dispose()";

        using var child = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = $"-NoProfile -NonInteractive -Command \"{psScript}\"",
                WorkingDirectory = deepDir,
                RedirectStandardOutput = true,
                RedirectStandardInput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            }
        };

        child.Start();
        try
        {
            var readyLine = await child.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(15));
            Assert.Equal("READY", readyLine?.Trim());

            // Inject empty mounted virtual disk list so this L1 test stays fast and focused on kernel handle enumeration.
            var inspector = new VolumeLockInspector(mountedVirtualDisksProvider: () => Array.Empty<ShrinkDevDrive.Core.Discovery.MountedVirtualDiskRecord>());
            var report = inspector.InspectVolumeOccupancy(volInfo!);

            Assert.False(string.IsNullOrWhiteSpace(report.NtDevicePath));
            var childEntry = report.OccupyingProcesses.FirstOrDefault(p => p.ProcessId == child.Id);
            Assert.NotNull(childEntry);
            Assert.True(childEntry!.TotalMatchedHandles >= 1);
            Assert.NotNull(childEntry.OccupiedPaths);
            Assert.Contains(childEntry.OccupiedPaths!, p => p.EndsWith("kernel-deep-handle.dat", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(childEntry.OccupiedPaths!, p => p.TrimEnd('\\').EndsWith(@"lvl1\lvl2\lvl3\lvl4", StringComparison.OrdinalIgnoreCase));
            Assert.NotNull(childEntry.HandleKinds);
            Assert.Contains(VolumeHandleKind.CurrentWorkingDirectory, childEntry.HandleKinds!);
            Assert.Contains(VolumeHandleKind.OpenFile, childEntry.HandleKinds!);
            Assert.False(childEntry.IsSystemOrCritical);

            // System/temp volume should also be guarded against ForceDismount when temp is on C:\
            if (root.Equals(Path.GetPathRoot(Environment.SystemDirectory), StringComparison.OrdinalIgnoreCase))
            {
                Assert.False(report.CanForceDismount);
                Assert.NotEmpty(report.ForceDismountSafetyBlockers!);
            }
        }
        finally
        {
            try
            {
                child.StandardInput.WriteLine("EXIT");
                child.StandardInput.Close();
                if (!child.WaitForExit(3000))
                {
                    child.Kill(entireProcessTree: true);
                    child.WaitForExit(3000);
                }
            }
            catch
            {
                try { child.Kill(entireProcessTree: true); } catch { /* ignore */ }
            }
        }
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void SharedHandleQueryBudget_AcrossParallelQueriers_EnforcesGlobalAbandonedCapAndClosesAllHandlesOnce()
    {
        using var unblockGate = new ManualResetEventSlim(false);
        var closedHandles = new ConcurrentBag<nint>();
        var sharedBudget = new SharedHandleQueryBudget(totalBudgetMs: 5000, maxAbandonedWorkers: 2);

        using (var q1 = new BoundedAtomicObjectNameQuerier(
            perHandleTimeoutMs: 30,
            customQuery: (_, _) => { unblockGate.Wait(2000); return (true, @"\Device\NamedPipe\Stuck1", false); },
            customHandleCloser: h => closedHandles.Add(h),
            sharedBudget: sharedBudget))
        using (var q2 = new BoundedAtomicObjectNameQuerier(
            perHandleTimeoutMs: 30,
            customQuery: (_, _) => { unblockGate.Wait(2000); return (true, @"\Device\NamedPipe\Stuck2", false); },
            customHandleCloser: h => closedHandles.Add(h),
            sharedBudget: sharedBudget))
        {
            var r1 = q1.TryQuery((nint)0x2001);
            Assert.True(r1.TimedOut);
            Assert.Equal(1, sharedBudget.AbandonedWorkers);
            Assert.False(sharedBudget.IsExhausted);

            var r2 = q2.TryQuery((nint)0x2002);
            Assert.True(r2.TimedOut);
            Assert.Equal(2, sharedBudget.AbandonedWorkers);
            Assert.True(sharedBudget.IsExhausted);
            Assert.True(q1.IsBudgetExhausted);
            Assert.True(q2.IsBudgetExhausted);

            // Subsequent query on either partition MUST fail immediately with BudgetExhausted without spawning any worker!
            var spawnedBefore = sharedBudget.SpawnedWorkers;
            var r3 = q1.TryQuery((nint)0x2003);
            Assert.True(r3.BudgetExhausted);
            Assert.False(r3.TimedOut);
            Assert.Equal(spawnedBefore, sharedBudget.SpawnedWorkers);
        }

        unblockGate.Set();
        Assert.True(VhdxTestSandbox.WaitUntil(() => closedHandles.Count == 2, timeoutMs: 2000, pollIntervalMs: 20));
        Assert.Equal([(nint)0x2001, (nint)0x2002], closedHandles.OrderBy(h => (long)h).ToList());
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void FindNestedMountedVhdxPathsChecked_NativeWmiQuerySucceedsAndProviderErrorsFailClosed()
    {
        var live = VolumeLockInspector.FindNestedMountedVhdxPathsChecked(volume: null, provider: null);
        Assert.True(live.Succeeded, live.ErrorMessage);
        Assert.NotNull(live.Items);

        // SR-17: Any error from the mounted-disk provider MUST fail closed (Succeeded == false).
        var failed = VolumeLockInspector.FindNestedMountedVhdxPathsChecked(
            volume: null,
            provider: () => throw new InvalidOperationException("Simulated WMI failure"));
        Assert.False(failed.Succeeded);
        Assert.Empty(failed.Items);
        Assert.Contains("Simulated WMI failure", failed.ErrorMessage, StringComparison.Ordinal);
    }
}
