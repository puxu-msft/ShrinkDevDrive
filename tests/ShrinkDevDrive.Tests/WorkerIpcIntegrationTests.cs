using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using ShrinkDevDrive.Cli;
using ShrinkDevDrive.Core.Discovery;
using ShrinkDevDrive.Core.Ipc;
using ShrinkDevDrive.Core.Native;
using ShrinkDevDrive.Core.VirtualDisk;
using ShrinkDevDrive.Core.Workflows;
using ShrinkDevDrive.Tests.Infrastructure;

namespace ShrinkDevDrive.Tests;

[Trait(TestLayers.TraitName, TestLayers.Integration)]
public sealed class WorkerIpcIntegrationTests : IDisposable
{
    private readonly string _tempDir;

    public WorkerIpcIntegrationTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"ShrinkDevDrive-IpcInt-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            try { Directory.Delete(_tempDir, recursive: true); } catch { /* ignore */ }
        }
    }

    private static string GetWorkerExePath()
    {
        var exe = Path.Combine(AppContext.BaseDirectory, "shrinkdevdrive.exe");
        Assert.True(File.Exists(exe), $"Expected compiled shrinkdevdrive.exe at '{exe}'.");
        return exe;
    }

    [Fact]
    public void PipeSecurityHelper_TokenFileIsAclProtectedAndSelfDestructsOnConsume()
    {
        var token = PipeSecurityHelper.GenerateAuthToken();
        var tokenDir = Path.Combine(_tempDir, "tokens");
        var tokenPath = PipeSecurityHelper.CreateProtectedTokenFile(token, tokenDir);

        Assert.True(File.Exists(tokenPath));

        // Verify strict ACL: inheritance disabled, only current user SID and BuiltinAdministrators allowed.
        var acl = new FileInfo(tokenPath).GetAccessControl();
        Assert.True(acl.AreAccessRulesProtected);

        var rules = acl.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .ToList();

        var currentUserSid = WindowsIdentity.GetCurrent().User!;
        var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var worldSid = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
        var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        var authUsersSid = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);

        Assert.All(rules, r => Assert.True(r.IdentityReference.Equals(currentUserSid) || r.IdentityReference.Equals(adminsSid),
            $"Unexpected SID in token file ACL: {r.IdentityReference}"));
        Assert.DoesNotContain(rules, r => r.IdentityReference.Equals(worldSid)
            || r.IdentityReference.Equals(usersSid)
            || r.IdentityReference.Equals(authUsersSid));

        var consumed = PipeSecurityHelper.ConsumeTokenFile(tokenPath);
        Assert.Equal(token, consumed);
        Assert.False(File.Exists(tokenPath));
    }

    [Fact]
    public async Task CompiledWorker_RejectsWrongAuthTokenAndConsumesTokenFile()
    {
        var pipeName = PipeSecurityHelper.GeneratePipeName();
        var serverExpectedToken = PipeSecurityHelper.GenerateAuthToken();
        var wrongWorkerToken = PipeSecurityHelper.GenerateAuthToken();
        var tokenFile = PipeSecurityHelper.CreateProtectedTokenFile(wrongWorkerToken, Path.Combine(_tempDir, "bad-tok"));

        using var server = PipeSecurityHelper.CreateRestrictedServerStream(pipeName);
        using var proc = Process.Start(new ProcessStartInfo
        {
            FileName = GetWorkerExePath(),
            Arguments = $"worker --pipe \"{pipeName}\" --token-file \"{tokenFile}\"",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardError = true,
            RedirectStandardOutput = true
        })!;

        try
        {
            using var connectCts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            await server.WaitForConnectionAsync(connectCts.Token);

            var req = new IpcRequestFrame("req-bad", IpcCommand.Ping);
            await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
                WorkerIpcClient.RunServerSessionAsync(server, serverExpectedToken, req, cancellationToken: connectCts.Token));
        }
        finally
        {
            server.Dispose();
            proc.WaitForExit(5000);
        }

        // Token file must have been destroyed by the worker on read even when auth fails.
        Assert.False(File.Exists(tokenFile));
    }

    [Fact]
    public async Task CompiledWorker_NonElevated_ExecutesPingDiscoverInspectAndCompactOverNamedPipe()
    {
        var client = new WorkerIpcClient();
        var launchOpts = new WorkerLaunchOptions(
            WorkerExecutablePath: GetWorkerExePath(),
            Elevated: false,
            TokenDirectory: Path.Combine(_tempDir, "tok"));

        // 1. Ping — verifies IPC round-trip, separate worker process, and active privilege hardening
        var pingOutcome = await client.ExecuteAsync(IpcCommand.Ping, new IpcPingPayload(), launchOpts);
        Assert.True(pingOutcome.Success, pingOutcome.ErrorMessage);
        var ping = pingOutcome.DeserializeResult<WorkerPingResult>();
        Assert.NotNull(ping);
        Assert.Equal("pong", ping!.Message);
        Assert.NotEqual(Environment.ProcessId, ping.WorkerProcessId);
        Assert.NotNull(ping.PrivilegeHardening);
        // Even in non-elevated tokens, SeShutdownPrivilege is present by default and must be stripped via SE_PRIVILEGE_REMOVED.
        Assert.DoesNotContain(ping.TokenPrivileges, p => p.Name.Equals(AdvApi32Native.SeShutdownPrivilege, StringComparison.OrdinalIgnoreCase));

        // Verify token directory left zero residual token files
        Assert.Empty(Directory.GetFiles(launchOpts.TokenDirectory!));

        // 2. Discover over Named Pipe
        var discoverOutcome = await client.ExecuteAsync(IpcCommand.Discover, null, launchOpts);
        Assert.True(discoverOutcome.Success, discoverOutcome.ErrorMessage);
        var discovery = discoverOutcome.DeserializeResult<VhdxDiscoveryReport>();
        Assert.NotNull(discovery);
        Assert.NotNull(discovery!.Items);

        // 3. Inspect + Compact (bare temp VHDX, no-retrim) over Named Pipe with streamed progress
        var vhdxPath = Path.Combine(_tempDir, "pipe-raw.vhdx");
        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 1UL * 1024 * 1024 * 1024, Dynamic: true));

        var inspectOutcome = await client.ExecuteAsync(IpcCommand.Inspect, new IpcInspectPayload(vhdxPath, AttachReadOnly: false), launchOpts);
        Assert.True(inspectOutcome.Success, inspectOutcome.ErrorMessage);
        var inspect = inspectOutcome.DeserializeResult<VhdxInspectionReport>();
        Assert.NotNull(inspect);
        Assert.Equal(1UL * 1024 * 1024 * 1024, inspect!.DiskInfo.VirtualSizeBytes);

        var compactProgress = new List<IpcProgressPayload>();
        var compactOutcome = await client.ExecuteAsync(
            IpcCommand.Compact,
            new IpcCompactPayload(vhdxPath, ReTrimBeforeCompact: false, ZeroScan: true),
            launchOpts,
            onProgress: compactProgress.Add);
        Assert.True(compactOutcome.Success, compactOutcome.ErrorMessage);
        Assert.NotEmpty(compactProgress);
        var compactResult = compactOutcome.DeserializeResult<CompactWorkflowResult>();
        Assert.NotNull(compactResult);
        Assert.False(compactResult!.ReTrimExecuted);
    }

    [Fact]
    public async Task CompiledWorker_CancelFrameOverNamedPipe_CancelsRunningTaskGracefully()
    {
        var client = new WorkerIpcClient();
        var launchOpts = new WorkerLaunchOptions(
            WorkerExecutablePath: GetWorkerExePath(),
            Elevated: false,
            TokenDirectory: Path.Combine(_tempDir, "cancel-tok"));

        using var cts = new CancellationTokenSource();
        var sw = Stopwatch.StartNew();

        var outcome = await client.ExecuteAsync(
            IpcCommand.Ping,
            new IpcPingPayload(DelayMs: 15_000),
            launchOpts,
            onProgress: _ => cts.Cancel(),
            cancellationToken: cts.Token);

        sw.Stop();
        Assert.False(outcome.Success);
        Assert.Equal(ExitCodes.CancelledByUser, outcome.ExitCode);
        Assert.Equal("CANCELLED", outcome.ErrorCode);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(8), $"Expected fast IPC cancel well under 15s delay, took {sw.Elapsed}.");
    }

    [Fact]
    public async Task CliDiscoverCommand_RunsNonElevatedAndEmitsValidJson()
    {
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var app = new CliApplication(stdout: stdout, stderr: stderr, isInteractiveTerminal: false);

        var code = await app.InvokeAsync(["discover", "--json"]);
        Assert.Equal(ExitCodes.Success, code);

        using var doc = JsonDocument.Parse(stdout.ToString());
        Assert.True(doc.RootElement.TryGetProperty("scannedUtc", out _));
        Assert.True(doc.RootElement.TryGetProperty("systemDevDriveEnabled", out _));
        Assert.True(doc.RootElement.TryGetProperty("items", out _));
    }
}
