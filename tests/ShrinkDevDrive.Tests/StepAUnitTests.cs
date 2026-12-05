using System.Text;
using System.Text.Json;
using ShrinkDevDrive.Core.Discovery;
using ShrinkDevDrive.Core.Ipc;
using ShrinkDevDrive.Core.Native;
using ShrinkDevDrive.Core.VirtualDisk;
using ShrinkDevDrive.Core.Volume;
using ShrinkDevDrive.Tests.Infrastructure;

namespace ShrinkDevDrive.Tests;

[Trait(TestLayers.TraitName, TestLayers.Unit)]
public sealed class StepAUnitTests
{
    [Fact]
    public void PrivilegeManager_ComputePrivilegesToRemove_StripsHighRiskAndRetainsOnlyMinimalWhitelist()
    {
        var typicalAdminTokenPrivileges = new[]
        {
            AdvApi32Native.SeManageVolumePrivilege,
            AdvApi32Native.SeBackupPrivilege,
            AdvApi32Native.SeRestorePrivilege,
            AdvApi32Native.SeSecurityPrivilege,
            AdvApi32Native.SeTakeOwnershipPrivilege,
            AdvApi32Native.SeCreateSymbolicLinkPrivilege,
            AdvApi32Native.SeChangeNotifyPrivilege,
            AdvApi32Native.SeIncreaseWorkingSetPrivilege,
            // High-risk privileges that must be stripped permanently
            AdvApi32Native.SeDebugPrivilege,
            AdvApi32Native.SeLoadDriverPrivilege,
            AdvApi32Native.SeShutdownPrivilege,
            AdvApi32Native.SeRemoteShutdownPrivilege,
            AdvApi32Native.SeImpersonatePrivilege,
            AdvApi32Native.SeAssignPrimaryTokenPrivilege,
            AdvApi32Native.SeTcbPrivilege,
            AdvApi32Native.SeCreateTokenPrivilege,
            AdvApi32Native.SeSystemEnvironmentPrivilege,
            AdvApi32Native.SeProfileSingleProcessPrivilege,
            "SeTimeZonePrivilege",
            "SeSystemtimePrivilege",
            "SeCreatePagefilePrivilege"
        };

        var toRemove = PrivilegeManager.ComputePrivilegesToRemove(typicalAdminTokenPrivileges);

        Assert.Contains(AdvApi32Native.SeDebugPrivilege, toRemove);
        Assert.Contains(AdvApi32Native.SeLoadDriverPrivilege, toRemove);
        Assert.Contains(AdvApi32Native.SeShutdownPrivilege, toRemove);
        Assert.Contains(AdvApi32Native.SeRemoteShutdownPrivilege, toRemove);
        Assert.Contains(AdvApi32Native.SeImpersonatePrivilege, toRemove);
        Assert.Contains(AdvApi32Native.SeAssignPrimaryTokenPrivilege, toRemove);
        Assert.Contains(AdvApi32Native.SeTcbPrivilege, toRemove);
        Assert.Contains(AdvApi32Native.SeCreateTokenPrivilege, toRemove);
        Assert.Contains(AdvApi32Native.SeSystemEnvironmentPrivilege, toRemove);
        Assert.Contains(AdvApi32Native.SeProfileSingleProcessPrivilege, toRemove);

        foreach (var allowed in PrivilegeManager.RequiredElevatedPrivilegeWhitelist)
        {
            Assert.DoesNotContain(allowed, toRemove, StringComparer.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void VhdxDiscoveryService_MergeDiscoverySources_DeduplicatesCorrelatesAndSurfacesStandaloneDevDrives()
    {
        var autoAttach = new List<AutoAttachVirtualDiskEntry>
        {
            new("{11111111-1111-1111-1111-111111111111}", @"\??\D:\Dev\DevDrive.vhdx"),
            new("{22222222-2222-2222-2222-222222222222}", @"D:\Dev\Missing.vhdx")
        };

        var mountedDisks = new List<MountedVirtualDiskRecord>
        {
            new(2, @"D:\Dev\DevDrive.vhdx", "Msft Virtual Disk", 100UL * 1024 * 1024 * 1024, IsOffline: false),
            new(3, @"D:\Dev\Temp.vhdx", "Msft Virtual Disk", 20UL * 1024 * 1024 * 1024, IsOffline: false)
        };

        var mountedVolumes = new List<VolumeInfo>
        {
            new(@"\\?\Volume{aaaa}\", [@"E:\"], 2, 1024 * 1024, 99L * 1024 * 1024 * 1024, "ReFS", "DevDriveMain", 111, 4096,
                100UL * 1024 * 1024 * 1024, 70UL * 1024 * 1024 * 1024, new DevDriveStatus(true, true, true, "trusted")),
            new(@"\\?\Volume{bbbb}\", [@"F:\"], 3, 1024 * 1024, 19L * 1024 * 1024 * 1024, "NTFS", "TempDisk", 222, 4096,
                20UL * 1024 * 1024 * 1024, 15UL * 1024 * 1024 * 1024, null),
            new(@"\\?\Volume{cccc}\", [@"G:\"], 0, 1024 * 1024, 60L * 1024 * 1024 * 1024, "ReFS", "PhysicalDD", 333, 4096,
                60UL * 1024 * 1024 * 1024, 50UL * 1024 * 1024 * 1024, new DevDriveStatus(true, true, false, "untrusted"))
        };

        var items = VhdxDiscoveryService.MergeDiscoverySources(
            autoAttach,
            mountedDisks,
            mountedVolumes,
            path => path.EndsWith("Missing.vhdx", StringComparison.OrdinalIgnoreCase)
                ? (false, null, null)
                : (true, 4UL * 1024 * 1024 * 1024, new VirtualDiskInfo(
                    path, VirtualDiskFormat.Vhdx, VirtualDiskAllocationType.Dynamic,
                    100UL * 1024 * 1024 * 1024, 4UL * 1024 * 1024 * 1024, 4UL * 1024 * 1024 * 1024,
                    32 * 1024 * 1024, 512, 4096, Guid.NewGuid(), Guid.NewGuid(), true, true, 0, null)));

        // Deduplicated: DevDrive.vhdx (merged from all 3 sources), Temp.vhdx, Missing.vhdx, plus standalone PhysicalDD
        Assert.Equal(4, items.Count);

        var devDrive = Assert.Single(items, i => string.Equals(i.VhdxPath, @"D:\Dev\DevDrive.vhdx", StringComparison.OrdinalIgnoreCase));
        Assert.True(devDrive.IsAutoAttachRegistered);
        Assert.True(devDrive.IsCurrentlyAttached);
        Assert.True(devDrive.IsDevDrive);
        Assert.True(devDrive.IsDevDriveTrusted);
        Assert.Contains(@"E:\", devDrive.MountPaths);
        Assert.Equal(3, devDrive.DiscoverySources.Count);

        var missing = Assert.Single(items, i => string.Equals(i.VhdxPath, @"D:\Dev\Missing.vhdx", StringComparison.OrdinalIgnoreCase));
        Assert.False(missing.ExistsOnDisk);
        Assert.NotEmpty(missing.Notes);

        var standalone = Assert.Single(items, i => i.VhdxPath is null);
        Assert.Equal("PhysicalDD", standalone.VolumeLabel);
        Assert.True(standalone.IsDevDrive);
        Assert.False(standalone.IsDevDriveTrusted);
    }

    [Fact]
    public async Task IpcFrameCodec_RoundTripsFrames_EnforcesMaxSize_AndRejectsInvalidTokens()
    {
        // 1. Constant-time auth token check
        var token = PipeSecurityHelper.GenerateAuthToken();
        Assert.True(IpcFrameCodec.VerifyAuthToken(token, token));
        Assert.False(IpcFrameCodec.VerifyAuthToken(token, token[..^1] + (token[^1] == 'a' ? 'b' : 'a')));
        Assert.False(IpcFrameCodec.VerifyAuthToken(token, string.Empty));
        Assert.False(IpcFrameCodec.VerifyAuthToken(token, null));

        // 2. Round-trip NDJSON serialization
        using var ms = new MemoryStream();
        using var writeLock = new SemaphoreSlim(1, 1);
        var req = new IpcRequestFrame("req-1", IpcCommand.Inspect, IpcFrameCodec.SerializePayloadToElement(new IpcInspectPayload(@"C:\test.vhdx", true)));
        await IpcFrameCodec.WriteFrameAsync(ms, req, writeLock);
        ms.Position = 0;

        var decoded = await IpcFrameCodec.ReadFrameAsync<IpcRequestFrame>(ms);
        Assert.NotNull(decoded);
        Assert.Equal("req-1", decoded!.RequestId);
        Assert.Equal(IpcCommand.Inspect, decoded.Command);
        var payload = IpcFrameCodec.DeserializePayload<IpcInspectPayload>(decoded.Payload);
        Assert.Equal(@"C:\test.vhdx", payload.VhdxPath);
        Assert.True(payload.AttachReadOnly);

        // 3. Oversized frame rejection
        var oversized = new MemoryStream(Encoding.UTF8.GetBytes(new string('A', 2048) + "\n"));
        await Assert.ThrowsAsync<InvalidDataException>(() =>
            IpcFrameCodec.ReadFrameLineAsync(oversized, maxFrameBytes: 512));

        // 4. Server session rejects invalid auth token on frame #1
        var badAuthJson = JsonSerializer.Serialize(new IpcAuthFrame("auth", "wrong-token"), IpcFrameCodec.JsonOptions) + "\n";
        using var badStream = new MemoryStream(Encoding.UTF8.GetBytes(badAuthJson));
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
            WorkerIpcClient.RunServerSessionAsync(badStream, token, req));
    }
}
