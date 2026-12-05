using System.ComponentModel;
using ShrinkDevDrive.Core.VirtualDisk;
using ShrinkDevDrive.Core.Volume;
using ShrinkDevDrive.Tests.Infrastructure;

namespace ShrinkDevDrive.Tests;

[Trait(TestLayers.TraitName, TestLayers.Integration)]
public sealed class VirtualDiskLocalTests : IDisposable
{
    private readonly string _tempDir;

    public VirtualDiskLocalTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"ShrinkDevDrive-VhdxTest-{Guid.NewGuid():N}");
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
    public void VirtDiskService_CreateInspectCompactAndResizeRawVhdx_WorksWithoutHyperVModule()
    {
        var vhdxPath = Path.Combine(_tempDir, "raw-test.vhdx");
        var svc = new VirtualDiskService();

        // Executes live against Windows virtdisk.dll without Hyper-V module (no silent pass fallback).
        svc.CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, VirtualSizeBytes: 1UL * 1024 * 1024 * 1024, Dynamic: true));

        var info = svc.GetInfo(vhdxPath);
        Assert.Equal(VirtualDiskFormat.Vhdx, info.Format);
        Assert.Equal(VirtualDiskAllocationType.Dynamic, info.AllocationType);
        Assert.Equal(1UL * 1024 * 1024 * 1024, info.VirtualSizeBytes);
        Assert.NotEqual(Guid.Empty, info.Identifier);
        Assert.Equal(4096u, info.PhysicalSectorSizeBytes);
        Assert.True(info.HostFileSizeBytes < 64UL * 1024 * 1024);

        var compact = svc.Compact(vhdxPath, zeroScan: true);
        Assert.True(compact.HostFileSizeAfterBytes <= compact.HostFileSizeBeforeBytes);

        // Safe shrink without a partition table must be rejected by virtdisk.dll (0xC03A0026)
        Assert.Throws<Win32Exception>(() => svc.Resize(vhdxPath, newVirtualSizeBytes: 512UL * 1024 * 1024));

        // Explicit unsafe shrink works on an unpartitioned raw VHDX
        var resize = svc.Resize(vhdxPath, newVirtualSizeBytes: 512UL * 1024 * 1024, allowUnsafeVirtualSize: true);
        Assert.Equal(1UL * 1024 * 1024 * 1024, resize.VirtualSizeBeforeBytes);
        Assert.Equal(512UL * 1024 * 1024, resize.VirtualSizeAfterBytes);
    }

    [Fact]
    public void VolumeService_QueryDevDriveStatusAndAutoAttach_SucceedsNonElevated()
    {
        var volSvc = new VolumeService();
        var status = volSvc.QueryDevDriveStatus();
        Assert.NotNull(status.RawQueryOutput);

        var autoAttach = volSvc.GetAutoAttachVirtualDisks();
        Assert.NotNull(autoAttach);
    }

    [Fact]
    public void VolumeLockInspector_RestartManagerDetectsOpenFileHandleInCurrentProcess()
    {
        var lockedFile = Path.Combine(_tempDir, "locked-by-test.dat");
        using var fs = new FileStream(lockedFile, FileMode.Create, FileAccess.ReadWrite, FileShare.None);
        fs.WriteByte(0xAB);
        fs.Flush();

        var inspector = new VolumeLockInspector();
        var procs = inspector.GetFileLockingProcesses([lockedFile]);

        Assert.NotNull(procs);
        Assert.Contains(procs, p => p.ProcessId == Environment.ProcessId);
    }
}
