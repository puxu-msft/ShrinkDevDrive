using System.Runtime.InteropServices;
using ShrinkDevDrive.Core.Native;
using ShrinkDevDrive.Tests.Infrastructure;

namespace ShrinkDevDrive.Tests;

[Trait(TestLayers.TraitName, TestLayers.Unit)]
public sealed class NativeStructsLayoutTests
{
    [Fact]
    public void VirtDiskNativeStructs_MatchWindowsSdkX64Sizes()
    {
        Assert.Equal(20, Marshal.SizeOf<VirtDiskNative.VirtualStorageType>());
        Assert.Equal(28, Marshal.SizeOf<VirtDiskNative.OpenVirtualDiskParametersV2>());
        Assert.Equal(128, Marshal.SizeOf<VirtDiskNative.CreateVirtualDiskParametersV2>());
        Assert.Equal(24, Marshal.SizeOf<VirtDiskNative.AttachVirtualDiskParametersV1>());
        Assert.Equal(8, Marshal.SizeOf<VirtDiskNative.CompactVirtualDiskParametersV1>());
        Assert.Equal(16, Marshal.SizeOf<VirtDiskNative.ResizeVirtualDiskParametersV1>());
        Assert.Equal(32, Marshal.SizeOf<VirtDiskNative.GetVirtualDiskInfoSize>());
        Assert.Equal(32, Marshal.SizeOf<VirtDiskNative.GetVirtualDiskInfoGuid>());
        Assert.Equal(32, Marshal.SizeOf<VirtDiskNative.GetVirtualDiskInfoUInt32>());
        Assert.Equal(32, Marshal.SizeOf<VirtDiskNative.GetVirtualDiskInfoUInt64>());
        Assert.Equal(32, Marshal.SizeOf<VirtDiskNative.GetVirtualDiskInfoStorageType>());
    }

    [Fact]
    public void Kernel32NativeStructs_MatchWindowsSdkSizes()
    {
        Assert.Equal(24, Marshal.SizeOf<Kernel32Native.FileIdInfoNative>());
        Assert.Equal(24, Marshal.SizeOf<Kernel32Native.FileStandardInfoNative>());
        Assert.Equal(40, Marshal.SizeOf<Kernel32Native.FileBasicInfoNative>());
        Assert.Equal(16, Marshal.SizeOf<Kernel32Native.FileAllocatedRangeBuffer>());
        Assert.Equal(48, Marshal.SizeOf<Kernel32Native.DriveLayoutInformationExHeader>());
        Assert.Equal(144, Marshal.SizeOf<Kernel32Native.PartitionInformationEx>());
    }

    [Fact]
    public void NtDllAndAdvApi32HandleStructs_MatchWindowsSdkX64Sizes()
    {
        if (Environment.Is64BitProcess)
        {
            Assert.Equal(16, Marshal.SizeOf<NtDllNative.UnicodeString>());
            Assert.Equal(40, Marshal.SizeOf<NtDllNative.SystemHandleTableEntryInfoEx>());
            Assert.Equal(48, Marshal.SizeOf<NtDllNative.ProcessBasicInformation>());
            Assert.Equal(56, Marshal.SizeOf<AdvApi32Native.EnumServiceStatusProcess>());
        }
    }
}
