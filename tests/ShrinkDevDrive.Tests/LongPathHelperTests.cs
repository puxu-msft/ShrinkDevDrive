using ShrinkDevDrive.Core.Migration;
using ShrinkDevDrive.Tests.Infrastructure;

namespace ShrinkDevDrive.Tests;

[Trait(TestLayers.TraitName, TestLayers.Unit)]
public sealed class LongPathHelperTests
{
    [Fact]
    public void ToExtendedPath_HandlesStandardUncAndAlreadyExtendedPaths()
    {
        Assert.Equal(@"\\?\C:\Dev\Test", LongPathHelper.ToExtendedPath(@"C:\Dev\Test"));
        Assert.Equal(@"\\?\C:\Dev\Test", LongPathHelper.ToExtendedPath(@"\\?\C:\Dev\Test"));
        Assert.Equal(@"\\?\UNC\server\share\file.txt", LongPathHelper.ToExtendedPath(@"\\server\share\file.txt"));
        Assert.Equal(@"\\?\Volume{12345678-1234-1234-1234-1234567890ab}\", LongPathHelper.ToExtendedPath(@"\\?\Volume{12345678-1234-1234-1234-1234567890ab}\"));
    }

    [Fact]
    public void StripExtendedPrefix_PreservesVolumeGuidAndRestoresUnc()
    {
        Assert.Equal(@"C:\Dev\Test", LongPathHelper.StripExtendedPrefix(@"\\?\C:\Dev\Test"));
        Assert.Equal(@"\\server\share\file.txt", LongPathHelper.StripExtendedPrefix(@"\\?\UNC\server\share\file.txt"));
        Assert.Equal(@"\\?\Volume{12345678-1234-1234-1234-1234567890ab}\", LongPathHelper.StripExtendedPrefix(@"\\?\Volume{12345678-1234-1234-1234-1234567890ab}\"));
    }

    [Fact]
    public void ReparsePointHelper_StripNtPrefix_NormalizesVolumeGuidAndDriveTargetsConsistently()
    {
        Assert.Equal(@"C:\Dev\PkgA", ReparsePointHelper.StripNtPrefix(@"\??\C:\Dev\PkgA"));
        Assert.Equal(@"C:\Dev\PkgA", ReparsePointHelper.StripNtPrefix(@"\\?\C:\Dev\PkgA"));
        Assert.Equal(
            @"\\?\Volume{12345678-1234-1234-1234-1234567890ab}\pkgA",
            ReparsePointHelper.StripNtPrefix(@"\??\Volume{12345678-1234-1234-1234-1234567890ab}\pkgA"));
        Assert.Equal(
            @"\\?\Volume{12345678-1234-1234-1234-1234567890ab}\pkgA",
            ReparsePointHelper.StripNtPrefix(@"\\?\Volume{12345678-1234-1234-1234-1234567890ab}\pkgA"));
    }
}
