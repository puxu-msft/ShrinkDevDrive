using ShrinkDevDrive.Core.Utilities;
using ShrinkDevDrive.Tests.Infrastructure;

namespace ShrinkDevDrive.Tests;

[Trait(TestLayers.TraitName, TestLayers.Unit)]
public sealed class ByteSizeParserTests
{
    [Theory]
    [InlineData("50G", 50UL * 1024 * 1024 * 1024, false, "GiB")]
    [InlineData("50GiB", 50UL * 1024 * 1024 * 1024, false, "GiB")]
    [InlineData("50GB", 50_000_000_000UL, true, "GB")]
    [InlineData("512M", 512UL * 1024 * 1024, false, "MiB")]
    [InlineData("512MiB", 512UL * 1024 * 1024, false, "MiB")]
    [InlineData("512MB", 512_000_000UL, true, "MB")]
    [InlineData("1.5T", 1_649_267_441_664UL, false, "TiB")]
    [InlineData("1.5TB", 1_500_000_000_000UL, true, "TB")]
    [InlineData("107374182400", 107_374_182_400UL, false, "B")]
    [InlineData("4096B", 4096UL, false, "B")]
    public void Parse_DistinguishesBinaryIecAndDecimalSiUnits(string input, ulong expectedBytes, bool expectedDecimal, string expectedUnit)
    {
        var parsed = ByteSizeParser.Parse(input);
        Assert.Equal(expectedBytes, parsed.Bytes);
        Assert.Equal(expectedDecimal, parsed.IsDecimalUnit);
        Assert.Equal(expectedUnit, parsed.Unit);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("0G")]
    [InlineData("-10G")]
    [InlineData("50XB")]
    [InlineData("abc")]
    public void TryParse_RejectsInvalidInputs(string input)
    {
        Assert.False(ByteSizeParser.TryParse(input, out var result, out var error));
        Assert.Null(result);
        Assert.False(string.IsNullOrWhiteSpace(error));
    }
}
