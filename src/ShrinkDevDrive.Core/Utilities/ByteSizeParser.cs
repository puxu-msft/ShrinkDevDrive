using System.Globalization;
using System.Text.RegularExpressions;

namespace ShrinkDevDrive.Core.Utilities;

public sealed record ParsedByteSize(
    ulong Bytes,
    string OriginalInput,
    string Unit,
    bool IsDecimalUnit)
{
    public string FormatBinary() => ByteSizeParser.FormatBinary(Bytes);

    public string FormatSummary() => IsDecimalUnit
        ? $"{FormatBinary()} ({Bytes:N0} B; parsed from decimal SI '{OriginalInput}')"
        : $"{FormatBinary()} ({Bytes:N0} B)";
}

/// <summary>
/// Parses human-friendly byte sizes while clearly distinguishing binary IEC units
/// (K/KiB, M/MiB, G/GiB, T/TiB = powers of 1024) from decimal SI units (KB, MB, GB, TB = powers of 1000).
/// </summary>
public static partial class ByteSizeParser
{
    [GeneratedRegex(@"^\s*(?<num>\d+(?:\.\d+)?)\s*(?<unit>[a-zA-Z]*)\s*$")]
    private static partial Regex SizeRegex();

    public static ParsedByteSize Parse(string input)
    {
        if (!TryParse(input, out var parsed, out var error))
        {
            throw new FormatException(error);
        }
        return parsed!;
    }

    public static bool TryParse(string? input, out ParsedByteSize? result, out string? error)
    {
        result = null;
        error = null;

        if (string.IsNullOrWhiteSpace(input))
        {
            error = "Size cannot be empty. Examples: 50G, 50GiB, 50GB, 512M, 1.5T, 107374182400.";
            return false;
        }

        var match = SizeRegex().Match(input);
        if (!match.Success)
        {
            error = $"Invalid size format '{input}'. Expected a positive number with optional unit (B, K/KiB, M/MiB, G/GiB, T/TiB, KB, MB, GB, TB).";
            return false;
        }

        var numStr = match.Groups["num"].Value;
        var unitRaw = match.Groups["unit"].Value;
        var unitUpper = unitRaw.ToUpperInvariant();

        if (!decimal.TryParse(numStr, NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out var value) || value <= 0)
        {
            error = $"Size value must be a positive number: '{input}'.";
            return false;
        }

        (decimal multiplier, bool isDecimal, string canonicalUnit) = unitUpper switch
        {
            "" or "B" => (1m, false, "B"),
            "K" or "KIB" => (1024m, false, "KiB"),
            "M" or "MIB" => (1024m * 1024m, false, "MiB"),
            "G" or "GIB" => (1024m * 1024m * 1024m, false, "GiB"),
            "T" or "TIB" => (1024m * 1024m * 1024m * 1024m, false, "TiB"),
            "KB" => (1000m, true, "KB"),
            "MB" => (1000m * 1000m, true, "MB"),
            "GB" => (1000m * 1000m * 1000m, true, "GB"),
            "TB" => (1000m * 1000m * 1000m * 1000m, true, "TB"),
            _ => (0m, false, string.Empty)
        };

        if (multiplier == 0m)
        {
            error = $"Unsupported size unit '{unitRaw}' in '{input}'. Supported units: B, K/KiB, M/MiB, G/GiB, T/TiB (binary 1024), KB, MB, GB, TB (decimal 1000).";
            return false;
        }

        try
        {
            var rawBytes = decimal.Round(value * multiplier, 0, MidpointRounding.AwayFromZero);
            if (rawBytes <= 0 || rawBytes > ulong.MaxValue)
            {
                error = $"Size '{input}' is out of range.";
                return false;
            }

            result = new ParsedByteSize((ulong)rawBytes, input.Trim(), canonicalUnit, isDecimal);
            return true;
        }
        catch (OverflowException)
        {
            error = $"Size '{input}' overflows 64-bit byte range.";
            return false;
        }
    }

    public static string FormatBinary(ulong bytes) => FormatBinary((long)bytes);

    public static string FormatBinary(long bytes)
    {
        var sign = bytes < 0 ? "-" : string.Empty;
        double abs = Math.Abs(bytes);
        string[] units = ["B", "KiB", "MiB", "GiB", "TiB"];
        var idx = 0;
        while (abs >= 1024 && idx < units.Length - 1)
        {
            abs /= 1024;
            idx++;
        }
        return $"{sign}{abs:F2} {units[idx]}";
    }
}
