namespace ShrinkDevDrive.Core.Migration;

public static class LongPathHelper
{
    private const string ExtendedPrefix = @"\\?\";
    private const string ExtendedUncPrefix = @"\\?\UNC\";

    public static string ToExtendedPath(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        if (path.StartsWith(ExtendedPrefix, StringComparison.Ordinal))
        {
            return path;
        }

        if (path.StartsWith(@"\\.\", StringComparison.Ordinal))
        {
            return path;
        }

        var full = Path.GetFullPath(path);
        if (full.StartsWith(@"\\", StringComparison.Ordinal))
        {
            return ExtendedUncPrefix + full[2..];
        }

        return ExtendedPrefix + full;
    }

    public static string StripExtendedPrefix(string path)
    {
        if (path.StartsWith(ExtendedUncPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return @"\\" + path[ExtendedUncPrefix.Length..];
        }

        if (path.StartsWith(ExtendedPrefix, StringComparison.Ordinal)
            && !path.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase))
        {
            return path[ExtendedPrefix.Length..];
        }

        return path;
    }

    public static string NormalizeRoot(string rootPath)
    {
        var ext = ToExtendedPath(rootPath);
        return ext.EndsWith('\\') ? ext : ext + "\\";
    }

    public static string CombineExtended(string extendedRootWithTrailingSlash, string relativePath)
    {
        if (string.IsNullOrEmpty(relativePath))
        {
            return extendedRootWithTrailingSlash.TrimEnd('\\');
        }

        var cleanRel = relativePath.TrimStart('\\');
        return extendedRootWithTrailingSlash + cleanRel;
    }

    public static string GetRelativePathSafe(string normalizedRootWithTrailingSlash, string extendedItemPath)
    {
        if (extendedItemPath.StartsWith(normalizedRootWithTrailingSlash, StringComparison.OrdinalIgnoreCase))
        {
            return extendedItemPath[normalizedRootWithTrailingSlash.Length..].TrimEnd('\\');
        }

        return Path.GetRelativePath(
            StripExtendedPrefix(normalizedRootWithTrailingSlash),
            StripExtendedPrefix(extendedItemPath));
    }
}
