using System.Diagnostics;
using System.Security.Cryptography;
using ShrinkDevDrive.Core.Native;

namespace ShrinkDevDrive.Core.Migration;

public sealed class MigrationVerifier
{
    public VerificationReport Verify(
        string sourceRoot,
        string destinationRoot,
        MigrationOptions? options = null,
        bool verifyContentHashes = false,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourceRoot);
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationRoot);
        options ??= new MigrationOptions();

        var sw = Stopwatch.StartNew();
        var srcRoot = LongPathHelper.NormalizeRoot(sourceRoot);
        var dstRoot = LongPathHelper.NormalizeRoot(destinationRoot);

        var srcSnap = CaptureSnapshot(srcRoot, options, cancellationToken);
        var dstSnap = CaptureSnapshot(dstRoot, options, cancellationToken);
        var mismatches = new List<VerificationMismatch>();

        // 1. Directory set parity
        foreach (var dir in srcSnap.Directories)
        {
            if (!dstSnap.Directories.Contains(dir))
            {
                mismatches.Add(new VerificationMismatch(dir, "MissingDirectory", "Directory present in source is missing in destination."));
            }
        }
        foreach (var dir in dstSnap.Directories)
        {
            if (!srcSnap.Directories.Contains(dir))
            {
                mismatches.Add(new VerificationMismatch(dir, "ExtraDirectory", "Unexpected directory present in destination."));
            }
        }

        // 2. Regular file parity (presence, size, sparse flag, ADS)
        var adsVerified = 0;
        foreach (var (relPath, srcFile) in srcSnap.Files)
        {
            if (!dstSnap.Files.TryGetValue(relPath, out var dstFile))
            {
                mismatches.Add(new VerificationMismatch(relPath, "MissingFile", "File present in source is missing in destination."));
                continue;
            }

            if (srcFile.LogicalSize != dstFile.LogicalSize)
            {
                mismatches.Add(new VerificationMismatch(relPath, "SizeMismatch",
                    $"Logical size mismatch: source={srcFile.LogicalSize}, dest={dstFile.LogicalSize}."));
            }

            if (options.PreserveSparseFiles && srcFile.IsSparse != dstFile.IsSparse)
            {
                mismatches.Add(new VerificationMismatch(relPath, "SparseMismatch",
                    $"Sparse flag mismatch: source={srcFile.IsSparse}, dest={dstFile.IsSparse}."));
            }

            if (options.PreserveAlternateDataStreams)
            {
                foreach (var (streamName, streamSize) in srcFile.NamedStreams)
                {
                    if (!dstFile.NamedStreams.TryGetValue(streamName, out var dstStreamSize))
                    {
                        mismatches.Add(new VerificationMismatch(relPath, "MissingADS", $"Missing stream '{streamName}'."));
                    }
                    else if (dstStreamSize != streamSize)
                    {
                        mismatches.Add(new VerificationMismatch(relPath, "ADSSizeMismatch",
                            $"Stream '{streamName}' size mismatch: source={streamSize}, dest={dstStreamSize}."));
                    }
                    else
                    {
                        adsVerified++;
                    }
                }
            }
        }

        foreach (var relPath in dstSnap.Files.Keys)
        {
            if (!srcSnap.Files.ContainsKey(relPath))
            {
                mismatches.Add(new VerificationMismatch(relPath, "ExtraFile", "Unexpected file present in destination."));
            }
        }

        // 3. Hardlink equivalence-class topology verification (via 128-bit FileId)
        var srcHardLinkGroups = srcSnap.Files
            .Where(kv => !kv.Value.FileId.IsZero)
            .GroupBy(kv => kv.Value.FileId)
            .Where(g => g.Count() > 1)
            .ToList();

        var hardLinkGroupsVerified = 0;
        foreach (var group in srcHardLinkGroups)
        {
            var relPaths = group.Select(g => g.Key).OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToList();
            var dstIds = new HashSet<FileId128>();
            var allPresent = true;
            foreach (var rp in relPaths)
            {
                if (!dstSnap.Files.TryGetValue(rp, out var dstFile))
                {
                    allPresent = false;
                    break;
                }
                dstIds.Add(dstFile.FileId);
            }

            if (!allPresent)
            {
                continue;
            }

            if (dstIds.Count != 1)
            {
                mismatches.Add(new VerificationMismatch(relPaths[0], "HardLinkBroken",
                    $"Hardlink group ({relPaths.Count} paths) split into {dstIds.Count} distinct FileIds in destination."));
            }
            else
            {
                hardLinkGroupsVerified++;
            }
        }

        // 4. Reparse point parity
        var reparseVerified = 0;
        var cleanSrcRoot = LongPathHelper.StripExtendedPrefix(srcRoot).TrimEnd('\\');
        var cleanDstRoot = LongPathHelper.StripExtendedPrefix(dstRoot).TrimEnd('\\');

        foreach (var (relPath, srcRp) in srcSnap.ReparsePoints)
        {
            if (!dstSnap.ReparsePoints.TryGetValue(relPath, out var dstRp))
            {
                mismatches.Add(new VerificationMismatch(relPath, "MissingReparsePoint",
                    $"Reparse point ({srcRp.Kind}) missing in destination."));
                continue;
            }

            if (srcRp.Kind != dstRp.Kind || srcRp.IsRelativeSymlink != dstRp.IsRelativeSymlink)
            {
                mismatches.Add(new VerificationMismatch(relPath, "ReparseKindMismatch",
                    $"Kind/Relative mismatch: source=({srcRp.Kind}, rel={srcRp.IsRelativeSymlink}), dest=({dstRp.Kind}, rel={dstRp.IsRelativeSymlink})."));
                continue;
            }

            var expectedTarget = srcRp.IsRelativeSymlink
                ? srcRp.PrintName
                : NormalizeExpectedTarget(ReparsePointHelper.StripNtPrefix(srcRp.SubstituteName), cleanSrcRoot, cleanDstRoot, options.RemapInternalAbsoluteLinks);
            var actualTarget = dstRp.IsRelativeSymlink
                ? dstRp.PrintName
                : ReparsePointHelper.StripNtPrefix(dstRp.SubstituteName);

            if (!string.Equals(expectedTarget, actualTarget, StringComparison.OrdinalIgnoreCase))
            {
                mismatches.Add(new VerificationMismatch(relPath, "ReparseTargetMismatch",
                    $"Reparse target mismatch: expected='{expectedTarget}', actual='{actualTarget}'."));
                continue;
            }

            reparseVerified++;
        }

        foreach (var relPath in dstSnap.ReparsePoints.Keys)
        {
            if (!srcSnap.ReparsePoints.ContainsKey(relPath))
            {
                mismatches.Add(new VerificationMismatch(relPath, "ExtraReparsePoint", "Unexpected reparse point in destination."));
            }
        }

        // 5. Optional SHA-256 content hash verification (hashing each unique FileId once)
        var filesHashed = 0;
        if (verifyContentHashes)
        {
            var hashedSourceFileIds = new HashSet<FileId128>();
            foreach (var (relPath, srcFile) in srcSnap.Files)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (!dstSnap.Files.ContainsKey(relPath))
                {
                    continue;
                }

                if (!srcFile.FileId.IsZero && !hashedSourceFileIds.Add(srcFile.FileId))
                {
                    continue;
                }

                var srcFull = LongPathHelper.CombineExtended(srcRoot, relPath);
                var dstFull = LongPathHelper.CombineExtended(dstRoot, relPath);

                var srcHash = ComputeSha256(srcFull);
                var dstHash = ComputeSha256(dstFull);
                filesHashed++;

                if (!srcHash.SequenceEqual(dstHash))
                {
                    mismatches.Add(new VerificationMismatch(relPath, "ContentHashMismatch",
                        $"SHA-256 mismatch: source={Convert.ToHexString(srcHash)}, dest={Convert.ToHexString(dstHash)}."));
                }
            }
        }

        sw.Stop();
        return new VerificationReport(
            Passed: mismatches.Count == 0,
            SourceDirectories: srcSnap.Directories.Count,
            DestinationDirectories: dstSnap.Directories.Count,
            SourceFiles: srcSnap.Files.Count,
            DestinationFiles: dstSnap.Files.Count,
            SourceLogicalBytes: srcSnap.TotalLogicalBytes,
            DestinationLogicalBytes: dstSnap.TotalLogicalBytes,
            HardLinkGroupsVerified: hardLinkGroupsVerified,
            ReparsePointsVerified: reparseVerified,
            AlternateDataStreamsVerified: adsVerified,
            FilesHashed: filesHashed,
            Duration: sw.Elapsed,
            Mismatches: mismatches);
    }

    private static string NormalizeExpectedTarget(string rawTarget, string srcRoot, string dstRoot, bool remap)
    {
        if (!remap) return rawTarget;
        if (rawTarget.Equals(srcRoot, StringComparison.OrdinalIgnoreCase)) return dstRoot;
        if (rawTarget.StartsWith(srcRoot + "\\", StringComparison.OrdinalIgnoreCase))
        {
            return dstRoot + rawTarget[srcRoot.Length..];
        }
        return rawTarget;
    }

    private static byte[] ComputeSha256(string extendedPath)
    {
        using var handle = Kernel32Native.CreateFileW(
            extendedPath,
            Kernel32Native.GenericRead,
            Kernel32Native.FileShareAll,
            nint.Zero,
            Kernel32Native.OpenExisting,
            Kernel32Native.FileFlagBackupSemantics | Kernel32Native.FileFlagSequentialScan,
            nint.Zero);

        if (handle.IsInvalid)
        {
            Win32ExceptionHelper.ThrowLastWin32Error("CreateFileW(VerifyHash)", extendedPath);
        }

        using var fs = new FileStream(handle, FileAccess.Read, bufferSize: 256 * 1024, isAsync: false);
        return SHA256.HashData(fs);
    }

    private static TreeSnapshot CaptureSnapshot(string normalizedRoot, MigrationOptions options, CancellationToken cancellationToken)
    {
        var dirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var files = new Dictionary<string, FileEntrySnapshot>(StringComparer.OrdinalIgnoreCase);
        var reparsePoints = new Dictionary<string, ReparsePointInfo>(StringComparer.OrdinalIgnoreCase);
        long totalLogicalBytes = 0;

        var queue = new Queue<(string Path, string RelPath, bool IsRoot)>();
        queue.Enqueue((normalizedRoot, string.Empty, true));

        while (queue.Count > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var (dir, relDir, isRoot) = queue.Dequeue();

            foreach (var entry in Directory.EnumerateFileSystemEntries(dir))
            {
                var name = Path.GetFileName(entry.TrimEnd('\\'));
                if (isRoot && options.EffectiveExcludedTopLevelDirectories.Contains(name))
                {
                    continue;
                }

                var relPath = string.IsNullOrEmpty(relDir) ? name : $"{relDir}\\{name}";
                var attrs = Kernel32Native.GetFileAttributesW(entry);
                if (attrs == uint.MaxValue) continue;

                var isDir = (attrs & Kernel32Native.FileAttributeDirectory) != 0;
                var isReparse = (attrs & Kernel32Native.FileAttributeReparsePoint) != 0;

                if (isReparse)
                {
                    reparsePoints[relPath] = ReparsePointHelper.ReadReparsePoint(entry, isDir);
                    continue;
                }

                if (isDir)
                {
                    dirs.Add(relPath);
                    queue.Enqueue((entry, relPath, false));
                }
                else
                {
                    var meta = FileMetadataHelper.ReadMetadata(entry, openReparsePoint: false);
                    var streams = options.PreserveAlternateDataStreams
                        ? AlternateDataStreamHelper.EnumerateNamedStreams(entry)
                            .ToDictionary(s => s.StreamName, s => s.SizeBytes, StringComparer.OrdinalIgnoreCase)
                        : new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);

                    files[relPath] = new FileEntrySnapshot(meta.FileId, meta.LogicalSizeBytes, meta.IsSparse, streams);
                    totalLogicalBytes += meta.LogicalSizeBytes;
                }
            }
        }

        return new TreeSnapshot(dirs, files, reparsePoints, totalLogicalBytes);
    }

    private sealed record FileEntrySnapshot(
        FileId128 FileId,
        long LogicalSize,
        bool IsSparse,
        Dictionary<string, long> NamedStreams);

    private sealed record TreeSnapshot(
        HashSet<string> Directories,
        Dictionary<string, FileEntrySnapshot> Files,
        Dictionary<string, ReparsePointInfo> ReparsePoints,
        long TotalLogicalBytes);
}
