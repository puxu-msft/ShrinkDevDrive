using System.Diagnostics;
using ShrinkDevDrive.Core.Native;

namespace ShrinkDevDrive.Core.Migration;

public sealed class HighFidelityMigrator
{
    public MigrationReport Migrate(
        string sourceRoot,
        string destinationRoot,
        MigrationOptions? options = null,
        IProgress<MigrationProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourceRoot);
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationRoot);
        options ??= new MigrationOptions();

        var srcRoot = LongPathHelper.NormalizeRoot(sourceRoot);
        var dstRoot = LongPathHelper.NormalizeRoot(destinationRoot);

        if (!Directory.Exists(srcRoot))
        {
            throw new DirectoryNotFoundException($"Source directory does not exist: {sourceRoot}");
        }

        Directory.CreateDirectory(dstRoot);

        var sw = Stopwatch.StartNew();
        var privileges = PrivilegeManager.TryEnableMigrationPrivileges();
        var warnings = new List<MigrationWarning>();

        // Pass 1: Scan source tree without following reparse points so we have exact totals for progress.
        var scanStats = ScanTree(srcRoot, options, progress, cancellationToken);

        // Pass 2: Deterministic migration.
        var copyBuffer = new byte[Math.Max(64 * 1024, options.BufferSizeBytes)];
        var hardLinkTable = new Dictionary<FileId128, string>();
        var dirFinalizeStack = new Stack<(string SrcPath, string DstPath, string RelPath, NativeFileMetadata Meta)>();

        long dirsCopied = 0;
        long uniqueFilesCopied = 0;
        long hardLinksCreated = 0;
        long reparsePointsCopied = 0;
        long adsCopied = 0;
        long sparseFilesPreserved = 0;
        long logicalBytes = 0;
        long physicalBytesWritten = 0;
        long filesProcessed = 0;
        var lastProgressTicks = Stopwatch.GetTimestamp();

        var remapSrc = options.RemapInternalAbsoluteLinks ? srcRoot : null;
        var remapDst = options.RemapInternalAbsoluteLinks ? dstRoot : null;

        var pendingDirs = new Queue<(string SrcDir, string RelDir, bool IsRoot)>();
        pendingDirs.Enqueue((srcRoot, string.Empty, true));

        while (pendingDirs.Count > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var (currentSrcDir, currentRelDir, isRoot) = pendingDirs.Dequeue();

            IEnumerable<string> entries;
            try
            {
                entries = Directory.EnumerateFileSystemEntries(currentSrcDir);
            }
            catch (Exception ex)
            {
                if (options.StrictMode) throw;
                warnings.Add(new MigrationWarning(currentRelDir, "Enumeration", ex.Message));
                continue;
            }

            foreach (var srcEntryPath in entries)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var name = Path.GetFileName(srcEntryPath.TrimEnd('\\'));
                if (isRoot && options.EffectiveExcludedTopLevelDirectories.Contains(name))
                {
                    continue;
                }

                var relPath = string.IsNullOrEmpty(currentRelDir) ? name : $"{currentRelDir}\\{name}";
                var dstEntryPath = LongPathHelper.CombineExtended(dstRoot, relPath);

                var attrs = Kernel32Native.GetFileAttributesW(srcEntryPath);
                if (attrs == uint.MaxValue)
                {
                    if (options.StrictMode)
                    {
                        Win32ExceptionHelper.ThrowLastWin32Error(nameof(Kernel32Native.GetFileAttributesW), srcEntryPath);
                    }
                    warnings.Add(new MigrationWarning(relPath, "Attributes", "Failed to read file attributes."));
                    continue;
                }

                var isDir = (attrs & Kernel32Native.FileAttributeDirectory) != 0;
                var isReparse = (attrs & Kernel32Native.FileAttributeReparsePoint) != 0;

                if (isReparse)
                {
                    var meta = FileMetadataHelper.ReadMetadata(srcEntryPath, openReparsePoint: true);
                    var rpInfo = ReparsePointHelper.ReadReparsePoint(srcEntryPath, isDir);

                    try
                    {
                        ReparsePointHelper.CreateReparsePoint(dstEntryPath, rpInfo, remapSrc, remapDst);
                        FileMetadataHelper.ApplyTimestampsAndAttributes(
                            dstEntryPath,
                            meta,
                            options.PreserveTimestamps,
                            options.PreserveAttributes,
                            openReparsePoint: true);
                        reparsePointsCopied++;
                        filesProcessed++;
                    }
                    catch (Exception ex)
                    {
                        if (options.StrictMode) throw;
                        warnings.Add(new MigrationWarning(relPath, "ReparsePoint", $"Failed to recreate {rpInfo.Kind}: {ex.Message}"));
                    }

                    ReportProgressThrottled(progress, ref lastProgressTicks, MigrationPhase.Copying,
                        dirsCopied, scanStats.Directories, filesProcessed, scanStats.FilesAndReparsePoints,
                        hardLinksCreated, reparsePointsCopied, logicalBytes, scanStats.TotalBytes, relPath);
                    continue;
                }

                if (isDir)
                {
                    var meta = FileMetadataHelper.ReadMetadata(srcEntryPath, openReparsePoint: false);
                    Directory.CreateDirectory(dstEntryPath);

                    if (options.PreserveAlternateDataStreams)
                    {
                        adsCopied += AlternateDataStreamHelper.CopyNamedStreams(
                            srcEntryPath, dstEntryPath, copyBuffer, relPath, warnings, options.StrictMode);
                    }

                    dirFinalizeStack.Push((srcEntryPath, dstEntryPath, relPath, meta));
                    pendingDirs.Enqueue((srcEntryPath, relPath, false));
                    dirsCopied++;

                    ReportProgressThrottled(progress, ref lastProgressTicks, MigrationPhase.Copying,
                        dirsCopied, scanStats.Directories, filesProcessed, scanStats.FilesAndReparsePoints,
                        hardLinksCreated, reparsePointsCopied, logicalBytes, scanStats.TotalBytes, relPath);
                    continue;
                }

                // Regular file
                CopyOrHardLinkFile(
                    srcEntryPath,
                    dstEntryPath,
                    relPath,
                    options,
                    copyBuffer,
                    hardLinkTable,
                    warnings,
                    ref uniqueFilesCopied,
                    ref hardLinksCreated,
                    ref adsCopied,
                    ref sparseFilesPreserved,
                    ref logicalBytes,
                    ref physicalBytesWritten);

                filesProcessed++;
                ReportProgressThrottled(progress, ref lastProgressTicks, MigrationPhase.Copying,
                    dirsCopied, scanStats.Directories, filesProcessed, scanStats.FilesAndReparsePoints,
                    hardLinksCreated, reparsePointsCopied, logicalBytes, scanStats.TotalBytes, relPath);
            }
        }

        // Pass 3: Finalize directories in reverse depth order so child creation never clobbers directory timestamps or ReadOnly flags.
        progress?.Report(new MigrationProgress(
            MigrationPhase.FinalizingDirectories,
            dirsCopied, scanStats.Directories, filesProcessed, scanStats.FilesAndReparsePoints,
            hardLinksCreated, reparsePointsCopied, logicalBytes, scanStats.TotalBytes, string.Empty));

        while (dirFinalizeStack.Count > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var (srcDir, dstDir, relPath, meta) = dirFinalizeStack.Pop();

            if (options.PreserveAcls)
            {
                FileMetadataHelper.CopyAclBestEffort(srcDir, dstDir, options.PreserveOwner, relPath, warnings, options.StrictMode);
            }

            FileMetadataHelper.ApplyTimestampsAndAttributes(
                dstDir,
                meta,
                options.PreserveTimestamps,
                options.PreserveAttributes,
                openReparsePoint: false);
        }

        sw.Stop();
        progress?.Report(new MigrationProgress(
            MigrationPhase.Completed,
            dirsCopied, scanStats.Directories, filesProcessed, scanStats.FilesAndReparsePoints,
            hardLinksCreated, reparsePointsCopied, logicalBytes, scanStats.TotalBytes, string.Empty));

        return new MigrationReport(
            SourceRoot: LongPathHelper.StripExtendedPrefix(srcRoot),
            DestinationRoot: LongPathHelper.StripExtendedPrefix(dstRoot),
            Privileges: privileges,
            DirectoriesCopied: dirsCopied,
            UniqueFilesCopied: uniqueFilesCopied,
            HardLinksCreated: hardLinksCreated,
            ReparsePointsCopied: reparsePointsCopied,
            AlternateDataStreamsCopied: adsCopied,
            SparseFilesPreserved: sparseFilesPreserved,
            TotalLogicalBytes: logicalBytes,
            PhysicalBytesWritten: physicalBytesWritten,
            Duration: sw.Elapsed,
            Warnings: warnings);
    }

    private static void CopyOrHardLinkFile(
        string srcPath,
        string dstPath,
        string relPath,
        MigrationOptions options,
        byte[] copyBuffer,
        Dictionary<FileId128, string> hardLinkTable,
        List<MigrationWarning> warnings,
        ref long uniqueFilesCopied,
        ref long hardLinksCreated,
        ref long adsCopied,
        ref long sparseFilesPreserved,
        ref long logicalBytes,
        ref long physicalBytesWritten)
    {
        using var srcHandle = Kernel32Native.CreateFileW(
            srcPath,
            Kernel32Native.GenericRead,
            Kernel32Native.FileShareAll,
            nint.Zero,
            Kernel32Native.OpenExisting,
            Kernel32Native.FileFlagBackupSemantics | Kernel32Native.FileFlagSequentialScan,
            nint.Zero);

        if (srcHandle.IsInvalid)
        {
            Win32ExceptionHelper.ThrowLastWin32Error("CreateFileW(SourceFile)", srcPath);
        }

        var meta = FileMetadataHelper.ReadMetadataFromHandle(srcHandle, srcPath);

        // Preserve hardlinks via 128-bit FileId (works on both ReFS and NTFS).
        if (meta.NumberOfLinks > 1 && !meta.FileId.IsZero)
        {
            if (hardLinkTable.TryGetValue(meta.FileId, out var existingDestPath))
            {
                if (!Kernel32Native.CreateHardLinkW(dstPath, existingDestPath, nint.Zero))
                {
                    Win32ExceptionHelper.ThrowLastWin32Error(nameof(Kernel32Native.CreateHardLinkW), $"{dstPath} -> {existingDestPath}");
                }

                hardLinksCreated++;
                logicalBytes += meta.LogicalSizeBytes;
                return;
            }
        }

        // First occurrence (or single-link file): write file contents.
        using (var dstHandle = Kernel32Native.CreateFileW(
            dstPath,
            Kernel32Native.GenericWrite,
            Kernel32Native.FileShareRead,
            nint.Zero,
            Kernel32Native.CreateAlways,
            Kernel32Native.FileAttributeNormal | Kernel32Native.FileFlagBackupSemantics,
            nint.Zero))
        {
            if (dstHandle.IsInvalid)
            {
                Win32ExceptionHelper.ThrowLastWin32Error("CreateFileW(DestFile)", dstPath);
            }

            if (meta.IsSparse && options.PreserveSparseFiles)
            {
                FileMetadataHelper.SetSparse(dstHandle, dstPath);
                var ranges = FileMetadataHelper.QueryAllocatedRanges(srcHandle, meta.LogicalSizeBytes, srcPath);
                using var srcFs = new FileStream(srcHandle, FileAccess.Read, bufferSize: 4096, isAsync: false);
                using var dstFs = new FileStream(dstHandle, FileAccess.Write, bufferSize: 4096, isAsync: false);
                dstFs.SetLength(meta.LogicalSizeBytes);

                foreach (var (offset, length) in ranges)
                {
                    srcFs.Seek(offset, SeekOrigin.Begin);
                    dstFs.Seek(offset, SeekOrigin.Begin);
                    var remaining = length;
                    while (remaining > 0)
                    {
                        var toRead = (int)Math.Min(copyBuffer.Length, remaining);
                        var read = srcFs.Read(copyBuffer, 0, toRead);
                        if (read <= 0) break;
                        dstFs.Write(copyBuffer, 0, read);
                        remaining -= read;
                        physicalBytesWritten += read;
                    }
                }

                sparseFilesPreserved++;
            }
            else
            {
                using var srcFs = new FileStream(srcHandle, FileAccess.Read, bufferSize: 4096, isAsync: false);
                using var dstFs = new FileStream(dstHandle, FileAccess.Write, bufferSize: 4096, isAsync: false);
                int read;
                while ((read = srcFs.Read(copyBuffer, 0, copyBuffer.Length)) > 0)
                {
                    dstFs.Write(copyBuffer, 0, read);
                    physicalBytesWritten += read;
                }
            }
        }

        if (options.PreserveAlternateDataStreams)
        {
            adsCopied += AlternateDataStreamHelper.CopyNamedStreams(
                srcPath, dstPath, copyBuffer, relPath, warnings, options.StrictMode);
        }

        if (options.PreserveAcls)
        {
            FileMetadataHelper.CopyAclBestEffort(srcPath, dstPath, options.PreserveOwner, relPath, warnings, options.StrictMode);
        }

        // Apply timestamps and attributes (including ReadOnly/Hidden/System) last.
        FileMetadataHelper.ApplyTimestampsAndAttributes(
            dstPath,
            meta,
            options.PreserveTimestamps,
            options.PreserveAttributes,
            openReparsePoint: false);

        if (meta.NumberOfLinks > 1 && !meta.FileId.IsZero)
        {
            hardLinkTable[meta.FileId] = dstPath;
        }

        uniqueFilesCopied++;
        logicalBytes += meta.LogicalSizeBytes;
    }

    private static (long Directories, long FilesAndReparsePoints, long TotalBytes) ScanTree(
        string srcRoot,
        MigrationOptions options,
        IProgress<MigrationProgress>? progress,
        CancellationToken cancellationToken)
    {
        long dirs = 0;
        long files = 0;
        long bytes = 0;
        var queue = new Queue<(string Path, bool IsRoot)>();
        queue.Enqueue((srcRoot, true));

        while (queue.Count > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var (dir, isRoot) = queue.Dequeue();

            IEnumerable<string> entries;
            try
            {
                entries = Directory.EnumerateFileSystemEntries(dir);
            }
            catch
            {
                continue;
            }

            foreach (var entry in entries)
            {
                var name = Path.GetFileName(entry.TrimEnd('\\'));
                if (isRoot && options.EffectiveExcludedTopLevelDirectories.Contains(name))
                {
                    continue;
                }

                var attrs = Kernel32Native.GetFileAttributesW(entry);
                if (attrs == uint.MaxValue)
                {
                    continue;
                }

                var isDir = (attrs & Kernel32Native.FileAttributeDirectory) != 0;
                var isReparse = (attrs & Kernel32Native.FileAttributeReparsePoint) != 0;

                if (isReparse)
                {
                    files++;
                    continue;
                }

                if (isDir)
                {
                    dirs++;
                    queue.Enqueue((entry, false));
                }
                else
                {
                    files++;
                    try
                    {
                        var meta = FileMetadataHelper.ReadMetadata(entry, openReparsePoint: false);
                        bytes += meta.LogicalSizeBytes;
                    }
                    catch
                    {
                        // Ignore unreadable size during scan; Pass 2 will handle or report.
                    }
                }
            }
        }

        progress?.Report(new MigrationProgress(
            MigrationPhase.Scanning,
            0, dirs, 0, files, 0, 0, 0, bytes, string.Empty));

        return (dirs, files, bytes);
    }

    private static void ReportProgressThrottled(
        IProgress<MigrationProgress>? progress,
        ref long lastTicks,
        MigrationPhase phase,
        long dirs, long totalDirs,
        long files, long totalFiles,
        long hardLinks, long reparsePoints,
        long bytes, long totalBytes,
        string currentPath)
    {
        if (progress is null) return;
        var now = Stopwatch.GetTimestamp();
        if ((now - lastTicks) < Stopwatch.Frequency / 10) // ~100ms throttle
        {
            return;
        }

        lastTicks = now;
        progress.Report(new MigrationProgress(
            phase, dirs, totalDirs, files, totalFiles,
            hardLinks, reparsePoints, bytes, totalBytes, currentPath));
    }
}
