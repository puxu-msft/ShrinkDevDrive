using System.Text;
using ShrinkDevDrive.Core.Migration;
using ShrinkDevDrive.Core.Native;
using ShrinkDevDrive.Tests.Infrastructure;

namespace ShrinkDevDrive.Tests;

[Trait(TestLayers.TraitName, TestLayers.Integration)]
public sealed class HighFidelityMigratorTests : IDisposable
{
    private readonly string _rootTemp;

    public HighFidelityMigratorTests()
    {
        _rootTemp = Path.Combine(Path.GetTempPath(), $"ShrinkDevDrive-MigTest-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_rootTemp);
    }

    public void Dispose()
    {
        CleanupDirectorySafe(_rootTemp);
    }

    [Fact]
    public void MigrateAndVerify_PreservesHardLinksSymlinksJunctionsAdsSparseAttributesTimestampsAndLongPaths()
    {
        var src = Path.Combine(_rootTemp, "src");
        var dst = Path.Combine(_rootTemp, "dst");
        Directory.CreateDirectory(src);

        // 1. Regular file + multiple hardlinks (simulating pnpm/git/nuget store dedup)
        var storeDir = Path.Combine(src, "store");
        var pkgA = Path.Combine(src, "pkgA");
        var pkgB = Path.Combine(src, "pkgB");
        Directory.CreateDirectory(storeDir);
        Directory.CreateDirectory(pkgA);
        Directory.CreateDirectory(pkgB);

        var masterFile = Path.Combine(storeDir, "blob-128k.bin");
        var payload = new byte[128 * 1024];
        for (var i = 0; i < payload.Length; i++) payload[i] = (byte)((i * 73 + 19) & 0xFF);
        File.WriteAllBytes(masterFile, payload);

        var hl1 = Path.Combine(pkgA, "blob-link1.bin");
        var hl2 = Path.Combine(pkgB, "blob-link2.bin");
        Assert.True(Kernel32Native.CreateHardLinkW(hl1, masterFile, nint.Zero));
        Assert.True(Kernel32Native.CreateHardLinkW(hl2, masterFile, nint.Zero));

        // 2. Named Alternate Data Stream (ADS)
        var adsFile = Path.Combine(src, "with-ads.txt");
        File.WriteAllText(adsFile, "primary-stream-content");
        File.WriteAllText(adsFile + ":Zone.Identifier:$DATA", "[ZoneTransfer]\r\nZoneId=3\r\n");
        File.WriteAllText(adsFile + ":custom.meta:$DATA", "shrink-dev-drive-meta");

        // 3. Sparse file (16 MiB logical size with only 2 small allocated islands)
        var sparseFile = Path.Combine(src, "sparse-16m.dat");
        CreateSparseTestFile(sparseFile, logicalSize: 16 * 1024 * 1024);

        // 4. Special attributes (Hidden + ReadOnly) and custom timestamps
        var roHiddenDir = Path.Combine(src, "special-dir");
        Directory.CreateDirectory(roHiddenDir);
        var roHiddenFile = Path.Combine(roHiddenDir, "secret.cfg");
        File.WriteAllText(roHiddenFile, "readonly+hidden");
        var customCreated = new DateTime(2023, 5, 14, 10, 20, 30, DateTimeKind.Utc);
        var customModified = new DateTime(2024, 11, 2, 18, 45, 0, DateTimeKind.Utc);
        File.SetCreationTimeUtc(roHiddenFile, customCreated);
        File.SetLastWriteTimeUtc(roHiddenFile, customModified);
        File.SetAttributes(roHiddenFile, FileAttributes.ReadOnly | FileAttributes.Hidden);
        Directory.SetLastWriteTimeUtc(roHiddenDir, customModified);
        File.SetAttributes(roHiddenDir, FileAttributes.ReadOnly | FileAttributes.Hidden);

        // 5. Deep path exceeding legacy 260-char MAX_PATH
        var longRel = string.Join("\\", Enumerable.Range(1, 12).Select(i => $"segment_{i:D2}_abcdefghijklmnop"));
        var longDirExt = LongPathHelper.ToExtendedPath(Path.Combine(src, longRel));
        Directory.CreateDirectory(longDirExt);
        var longFileExt = Path.Combine(longDirExt, "deep_payload_file.txt");
        File.WriteAllText(longFileExt, "long-path-content-ok");

        // 6. Reparse points: Junction + relative file symlink + relative dir symlink + absolute file symlink
        var junctionPath = Path.Combine(src, "pkgA-junction");
        ReparsePointHelper.CreateJunction(junctionPath, pkgA);

        var symlinksCreated = false;
        var relFileSym = Path.Combine(src, "rel-file-link.bin");
        var relDirSym = Path.Combine(src, "rel-dir-link");
        var absFileSym = Path.Combine(src, "abs-file-link.txt");
        if (Kernel32Native.CreateSymbolicLinkW(relFileSym, @"store\blob-128k.bin", Kernel32Native.SymbolicLinkFlagAllowUnprivilegedCreate))
        {
            Assert.True(Kernel32Native.CreateSymbolicLinkW(relDirSym, "pkgB",
                Kernel32Native.SymbolicLinkFlagDirectory | Kernel32Native.SymbolicLinkFlagAllowUnprivilegedCreate));
            Assert.True(Kernel32Native.CreateSymbolicLinkW(absFileSym, adsFile,
                Kernel32Native.SymbolicLinkFlagAllowUnprivilegedCreate));
            symlinksCreated = true;
        }

        // 7. Excluded top-level system folder should be skipped
        var excludedDir = Path.Combine(src, "$RECYCLE.BIN");
        Directory.CreateDirectory(excludedDir);
        File.WriteAllText(Path.Combine(excludedDir, "ignored.txt"), "should-not-copy");

        // Act: Migrate + Verify with SHA-256
        var options = new MigrationOptions(
            PreserveAcls: true,
            PreserveOwner: false,
            PreserveAlternateDataStreams: true,
            PreserveSparseFiles: true,
            PreserveTimestamps: true,
            PreserveAttributes: true,
            RemapInternalAbsoluteLinks: true);

        var progressEvents = new List<MigrationProgress>();
        var migrator = new HighFidelityMigrator();
        var report = migrator.Migrate(src, dst, options, new SyncProgress<MigrationProgress>(progressEvents.Add));

        var verifier = new MigrationVerifier();
        var verify = verifier.Verify(src, dst, options, verifyContentHashes: true);

        // Assert: Verification passes 100%
        Assert.True(verify.Passed, string.Join(Environment.NewLine, verify.Mismatches.Select(m => $"{m.Category}@{m.RelativePath}: {m.Details}")));
        Assert.Equal(2, report.HardLinksCreated);
        Assert.Equal(1, verify.HardLinkGroupsVerified);
        Assert.Equal(1, report.SparseFilesPreserved);
        Assert.Equal(2, report.AlternateDataStreamsCopied);
        Assert.Equal(2, verify.AlternateDataStreamsVerified);
        Assert.True(progressEvents.Count > 0);
        Assert.Equal(MigrationPhase.Completed, progressEvents[^1].Phase);

        // Excluded system folder must NOT exist in destination
        Assert.False(Directory.Exists(Path.Combine(dst, "$RECYCLE.BIN")));

        // Verify hardlink 128-bit FileId deduplication in destination
        var dstMasterMeta = FileMetadataHelper.ReadMetadata(LongPathHelper.ToExtendedPath(Path.Combine(dst, "store", "blob-128k.bin")), false);
        var dstHl1Meta = FileMetadataHelper.ReadMetadata(LongPathHelper.ToExtendedPath(Path.Combine(dst, "pkgA", "blob-link1.bin")), false);
        var dstHl2Meta = FileMetadataHelper.ReadMetadata(LongPathHelper.ToExtendedPath(Path.Combine(dst, "pkgB", "blob-link2.bin")), false);
        Assert.Equal(dstMasterMeta.FileId, dstHl1Meta.FileId);
        Assert.Equal(dstMasterMeta.FileId, dstHl2Meta.FileId);
        Assert.Equal(3u, dstMasterMeta.NumberOfLinks);

        // Verify physical bytes written was much smaller than logical bytes (due to sparse + hardlink dedup!)
        Assert.True(report.PhysicalBytesWritten < report.TotalLogicalBytes / 4,
            $"Expected sparse + hardlink dedup savings: written={report.PhysicalBytesWritten}, logical={report.TotalLogicalBytes}");

        // Verify sparse file remains sparse and has much smaller allocation size than 16 MiB
        var dstSparseMeta = FileMetadataHelper.ReadMetadata(LongPathHelper.ToExtendedPath(Path.Combine(dst, "sparse-16m.dat")), false);
        Assert.True(dstSparseMeta.IsSparse);
        Assert.Equal(16 * 1024 * 1024, dstSparseMeta.LogicalSizeBytes);
        Assert.True(dstSparseMeta.AllocationSizeBytes < 2 * 1024 * 1024, $"Expected sparse allocation < 2 MiB, got {dstSparseMeta.AllocationSizeBytes}");

        // Verify ADS content
        Assert.Equal("[ZoneTransfer]\r\nZoneId=3\r\n", File.ReadAllText(Path.Combine(dst, "with-ads.txt") + ":Zone.Identifier:$DATA"));
        Assert.Equal("shrink-dev-drive-meta", File.ReadAllText(Path.Combine(dst, "with-ads.txt") + ":custom.meta:$DATA"));

        // Verify attributes & timestamps (file & directory)
        var dstRoFile = Path.Combine(dst, "special-dir", "secret.cfg");
        var dstRoAttrs = File.GetAttributes(dstRoFile);
        Assert.True(dstRoAttrs.HasFlag(FileAttributes.ReadOnly));
        Assert.True(dstRoAttrs.HasFlag(FileAttributes.Hidden));
        Assert.Equal(customCreated, File.GetCreationTimeUtc(dstRoFile));
        Assert.Equal(customModified, File.GetLastWriteTimeUtc(dstRoFile));

        var dstRoDir = Path.Combine(dst, "special-dir");
        Assert.True(File.GetAttributes(dstRoDir).HasFlag(FileAttributes.ReadOnly));
        Assert.True(File.GetAttributes(dstRoDir).HasFlag(FileAttributes.Hidden));
        Assert.Equal(customModified, Directory.GetLastWriteTimeUtc(dstRoDir));

        // Verify Junction target was remapped cleanly and not dereferenced into duplicate files
        var dstJunctionInfo = ReparsePointHelper.ReadReparsePoint(LongPathHelper.ToExtendedPath(Path.Combine(dst, "pkgA-junction")), isDirectory: true);
        Assert.Equal(ReparseKind.Junction, dstJunctionInfo.Kind);
        Assert.Equal(Path.Combine(dst, "pkgA"), ReparsePointHelper.StripNtPrefix(dstJunctionInfo.SubstituteName), ignoreCase: true);

        if (symlinksCreated)
        {
            Assert.Equal(4, report.ReparsePointsCopied);
            Assert.Equal(4, verify.ReparsePointsVerified);

            var dstRelSym = ReparsePointHelper.ReadReparsePoint(LongPathHelper.ToExtendedPath(Path.Combine(dst, "rel-file-link.bin")), isDirectory: false);
            Assert.Equal(ReparseKind.FileSymlink, dstRelSym.Kind);
            Assert.True(dstRelSym.IsRelativeSymlink);
            Assert.Equal(@"store\blob-128k.bin", dstRelSym.PrintName);

            var dstAbsSym = ReparsePointHelper.ReadReparsePoint(LongPathHelper.ToExtendedPath(Path.Combine(dst, "abs-file-link.txt")), isDirectory: false);
            Assert.Equal(ReparseKind.FileSymlink, dstAbsSym.Kind);
            Assert.False(dstAbsSym.IsRelativeSymlink);
            Assert.Equal(Path.Combine(dst, "with-ads.txt"), ReparsePointHelper.StripNtPrefix(dstAbsSym.SubstituteName), ignoreCase: true);
        }
        else
        {
            Assert.Equal(1, report.ReparsePointsCopied);
            Assert.Equal(1, verify.ReparsePointsVerified);
        }

        // Verify long path content
        var dstLongFileExt = LongPathHelper.ToExtendedPath(Path.Combine(dst, longRel, "deep_payload_file.txt"));
        Assert.Equal("long-path-content-ok", File.ReadAllText(dstLongFileExt));
    }

    [Fact]
    public void Verifier_DetectsBrokenHardLinkAndContentTampering()
    {
        var src = Path.Combine(_rootTemp, "tamper-src");
        var dst = Path.Combine(_rootTemp, "tamper-dst");
        Directory.CreateDirectory(src);

        var f1 = Path.Combine(src, "a.bin");
        var f2 = Path.Combine(src, "b.bin");
        File.WriteAllText(f1, "hello-world-12345", Encoding.UTF8);
        Assert.True(Kernel32Native.CreateHardLinkW(f2, f1, nint.Zero));

        var migrator = new HighFidelityMigrator();
        migrator.Migrate(src, dst);

        // Break hardlink in dst by replacing b.bin with an independent copy having altered content
        File.Delete(Path.Combine(dst, "b.bin"));
        File.WriteAllText(Path.Combine(dst, "b.bin"), "hello-world-99999", Encoding.UTF8);

        var verifier = new MigrationVerifier();
        var verify = verifier.Verify(src, dst, verifyContentHashes: true);

        Assert.False(verify.Passed);
        Assert.Contains(verify.Mismatches, m => m.Category == "HardLinkBroken");
    }

    private static void CreateSparseTestFile(string path, long logicalSize)
    {
        using var handle = Kernel32Native.CreateFileW(
            LongPathHelper.ToExtendedPath(path),
            Kernel32Native.GenericWrite,
            Kernel32Native.FileShareRead,
            nint.Zero,
            Kernel32Native.CreateAlways,
            Kernel32Native.FileAttributeNormal,
            nint.Zero);
        Assert.False(handle.IsInvalid);

        FileMetadataHelper.SetSparse(handle, path);
        using var fs = new FileStream(handle, FileAccess.Write, bufferSize: 4096, isAsync: false);
        fs.SetLength(logicalSize);

        var header = Encoding.ASCII.GetBytes("SPARSE-HEAD-BLOCK");
        fs.Seek(0, SeekOrigin.Begin);
        fs.Write(header);

        var tail = Encoding.ASCII.GetBytes("SPARSE-TAIL-BLOCK");
        fs.Seek(logicalSize - tail.Length, SeekOrigin.Begin);
        fs.Write(tail);
    }

    private static void CleanupDirectorySafe(string root)
    {
        if (!Directory.Exists(root)) return;
        try
        {
            DeleteDirectoryPostOrder(LongPathHelper.ToExtendedPath(root));
        }
        catch
        {
            // Best-effort cleanup for temp files.
        }
    }

    private static void DeleteDirectoryPostOrder(string extDir)
    {
        foreach (var entry in Directory.EnumerateFileSystemEntries(extDir))
        {
            var attrs = Kernel32Native.GetFileAttributesW(entry);
            if (attrs == uint.MaxValue) continue;

            var isDir = (attrs & Kernel32Native.FileAttributeDirectory) != 0;
            var isReparse = (attrs & Kernel32Native.FileAttributeReparsePoint) != 0;

            if ((attrs & Kernel32Native.FileAttributeReadOnly) != 0)
            {
                Kernel32Native.SetFileAttributesW(entry, attrs & ~Kernel32Native.FileAttributeReadOnly);
            }

            if (isDir && !isReparse)
            {
                DeleteDirectoryPostOrder(entry);
            }
            else if (isDir)
            {
                Directory.Delete(entry, recursive: false);
            }
            else
            {
                File.Delete(entry);
            }
        }

        var dirAttrs = Kernel32Native.GetFileAttributesW(extDir);
        if (dirAttrs != uint.MaxValue && (dirAttrs & Kernel32Native.FileAttributeReadOnly) != 0)
        {
            Kernel32Native.SetFileAttributesW(extDir, dirAttrs & ~Kernel32Native.FileAttributeReadOnly);
        }
        Directory.Delete(extDir, recursive: false);
    }

    private sealed class SyncProgress<T>(Action<T> handler) : IProgress<T>
    {
        public void Report(T value) => handler(value);
    }
}
