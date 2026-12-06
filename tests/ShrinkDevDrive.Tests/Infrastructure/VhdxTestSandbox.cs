using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;
using ShrinkDevDrive.Core.Migration;
using ShrinkDevDrive.Core.Native;
using ShrinkDevDrive.Core.VirtualDisk;
using ShrinkDevDrive.Core.Volume;

namespace ShrinkDevDrive.Tests.Infrastructure;

public sealed record DeveloperPayloadExpectation(
    string MasterSha256Hex,
    string AdsPrimaryContent,
    string AdsZoneContent,
    string AdsCustomContent,
    string DeepRelativePath,
    string DeepFileContent,
    DateTime CustomCreatedUtc,
    DateTime CustomModifiedUtc,
    bool SymlinksCreated,
    string? ExpectedJunctionTarget);

public sealed record CliProcessResult(int ExitCode, string StdOut, string StdErr);

/// <summary>
/// Strict isolated sandbox for real VHDX L2/L3 tests. Every created VHDX, folder mount point,
/// and AutoAttachVirtualDisks test registry entry lives strictly under a unique %TEMP% directory
/// and is deterministically detached, unmounted, and deleted on Dispose.
/// </summary>
public sealed class VhdxTestSandbox : IDisposable
{
    private const string AutoAttachRegistryPath = @"SYSTEM\CurrentControlSet\Control\AutoAttachVirtualDisks";

    private readonly List<string> _trackedVhdxPaths = [];
    private readonly List<string> _trackedMountPoints = [];
    private bool _touchedAutoAttachRegistry;

    public string RootDirectory { get; }
    public VirtualDiskService VhdxService { get; } = new();
    public VolumeService VolumeService { get; } = new();

    public VhdxTestSandbox(string scenarioPrefix)
    {
        RootDirectory = Path.Combine(
            Path.GetTempPath(),
            $"ShrinkDevDrive-{scenarioPrefix}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(RootDirectory);
    }

    public static bool WaitUntil(Func<bool> predicate, int timeoutMs = 5000, int pollIntervalMs = 25)
    {
        var deadline = Environment.TickCount64 + Math.Max(pollIntervalMs, timeoutMs);
        while (true)
        {
            if (predicate())
            {
                return true;
            }
            if (Environment.TickCount64 >= deadline)
            {
                return false;
            }
            Thread.Sleep(pollIntervalMs);
        }
    }

    public uint WaitForDiskReady(string physicalPath, int timeoutMs = 5000)
    {
        uint diskNum = 0;
        var ready = WaitUntil(() =>
        {
            try
            {
                using var h = Kernel32Native.CreateFileW(
                    physicalPath,
                    0,
                    Kernel32Native.FileShareRead | Kernel32Native.FileShareWrite,
                    nint.Zero,
                    Kernel32Native.OpenExisting,
                    0,
                    nint.Zero);
                if (h.IsInvalid)
                {
                    return false;
                }
                diskNum = VolumeService.ParseDiskNumber(physicalPath);
                return true;
            }
            catch
            {
                return false;
            }
        }, timeoutMs, pollIntervalMs: 25);

        return ready ? diskNum : VolumeService.ParseDiskNumber(physicalPath);
    }

    public VolumeInfo WaitForVolumeReady(uint diskNumber, bool queryDevDrive = false, int timeoutMs = 5000)
    {
        VolumeInfo? found = null;
        WaitUntil(() =>
        {
            try
            {
                var vols = VolumeService.EnumerateVolumesForDisk(diskNumber, queryDevDrive: false);
                found = vols.FirstOrDefault(v => !string.IsNullOrEmpty(v.FileSystem));
                return found is not null;
            }
            catch
            {
                return false;
            }
        }, timeoutMs, pollIntervalMs: 25);

        found ??= VolumeService.EnumerateVolumesForDisk(diskNumber, queryDevDrive: false).First();
        if (queryDevDrive)
        {
            return VolumeService.GetVolumeInfo(found.VolumeGuidPath, queryDevDrive: true) ?? found;
        }
        return found;
    }

    public VolumeInfo AttachAndWaitForVolume(
        string vhdxPath,
        VirtualDiskAttachOptions? options = null,
        bool queryDevDrive = false,
        int timeoutMs = 5000)
    {
        var phys = VhdxService.Attach(vhdxPath, options ?? new VirtualDiskAttachOptions(
            ReadOnly: false,
            NoDriveLetter: true,
            PermanentLifetime: true));
        var diskNum = WaitForDiskReady(phys, timeoutMs);
        return WaitForVolumeReady(diskNum, queryDevDrive: queryDevDrive, timeoutMs: timeoutMs);
    }

    public void WaitForMountPointReady(string mountPath, int timeoutMs = 5000)
    {
        var normalized = mountPath.EndsWith('\\') ? mountPath : mountPath + "\\";
        var labelBuf = new char[260];
        var fsBuf = new char[64];
        WaitUntil(() =>
            Kernel32Native.GetVolumeInformationW(
                normalized,
                labelBuf,
                (uint)labelBuf.Length,
                out _,
                out _,
                out _,
                fsBuf,
                (uint)fsBuf.Length)
            && fsBuf[0] != '\0',
            timeoutMs,
            pollIntervalMs: 25);
    }

    public void AddMountPointAndWait(string mountPath, string volumeGuidPath, int timeoutMs = 5000)
    {
        var normalized = mountPath.EndsWith('\\') ? mountPath : mountPath + "\\";
        Directory.CreateDirectory(normalized);
        VolumeService.AddMountPoint(normalized, volumeGuidPath);
        if (!_trackedMountPoints.Contains(normalized, StringComparer.OrdinalIgnoreCase))
        {
            _trackedMountPoints.Add(normalized);
        }
        WaitForMountPointReady(normalized, timeoutMs);
    }

    public void DetachAndWait(string vhdxPath, int timeoutMs = 5000)
    {
        Exception? lastEx = null;
        var detachedCallOk = WaitUntil(() =>
        {
            try
            {
                if (VhdxService.GetAttachStatus(vhdxPath).IsConfirmedDetached)
                {
                    return true;
                }
                VhdxService.Detach(vhdxPath);
                return true;
            }
            catch (Exception ex)
            {
                lastEx = ex;
                return false;
            }
        }, timeoutMs: Math.Min(timeoutMs, 2500), pollIntervalMs: 30);

        if (!detachedCallOk && lastEx is not null && !VhdxService.GetAttachStatus(vhdxPath).IsConfirmedDetached)
        {
            throw lastEx;
        }

        WaitUntil(() =>
        {
            if (!VhdxService.GetAttachStatus(vhdxPath).IsConfirmedDetached)
            {
                return false;
            }
            if (!File.Exists(vhdxPath))
            {
                return true;
            }
            try
            {
                using var fs = new FileStream(vhdxPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                return true;
            }
            catch
            {
                return false;
            }
        }, timeoutMs, pollIntervalMs: 25);
    }

    public static ulong QueryVolumeFreeBytes(string volumeRoot)
    {
        var normalized = volumeRoot.EndsWith('\\') ? volumeRoot : volumeRoot + "\\";
        return Kernel32Native.GetDiskFreeSpaceExW(normalized, out _, out _, out var freeBytes)
            ? freeBytes
            : 0UL;
    }

    /// <summary>
    /// Waits for ReFS asynchronous extent deallocation to reflect freed space instead of sleeping blindly.
    /// </summary>
    public static void WaitForReFsFreeSpaceCommit(
        string volumeRoot,
        ulong freeBytesBeforeDelete,
        ulong expectedReclaimedBytes,
        int timeoutMs = 3000)
    {
        var targetFreeBytes = freeBytesBeforeDelete + (ulong)(expectedReclaimedBytes * 0.85);
        WaitUntil(() => QueryVolumeFreeBytes(volumeRoot) >= targetFreeBytes, timeoutMs, pollIntervalMs: 25);
    }

    public string GetVhdxPath(string fileName)
    {
        var path = Path.Combine(RootDirectory, fileName);
        if (!_trackedVhdxPaths.Contains(path, StringComparer.OrdinalIgnoreCase))
        {
            _trackedVhdxPaths.Add(path);
        }
        return path;
    }

    public string CreateFolderMountPoint(string folderName)
    {
        var path = Path.Combine(RootDirectory, folderName);
        Directory.CreateDirectory(path);
        var normalized = path.EndsWith('\\') ? path : path + "\\";
        if (!_trackedMountPoints.Contains(normalized, StringComparer.OrdinalIgnoreCase))
        {
            _trackedMountPoints.Add(normalized);
        }
        return normalized;
    }

    public VolumeInfo CreateFormattedVhdx(
        string vhdxPath,
        ulong virtualSizeBytes,
        TargetFileSystemKind fileSystemKind,
        string label,
        bool leaveAttached = true,
        string? folderMountPoint = null,
        bool registerAtBoot = false,
        uint? allocationUnitSizeBytes = null)
    {
        if (!_trackedVhdxPaths.Contains(vhdxPath, StringComparer.OrdinalIgnoreCase))
        {
            _trackedVhdxPaths.Add(vhdxPath);
        }
        if (registerAtBoot)
        {
            _touchedAutoAttachRegistry = true;
        }

        VhdxService.CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, virtualSizeBytes, Dynamic: true));
        var phys = VhdxService.Attach(vhdxPath, new VirtualDiskAttachOptions(
            ReadOnly: false,
            NoDriveLetter: true,
            PermanentLifetime: true,
            AtBoot: registerAtBoot));

        var diskNum = WaitForDiskReady(phys);
        var vol = VolumeService.InitializePartitionAndFormat(new FormatDiskRequest(
            DiskNumber: diskNum,
            FileSystemKind: fileSystemKind,
            Label: label,
            AllocationUnitSizeBytes: allocationUnitSizeBytes,
            AssignDriveLetter: false));

        if (!string.IsNullOrWhiteSpace(folderMountPoint))
        {
            AddMountPointAndWait(folderMountPoint, vol.VolumeGuidPath);
            vol = WaitForVolumeReady(diskNum, queryDevDrive: true);
        }

        if (!leaveAttached)
        {
            DetachAndWait(vhdxPath);
        }

        return vol;
    }

    public static DeveloperPayloadExpectation PopulateDeveloperPayload(string volumeRoot, string? junctionTargetBase = null)
    {
        var root = LongPathHelper.NormalizeRoot(volumeRoot);
        var storeDir = LongPathHelper.CombineExtended(root, "store");
        var pkgA = LongPathHelper.CombineExtended(root, "pkgA");
        var pkgB = LongPathHelper.CombineExtended(root, "pkgB");
        Directory.CreateDirectory(storeDir);
        Directory.CreateDirectory(pkgA);
        Directory.CreateDirectory(pkgB);

        // 1. 4 MiB master file + 2 hardlinks (3-way hardlink group -> tests 128-bit FileId dedup on ReFS & NTFS)
        var masterFile = Path.Combine(storeDir, "shared-blob.bin");
        var payload = new byte[4 * 1024 * 1024];
        for (var i = 0; i < payload.Length; i++)
        {
            payload[i] = (byte)((i * 37 + 13) & 0xFF);
        }
        File.WriteAllBytes(masterFile, payload);
        var masterHash = Convert.ToHexString(SHA256.HashData(payload));

        var hl1 = Path.Combine(pkgA, "blob-link1.bin");
        var hl2 = Path.Combine(pkgB, "blob-link2.bin");
        Assert.True(Kernel32Native.CreateHardLinkW(hl1, masterFile, nint.Zero));
        Assert.True(Kernel32Native.CreateHardLinkW(hl2, masterFile, nint.Zero));

        // 2. Named Alternate Data Streams (ADS)
        var adsFile = LongPathHelper.CombineExtended(root, "with-ads.txt");
        const string adsPrimary = "primary-stream-data-e2e";
        const string adsZone = "[ZoneTransfer]\r\nZoneId=3\r\n";
        const string adsCustom = "shrinkdevdrive-e2e-custom-ads";
        File.WriteAllText(adsFile, adsPrimary);
        File.WriteAllText(adsFile + ":Zone.Identifier:$DATA", adsZone);
        File.WriteAllText(adsFile + ":custom.meta:$DATA", adsCustom);

        // 3. 16 MiB sparse file with only 2 tiny allocated islands
        var sparseFile = LongPathHelper.CombineExtended(root, "sparse-16m.dat");
        CreateSparseFile(sparseFile, 16 * 1024 * 1024);

        // 4. Hidden + ReadOnly directory & file with custom UTC timestamps
        var specialDir = LongPathHelper.CombineExtended(root, "special-dir");
        Directory.CreateDirectory(specialDir);
        var specialFile = Path.Combine(specialDir, "secret.cfg");
        File.WriteAllText(specialFile, "readonly+hidden+timestamps");
        var createdUtc = new DateTime(2023, 6, 15, 8, 30, 0, DateTimeKind.Utc);
        var modifiedUtc = new DateTime(2024, 10, 20, 14, 15, 0, DateTimeKind.Utc);
        File.SetCreationTimeUtc(specialFile, createdUtc);
        File.SetLastWriteTimeUtc(specialFile, modifiedUtc);
        File.SetAttributes(specialFile, FileAttributes.ReadOnly | FileAttributes.Hidden);
        Directory.SetLastWriteTimeUtc(specialDir, modifiedUtc);
        File.SetAttributes(specialDir, FileAttributes.ReadOnly | FileAttributes.Hidden);

        // 5. Long path exceeding legacy 260-char MAX_PATH
        var deepRel = string.Join("\\", Enumerable.Range(1, 12).Select(i => $"segment_{i:D2}_abcdefghijklmnop"));
        var deepDir = LongPathHelper.CombineExtended(root, deepRel);
        Directory.CreateDirectory(deepDir);
        const string deepContent = "deep-long-path-e2e-verified";
        File.WriteAllText(Path.Combine(deepDir, "deep.txt"), deepContent);

        // 6. Junction & relative symlinks
        var junctionTarget = string.IsNullOrWhiteSpace(junctionTargetBase)
            ? pkgA
            : Path.Combine(junctionTargetBase.TrimEnd('\\'), "pkgA");
        var junctionPath = LongPathHelper.CombineExtended(root, "pkgA-junction");
        ReparsePointHelper.CreateJunction(junctionPath, junctionTarget);

        var symlinksCreated = false;
        var relFileSym = LongPathHelper.CombineExtended(root, "rel-file-link.bin");
        var relDirSym = LongPathHelper.CombineExtended(root, "rel-dir-link");
        if (Kernel32Native.CreateSymbolicLinkW(relFileSym, @"store\shared-blob.bin", Kernel32Native.SymbolicLinkFlagAllowUnprivilegedCreate))
        {
            Assert.True(Kernel32Native.CreateSymbolicLinkW(
                relDirSym,
                "pkgB",
                Kernel32Native.SymbolicLinkFlagDirectory | Kernel32Native.SymbolicLinkFlagAllowUnprivilegedCreate));
            symlinksCreated = true;
        }

        return new DeveloperPayloadExpectation(
            MasterSha256Hex: masterHash,
            AdsPrimaryContent: adsPrimary,
            AdsZoneContent: adsZone,
            AdsCustomContent: adsCustom,
            DeepRelativePath: deepRel,
            DeepFileContent: deepContent,
            CustomCreatedUtc: createdUtc,
            CustomModifiedUtc: modifiedUtc,
            SymlinksCreated: symlinksCreated,
            ExpectedJunctionTarget: ReparsePointHelper.StripNtPrefix(junctionTarget));
    }

    public static void AssertDeveloperPayloadIntact(string volumeRoot, DeveloperPayloadExpectation expected)
    {
        var root = LongPathHelper.NormalizeRoot(volumeRoot);

        // 1. Verify hardlink group shares identical 128-bit FileId & exact SHA-256 content
        var masterPath = LongPathHelper.CombineExtended(root, @"store\shared-blob.bin");
        var hl1Path = LongPathHelper.CombineExtended(root, @"pkgA\blob-link1.bin");
        var hl2Path = LongPathHelper.CombineExtended(root, @"pkgB\blob-link2.bin");

        var masterMeta = FileMetadataHelper.ReadMetadata(masterPath, openReparsePoint: false);
        var hl1Meta = FileMetadataHelper.ReadMetadata(hl1Path, openReparsePoint: false);
        var hl2Meta = FileMetadataHelper.ReadMetadata(hl2Path, openReparsePoint: false);

        Assert.Equal(masterMeta.FileId, hl1Meta.FileId);
        Assert.Equal(masterMeta.FileId, hl2Meta.FileId);
        Assert.Equal(3u, masterMeta.NumberOfLinks);
        Assert.Equal(expected.MasterSha256Hex, Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(masterPath))));

        // 2. Verify named ADS
        var adsPath = LongPathHelper.CombineExtended(root, "with-ads.txt");
        Assert.Equal(expected.AdsPrimaryContent, File.ReadAllText(adsPath));
        Assert.Equal(expected.AdsZoneContent, File.ReadAllText(adsPath + ":Zone.Identifier:$DATA"));
        Assert.Equal(expected.AdsCustomContent, File.ReadAllText(adsPath + ":custom.meta:$DATA"));

        // 3. Verify sparse file remained sparse with compact physical allocation
        var sparsePath = LongPathHelper.CombineExtended(root, "sparse-16m.dat");
        var sparseMeta = FileMetadataHelper.ReadMetadata(sparsePath, openReparsePoint: false);
        Assert.True(sparseMeta.IsSparse);
        Assert.Equal(16 * 1024 * 1024, sparseMeta.LogicalSizeBytes);
        Assert.True(sparseMeta.AllocationSizeBytes < 4 * 1024 * 1024,
            $"Expected sparse allocation < 4 MiB, got {sparseMeta.AllocationSizeBytes}");

        // 4. Verify Hidden + ReadOnly attributes & custom timestamps on both file and directory
        var specialDir = LongPathHelper.CombineExtended(root, "special-dir");
        var specialFile = Path.Combine(specialDir, "secret.cfg");
        Assert.True(File.GetAttributes(specialFile).HasFlag(FileAttributes.ReadOnly));
        Assert.True(File.GetAttributes(specialFile).HasFlag(FileAttributes.Hidden));
        Assert.Equal(expected.CustomCreatedUtc, File.GetCreationTimeUtc(specialFile));
        Assert.Equal(expected.CustomModifiedUtc, File.GetLastWriteTimeUtc(specialFile));
        Assert.True(File.GetAttributes(specialDir).HasFlag(FileAttributes.ReadOnly));
        Assert.True(File.GetAttributes(specialDir).HasFlag(FileAttributes.Hidden));
        Assert.Equal(expected.CustomModifiedUtc, Directory.GetLastWriteTimeUtc(specialDir));

        // 5. Verify >260 char long path
        var deepFile = LongPathHelper.CombineExtended(root, Path.Combine(expected.DeepRelativePath, "deep.txt"));
        Assert.Equal(expected.DeepFileContent, File.ReadAllText(deepFile));

        // 6. Verify Junction & Symlinks were NOT dereferenced
        var junctionInfo = ReparsePointHelper.ReadReparsePoint(LongPathHelper.CombineExtended(root, "pkgA-junction"), isDirectory: true);
        Assert.Equal(ReparseKind.Junction, junctionInfo.Kind);
        if (!string.IsNullOrWhiteSpace(expected.ExpectedJunctionTarget))
        {
            Assert.Equal(expected.ExpectedJunctionTarget, ReparsePointHelper.StripNtPrefix(junctionInfo.SubstituteName), ignoreCase: true);
        }

        if (expected.SymlinksCreated)
        {
            var relFileSym = ReparsePointHelper.ReadReparsePoint(LongPathHelper.CombineExtended(root, "rel-file-link.bin"), isDirectory: false);
            Assert.Equal(ReparseKind.FileSymlink, relFileSym.Kind);
            Assert.True(relFileSym.IsRelativeSymlink);
            Assert.Equal(@"store\shared-blob.bin", relFileSym.PrintName);

            var relDirSym = ReparsePointHelper.ReadReparsePoint(LongPathHelper.CombineExtended(root, "rel-dir-link"), isDirectory: true);
            Assert.Equal(ReparseKind.DirectorySymlink, relDirSym.Kind);
            Assert.True(relDirSym.IsRelativeSymlink);
            Assert.Equal("pkgB", relDirSym.PrintName);
        }
    }

    public static void WritePatternFile(string path, int totalBytes)
    {
        var chunk = new byte[1024 * 1024];
        for (var i = 0; i < chunk.Length; i++)
        {
            chunk[i] = (byte)((i * 29 + 7) & 0xFF);
        }

        using var fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None, chunk.Length);
        var remaining = totalBytes;
        while (remaining > 0)
        {
            var toWrite = Math.Min(chunk.Length, remaining);
            fs.Write(chunk, 0, toWrite);
            remaining -= toWrite;
        }
        fs.Flush(flushToDisk: true);
    }

    public static CliProcessResult RunCompiledCliProcess(params string[] arguments)
    {
        var exePath = Path.Combine(AppContext.BaseDirectory, "shrinkdevdrive.exe");
        var dllPath = Path.Combine(AppContext.BaseDirectory, "shrinkdevdrive.dll");

        string fileName;
        var psi = new ProcessStartInfo
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };

        if (File.Exists(exePath))
        {
            fileName = exePath;
            psi.FileName = fileName;
            foreach (var arg in arguments)
            {
                psi.ArgumentList.Add(arg);
            }
        }
        else if (File.Exists(dllPath))
        {
            psi.FileName = "dotnet";
            psi.ArgumentList.Add(dllPath);
            foreach (var arg in arguments)
            {
                psi.ArgumentList.Add(arg);
            }
        }
        else
        {
            throw new FileNotFoundException($"Could not locate compiled shrinkdevdrive CLI in '{AppContext.BaseDirectory}'.");
        }

        using var process = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start shrinkdevdrive process.");
        var stdOutTask = process.StandardOutput.ReadToEndAsync();
        var stdErrTask = process.StandardError.ReadToEndAsync();
        process.WaitForExit();

        return new CliProcessResult(process.ExitCode, stdOutTask.GetAwaiter().GetResult(), stdErrTask.GetAwaiter().GetResult());
    }

    public void Dispose()
    {
        // 1. Remove any temporary folder mount points created by this sandbox.
        foreach (var mp in _trackedMountPoints)
        {
            try { VolumeService.RemoveMountPoint(mp); } catch { /* best effort */ }
        }

        // 2. Detach every tracked VHDX plus any staging/backup VHDX created inside RootDirectory.
        var allVhdx = new HashSet<string>(_trackedVhdxPaths, StringComparer.OrdinalIgnoreCase);
        if (Directory.Exists(RootDirectory))
        {
            try
            {
                foreach (var f in Directory.EnumerateFiles(RootDirectory, "*.vhdx", SearchOption.AllDirectories))
                {
                    allVhdx.Add(f);
                }
            }
            catch { /* best effort */ }
        }

        var detachedAny = false;
        foreach (var vhdx in allVhdx)
        {
            try
            {
                if (!string.IsNullOrEmpty(VhdxService.TryGetPhysicalPath(vhdx)))
                {
                    VhdxService.Detach(vhdx);
                    detachedAny = true;
                }
            }
            catch { /* best effort */ }
        }

        if (detachedAny)
        {
            WaitUntil(() => allVhdx.All(v => VhdxService.GetAttachStatus(v).IsConfirmedDetached), timeoutMs: 2000, pollIntervalMs: 25);
        }

        // 3. Strictly remove any AutoAttachVirtualDisks test entries scoped to RootDirectory (only when touched!).
        if (_touchedAutoAttachRegistry)
        {
            CleanupSandboxAutoAttachEntries();
        }

        // 4. Clean up sandbox directory (clearing any ReadOnly flags first) with short retry instead of blind sleep.
        if (Directory.Exists(RootDirectory))
        {
            var extRoot = LongPathHelper.ToExtendedPath(RootDirectory);
            WaitUntil(() =>
            {
                try
                {
                    if (!Directory.Exists(RootDirectory)) return true;
                    ClearReadOnlyRecursive(extRoot);
                    Directory.Delete(extRoot, recursive: true);
                    return true;
                }
                catch
                {
                    return false;
                }
            }, timeoutMs: 1000, pollIntervalMs: 30);
        }
    }

    private void CleanupSandboxAutoAttachEntries()
    {
        try
        {
            using var root = Registry.LocalMachine.OpenSubKey(AutoAttachRegistryPath, writable: true);
            if (root is null) return;

            var normalizedPrefix = Path.GetFullPath(RootDirectory).TrimEnd('\\') + "\\";
            foreach (var subKeyName in root.GetSubKeyNames())
            {
                using var sub = root.OpenSubKey(subKeyName, writable: false);
                var rawPath = sub?.GetValue("Path") as string;
                if (string.IsNullOrWhiteSpace(rawPath)) continue;

                var cleanPath = ReparsePointHelper.StripNtPrefix(rawPath);
                if (cleanPath.StartsWith(normalizedPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    root.DeleteSubKeyTree(subKeyName, throwOnMissingSubKey: false);
                }
            }
        }
        catch
        {
            // Non-elevated or already cleaned.
        }
    }

    private static void CreateSparseFile(string extendedPath, long logicalSize)
    {
        using var handle = Kernel32Native.CreateFileW(
            extendedPath,
            Kernel32Native.GenericWrite,
            Kernel32Native.FileShareRead,
            nint.Zero,
            Kernel32Native.CreateAlways,
            Kernel32Native.FileAttributeNormal,
            nint.Zero);
        Assert.False(handle.IsInvalid);

        FileMetadataHelper.SetSparse(handle, extendedPath);
        using var fs = new FileStream(handle, FileAccess.Write, bufferSize: 4096, isAsync: false);
        fs.SetLength(logicalSize);

        var head = Encoding.ASCII.GetBytes("E2E-SPARSE-HEAD");
        fs.Seek(0, SeekOrigin.Begin);
        fs.Write(head);

        var tail = Encoding.ASCII.GetBytes("E2E-SPARSE-TAIL");
        fs.Seek(logicalSize - tail.Length, SeekOrigin.Begin);
        fs.Write(tail);
        fs.Flush(flushToDisk: true);
    }

    private static void ClearReadOnlyRecursive(string extDir)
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
                ClearReadOnlyRecursive(entry);
            }
        }
    }
}
