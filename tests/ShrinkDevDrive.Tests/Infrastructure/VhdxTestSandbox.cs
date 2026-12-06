using System.Diagnostics;
using System.Runtime.InteropServices;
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

    public uint WaitForDiskReady(string physicalPath, int timeoutMs = 5000) =>
        WaitForDiskReadyCore(
            physicalPath,
            probeDiskReady: path =>
            {
                using var h = Kernel32Native.CreateFileW(
                    path,
                    0,
                    Kernel32Native.FileShareRead | Kernel32Native.FileShareWrite,
                    nint.Zero,
                    Kernel32Native.OpenExisting,
                    0,
                    nint.Zero);
                return h.IsInvalid ? (false, Marshal.GetLastWin32Error()) : (true, 0);
            },
            parseDiskNumber: VolumeService.ParseDiskNumber,
            timeoutMs: timeoutMs);

    public bool TryWaitForDiskReady(string physicalPath, out uint diskNumber, int timeoutMs = 5000)
    {
        try
        {
            diskNumber = WaitForDiskReady(physicalPath, timeoutMs);
            return true;
        }
        catch (TimeoutException)
        {
            diskNumber = 0;
            return false;
        }
    }

    internal static uint WaitForDiskReadyCore(
        string physicalPath,
        Func<string, (bool Ready, int Win32Error)> probeDiskReady,
        Func<string, uint> parseDiskNumber,
        int timeoutMs = 5000,
        int pollIntervalMs = 25)
    {
        uint diskNum = 0;
        var lastWin32Err = 0;
        Exception? lastEx = null;
        var ready = WaitUntil(() =>
        {
            try
            {
                var (isReady, err) = probeDiskReady(physicalPath);
                lastWin32Err = err;
                if (!isReady)
                {
                    return false;
                }
                diskNum = parseDiskNumber(physicalPath);
                return true;
            }
            catch (Exception ex)
            {
                lastEx = ex;
                return false;
            }
        }, timeoutMs, pollIntervalMs: pollIntervalMs);

        if (!ready)
        {
            throw new TimeoutException(
                $"Timed out after {timeoutMs} ms waiting for physical disk '{physicalPath}' to become ready " +
                $"(lastWin32Error={lastWin32Err}, lastException='{lastEx?.Message ?? "none"}').",
                lastEx);
        }

        return diskNum;
    }

    public VolumeInfo WaitForVolumeReady(
        uint diskNumber,
        bool queryDevDrive = false,
        int timeoutMs = 5000,
        string? expectedVolumeGuid = null) =>
        WaitForVolumeReadyCore(
            diskNumber,
            enumerateVolumes: d => VolumeService.EnumerateVolumesForDisk(d, queryDevDrive: false),
            refreshDevDriveInfo: queryDevDrive ? guid => VolumeService.GetVolumeInfo(guid, queryDevDrive: true) : null,
            expectedVolumeGuid: expectedVolumeGuid,
            timeoutMs: timeoutMs);

    public bool TryWaitForVolumeReady(
        uint diskNumber,
        out VolumeInfo? volume,
        bool queryDevDrive = false,
        int timeoutMs = 5000,
        string? expectedVolumeGuid = null)
    {
        try
        {
            volume = WaitForVolumeReady(diskNumber, queryDevDrive, timeoutMs, expectedVolumeGuid);
            return true;
        }
        catch (TimeoutException)
        {
            volume = null;
            return false;
        }
    }

    internal static VolumeInfo WaitForVolumeReadyCore(
        uint diskNumber,
        Func<uint, IReadOnlyList<VolumeInfo>> enumerateVolumes,
        Func<string, VolumeInfo?>? refreshDevDriveInfo = null,
        string? expectedVolumeGuid = null,
        int timeoutMs = 5000,
        int pollIntervalMs = 25)
    {
        var normalizedExpected = string.IsNullOrWhiteSpace(expectedVolumeGuid)
            ? null
            : NormalizeTrailingSlash(expectedVolumeGuid);

        VolumeInfo? found = null;
        IReadOnlyList<VolumeInfo> lastObserved = Array.Empty<VolumeInfo>();
        Exception? lastEx = null;

        var ready = WaitUntil(() =>
        {
            try
            {
                var vols = enumerateVolumes(diskNumber);
                lastObserved = vols;
                found = vols.FirstOrDefault(v =>
                    !string.IsNullOrEmpty(v.FileSystem)
                    && (normalizedExpected is null
                        || string.Equals(NormalizeTrailingSlash(v.VolumeGuidPath), normalizedExpected, StringComparison.OrdinalIgnoreCase)));
                return found is not null;
            }
            catch (Exception ex)
            {
                lastEx = ex;
                return false;
            }
        }, timeoutMs, pollIntervalMs: pollIntervalMs);

        if (!ready || found is null)
        {
            var observedSummary = lastObserved.Count == 0
                ? "none"
                : string.Join(", ", lastObserved.Select(v => $"{v.VolumeGuidPath} (FS='{v.FileSystem}')"));
            throw new TimeoutException(
                $"Timed out after {timeoutMs} ms waiting for mounted volume on disk {diskNumber} to become ready " +
                $"(expectedVolumeGuid='{normalizedExpected ?? "any"}', observedVolumes=[{observedSummary}], lastException='{lastEx?.Message ?? "none"}').",
                lastEx);
        }

        if (refreshDevDriveInfo is not null)
        {
            return refreshDevDriveInfo(found.VolumeGuidPath) ?? found;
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

    public void WaitForMountPointReady(string mountPath, int timeoutMs = 5000, string? expectedVolumeGuid = null) =>
        WaitForMountPointReadyCore(
            mountPath,
            probeMountPoint: normalized =>
            {
                var guidBuf = new char[128];
                string? observedGuid = null;
                if (Kernel32Native.GetVolumeNameForVolumeMountPointW(normalized, guidBuf, (uint)guidBuf.Length))
                {
                    var gIdx = Array.IndexOf(guidBuf, '\0');
                    observedGuid = gIdx > 0 ? new string(guidBuf, 0, gIdx) : null;
                }

                var labelBuf = new char[260];
                var fsBuf = new char[64];
                if (!Kernel32Native.GetVolumeInformationW(
                        normalized,
                        labelBuf,
                        (uint)labelBuf.Length,
                        out _,
                        out _,
                        out _,
                        fsBuf,
                        (uint)fsBuf.Length))
                {
                    return (false, observedGuid, null, Marshal.GetLastWin32Error());
                }

                var fsIdx = Array.IndexOf(fsBuf, '\0');
                var fsName = fsIdx > 0 ? new string(fsBuf, 0, fsIdx) : string.Empty;
                return (!string.IsNullOrEmpty(fsName), observedGuid, fsName, 0);
            },
            expectedVolumeGuid: expectedVolumeGuid,
            timeoutMs: timeoutMs);

    public bool TryWaitForMountPointReady(string mountPath, int timeoutMs = 5000, string? expectedVolumeGuid = null)
    {
        try
        {
            WaitForMountPointReady(mountPath, timeoutMs, expectedVolumeGuid);
            return true;
        }
        catch (TimeoutException)
        {
            return false;
        }
    }

    internal static void WaitForMountPointReadyCore(
        string mountPath,
        Func<string, (bool Ready, string? ObservedVolumeGuid, string? ObservedFileSystem, int Win32Error)> probeMountPoint,
        string? expectedVolumeGuid = null,
        int timeoutMs = 5000,
        int pollIntervalMs = 25)
    {
        var normalized = NormalizeTrailingSlash(mountPath);
        var normalizedExpected = string.IsNullOrWhiteSpace(expectedVolumeGuid)
            ? null
            : NormalizeTrailingSlash(expectedVolumeGuid);

        string? lastObservedGuid = null;
        string? lastObservedFs = null;
        var lastWin32Err = 0;

        var ready = WaitUntil(() =>
        {
            var (ok, obsGuid, obsFs, err) = probeMountPoint(normalized);
            lastObservedGuid = obsGuid;
            lastObservedFs = obsFs;
            lastWin32Err = err;
            if (!ok || string.IsNullOrEmpty(obsFs))
            {
                return false;
            }
            if (normalizedExpected is not null
                && (string.IsNullOrWhiteSpace(obsGuid)
                    || !string.Equals(NormalizeTrailingSlash(obsGuid), normalizedExpected, StringComparison.OrdinalIgnoreCase)))
            {
                return false;
            }
            return true;
        }, timeoutMs, pollIntervalMs: pollIntervalMs);

        if (!ready)
        {
            throw new TimeoutException(
                $"Timed out after {timeoutMs} ms waiting for mount point '{normalized}' to become ready " +
                $"(expectedVolumeGuid='{normalizedExpected ?? "any"}', observedVolumeGuid='{lastObservedGuid ?? "none"}', " +
                $"observedFileSystem='{lastObservedFs ?? "none"}', lastWin32Error={lastWin32Err}).");
        }
    }

    public void AddMountPointAndWait(string mountPath, string volumeGuidPath, int timeoutMs = 5000)
    {
        var normalized = NormalizeTrailingSlash(mountPath);
        Directory.CreateDirectory(normalized);
        VolumeService.AddMountPoint(normalized, volumeGuidPath);
        if (!_trackedMountPoints.Contains(normalized, StringComparer.OrdinalIgnoreCase))
        {
            _trackedMountPoints.Add(normalized);
        }
        WaitForMountPointReady(normalized, timeoutMs, expectedVolumeGuid: volumeGuidPath);
    }

    public void DetachAndWait(string vhdxPath, int timeoutMs = 5000) =>
        DetachAndWaitCore(
            vhdxPath,
            getAttachStatus: VhdxService.GetAttachStatus,
            detach: VhdxService.Detach,
            canOpenDetachedFile: path =>
            {
                if (!File.Exists(path))
                {
                    return (true, null);
                }
                try
                {
                    using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                    return (true, null);
                }
                catch (Exception ex)
                {
                    return (false, ex);
                }
            },
            timeoutMs: timeoutMs);

    public bool TryDetachAndWait(string vhdxPath, int timeoutMs = 5000)
    {
        try
        {
            DetachAndWait(vhdxPath, timeoutMs);
            return true;
        }
        catch (TimeoutException)
        {
            return false;
        }
    }

    internal static void DetachAndWaitCore(
        string vhdxPath,
        Func<string, VirtualDiskAttachStatus> getAttachStatus,
        Action<string> detach,
        Func<string, (bool CanOpen, Exception? Error)> canOpenDetachedFile,
        int timeoutMs = 5000,
        int pollIntervalMs = 25)
    {
        Exception? lastDetachEx = null;
        var lastAttachStatus = new VirtualDiskAttachStatus(VirtualDiskAttachQueryState.QueryFailed, null);

        var detachedCallOk = WaitUntil(() =>
        {
            try
            {
                lastAttachStatus = getAttachStatus(vhdxPath);
                if (lastAttachStatus.IsConfirmedDetached)
                {
                    return true;
                }
                detach(vhdxPath);
                return true;
            }
            catch (Exception ex)
            {
                lastDetachEx = ex;
                return false;
            }
        }, timeoutMs: Math.Min(timeoutMs, 2500), pollIntervalMs: Math.Max(pollIntervalMs, 30));

        if (!detachedCallOk)
        {
            lastAttachStatus = getAttachStatus(vhdxPath);
            if (!lastAttachStatus.IsConfirmedDetached)
            {
                if (lastDetachEx is not null)
                {
                    throw new TimeoutException(
                        $"Timed out waiting to invoke Detach on VHDX '{vhdxPath}' (lastAttachState={lastAttachStatus.State}, physicalPath='{lastAttachStatus.PhysicalPath ?? "none"}', lastError='{lastDetachEx.Message}').",
                        lastDetachEx);
                }
                throw new TimeoutException(
                    $"Timed out waiting to invoke Detach on VHDX '{vhdxPath}' (lastAttachState={lastAttachStatus.State}, physicalPath='{lastAttachStatus.PhysicalPath ?? "none"}', diagnostic='{lastAttachStatus.Diagnostic ?? "none"}').");
            }
        }

        Exception? lastFileOpenEx = null;
        var confirmedDetachedAndReleased = WaitUntil(() =>
        {
            lastAttachStatus = getAttachStatus(vhdxPath);
            if (!lastAttachStatus.IsConfirmedDetached)
            {
                return false;
            }
            var (canOpen, openErr) = canOpenDetachedFile(vhdxPath);
            lastFileOpenEx = openErr;
            return canOpen;
        }, timeoutMs, pollIntervalMs: pollIntervalMs);

        if (!confirmedDetachedAndReleased)
        {
            throw new TimeoutException(
                $"Timed out after {timeoutMs} ms waiting for VHDX '{vhdxPath}' to confirm detached and release backing file handle " +
                $"(lastAttachState={lastAttachStatus.State}, physicalPath='{lastAttachStatus.PhysicalPath ?? "none"}', " +
                $"win32Error={lastAttachStatus.Win32ErrorCode?.ToString() ?? "none"}, diagnostic='{lastAttachStatus.Diagnostic ?? "none"}', " +
                $"fileOpenError='{lastFileOpenEx?.Message ?? "none"}').",
                lastFileOpenEx);
        }
    }

    public static ulong QueryVolumeFreeBytes(string volumeRoot)
    {
        var normalized = NormalizeTrailingSlash(volumeRoot);
        return Kernel32Native.GetDiskFreeSpaceExW(normalized, out _, out _, out var freeBytes)
            ? freeBytes
            : 0UL;
    }

    /// <summary>
    /// Best-effort volume buffer flush (FlushFileBuffers on the volume handle, without issuing TRIM/UNMAP)
    /// to nudge refs.sys to checkpoint queued file deletions while keeping dynamic VHDX payload blocks FullyPresent.
    /// </summary>
    public static bool TryFlushVolumeBuffers(string volumeGuidPath)
    {
        if (string.IsNullOrWhiteSpace(volumeGuidPath))
        {
            return false;
        }

        try
        {
            var devicePath = volumeGuidPath.Trim().TrimEnd('\\');
            using var handle = Kernel32Native.CreateFileW(
                devicePath,
                Kernel32Native.GenericRead | Kernel32Native.GenericWrite,
                Kernel32Native.FileShareRead | Kernel32Native.FileShareWrite,
                nint.Zero,
                Kernel32Native.OpenExisting,
                0,
                nint.Zero);
            return !handle.IsInvalid && Kernel32Native.FlushFileBuffers(handle);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Non-strict polling helper for ReFS asynchronous extent deallocation (R3-06).
    /// Returns <c>true</c> if free space reached the expected reclaimed threshold within <paramref name="timeoutMs"/>;
    /// otherwise returns <c>false</c> along with the latest <paramref name="observedFreeBytes"/>.
    /// </summary>
    public static bool TryWaitForReFsFreeSpaceCommit(
        string volumeRoot,
        ulong freeBytesBeforeDelete,
        ulong expectedReclaimedBytes,
        out ulong observedFreeBytes,
        int timeoutMs = 15000,
        double minReclaimedRatio = 0.85) =>
        TryWaitForReFsFreeSpaceCommitCore(
            volumeRoot,
            freeBytesBeforeDelete,
            expectedReclaimedBytes,
            QueryVolumeFreeBytes,
            out observedFreeBytes,
            timeoutMs,
            minReclaimedRatio: minReclaimedRatio);

    internal static bool TryWaitForReFsFreeSpaceCommitCore(
        string volumeRoot,
        ulong freeBytesBeforeDelete,
        ulong expectedReclaimedBytes,
        Func<string, ulong> queryFreeBytes,
        out ulong observedFreeBytes,
        int timeoutMs = 15000,
        int pollIntervalMs = 25,
        double minReclaimedRatio = 0.85)
    {
        var targetFreeBytes = freeBytesBeforeDelete + (ulong)(expectedReclaimedBytes * minReclaimedRatio);
        ulong latestObserved = 0;
        var reached = WaitUntil(() =>
        {
            latestObserved = queryFreeBytes(volumeRoot);
            return latestObserved >= targetFreeBytes;
        }, timeoutMs, pollIntervalMs: pollIntervalMs);
        observedFreeBytes = latestObserved;
        return reached;
    }

    /// <summary>
    /// Strictly waits for ReFS asynchronous extent deallocation to reflect freed space; throws
    /// <see cref="TimeoutException"/> with expected vs observed byte diagnostics on timeout (R3-06).
    /// Use <see cref="TryWaitForReFsFreeSpaceCommit"/> for best-effort/non-strict metric waits.
    /// </summary>
    public static void WaitForReFsFreeSpaceCommit(
        string volumeRoot,
        ulong freeBytesBeforeDelete,
        ulong expectedReclaimedBytes,
        int timeoutMs = 15000,
        double minReclaimedRatio = 0.85) =>
        WaitForReFsFreeSpaceCommitCore(
            volumeRoot,
            freeBytesBeforeDelete,
            expectedReclaimedBytes,
            QueryVolumeFreeBytes,
            timeoutMs,
            minReclaimedRatio: minReclaimedRatio);

    internal static void WaitForReFsFreeSpaceCommitCore(
        string volumeRoot,
        ulong freeBytesBeforeDelete,
        ulong expectedReclaimedBytes,
        Func<string, ulong> queryFreeBytes,
        int timeoutMs = 15000,
        int pollIntervalMs = 25,
        double minReclaimedRatio = 0.85)
    {
        if (!TryWaitForReFsFreeSpaceCommitCore(
                volumeRoot,
                freeBytesBeforeDelete,
                expectedReclaimedBytes,
                queryFreeBytes,
                out var observedFreeBytes,
                timeoutMs,
                pollIntervalMs,
                minReclaimedRatio))
        {
            var targetFreeBytes = freeBytesBeforeDelete + (ulong)(expectedReclaimedBytes * minReclaimedRatio);
            throw new TimeoutException(
                $"Timed out after {timeoutMs} ms waiting for ReFS free space commit on '{volumeRoot}' " +
                $"(freeBefore={freeBytesBeforeDelete:N0} B, expectedTarget>={targetFreeBytes:N0} B, observedFree={observedFreeBytes:N0} B).");
        }
    }

    private static string NormalizeTrailingSlash(string path)
    {
        var trimmed = path.Trim();
        return trimmed.EndsWith('\\') ? trimmed : trimmed + "\\";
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
