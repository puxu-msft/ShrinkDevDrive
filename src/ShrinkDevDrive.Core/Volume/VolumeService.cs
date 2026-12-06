using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using ShrinkDevDrive.Core.Native;

namespace ShrinkDevDrive.Core.Volume;

public sealed partial class VolumeService : IVolumeService
{
    private const string AutoAttachRegistryPath = @"SYSTEM\CurrentControlSet\Control\AutoAttachVirtualDisks";
    private const int ErrorNoMoreFiles = 18;

    internal readonly record struct VolumeExtentQueryOutcome(
        bool Succeeded,
        IReadOnlyList<Kernel32Native.DiskExtent> Extents,
        int? Win32ErrorCode = null,
        string? Diagnostic = null,
        bool IsBenignNonDiskVolume = false);

    [GeneratedRegex(@"PhysicalDrive(\d+)$", RegexOptions.IgnoreCase)]
    private static partial Regex PhysicalDriveRegex();

    public uint ParseDiskNumber(string physicalDrivePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(physicalDrivePath);
        var match = PhysicalDriveRegex().Match(physicalDrivePath.TrimEnd('\\'));
        if (match.Success && uint.TryParse(match.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var num))
        {
            return num;
        }

        // Fallback via IOCTL_STORAGE_GET_DEVICE_NUMBER
        using var handle = Kernel32Native.CreateFileW(
            physicalDrivePath,
            0,
            Kernel32Native.FileShareRead | Kernel32Native.FileShareWrite,
            nint.Zero,
            Kernel32Native.OpenExisting,
            0,
            nint.Zero);

        if (handle.IsInvalid)
        {
            Win32ExceptionHelper.ThrowLastWin32Error("CreateFileW(PhysicalDrive)", physicalDrivePath);
        }

        var size = Marshal.SizeOf<Kernel32Native.StorageDeviceNumber>();
        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (!Kernel32Native.DeviceIoControl(
                    handle,
                    Kernel32Native.IoctlStorageGetDeviceNumber,
                    nint.Zero,
                    0,
                    buffer,
                    (uint)size,
                    out _,
                    nint.Zero))
            {
                Win32ExceptionHelper.ThrowLastWin32Error("IOCTL_STORAGE_GET_DEVICE_NUMBER", physicalDrivePath);
            }

            var devNum = Marshal.PtrToStructure<Kernel32Native.StorageDeviceNumber>(buffer);
            return devNum.DeviceNumber;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    public DiskLayoutInfo GetDiskLayout(uint diskNumber)
    {
        var physicalPath = $@"\\.\PhysicalDrive{diskNumber}";
        using var handle = Kernel32Native.CreateFileW(
            physicalPath,
            Kernel32Native.GenericRead,
            Kernel32Native.FileShareRead | Kernel32Native.FileShareWrite,
            nint.Zero,
            Kernel32Native.OpenExisting,
            0,
            nint.Zero);

        if (handle.IsInvalid)
        {
            Win32ExceptionHelper.ThrowLastWin32Error("CreateFileW(PhysicalDrive)", physicalPath);
        }

        const int bufferSize = 64 * 1024;
        var buffer = Marshal.AllocHGlobal(bufferSize);
        try
        {
            if (!Kernel32Native.DeviceIoControl(
                    handle,
                    Kernel32Native.IoctlDiskGetDriveLayoutEx,
                    nint.Zero,
                    0,
                    buffer,
                    bufferSize,
                    out _,
                    nint.Zero))
            {
                Win32ExceptionHelper.ThrowLastWin32Error("IOCTL_DISK_GET_DRIVE_LAYOUT_EX", physicalPath);
            }

            var header = Marshal.PtrToStructure<Kernel32Native.DriveLayoutInformationExHeader>(buffer);
            var style = (PartitionTableStyle)header.PartitionStyle;
            var partitions = new List<PartitionInfo>();
            var entryOffset = 48;
            var entrySize = Marshal.SizeOf<Kernel32Native.PartitionInformationEx>();

            for (var i = 0; i < header.PartitionCount; i++)
            {
                var entryPtr = nint.Add(buffer, entryOffset + i * entrySize);
                var p = Marshal.PtrToStructure<Kernel32Native.PartitionInformationEx>(entryPtr);
                if (p.PartitionLength <= 0 || p.PartitionNumber == 0)
                {
                    continue;
                }

                var name = style == PartitionTableStyle.Gpt ? (p.Gpt.Name ?? string.Empty).TrimEnd('\0') : string.Empty;
                partitions.Add(new PartitionInfo(
                    PartitionNumber: p.PartitionNumber,
                    Style: (PartitionTableStyle)p.PartitionStyle,
                    StartingOffsetBytes: p.StartingOffset,
                    LengthBytes: p.PartitionLength,
                    PartitionType: style == PartitionTableStyle.Gpt ? p.Gpt.PartitionType : Guid.Empty,
                    PartitionId: style == PartitionTableStyle.Gpt ? p.Gpt.PartitionId : Guid.Empty,
                    Name: name));
            }

            return new DiskLayoutInfo(
                DiskNumber: diskNumber,
                PhysicalPath: physicalPath,
                Style: style,
                DiskId: style == PartitionTableStyle.Gpt ? header.Gpt.DiskId : Guid.Empty,
                UsableStartOffsetBytes: style == PartitionTableStyle.Gpt ? header.Gpt.StartingUsableOffset : 0,
                UsableLengthBytes: style == PartitionTableStyle.Gpt ? header.Gpt.UsableLength : 0,
                Partitions: partitions);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    public IReadOnlyList<VolumeInfo> EnumerateVolumesForDisk(uint diskNumber, bool queryDevDrive = true)
    {
        var results = new List<VolumeInfo>();
        foreach (var volumeGuidPath in EnumerateAllSystemVolumeGuidsChecked())
        {
            var extentRes = TryGetVolumeDiskExtentsChecked(volumeGuidPath);
            if (!extentRes.Succeeded)
            {
                continue;
            }

            foreach (var ext in extentRes.Extents)
            {
                if (ext.DiskNumber == diskNumber)
                {
                    var volInfo = BuildVolumeInfo(volumeGuidPath, ext, queryDevDrive);
                    if (volInfo is not null)
                    {
                        results.Add(volInfo);
                    }
                    break;
                }
            }
        }

        return results;
    }

    internal static IReadOnlyList<string> EnumerateAllSystemVolumeGuidsChecked()
    {
        var volumeNameBuf = new char[260];
        var findHandle = Kernel32Native.FindFirstVolumeW(volumeNameBuf, (uint)volumeNameBuf.Length);
        if (findHandle == new nint(-1))
        {
            var firstErr = Marshal.GetLastWin32Error();
            if (firstErr == ErrorNoMoreFiles)
            {
                return Array.Empty<string>();
            }
            throw Win32ExceptionHelper.Create(firstErr, nameof(Kernel32Native.FindFirstVolumeW));
        }

        try
        {
            var firstGuid = ExtractNullTerminated(volumeNameBuf);
            var firstConsumed = false;
            return CollectEnumeratedVolumeGuidsOrThrow(
                findFirst: () =>
                {
                    firstConsumed = true;
                    return (true, firstGuid, Win32ExceptionHelper.ErrorSuccess);
                },
                findNext: () =>
                {
                    if (!firstConsumed)
                    {
                        firstConsumed = true;
                        return (true, firstGuid, Win32ExceptionHelper.ErrorSuccess);
                    }
                    if (Kernel32Native.FindNextVolumeW(findHandle, volumeNameBuf, (uint)volumeNameBuf.Length))
                    {
                        return (true, ExtractNullTerminated(volumeNameBuf), Win32ExceptionHelper.ErrorSuccess);
                    }
                    return (false, null, Marshal.GetLastWin32Error());
                });
        }
        finally
        {
            Kernel32Native.FindVolumeClose(findHandle);
        }
    }

    /// <summary>
    /// Collects volume GUIDs from FindFirstVolumeW/FindNextVolumeW, treating ONLY ERROR_NO_MORE_FILES (18)
    /// as normal termination and throwing on any other enumeration error (SR-14).
    /// </summary>
    internal static IReadOnlyList<string> CollectEnumeratedVolumeGuidsOrThrow(
        Func<(bool Ok, string? VolumeGuid, int ErrorCode)> findFirst,
        Func<(bool Ok, string? VolumeGuid, int ErrorCode)> findNext)
    {
        var results = new List<string>();
        var first = findFirst();
        if (!first.Ok)
        {
            if (first.ErrorCode == ErrorNoMoreFiles)
            {
                return results;
            }
            throw Win32ExceptionHelper.Create(first.ErrorCode, nameof(Kernel32Native.FindFirstVolumeW));
        }

        if (!string.IsNullOrWhiteSpace(first.VolumeGuid))
        {
            results.Add(first.VolumeGuid);
        }

        while (true)
        {
            var next = findNext();
            if (!next.Ok)
            {
                if (next.ErrorCode != ErrorNoMoreFiles)
                {
                    throw Win32ExceptionHelper.Create(next.ErrorCode, nameof(Kernel32Native.FindNextVolumeW));
                }
                break;
            }

            if (!string.IsNullOrWhiteSpace(next.VolumeGuid))
            {
                results.Add(next.VolumeGuid);
            }
        }

        return results;
    }

    public VolumeInfo? GetVolumeInfo(string volumeOrRootPath, bool queryDevDrive = true)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(volumeOrRootPath);
        var normalized = volumeOrRootPath.EndsWith('\\') ? volumeOrRootPath : volumeOrRootPath + "\\";
        var extent = TryGetPrimaryDiskExtent(normalized);
        return BuildVolumeInfo(normalized, extent, queryDevDrive);
    }

    public DevDriveStatus QueryDevDriveStatus(string? volumePath = null)
    {
        var fsutil = GetTrustedFsutilPath();
        if (string.IsNullOrWhiteSpace(volumePath))
        {
            var globalOnly = RunProcess(fsutil, ["devdrv", "query"], throwOnError: false);
            var enabledOnly = globalOnly.StdOut.Contains("Developer volumes are enabled", StringComparison.OrdinalIgnoreCase);
            return new DevDriveStatus(
                SystemDevDriveEnabled: enabledOnly,
                IsDevDrive: false,
                IsTrusted: false,
                RawQueryOutput: globalOnly.StdOut.Trim());
        }

        // Validate target path synchronously before spawning any system process (SR-23).
        var targetArg = ValidateVolumeTargetPath(volumePath, nameof(volumePath)).TrimEnd('\\');
        var globalTask = Task.Run(() => RunProcess(fsutil, ["devdrv", "query"], throwOnError: false));
        var volTask = Task.Run(() => RunProcess(fsutil, ["devdrv", "query", targetArg], throwOnError: false));
        Task.WhenAll(globalTask, volTask).GetAwaiter().GetResult();

        var globalOutput = globalTask.Result;
        var volOutput = volTask.Result;
        var systemEnabled = globalOutput.StdOut.Contains("Developer volumes are enabled", StringComparison.OrdinalIgnoreCase);
        var combined = (volOutput.StdOut + "\n" + volOutput.StdErr).Trim();

        var isDevDrive = volOutput.ExitCode == 0
            && (combined.Contains("is a developer volume", StringComparison.OrdinalIgnoreCase)
                || combined.Contains("trusted developer volume", StringComparison.OrdinalIgnoreCase)
                || combined.Contains("untrusted developer volume", StringComparison.OrdinalIgnoreCase));

        var isTrusted = isDevDrive
            && combined.Contains("trusted", StringComparison.OrdinalIgnoreCase)
            && !combined.Contains("not trusted", StringComparison.OrdinalIgnoreCase)
            && !combined.Contains("untrusted", StringComparison.OrdinalIgnoreCase);

        return new DevDriveStatus(
            SystemDevDriveEnabled: systemEnabled,
            IsDevDrive: isDevDrive,
            IsTrusted: isTrusted,
            RawQueryOutput: combined);
    }

    public IReadOnlyList<AutoAttachVirtualDiskEntry> GetAutoAttachVirtualDisks()
    {
        var entries = new List<AutoAttachVirtualDiskEntry>();
        try
        {
            using var root = Registry.LocalMachine.OpenSubKey(AutoAttachRegistryPath, writable: false);
            if (root is null)
            {
                return entries;
            }

            foreach (var subKeyName in root.GetSubKeyNames())
            {
                using var sub = root.OpenSubKey(subKeyName, writable: false);
                var path = sub?.GetValue("Path") as string;
                if (!string.IsNullOrWhiteSpace(path))
                {
                    entries.Add(new AutoAttachVirtualDiskEntry(subKeyName, path));
                }
            }
        }
        catch
        {
            // Registry read is best-effort when running without sufficient ACL.
        }

        return entries;
    }

    public AutoAttachVirtualDiskEntry? FindAutoAttachEntry(string vhdxPath)
    {
        var normalized = Path.GetFullPath(vhdxPath);
        return GetAutoAttachVirtualDisks().FirstOrDefault(e => MatchesVhdxPath(e.RegisteredPath, normalized));
    }

    public int CleanupStaleAutoAttachEntries(string vhdxPath, Guid? activeVirtualDiskId = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(vhdxPath);
        var normalized = Path.GetFullPath(vhdxPath);
        var removed = 0;

        try
        {
            using var root = Registry.LocalMachine.OpenSubKey(AutoAttachRegistryPath, writable: true);
            if (root is null)
            {
                return 0;
            }

            var matchingKeys = new List<string>();
            foreach (var subKeyName in root.GetSubKeyNames())
            {
                using var sub = root.OpenSubKey(subKeyName, writable: false);
                var path = sub?.GetValue("Path") as string;
                if (!string.IsNullOrWhiteSpace(path) && MatchesVhdxPath(path, normalized))
                {
                    matchingKeys.Add(subKeyName);
                }
            }

            if (matchingKeys.Count == 0)
            {
                return 0;
            }

            string? activeKeyToken = activeVirtualDiskId is { } id && id != Guid.Empty
                ? id.ToString("B")
                : null;

            // Keep the active GUID entry if known and present; otherwise keep the last matching entry and prune duplicates.
            var keysToDelete = new List<string>();
            if (activeKeyToken is not null && matchingKeys.Any(k => k.Equals(activeKeyToken, StringComparison.OrdinalIgnoreCase)))
            {
                keysToDelete.AddRange(matchingKeys.Where(k => !k.Equals(activeKeyToken, StringComparison.OrdinalIgnoreCase)));
            }
            else if (matchingKeys.Count > 1)
            {
                keysToDelete.AddRange(matchingKeys.Take(matchingKeys.Count - 1));
            }

            foreach (var staleKey in keysToDelete)
            {
                root.DeleteSubKeyTree(staleKey, throwOnMissingSubKey: false);
                removed++;
            }
        }
        catch
        {
            // Best-effort registry cleanup; do not abort a completed swap if HKLM write ACL is restricted.
        }

        return removed;
    }

    private static bool MatchesVhdxPath(string registeredPath, string normalizedFullPath) =>
        string.Equals(NormalizeAutoAttachPath(registeredPath), normalizedFullPath, StringComparison.OrdinalIgnoreCase)
        || (registeredPath.EndsWith(Path.GetFileName(normalizedFullPath), StringComparison.OrdinalIgnoreCase)
            && normalizedFullPath.EndsWith(registeredPath.TrimStart('\\', '?'), StringComparison.OrdinalIgnoreCase));

    private const string StaticInitializeAndFormatScript = """
        $ErrorActionPreference = 'Stop'
        $ProgressPreference = 'SilentlyContinue'
        $p = $env:SHRINKDEVDRIVE_PS_PARAMS | ConvertFrom-Json
        $diskNum = [uint32]$p.diskNumber
        $disk = $null
        for ($i = 0; $i -lt 100; $i++) {
            $disk = Get-Disk -Number $diskNum -ErrorAction SilentlyContinue
            if ($null -ne $disk) { break }
            if ($i -eq 10 -or $i -eq 40) { try { Update-HostStorageCache } catch {} }
            Start-Sleep -Milliseconds 50
        }
        if ($null -eq $disk) { throw "Disk $diskNum did not appear in Windows Storage WMI within timeout." }
        if ($disk.IsOffline) { Set-Disk -Number $diskNum -IsOffline $false }
        if ($disk.IsReadOnly) { Set-Disk -Number $diskNum -IsReadOnly $false }
        if ($disk.PartitionStyle -eq 'RAW') {
            Initialize-Disk -Number $diskNum -PartitionStyle GPT | Out-Null
        }
        $partParams = @{ DiskNumber = $diskNum; UseMaximumSize = $true }
        if ($p.assignDriveLetter) { $partParams['AssignDriveLetter'] = $true }
        $part = New-Partition @partParams
        $fmtParams = @{ Partition = $part; FileSystem = [string]$p.fileSystem; Confirm = $false; Force = $true }
        if ($p.devDrive) { $fmtParams['DevDrive'] = $true }
        if ($null -ne $p.label -and [string]$p.label -ne '') { $fmtParams['NewFileSystemLabel'] = [string]$p.label }
        if ($null -ne $p.allocationUnitSize -and [uint32]$p.allocationUnitSize -gt 0) { $fmtParams['AllocationUnitSize'] = [uint32]$p.allocationUnitSize }
        $vol = Format-Volume @fmtParams
        [PSCustomObject]@{
            UniqueId = $vol.UniqueId
            Path = $vol.Path
            DriveLetter = if ($vol.DriveLetter) { "$($vol.DriveLetter):\" } else { $null }
            FileSystem = $vol.FileSystem
        } | ConvertTo-Json -Compress
        """;

    private const string StaticReTrimScript = """
        $ErrorActionPreference = 'Stop'
        $ProgressPreference = 'SilentlyContinue'
        $p = $env:SHRINKDEVDRIVE_PS_PARAMS | ConvertFrom-Json
        $out = @()
        if ($null -ne $p.driveLetter -and [string]$p.driveLetter -ne '') {
            $letter = [string]$p.driveLetter
            try {
                $out += (Optimize-Volume -DriveLetter $letter -SlabConsolidate -ReTrim -Verbose 4>&1 | Out-String)
            } catch {
                $out += "SlabConsolidate skipped ($($_.Exception.Message)); running ReTrim."
                $out += (Optimize-Volume -DriveLetter $letter -ReTrim -Verbose 4>&1 | Out-String)
            }
        } else {
            $target = [string]$p.volumeTarget
            $vol = Get-Volume | Where-Object { $_.Path -eq $target -or $_.UniqueId -eq $target } | Select-Object -First 1
            if (-not $vol) { throw "Volume not found for ReTrim: $target" }
            try {
                $out += (Optimize-Volume -InputObject $vol -SlabConsolidate -ReTrim -Verbose 4>&1 | Out-String)
            } catch {
                $out += "SlabConsolidate skipped ($($_.Exception.Message)); running ReTrim."
                $out += (Optimize-Volume -InputObject $vol -ReTrim -Verbose 4>&1 | Out-String)
            }
        }
        ($out -join "`n").Trim()
        """;

    private const string StaticGetPartitionSupportedSizeScript = """
        $ErrorActionPreference = 'Stop'
        $ProgressPreference = 'SilentlyContinue'
        $p = $env:SHRINKDEVDRIVE_PS_PARAMS | ConvertFrom-Json
        $r = Get-PartitionSupportedSize -DiskNumber ([uint32]$p.diskNumber) -PartitionNumber ([uint32]$p.partitionNumber)
        [PSCustomObject]@{ SizeMin = [uint64]$r.SizeMin; SizeMax = [uint64]$r.SizeMax } | ConvertTo-Json -Compress
        """;

    private const string StaticResizePartitionScript = """
        $ErrorActionPreference = 'Stop'
        $ProgressPreference = 'SilentlyContinue'
        $p = $env:SHRINKDEVDRIVE_PS_PARAMS | ConvertFrom-Json
        Resize-Partition -DiskNumber ([uint32]$p.diskNumber) -PartitionNumber ([uint32]$p.partitionNumber) -Size ([uint64]$p.newSizeBytes)
        """;

    public VolumeInfo InitializePartitionAndFormat(FormatDiskRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var fsArg = request.FileSystemKind == TargetFileSystemKind.Ntfs ? "NTFS" : "ReFS";
        var paramPayload = JsonSerializer.Serialize(new
        {
            diskNumber = request.DiskNumber,
            fileSystem = fsArg,
            devDrive = request.FileSystemKind == TargetFileSystemKind.DevDriveReFs,
            label = request.Label,
            allocationUnitSize = request.AllocationUnitSizeBytes ?? 0u,
            assignDriveLetter = request.AssignDriveLetter
        });

        var result = RunStaticPowerShell(StaticInitializeAndFormatScript, paramPayload, cancellationToken);
        using var doc = JsonDocument.Parse(result.StdOut.Trim());
        var volPath = doc.RootElement.GetProperty("Path").GetString()
            ?? throw new InvalidOperationException("Format-Volume did not return a volume GUID path.");

        // Poll fast until MountMgr / volume handle reports a mounted file system, then query DevDrive once.
        var deadline = Environment.TickCount64 + 5000;
        while (Environment.TickCount64 < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var quickInfo = GetVolumeInfo(volPath, queryDevDrive: false);
            if (quickInfo is not null && !string.IsNullOrEmpty(quickInfo.FileSystem))
            {
                return GetVolumeInfo(volPath, queryDevDrive: true) ?? quickInfo;
            }
            Thread.Sleep(30);
        }

        return GetVolumeInfo(volPath, queryDevDrive: true)
            ?? throw new InvalidOperationException($"Formatted volume '{volPath}' could not be queried.");
    }

    public string ReTrimVolume(string volumeGuidOrDrivePath, CancellationToken cancellationToken = default)
    {
        var validated = ValidateVolumeTargetPath(volumeGuidOrDrivePath, nameof(volumeGuidOrDrivePath));
        string? driveLetter = null;
        if (validated.Length is 2 or 3 && char.IsLetter(validated[0]) && validated[1] == ':' && (validated.Length == 2 || validated[2] == '\\'))
        {
            driveLetter = validated[0].ToString();
        }

        var paramPayload = JsonSerializer.Serialize(new
        {
            driveLetter,
            volumeTarget = validated
        });

        var result = RunStaticPowerShell(StaticReTrimScript, paramPayload, cancellationToken);
        return result.StdOut.Trim();
    }

    public void FlushAndDismountVolume(string volumeGuidPath) =>
        _ = FlushAndDismountVolumeTracked(volumeGuidPath, forceDismount: false, safetyContext: null);

    public void FlushAndDismountVolume(string volumeGuidPath, bool forceDismount) =>
        _ = FlushAndDismountVolumeTracked(volumeGuidPath, forceDismount, safetyContext: null);

    public VolumeDismountState FlushAndDismountVolumeTracked(
        string volumeGuidPath,
        bool forceDismount = false,
        ForceDismountSafetyContext? safetyContext = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(volumeGuidPath);
        var devicePath = volumeGuidPath.TrimEnd('\\');
        if (devicePath.Length == 2 && devicePath[1] == ':')
        {
            devicePath = @"\\.\" + devicePath;
        }

        var extent = TryGetPrimaryDiskExtent(volumeGuidPath);

        if (forceDismount)
        {
            // SR-17: Verify target volume still belongs to the expected virtual disk before force-dismounting!
            if (safetyContext?.ExpectedDiskNumber is { } expectedDisk)
            {
                if (extent is null || extent.Value.DiskNumber != expectedDisk)
                {
                    throw new InvalidOperationException(
                        $"Refusing to force-dismount '{volumeGuidPath}': volume disk extent ({extent?.DiskNumber.ToString() ?? "unknown"}) does not match expected virtual disk {expectedDisk}.");
                }
            }

            var volInfo = GetVolumeInfo(volumeGuidPath, queryDevDrive: false);
            var mountPaths = volInfo?.MountPaths ?? GetVolumeMountPaths(
                volumeGuidPath.EndsWith('\\') ? volumeGuidPath : volumeGuidPath + "\\");
            var ntDevice = volInfo is not null ? VolumeLockInspector.TryResolveNtDevicePath(volInfo) : null;

            // Never drop active pagefile or nested VHDX probes at the low-level pre-execution strong gate (SR-17 & SR-27)!
            var pagefileProbe = safetyContext?.ActivePagefilePaths is not null
                ? new CheckedProbeResult<string>(!safetyContext.ActivePagefilesProbeFailed, safetyContext.ActivePagefilePaths)
                : VolumeLockInspector.QueryActivePagefilePathsChecked();
            var rootActivePagefiles = VolumeLockInspector.ProbeRootActivePagefiles(mountPaths, volInfo?.VolumeGuidPath ?? volumeGuidPath);
            var combinedPagefiles = rootActivePagefiles.Count > 0
                ? pagefileProbe.Items.Concat(rootActivePagefiles).Distinct(StringComparer.OrdinalIgnoreCase).ToList()
                : pagefileProbe.Items;
            var nestedProbe = safetyContext?.NestedMountedVhdxPaths is not null
                ? new CheckedProbeResult<string>(!safetyContext.NestedVhdxProbeFailed, safetyContext.NestedMountedVhdxPaths)
                : VolumeLockInspector.FindNestedMountedVhdxPathsChecked(volInfo, provider: null);

            var (canForce, blockers, _) = VolumeLockInspector.EvaluateForceDismountSafety(
                volumeGuidPath: volInfo?.VolumeGuidPath ?? volumeGuidPath,
                mountPaths: mountPaths,
                ntDevicePath: ntDevice,
                systemRootPath: Environment.SystemDirectory,
                currentProcessPath: Environment.ProcessPath ?? AppContext.BaseDirectory,
                stagingDirectory: safetyContext?.StagingDirectory,
                activePagefilePaths: combinedPagefiles,
                nestedMountedVhdxPaths: nestedProbe.Items,
                resolvePathVolumeGuid: VolumeLockInspector.TryGetVolumeGuidForPath,
                activePagefilesProbeFailed: !pagefileProbe.Succeeded,
                nestedVhdxProbeFailed: !nestedProbe.Succeeded,
                targetVolumeIdentityUnknown: string.IsNullOrWhiteSpace(volInfo?.VolumeGuidPath ?? volumeGuidPath) && string.IsNullOrWhiteSpace(ntDevice));

            if (!canForce)
            {
                throw new InvalidOperationException(
                    $"Refusing to force-dismount protected volume '{volumeGuidPath}': {string.Join("; ", blockers)}");
            }
        }

        using var handle = Kernel32Native.CreateFileW(
            devicePath,
            Kernel32Native.GenericRead | Kernel32Native.GenericWrite,
            Kernel32Native.FileShareRead | Kernel32Native.FileShareWrite,
            nint.Zero,
            Kernel32Native.OpenExisting,
            0,
            nint.Zero);

        if (handle.IsInvalid)
        {
            Win32ExceptionHelper.ThrowLastWin32Error("CreateFileW(FlushAndDismountVolume)", devicePath);
        }

        if (!Kernel32Native.FlushFileBuffers(handle))
        {
            Win32ExceptionHelper.ThrowLastWin32Error(nameof(Kernel32Native.FlushFileBuffers), devicePath);
        }
        var flushed = true;

        ReadOnlySpan<int> backoffMs = forceDismount
            ? [50]
            : [50, 100, 200, 350, 500];
        var locked = false;
        var lastLockErr = 0;
        for (var attempt = 0; attempt <= backoffMs.Length; attempt++)
        {
            if (Kernel32Native.DeviceIoControl(
                    handle,
                    Kernel32Native.FsctlLockVolume,
                    nint.Zero,
                    0,
                    nint.Zero,
                    0,
                    out _,
                    nint.Zero))
            {
                locked = true;
                break;
            }

            lastLockErr = Marshal.GetLastWin32Error();
            if (attempt < backoffMs.Length)
            {
                Thread.Sleep(backoffMs[attempt]);
            }
        }

        if (!locked && !forceDismount)
        {
            var volInfo = GetVolumeInfo(volumeGuidPath, queryDevDrive: false);
            if (volInfo is not null)
            {
                var inspector = new VolumeLockInspector();
                var occ = inspector.InspectVolumeOccupancy(volInfo, safetyContext?.StagingDirectory, probeActiveVolumeLock: false);
                var procSummary = occ.OccupyingProcesses.Count > 0
                    ? string.Join(", ", occ.OccupyingProcesses.Take(5).Select(p => $"{p.ProcessName} (PID {p.ProcessId})"))
                    : $"Win32 error {lastLockErr}";
                throw new VolumeInUseException(
                    $"Cannot cleanly lock volume '{volInfo.PrimaryDriveLetter ?? volumeGuidPath}' (FSCTL_LOCK_VOLUME denied: {procSummary}). Close occupying processes or enable ForceDismount.",
                    occ.OccupyingProcesses,
                    volumeReports: [occ]);
            }

            throw new VolumeInUseException(
                $"Cannot cleanly lock volume '{volumeGuidPath}' (FSCTL_LOCK_VOLUME failed with Win32 error {lastLockErr}). Close occupying processes or enable ForceDismount.",
                Array.Empty<OccupyingProcessInfo>());
        }

        if (!Kernel32Native.DeviceIoControl(
                handle,
                Kernel32Native.FsctlDismountVolume,
                nint.Zero,
                0,
                nint.Zero,
                0,
                out _,
                nint.Zero))
        {
            if (locked)
            {
                _ = Kernel32Native.DeviceIoControl(handle, Kernel32Native.FsctlUnlockVolume, nint.Zero, 0, nint.Zero, 0, out _, nint.Zero);
            }
            Win32ExceptionHelper.ThrowLastWin32Error("FSCTL_DISMOUNT_VOLUME", devicePath);
        }
        var dismounted = true;

        if (forceDismount)
        {
            // SR-14: STRICTLY verify IOCTL_VOLUME_OFFLINE return value! Never ignore failure or continue with a remount race!
            if (!Kernel32Native.DeviceIoControl(
                    handle,
                    Kernel32Native.IoctlVolumeOffline,
                    nint.Zero,
                    0,
                    nint.Zero,
                    0,
                    out _,
                    nint.Zero))
            {
                var offlineErr = Marshal.GetLastWin32Error();
                if (locked)
                {
                    _ = Kernel32Native.DeviceIoControl(handle, Kernel32Native.FsctlUnlockVolume, nint.Zero, 0, nint.Zero, 0, out _, nint.Zero);
                }
                Win32ExceptionHelper.ThrowIfFailed((uint)offlineErr, "IOCTL_VOLUME_OFFLINE", devicePath);
            }

            return new VolumeDismountState(
                VolumeGuidPath: volumeGuidPath,
                Flushed: flushed,
                Locked: locked,
                Dismounted: dismounted,
                Offlined: true,
                DiskNumber: extent?.DiskNumber);
        }

        if (locked)
        {
            _ = Kernel32Native.DeviceIoControl(
                handle,
                Kernel32Native.FsctlUnlockVolume,
                nint.Zero,
                0,
                nint.Zero,
                0,
                out _,
                nint.Zero);
        }

        return new VolumeDismountState(
            VolumeGuidPath: volumeGuidPath,
            Flushed: flushed,
            Locked: locked,
            Dismounted: dismounted,
            Offlined: false,
            DiskNumber: extent?.DiskNumber);
    }

    public VolumeOnlineOutcome SetVolumeOnline(string volumeGuidPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(volumeGuidPath);
        var devicePath = volumeGuidPath.TrimEnd('\\');
        if (devicePath.Length == 2 && devicePath[1] == ':')
        {
            devicePath = @"\\.\" + devicePath;
        }

        using var handle = Kernel32Native.CreateFileW(
            devicePath,
            Kernel32Native.GenericRead | Kernel32Native.GenericWrite,
            Kernel32Native.FileShareRead | Kernel32Native.FileShareWrite,
            nint.Zero,
            Kernel32Native.OpenExisting,
            0,
            nint.Zero);

        if (handle.IsInvalid)
        {
            var openErr = Marshal.GetLastWin32Error();
            return new VolumeOnlineOutcome(
                volumeGuidPath,
                OnlineSucceeded: false,
                Win32ErrorCode: openErr,
                Diagnostic: $"CreateFileW failed while bringing '{volumeGuidPath}' online (Win32 error {openErr}).");
        }

        if (!Kernel32Native.DeviceIoControl(
                handle,
                Kernel32Native.IoctlVolumeOnline,
                nint.Zero,
                0,
                nint.Zero,
                0,
                out _,
                nint.Zero))
        {
            var err = Marshal.GetLastWin32Error();
            return new VolumeOnlineOutcome(
                volumeGuidPath,
                OnlineSucceeded: false,
                Win32ErrorCode: err,
                Diagnostic: $"IOCTL_VOLUME_ONLINE failed for '{volumeGuidPath}' (Win32 error {err}).");
        }

        return new VolumeOnlineOutcome(volumeGuidPath, OnlineSucceeded: true);
    }

    public IReadOnlyList<VolumeOnlineOutcome> EnsureDiskVolumesOnlineChecked(uint diskNumber) =>
        EnsureDiskVolumesOnlineChecked(diskNumber, expectedVolumeGuids: null, requireAtLeastOneVolume: true);

    public IReadOnlyList<VolumeOnlineOutcome> EnsureDiskVolumesOnlineChecked(
        uint diskNumber,
        IReadOnlyCollection<string>? expectedVolumeGuids,
        bool requireAtLeastOneVolume = true)
    {
        return EnsureDiskVolumesOnlineCore(
            diskNumber: diskNumber,
            enumerateSystemVolumes: EnumerateAllSystemVolumeGuidsChecked,
            queryExtents: TryGetVolumeDiskExtentsChecked,
            setVolumeOnline: SetVolumeOnline,
            expectedVolumeGuids: expectedVolumeGuids,
            requireAtLeastOneVolume: requireAtLeastOneVolume);
    }

    internal static IReadOnlyList<VolumeOnlineOutcome> EnsureDiskVolumesOnlineCore(
        uint diskNumber,
        Func<IReadOnlyList<string>> enumerateSystemVolumes,
        Func<string, VolumeExtentQueryOutcome> queryExtents,
        Func<string, VolumeOnlineOutcome> setVolumeOnline,
        IReadOnlyCollection<string>? expectedVolumeGuids = null,
        bool requireAtLeastOneVolume = true)
    {
        var outcomes = new List<VolumeOnlineOutcome>();
        var discoveredVolumes = enumerateSystemVolumes();

        var normalizedExpected = expectedVolumeGuids is { Count: > 0 }
            ? expectedVolumeGuids
                .Where(g => !string.IsNullOrWhiteSpace(g))
                .Select(NormalizeVolumeGuidWithTrailingSlash)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList()
            : new List<string>();

        var matchedVolumes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var extentFailures = new Dictionary<string, VolumeExtentQueryOutcome>(StringComparer.OrdinalIgnoreCase);

        foreach (var volumeGuidPath in discoveredVolumes)
        {
            var normalizedGuid = NormalizeVolumeGuidWithTrailingSlash(volumeGuidPath);
            var extentRes = queryExtents(volumeGuidPath);
            if (!extentRes.Succeeded)
            {
                if (!extentRes.IsBenignNonDiskVolume)
                {
                    extentFailures[normalizedGuid] = extentRes;
                }
                continue;
            }

            if (extentRes.Extents.Any(ext => ext.DiskNumber == diskNumber))
            {
                matchedVolumes.Add(normalizedGuid);
                outcomes.Add(setVolumeOnline(volumeGuidPath));
            }
        }

        var extentSummary = extentFailures.Count > 0
            ? $" Extent query failed on {extentFailures.Count} volume(s): {string.Join("; ", extentFailures.Take(5).Select(kv => $"{kv.Key} ({kv.Value.Diagnostic ?? $"Win32 error {kv.Value.Win32ErrorCode}"})"))}"
            : string.Empty;

        if (normalizedExpected.Count > 0)
        {
            foreach (var expectedGuid in normalizedExpected)
            {
                if (matchedVolumes.Contains(expectedGuid))
                {
                    continue;
                }

                extentFailures.TryGetValue(expectedGuid, out var matchedExtentErr);
                outcomes.Add(new VolumeOnlineOutcome(
                    VolumeGuidPath: expectedGuid,
                    OnlineSucceeded: false,
                    Win32ErrorCode: matchedExtentErr.Win32ErrorCode,
                    Diagnostic: $"Expected volume '{expectedGuid}' was not discovered/ready on disk {diskNumber} during online recovery.{extentSummary}"));
            }
        }
        else
        {
            // Without an explicit expected volume list, any non-benign extent query error means we cannot prove
            // whether that unreadable volume belongs to diskNumber (SR-14).
            foreach (var (unreadableGuid, err) in extentFailures)
            {
                outcomes.Add(new VolumeOnlineOutcome(
                    VolumeGuidPath: unreadableGuid,
                    OnlineSucceeded: false,
                    Win32ErrorCode: err.Win32ErrorCode,
                    Diagnostic: $"Failed to query disk extents for volume '{unreadableGuid}' while bringing disk {diskNumber} volumes online: {err.Diagnostic ?? $"Win32 error {err.Win32ErrorCode}"}"));
            }

            if (matchedVolumes.Count == 0 && requireAtLeastOneVolume)
            {
                outcomes.Add(new VolumeOnlineOutcome(
                    VolumeGuidPath: $@"\\.\PhysicalDrive{diskNumber}",
                    OnlineSucceeded: false,
                    Win32ErrorCode: null,
                    Diagnostic: $"No volumes were discovered on disk {diskNumber} during EnsureDiskVolumesOnlineChecked (zero-hit is not treated as success).{extentSummary}"));
            }
        }

        return outcomes;
    }

    private static string NormalizeVolumeGuidWithTrailingSlash(string volumeGuid)
    {
        var trimmed = volumeGuid.Trim();
        return trimmed.EndsWith('\\') ? trimmed : trimmed + "\\";
    }

    public void EnsureDiskVolumesOnline(uint diskNumber)
    {
        var outcomes = EnsureDiskVolumesOnlineChecked(diskNumber, expectedVolumeGuids: null, requireAtLeastOneVolume: true);
        var failed = outcomes.Where(o => !o.OnlineSucceeded).ToList();
        if (failed.Count > 0 || outcomes.Count == 0)
        {
            var details = failed.Count > 0
                ? string.Join("; ", failed.Select(f => f.Diagnostic ?? f.VolumeGuidPath))
                : $"no volumes were discovered on disk {diskNumber}";
            throw new InvalidOperationException($"Failed to bring {Math.Max(1, failed.Count)} volume(s) online on disk {diskNumber}: {details}");
        }
    }

    public PartitionSupportedSizeRange GetPartitionSupportedSize(uint diskNumber, uint partitionNumber, CancellationToken cancellationToken = default)
    {
        var paramPayload = JsonSerializer.Serialize(new
        {
            diskNumber,
            partitionNumber
        });
        var result = RunStaticPowerShell(StaticGetPartitionSupportedSizeScript, paramPayload, cancellationToken);
        using var doc = JsonDocument.Parse(result.StdOut.Trim());
        return new PartitionSupportedSizeRange(
            MinimumBytes: doc.RootElement.GetProperty("SizeMin").GetUInt64(),
            MaximumBytes: doc.RootElement.GetProperty("SizeMax").GetUInt64());
    }

    public void ResizePartition(uint diskNumber, uint partitionNumber, ulong newSizeBytes, CancellationToken cancellationToken = default)
    {
        var paramPayload = JsonSerializer.Serialize(new
        {
            diskNumber,
            partitionNumber,
            newSizeBytes
        });
        RunStaticPowerShell(StaticResizePartitionScript, paramPayload, cancellationToken);
    }

    public void TrustDevDrive(string volumePath, bool forceDismount = false, CancellationToken cancellationToken = default)
    {
        var target = ValidateVolumeTargetPath(volumePath, nameof(volumePath)).TrimEnd('\\');
        var args = new List<string> { "devdrv", "trust" };
        if (forceDismount)
        {
            args.Add("/f");
        }
        args.Add(target);
        RunProcess(GetTrustedFsutilPath(), args, throwOnError: true, cancellationToken: cancellationToken);
    }

    public void AddMountPoint(string mountPointPath, string volumeGuidPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(mountPointPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(volumeGuidPath);

        var mp = mountPointPath.EndsWith('\\') ? mountPointPath : mountPointPath + "\\";
        var vol = volumeGuidPath.EndsWith('\\') ? volumeGuidPath : volumeGuidPath + "\\";

        if (!Kernel32Native.SetVolumeMountPointW(mp, vol))
        {
            Win32ExceptionHelper.ThrowLastWin32Error(nameof(Kernel32Native.SetVolumeMountPointW), $"{mp} -> {vol}");
        }
    }

    public void RemoveMountPoint(string mountPointPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(mountPointPath);
        var mp = mountPointPath.EndsWith('\\') ? mountPointPath : mountPointPath + "\\";

        if (!Kernel32Native.DeleteVolumeMountPointW(mp))
        {
            Win32ExceptionHelper.ThrowLastWin32Error(nameof(Kernel32Native.DeleteVolumeMountPointW), mp);
        }
    }

    private VolumeInfo? BuildVolumeInfo(string volumeGuidPath, Kernel32Native.DiskExtent? extent, bool queryDevDrive)
    {
        var root = volumeGuidPath.EndsWith('\\') ? volumeGuidPath : volumeGuidPath + "\\";
        var volNameBuf = new char[260];
        var fsNameBuf = new char[64];

        if (!Kernel32Native.GetVolumeInformationW(
                root,
                volNameBuf,
                (uint)volNameBuf.Length,
                out var serial,
                out _,
                out _,
                fsNameBuf,
                (uint)fsNameBuf.Length))
        {
            return null;
        }

        var label = ExtractNullTerminated(volNameBuf);
        var fileSystem = ExtractNullTerminated(fsNameBuf);

        uint clusterSize = 0;
        if (Kernel32Native.GetDiskFreeSpaceW(root, out var sectorsPerCluster, out var bytesPerSector, out _, out _))
        {
            clusterSize = sectorsPerCluster * bytesPerSector;
        }

        Kernel32Native.GetDiskFreeSpaceExW(root, out _, out var totalBytes, out var freeBytes);
        var mountPaths = GetVolumeMountPaths(root);

        DevDriveStatus? devDrive = null;
        if (queryDevDrive)
        {
            var probeTarget = mountPaths.FirstOrDefault() ?? root;
            devDrive = QueryDevDriveStatus(probeTarget);
        }

        return new VolumeInfo(
            VolumeGuidPath: root,
            MountPaths: mountPaths,
            DiskNumber: extent?.DiskNumber,
            DiskExtentStartOffsetBytes: extent?.StartingOffset,
            DiskExtentLengthBytes: extent?.ExtentLength,
            FileSystem: fileSystem,
            Label: label,
            VolumeSerialNumber: serial,
            ClusterSizeBytes: clusterSize,
            TotalBytes: totalBytes,
            FreeBytes: freeBytes,
            DevDrive: devDrive);
    }

    private static IReadOnlyList<string> GetVolumeMountPaths(string volumeGuidPath)
    {
        if (!volumeGuidPath.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase))
        {
            return [volumeGuidPath];
        }

        var buf = new char[1024];
        if (!Kernel32Native.GetVolumePathNamesForVolumeNameW(volumeGuidPath, buf, (uint)buf.Length, out var returned))
        {
            var err = Marshal.GetLastWin32Error();
            if (err == Win32ExceptionHelper.ErrorMoreData && returned > 0)
            {
                buf = new char[returned];
                if (!Kernel32Native.GetVolumePathNamesForVolumeNameW(volumeGuidPath, buf, (uint)buf.Length, out _))
                {
                    return Array.Empty<string>();
                }
            }
            else
            {
                return Array.Empty<string>();
            }
        }

        var list = new List<string>();
        var idx = 0;
        while (idx < buf.Length && buf[idx] != '\0')
        {
            var end = Array.IndexOf(buf, '\0', idx);
            if (end <= idx) break;
            list.Add(new string(buf, idx, end - idx));
            idx = end + 1;
        }
        return list;
    }

    private static Kernel32Native.DiskExtent? TryGetPrimaryDiskExtent(string volumePath)
    {
        var res = TryGetVolumeDiskExtentsChecked(volumePath);
        return res.Succeeded && res.Extents.Count > 0 ? res.Extents[0] : null;
    }

    internal static VolumeExtentQueryOutcome TryGetVolumeDiskExtentsChecked(string volumePath)
    {
        var devicePath = volumePath.TrimEnd('\\');
        if (devicePath.Length == 2 && devicePath[1] == ':')
        {
            devicePath = @"\\.\" + devicePath;
        }

        using var handle = Kernel32Native.CreateFileW(
            devicePath,
            0,
            Kernel32Native.FileShareRead | Kernel32Native.FileShareWrite,
            nint.Zero,
            Kernel32Native.OpenExisting,
            0,
            nint.Zero);

        if (handle.IsInvalid)
        {
            var openErr = Marshal.GetLastWin32Error();
            return new VolumeExtentQueryOutcome(
                Succeeded: false,
                Extents: Array.Empty<Kernel32Native.DiskExtent>(),
                Win32ErrorCode: openErr,
                Diagnostic: $"CreateFileW('{devicePath}') failed with Win32 error {openErr}.",
                IsBenignNonDiskVolume: IsBenignNonDiskVolumeError(openErr));
        }

        var extentSize = Marshal.SizeOf<Kernel32Native.DiskExtent>();
        var initialSize = Marshal.SizeOf<Kernel32Native.VolumeDiskExtents>();
        var buffer = Marshal.AllocHGlobal(initialSize);
        try
        {
            if (Kernel32Native.DeviceIoControl(
                    handle,
                    Kernel32Native.IoctlVolumeGetVolumeDiskExtents,
                    nint.Zero,
                    0,
                    buffer,
                    (uint)initialSize,
                    out _,
                    nint.Zero))
            {
                var single = Marshal.PtrToStructure<Kernel32Native.VolumeDiskExtents>(buffer);
                return single.NumberOfDiskExtents > 0
                    ? new VolumeExtentQueryOutcome(true, [single.FirstExtent])
                    : new VolumeExtentQueryOutcome(true, Array.Empty<Kernel32Native.DiskExtent>());
            }

            var ioctlErr = Marshal.GetLastWin32Error();
            if (ioctlErr == Win32ExceptionHelper.ErrorMoreData)
            {
                var count = (uint)Marshal.ReadInt32(buffer, 0);
                if (count is > 0 and <= 256)
                {
                    var totalBytes = checked(8 + (int)count * extentSize);
                    var bigBuf = Marshal.AllocHGlobal(totalBytes);
                    try
                    {
                        if (Kernel32Native.DeviceIoControl(
                                handle,
                                Kernel32Native.IoctlVolumeGetVolumeDiskExtents,
                                nint.Zero,
                                0,
                                bigBuf,
                                (uint)totalBytes,
                                out _,
                                nint.Zero))
                        {
                            var actualCount = Math.Min((uint)Marshal.ReadInt32(bigBuf, 0), count);
                            var extents = new List<Kernel32Native.DiskExtent>((int)actualCount);
                            for (var i = 0; i < actualCount; i++)
                            {
                                var ptr = nint.Add(bigBuf, 8 + i * extentSize);
                                extents.Add(Marshal.PtrToStructure<Kernel32Native.DiskExtent>(ptr));
                            }
                            return new VolumeExtentQueryOutcome(true, extents);
                        }
                        ioctlErr = Marshal.GetLastWin32Error();
                    }
                    finally
                    {
                        Marshal.FreeHGlobal(bigBuf);
                    }
                }
            }

            return new VolumeExtentQueryOutcome(
                Succeeded: false,
                Extents: Array.Empty<Kernel32Native.DiskExtent>(),
                Win32ErrorCode: ioctlErr,
                Diagnostic: $"IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS('{devicePath}') failed with Win32 error {ioctlErr}.",
                IsBenignNonDiskVolume: IsBenignNonDiskVolumeError(ioctlErr));
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static bool IsBenignNonDiskVolumeError(int win32Error) => win32Error is
        1    // ERROR_INVALID_FUNCTION (optical/virtual/non-disk volumes)
        or 2 // ERROR_FILE_NOT_FOUND
        or 3 // ERROR_PATH_NOT_FOUND
        or 21 // ERROR_NOT_READY (empty removable media)
        or 31 // ERROR_GEN_FAILURE
        or 50 // ERROR_NOT_SUPPORTED
        or 87 // ERROR_INVALID_PARAMETER
        or 1112 // ERROR_NO_MEDIA_IN_DRIVE
        or 1167; // ERROR_DEVICE_NOT_CONNECTED

    private static string NormalizeAutoAttachPath(string rawPath)
    {
        if (rawPath.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            return rawPath[4..];
        }
        if (rawPath.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            return rawPath[4..];
        }
        return rawPath;
    }

    private static string ExtractNullTerminated(char[] buffer)
    {
        var idx = Array.IndexOf(buffer, '\0');
        return idx >= 0 ? new string(buffer, 0, idx) : new string(buffer);
    }

    internal static string GetTrustedPowerShellPath() =>
        Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");

    internal static string GetTrustedFsutilPath() =>
        Path.Combine(Environment.SystemDirectory, "fsutil.exe");

    /// <summary>
    /// Validates a volume target path (drive letter, \\?\Volume{GUID}\, or rooted mount directory)
    /// before passing it to fsutil or Storage PowerShell cmdlets (SR-23).
    /// </summary>
    internal static string ValidateVolumeTargetPath(string value, string paramName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value, paramName);
        var trimmed = value.Trim();
        foreach (var ch in trimmed)
        {
            if (char.IsControl(ch))
            {
                throw new ArgumentException($"Volume target path contains illegal control character: '{value}'.", paramName);
            }
        }

        // 1. Drive letter root: e.g. "E:" or "E:\"
        if (trimmed.Length is 2 or 3 && char.IsLetter(trimmed[0]) && trimmed[1] == ':' && (trimmed.Length == 2 || trimmed[2] == '\\'))
        {
            return trimmed;
        }

        // 2. Canonical Volume GUID path: \\?\Volume{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}\
        if (trimmed.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase))
        {
            var withoutTrail = trimmed.TrimEnd('\\');
            if (withoutTrail.EndsWith('}') && Guid.TryParse(withoutTrail[10..], out _))
            {
                return trimmed;
            }
            throw new ArgumentException($"Malformed Volume GUID path: '{value}'.", paramName);
        }

        // 3. Rooted folder mount point (e.g. C:\mnt\devdrive)
        if (Path.IsPathFullyQualified(trimmed) && !trimmed.StartsWith(@"\\", StringComparison.Ordinal))
        {
            return trimmed;
        }

        throw new ArgumentException($"Unsupported volume target path format: '{value}'.", paramName);
    }

    internal static ProcessRunResult RunStaticPowerShell(
        string staticScript,
        string jsonParamPayload,
        CancellationToken cancellationToken)
    {
        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(staticScript));
        var env = new Dictionary<string, string>
        {
            ["SHRINKDEVDRIVE_PS_PARAMS"] = jsonParamPayload
        };
        return RunProcess(
            GetTrustedPowerShellPath(),
            ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded],
            throwOnError: true,
            environmentOverrides: env,
            cancellationToken: cancellationToken);
    }

    /// <summary>
    /// Runs a trusted system executable via ArgumentList (zero shell interpolation) and GUARANTEES
    /// terminating the entire child process tree and verifying OS exit confirmation if cancellation fires (SR-14 &amp; SR-18 &amp; SR-23).
    /// Throws an explicit <see cref="TimeoutException"/> if child process termination cannot be confirmed so callers
    /// know a background storage operation may still be running.
    /// </summary>
    internal static ProcessRunResult RunProcess(
        string fileName,
        IReadOnlyList<string> arguments,
        bool throwOnError,
        IReadOnlyDictionary<string, string>? environmentOverrides = null,
        CancellationToken cancellationToken = default,
        int killWaitTimeoutMs = 5000)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };
        foreach (var arg in arguments)
        {
            psi.ArgumentList.Add(arg);
        }
        if (environmentOverrides is not null)
        {
            foreach (var (k, v) in environmentOverrides)
            {
                psi.Environment[k] = v;
            }
        }

        using var process = new Process { StartInfo = psi };
        process.Start();
        var childPid = process.Id;

        var stdOutTask = process.StandardOutput.ReadToEndAsync(CancellationToken.None);
        var stdErrTask = process.StandardError.ReadToEndAsync(CancellationToken.None);

        try
        {
            process.WaitForExitAsync(cancellationToken).GetAwaiter().GetResult();
        }
        catch (OperationCanceledException oce)
        {
            // SR-14 / SR-18: NEVER abandon a running Format-Volume / Resize-Partition / Optimize-Volume child
            // and NEVER ignore Kill or WaitForExit failure!
            var effectiveWaitMs = Math.Max(10, killWaitTimeoutMs);
            var (confirmedExited, terminationError) = IsolatedHandleScannerClient.TerminateProcessTreeAndConfirmExit(
                process,
                effectiveWaitMs);
            EnsureChildProcessTerminationConfirmedOrThrow(
                Path.GetFileName(fileName),
                childPid,
                confirmedExited,
                terminationError,
                effectiveWaitMs,
                oce);
            throw;
        }

        var stdOut = stdOutTask.Wait(3000) ? stdOutTask.Result : string.Empty;
        var stdErr = stdErrTask.Wait(3000) ? stdErrTask.Result : string.Empty;

        if (throwOnError && process.ExitCode != 0)
        {
            throw new InvalidOperationException(
                $"{Path.GetFileName(fileName)} exited with code {process.ExitCode}. StdErr: {stdErr.Trim()} StdOut: {stdOut.Trim()}");
        }

        return new ProcessRunResult(process.ExitCode, stdOut, stdErr);
    }

    internal static void EnsureChildProcessTerminationConfirmedOrThrow(
        string processName,
        int? childPid,
        bool confirmedExited,
        string? terminationError,
        int waitTimeoutMs,
        Exception triggerException)
    {
        if (confirmedExited)
        {
            return;
        }

        var pidText = childPid.HasValue ? $" (PID {childPid.Value})" : string.Empty;
        throw new TimeoutException(
            $"Cancellation was requested for storage child process '{processName}'{pidText}, but terminating the child process tree could NOT be confirmed within {waitTimeoutMs} ms ({terminationError ?? "unknown termination failure"}). Background storage subprocess may still be running.",
            triggerException);
    }

    internal readonly record struct ProcessRunResult(int ExitCode, string StdOut, string StdErr);
}
