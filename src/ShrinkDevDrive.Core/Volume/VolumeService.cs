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
        var volumeNameBuf = new char[260];
        var findHandle = Kernel32Native.FindFirstVolumeW(volumeNameBuf, (uint)volumeNameBuf.Length);
        if (findHandle == new nint(-1))
        {
            Win32ExceptionHelper.ThrowLastWin32Error(nameof(Kernel32Native.FindFirstVolumeW));
        }

        try
        {
            do
            {
                var volumeGuidPath = ExtractNullTerminated(volumeNameBuf);
                var extent = TryGetPrimaryDiskExtent(volumeGuidPath);
                if (extent is { } ext && ext.DiskNumber == diskNumber)
                {
                    var volInfo = BuildVolumeInfo(volumeGuidPath, ext, queryDevDrive);
                    if (volInfo is not null)
                    {
                        results.Add(volInfo);
                    }
                }
            }
            while (Kernel32Native.FindNextVolumeW(findHandle, volumeNameBuf, (uint)volumeNameBuf.Length));
        }
        finally
        {
            Kernel32Native.FindVolumeClose(findHandle);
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
        var globalOutput = RunProcess("fsutil.exe", "devdrv query", throwOnError: false);
        var systemEnabled = globalOutput.StdOut.Contains("Developer volumes are enabled", StringComparison.OrdinalIgnoreCase);

        if (string.IsNullOrWhiteSpace(volumePath))
        {
            return new DevDriveStatus(
                SystemDevDriveEnabled: systemEnabled,
                IsDevDrive: false,
                IsTrusted: false,
                RawQueryOutput: globalOutput.StdOut.Trim());
        }

        var targetArg = volumePath.TrimEnd('\\');
        var volOutput = RunProcess("fsutil.exe", $"devdrv query \"{targetArg}\"", throwOnError: false);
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

    public VolumeInfo InitializePartitionAndFormat(FormatDiskRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var fsArg = request.FileSystemKind == TargetFileSystemKind.Ntfs ? "NTFS" : "ReFS";
        var devDriveSwitch = request.FileSystemKind == TargetFileSystemKind.DevDriveReFs ? "-DevDrive" : string.Empty;
        var labelArg = string.IsNullOrWhiteSpace(request.Label)
            ? string.Empty
            : $"-NewFileSystemLabel '{EscapePowerShellSingleQuoted(request.Label)}'";
        var allocArg = request.AllocationUnitSizeBytes is > 0
            ? $"-AllocationUnitSize {request.AllocationUnitSizeBytes.Value}"
            : string.Empty;
        var assignLetterSwitch = request.AssignDriveLetter ? "-AssignDriveLetter" : string.Empty;

        var script = $$"""
            $ErrorActionPreference = 'Stop'
            $disk = Get-Disk -Number {{request.DiskNumber}}
            if ($disk.IsOffline) { Set-Disk -Number {{request.DiskNumber}} -IsOffline $false }
            if ($disk.IsReadOnly) { Set-Disk -Number {{request.DiskNumber}} -IsReadOnly $false }
            if ($disk.PartitionStyle -eq 'RAW') {
                Initialize-Disk -Number {{request.DiskNumber}} -PartitionStyle GPT | Out-Null
            }
            $part = New-Partition -DiskNumber {{request.DiskNumber}} -UseMaximumSize {{assignLetterSwitch}}
            $vol = Format-Volume -Partition $part -FileSystem {{fsArg}} {{devDriveSwitch}} {{labelArg}} {{allocArg}} -Confirm:$false -Force
            [PSCustomObject]@{
                UniqueId = $vol.UniqueId
                Path = $vol.Path
                DriveLetter = if ($vol.DriveLetter) { "$($vol.DriveLetter):\" } else { $null }
                FileSystem = $vol.FileSystem
            } | ConvertTo-Json -Compress
            """;

        var result = RunPowerShell(script, cancellationToken);
        using var doc = JsonDocument.Parse(result.StdOut.Trim());
        var volPath = doc.RootElement.GetProperty("Path").GetString()
            ?? throw new InvalidOperationException("Format-Volume did not return a volume GUID path.");

        // Wait briefly for MountMgr / volume handle to become ready.
        for (var attempt = 0; attempt < 10; attempt++)
        {
            var info = GetVolumeInfo(volPath, queryDevDrive: true);
            if (info is not null && !string.IsNullOrEmpty(info.FileSystem))
            {
                return info;
            }
            Thread.Sleep(250);
        }

        return GetVolumeInfo(volPath, queryDevDrive: true)
            ?? throw new InvalidOperationException($"Formatted volume '{volPath}' could not be queried.");
    }

    public string ReTrimVolume(string volumeGuidOrDrivePath, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(volumeGuidOrDrivePath);
        var escaped = EscapePowerShellSingleQuoted(volumeGuidOrDrivePath);
        string script;

        // Run SlabConsolidate + ReTrim on thin-provisioned volumes (e.g. NTFS on VHDX) to consolidate and free
        // 32 MiB slabs; fall back cleanly to ReTrim-only when SlabConsolidate is unsupported (e.g. ReFS).
        if (volumeGuidOrDrivePath.Length >= 2 && char.IsLetter(volumeGuidOrDrivePath[0]) && volumeGuidOrDrivePath[1] == ':')
        {
            var letter = volumeGuidOrDrivePath[0];
            script = $$"""
                $ErrorActionPreference = 'Stop'
                $out = @()
                try {
                    $out += (Optimize-Volume -DriveLetter '{{letter}}' -SlabConsolidate -ReTrim -Verbose 4>&1 | Out-String)
                } catch {
                    $out += "SlabConsolidate skipped ($($_.Exception.Message)); running ReTrim."
                    $out += (Optimize-Volume -DriveLetter '{{letter}}' -ReTrim -Verbose 4>&1 | Out-String)
                }
                ($out -join "`n").Trim()
                """;
        }
        else
        {
            script = $$"""
                $ErrorActionPreference = 'Stop'
                $vol = Get-Volume | Where-Object { $_.Path -eq '{{escaped}}' -or $_.UniqueId -eq '{{escaped}}' } | Select-Object -First 1
                if (-not $vol) { throw "Volume not found for ReTrim: {{escaped}}" }
                $out = @()
                try {
                    $out += (Optimize-Volume -InputObject $vol -SlabConsolidate -ReTrim -Verbose 4>&1 | Out-String)
                } catch {
                    $out += "SlabConsolidate skipped ($($_.Exception.Message)); running ReTrim."
                    $out += (Optimize-Volume -InputObject $vol -ReTrim -Verbose 4>&1 | Out-String)
                }
                ($out -join "`n").Trim()
                """;
        }

        var result = RunPowerShell(script, cancellationToken);
        return result.StdOut.Trim();
    }

    public void FlushAndDismountVolume(string volumeGuidPath) =>
        FlushAndDismountVolume(volumeGuidPath, forceDismount: false);

    public void FlushAndDismountVolume(string volumeGuidPath, bool forceDismount)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(volumeGuidPath);
        var devicePath = volumeGuidPath.TrimEnd('\\');
        if (devicePath.Length == 2 && devicePath[1] == ':')
        {
            devicePath = @"\\.\" + devicePath;
        }

        if (forceDismount)
        {
            var volInfo = GetVolumeInfo(volumeGuidPath, queryDevDrive: false);
            var mountPaths = volInfo?.MountPaths ?? GetVolumeMountPaths(
                volumeGuidPath.EndsWith('\\') ? volumeGuidPath : volumeGuidPath + "\\");
            var ntDevice = volInfo is not null ? VolumeLockInspector.TryResolveNtDevicePath(volInfo) : null;
            var (canForce, blockers, _) = VolumeLockInspector.EvaluateForceDismountSafety(
                volumeGuidPath: volInfo?.VolumeGuidPath ?? volumeGuidPath,
                mountPaths: mountPaths,
                ntDevicePath: ntDevice,
                systemRootPath: Environment.SystemDirectory,
                currentProcessPath: Environment.ProcessPath ?? AppContext.BaseDirectory,
                stagingDirectory: null,
                activePagefilePaths: null,
                nestedMountedVhdxPaths: null,
                resolvePathVolumeGuid: VolumeLockInspector.TryGetVolumeGuidForPath);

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

        // Attempt clean lock (retrying briefly for transient Defender/OS filter handles)
        // so ReFS / Dev Drive commits its final checkpoint before DetachVirtualDisk tears down the disk.
        ReadOnlySpan<int> backoffMs = forceDismount
            ? [100, 200]
            : [200, 400, 600, 1000];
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
                var occ = inspector.InspectVolumeOccupancy(volInfo);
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

        if (forceDismount)
        {
            // Critical timing guard: take the volume offline BEFORE closing the volume handle so no
            // process can immediately touch the drive letter and trigger an auto-remount prior to DetachVirtualDisk.
            _ = Kernel32Native.DeviceIoControl(
                handle,
                Kernel32Native.IoctlVolumeOffline,
                nint.Zero,
                0,
                nint.Zero,
                0,
                out _,
                nint.Zero);
            return;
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
    }

    public void EnsureDiskVolumesOnline(uint diskNumber)
    {
        var volumeNameBuf = new char[260];
        var findHandle = Kernel32Native.FindFirstVolumeW(volumeNameBuf, (uint)volumeNameBuf.Length);
        if (findHandle == new nint(-1))
        {
            return;
        }

        try
        {
            do
            {
                var volumeGuidPath = ExtractNullTerminated(volumeNameBuf);
                var extent = TryGetPrimaryDiskExtent(volumeGuidPath);
                if (extent is { } ext && ext.DiskNumber == diskNumber)
                {
                    var devicePath = volumeGuidPath.TrimEnd('\\');
                    using var handle = Kernel32Native.CreateFileW(
                        devicePath,
                        Kernel32Native.GenericRead | Kernel32Native.GenericWrite,
                        Kernel32Native.FileShareRead | Kernel32Native.FileShareWrite,
                        nint.Zero,
                        Kernel32Native.OpenExisting,
                        0,
                        nint.Zero);

                    if (!handle.IsInvalid)
                    {
                        _ = Kernel32Native.DeviceIoControl(
                            handle,
                            Kernel32Native.IoctlVolumeOnline,
                            nint.Zero,
                            0,
                            nint.Zero,
                            0,
                            out _,
                            nint.Zero);
                    }
                }
            }
            while (Kernel32Native.FindNextVolumeW(findHandle, volumeNameBuf, (uint)volumeNameBuf.Length));
        }
        finally
        {
            Kernel32Native.FindVolumeClose(findHandle);
        }
    }

    public PartitionSupportedSizeRange GetPartitionSupportedSize(uint diskNumber, uint partitionNumber, CancellationToken cancellationToken = default)
    {
        var script = $$"""
            $ErrorActionPreference = 'Stop'
            $r = Get-PartitionSupportedSize -DiskNumber {{diskNumber}} -PartitionNumber {{partitionNumber}}
            [PSCustomObject]@{ SizeMin = [uint64]$r.SizeMin; SizeMax = [uint64]$r.SizeMax } | ConvertTo-Json -Compress
            """;

        var result = RunPowerShell(script, cancellationToken);
        using var doc = JsonDocument.Parse(result.StdOut.Trim());
        return new PartitionSupportedSizeRange(
            MinimumBytes: doc.RootElement.GetProperty("SizeMin").GetUInt64(),
            MaximumBytes: doc.RootElement.GetProperty("SizeMax").GetUInt64());
    }

    public void ResizePartition(uint diskNumber, uint partitionNumber, ulong newSizeBytes, CancellationToken cancellationToken = default)
    {
        var script = $$"""
            $ErrorActionPreference = 'Stop'
            Resize-Partition -DiskNumber {{diskNumber}} -PartitionNumber {{partitionNumber}} -Size {{newSizeBytes}}
            """;

        RunPowerShell(script, cancellationToken);
    }

    public void TrustDevDrive(string volumePath, bool forceDismount = false, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(volumePath);
        var target = volumePath.TrimEnd('\\');
        var forceArg = forceDismount ? "/f " : string.Empty;
        RunProcess("fsutil.exe", $"devdrv trust {forceArg}\"{target}\"", throwOnError: true, cancellationToken);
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
            return null;
        }

        var size = Marshal.SizeOf<Kernel32Native.VolumeDiskExtents>();
        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (!Kernel32Native.DeviceIoControl(
                    handle,
                    Kernel32Native.IoctlVolumeGetVolumeDiskExtents,
                    nint.Zero,
                    0,
                    buffer,
                    (uint)size,
                    out _,
                    nint.Zero))
            {
                return null;
            }

            var extents = Marshal.PtrToStructure<Kernel32Native.VolumeDiskExtents>(buffer);
            return extents.NumberOfDiskExtents > 0 ? extents.FirstExtent : null;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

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

    private static string EscapePowerShellSingleQuoted(string value) => value.Replace("'", "''");

    private static ProcessRunResult RunPowerShell(string script, CancellationToken cancellationToken)
    {
        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
        return RunProcess(
            "powershell.exe",
            $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded}",
            throwOnError: true,
            cancellationToken);
    }

    private static ProcessRunResult RunProcess(
        string fileName,
        string arguments,
        bool throwOnError,
        CancellationToken cancellationToken = default)
    {
        using var process = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            }
        };

        process.Start();
        var stdOutTask = process.StandardOutput.ReadToEndAsync(cancellationToken);
        var stdErrTask = process.StandardError.ReadToEndAsync(cancellationToken);
        process.WaitForExitAsync(cancellationToken).GetAwaiter().GetResult();

        var stdOut = stdOutTask.GetAwaiter().GetResult();
        var stdErr = stdErrTask.GetAwaiter().GetResult();

        if (throwOnError && process.ExitCode != 0)
        {
            throw new InvalidOperationException(
                $"{fileName} exited with code {process.ExitCode}. StdErr: {stdErr.Trim()} StdOut: {stdOut.Trim()}");
        }

        return new ProcessRunResult(process.ExitCode, stdOut, stdErr);
    }

    private readonly record struct ProcessRunResult(int ExitCode, string StdOut, string StdErr);
}
