using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using ShrinkDevDrive.Core.Migration;
using ShrinkDevDrive.Core.Native;
using ShrinkDevDrive.Core.VirtualDisk;
using ShrinkDevDrive.Core.Volume;

namespace ShrinkDevDrive.Core.Discovery;

/// <summary>
/// Non-elevated local VHDX and Dev Drive discovery service for GUI startup and CLI inspection.
/// Aggregates AutoAttachVirtualDisks registry entries, CIM MSFT_Disk File-Backed Virtual disks,
/// mounted volumes (including Dev Drives), and non-elevated virtdisk.dll header info.
/// </summary>
public sealed class VhdxDiscoveryService : IVhdxDiscoveryService
{
    private readonly IVirtualDiskService _vhdx;
    private readonly IVolumeService _volume;
    private readonly Func<CancellationToken, IReadOnlyList<MountedVirtualDiskRecord>> _mountedVirtualDisksProvider;
    private readonly Func<IReadOnlyList<VolumeInfo>> _mountedVolumesProvider;
    private readonly Func<bool> _isAdminProvider;

    public VhdxDiscoveryService(
        IVirtualDiskService? vhdx = null,
        IVolumeService? volume = null,
        Func<CancellationToken, IReadOnlyList<MountedVirtualDiskRecord>>? mountedVirtualDisksProvider = null,
        Func<IReadOnlyList<VolumeInfo>>? mountedVolumesProvider = null,
        Func<bool>? isAdminProvider = null)
    {
        _vhdx = vhdx ?? new VirtualDiskService();
        _volume = volume ?? new VolumeService();
        _mountedVirtualDisksProvider = mountedVirtualDisksProvider ?? QueryMountedFileBackedVirtualDisks;
        _mountedVolumesProvider = mountedVolumesProvider ?? (() => EnumerateMountedFixedVolumes(_volume));
        _isAdminProvider = isAdminProvider ?? PrivilegeManager.IsAdministrator;
    }

    public VhdxDiscoveryReport Discover(CancellationToken cancellationToken = default)
    {
        var warnings = new List<string>();
        var isAdmin = _isAdminProvider();
        var devDriveGlobal = _volume.QueryDevDriveStatus();

        IReadOnlyList<AutoAttachVirtualDiskEntry> autoAttachEntries;
        try
        {
            autoAttachEntries = _volume.GetAutoAttachVirtualDisks();
        }
        catch (Exception ex)
        {
            warnings.Add($"Could not read AutoAttachVirtualDisks: {ex.Message}");
            autoAttachEntries = Array.Empty<AutoAttachVirtualDiskEntry>();
        }

        IReadOnlyList<MountedVirtualDiskRecord> mountedVirtualDisks;
        try
        {
            mountedVirtualDisks = _mountedVirtualDisksProvider(cancellationToken);
        }
        catch (Exception ex)
        {
            warnings.Add($"Could not query mounted virtual disks via Windows Storage CIM: {ex.Message}");
            mountedVirtualDisks = Array.Empty<MountedVirtualDiskRecord>();
        }

        IReadOnlyList<VolumeInfo> mountedVolumes;
        try
        {
            mountedVolumes = _mountedVolumesProvider();
        }
        catch (Exception ex)
        {
            warnings.Add($"Could not enumerate mounted volumes: {ex.Message}");
            mountedVolumes = Array.Empty<VolumeInfo>();
        }

        var merged = MergeDiscoverySources(
            autoAttachEntries,
            mountedVirtualDisks,
            mountedVolumes,
            path => TryInspectVhdxNonElevated(path, warnings));

        return new VhdxDiscoveryReport(
            ScannedUtc: DateTimeOffset.UtcNow,
            IsAdministrator: isAdmin,
            SystemDevDriveEnabled: devDriveGlobal.SystemDevDriveEnabled,
            Items: merged,
            Warnings: warnings);
    }

    /// <summary>
    /// Pure deduplication and correlation logic uniting AutoAttach registry entries,
    /// mounted file-backed virtual disks, and mounted volumes (including standalone Dev Drives).
    /// </summary>
    public static IReadOnlyList<DiscoveredVhdxItem> MergeDiscoverySources(
        IReadOnlyList<AutoAttachVirtualDiskEntry> autoAttachEntries,
        IReadOnlyList<MountedVirtualDiskRecord> mountedVirtualDisks,
        IReadOnlyList<VolumeInfo> mountedVolumes,
        Func<string, (bool Exists, ulong? HostSize, VirtualDiskInfo? Info)> fileProbe)
    {
        var byPath = new Dictionary<string, MutableDiscoveryBuilder>(StringComparer.OrdinalIgnoreCase);
        var byDiskNumber = new Dictionary<uint, MutableDiscoveryBuilder>();

        // 1. Seed from AutoAttachVirtualDisks registry
        foreach (var entry in autoAttachEntries)
        {
            var cleanPath = NormalizeVhdxPath(entry.RegisteredPath);
            if (string.IsNullOrWhiteSpace(cleanPath)) continue;

            if (!byPath.TryGetValue(cleanPath, out var builder))
            {
                builder = new MutableDiscoveryBuilder(cleanPath);
                byPath[cleanPath] = builder;
            }

            builder.IsAutoAttachRegistered = true;
            builder.AutoAttachKeyName = entry.KeyName;
            builder.Sources.Add("AutoAttachRegistry");
        }

        // 2. Merge mounted File-Backed Virtual disks (BusType == 15 -> Location gives exact VHDX path even non-elevated)
        foreach (var vdisk in mountedVirtualDisks)
        {
            var cleanPath = NormalizeVhdxPath(vdisk.LocationPath);
            if (string.IsNullOrWhiteSpace(cleanPath)) continue;

            if (!byPath.TryGetValue(cleanPath, out var builder))
            {
                builder = new MutableDiscoveryBuilder(cleanPath);
                byPath[cleanPath] = builder;
            }

            builder.IsCurrentlyAttached = !vdisk.IsOffline;
            builder.DiskNumber = vdisk.DiskNumber;
            if (vdisk.SizeBytes > 0)
            {
                builder.VirtualSizeBytes ??= vdisk.SizeBytes;
            }
            builder.Sources.Add("MountedVirtualDisk");
            byDiskNumber[vdisk.DiskNumber] = builder;
        }

        // 3. Correlate mounted volumes to virtual disks by DiskNumber, plus surface standalone mounted Dev Drives
        var standaloneDevDrives = new List<DiscoveredVhdxItem>();
        foreach (var vol in mountedVolumes)
        {
            if (vol.DiskNumber is { } dn && byDiskNumber.TryGetValue(dn, out var builder))
            {
                builder.AttachVolume(vol);
                builder.Sources.Add("MountedVolume");
                continue;
            }

            // Surface any mounted Dev Drive on a physical partition or unresolvable backing store.
            if (vol.DevDrive?.IsDevDrive == true)
            {
                var display = !string.IsNullOrWhiteSpace(vol.Label)
                    ? $"{vol.Label} ({vol.PrimaryDriveLetter ?? vol.VolumeGuidPath})"
                    : (vol.PrimaryDriveLetter ?? vol.VolumeGuidPath);

                standaloneDevDrives.Add(new DiscoveredVhdxItem(
                    Id: $"vol:{vol.VolumeGuidPath}",
                    VhdxPath: null,
                    DisplayName: display,
                    ExistsOnDisk: true,
                    HostFileSizeBytes: null,
                    VirtualSizeBytes: null,
                    AllocationType: null,
                    IsAutoAttachRegistered: false,
                    AutoAttachKeyName: null,
                    IsCurrentlyAttached: true,
                    DiskNumber: vol.DiskNumber,
                    VolumeGuidPath: vol.VolumeGuidPath,
                    MountPaths: vol.MountPaths,
                    FileSystem: vol.FileSystem,
                    VolumeLabel: vol.Label,
                    TotalVolumeBytes: vol.TotalBytes,
                    UsedVolumeBytes: vol.UsedBytes,
                    FreeVolumeBytes: vol.FreeBytes,
                    IsDevDrive: true,
                    IsDevDriveTrusted: vol.DevDrive.IsTrusted,
                    DiscoverySources: ["MountedDevDrive"],
                    Notes: ["Mounted Dev Drive without a resolvable VHDX backing file (may be a direct partition)."]));
            }
        }

        // 4. Probe host file existence, host size, and non-elevated virtdisk.dll metadata
        var items = new List<DiscoveredVhdxItem>(byPath.Count + standaloneDevDrives.Count);
        foreach (var builder in byPath.Values)
        {
            var (exists, hostSize, info) = fileProbe(builder.VhdxPath);
            builder.ExistsOnDisk = exists;
            builder.HostFileSizeBytes = info?.HostFileSizeBytes ?? hostSize;
            if (info is not null)
            {
                builder.VirtualSizeBytes = info.VirtualSizeBytes;
                builder.AllocationType = info.AllocationType;
                if (info.IsLoaded)
                {
                    builder.IsCurrentlyAttached = true;
                }
            }
            else if (!exists)
            {
                builder.Notes.Add("Registered VHDX file does not currently exist on disk (stale AutoAttach entry or disconnected drive).");
            }

            items.Add(builder.Build());
        }

        items.AddRange(standaloneDevDrives);

        return items
            .OrderByDescending(i => i.IsDevDrive == true)
            .ThenByDescending(i => i.IsCurrentlyAttached)
            .ThenBy(i => i.DisplayName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private (bool Exists, ulong? HostSize, VirtualDiskInfo? Info) TryInspectVhdxNonElevated(string path, List<string> warnings)
    {
        try
        {
            if (!File.Exists(path))
            {
                return (false, null, null);
            }

            var hostSize = (ulong)new FileInfo(path).Length;
            try
            {
                var info = _vhdx.GetInfo(path);
                return (true, hostSize, info);
            }
            catch (Exception ex)
            {
                warnings.Add($"Could not read VHDX header for '{path}': {ex.Message}");
                return (true, hostSize, null);
            }
        }
        catch (Exception ex)
        {
            warnings.Add($"Could not access '{path}': {ex.Message}");
            return (false, null, null);
        }
    }

    private static IReadOnlyList<VolumeInfo> EnumerateMountedFixedVolumes(IVolumeService volumeService)
    {
        const int errorNoMoreFiles = 18;
        var results = new List<VolumeInfo>();
        var volNameBuf = new char[260];
        var findHandle = Kernel32Native.FindFirstVolumeW(volNameBuf, (uint)volNameBuf.Length);
        if (findHandle == new nint(-1))
        {
            var err = Marshal.GetLastWin32Error();
            if (err == errorNoMoreFiles)
            {
                return results;
            }
            throw Win32ExceptionHelper.Create(err, nameof(Kernel32Native.FindFirstVolumeW));
        }

        try
        {
            while (true)
            {
                var idx = Array.IndexOf(volNameBuf, '\0');
                var volGuid = idx >= 0 ? new string(volNameBuf, 0, idx) : new string(volNameBuf);
                try
                {
                    // Query basic info first without calling fsutil for non-ReFS volumes to stay fast.
                    var info = volumeService.GetVolumeInfo(volGuid, queryDevDrive: false);
                    if (info is not null && !string.IsNullOrEmpty(info.FileSystem))
                    {
                        if (info.FileSystem.Equals("ReFS", StringComparison.OrdinalIgnoreCase))
                        {
                            info = volumeService.GetVolumeInfo(volGuid, queryDevDrive: true) ?? info;
                        }

                        results.Add(info);
                    }
                }
                catch
                {
                    // Skip inaccessible system/EFI volumes safely.
                }

                if (!Kernel32Native.FindNextVolumeW(findHandle, volNameBuf, (uint)volNameBuf.Length))
                {
                    var nextErr = Marshal.GetLastWin32Error();
                    if (nextErr != errorNoMoreFiles)
                    {
                        throw Win32ExceptionHelper.Create(nextErr, nameof(Kernel32Native.FindNextVolumeW));
                    }
                    break;
                }
            }
        }
        finally
        {
            Kernel32Native.FindVolumeClose(findHandle);
        }

        return results;
    }

    internal static IReadOnlyList<MountedVirtualDiskRecord> QueryMountedFileBackedVirtualDisks(CancellationToken cancellationToken)
    {
        var (succeeded, records, error) = TryGetMountedVirtualDisksWithStatus(cancellationToken);
        if (!succeeded)
        {
            throw new InvalidOperationException(error ?? "Failed to query mounted virtual disks via Windows Storage CIM.");
        }
        return records;
    }

    /// <summary>
    /// Queries Windows Storage CIM (MSFT_Disk where BusType == 15) and strictly distinguishes a genuine
    /// zero-record success (<c>Succeeded == true, Records.Count == 0</c>) from process non-zero exit,
    /// empty/null stdout, JSON parse error, or execution exception (SR-17).
    /// </summary>
    public static (bool Succeeded, IReadOnlyList<MountedVirtualDiskRecord> Records, string? Error)
        TryGetMountedVirtualDisksWithStatus(CancellationToken cancellationToken = default)
    {
        const string script = """
            $ErrorActionPreference = 'Stop'
            $disks = @(Get-CimInstance -Namespace root\Microsoft\Windows\Storage -ClassName MSFT_Disk |
                Where-Object { $null -ne $_ -and $_.BusType -eq 15 -and -not [string]::IsNullOrWhiteSpace($_.Location) } |
                ForEach-Object {
                    [PSCustomObject]@{
                        Number = [uint32]$_.Number
                        Location = [string]$_.Location
                        FriendlyName = [string]$_.FriendlyName
                        Size = [uint64]$_.Size
                        IsOffline = [bool]$_.IsOffline
                    }
                })
            if ($disks.Count -eq 0) { '[]' } else { ConvertTo-Json -InputObject $disks -Compress }
            """;

        try
        {
            var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
            var run = VolumeService.RunProcess(
                VolumeService.GetTrustedPowerShellPath(),
                ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded],
                throwOnError: false,
                cancellationToken: cancellationToken);

            return ParseMountedVirtualDisksProcessOutput(run.ExitCode, run.StdOut, run.StdErr);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            return (false, Array.Empty<MountedVirtualDiskRecord>(), $"Windows Storage CIM query failed: {ex.Message}");
        }
    }

    internal static (bool Succeeded, IReadOnlyList<MountedVirtualDiskRecord> Records, string? Error)
        ParseMountedVirtualDisksProcessOutput(int exitCode, string? stdOut, string? stdErr)
    {
        if (exitCode != 0)
        {
            var errText = string.IsNullOrWhiteSpace(stdErr) ? stdOut?.Trim() : stdErr.Trim();
            return (
                false,
                Array.Empty<MountedVirtualDiskRecord>(),
                $"Windows Storage CIM query exited with code {exitCode}{(string.IsNullOrWhiteSpace(errText) ? string.Empty : $": {errText}")}.");
        }

        var trimmed = stdOut?.Trim() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(trimmed) || string.Equals(trimmed, "null", StringComparison.OrdinalIgnoreCase))
        {
            return (
                false,
                Array.Empty<MountedVirtualDiskRecord>(),
                "Windows Storage CIM query returned empty or null output despite exit code 0.");
        }

        try
        {
            var results = new List<MountedVirtualDiskRecord>();
            using var doc = JsonDocument.Parse(trimmed);
            if (doc.RootElement.ValueKind == JsonValueKind.Array)
            {
                foreach (var elem in doc.RootElement.EnumerateArray())
                {
                    if (elem.ValueKind != JsonValueKind.Object)
                    {
                        return (
                            false,
                            Array.Empty<MountedVirtualDiskRecord>(),
                            $"Windows Storage CIM output array contained unexpected JSON token '{elem.ValueKind}'.");
                    }
                    results.Add(ParseMountedDisk(elem));
                }
                return (true, results, null);
            }

            if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                results.Add(ParseMountedDisk(doc.RootElement));
                return (true, results, null);
            }

            return (
                false,
                Array.Empty<MountedVirtualDiskRecord>(),
                $"Windows Storage CIM output had unexpected JSON root kind '{doc.RootElement.ValueKind}'.");
        }
        catch (Exception ex)
        {
            return (
                false,
                Array.Empty<MountedVirtualDiskRecord>(),
                $"Failed to parse Windows Storage CIM mounted virtual disk JSON: {ex.Message}");
        }
    }

    private static MountedVirtualDiskRecord ParseMountedDisk(JsonElement elem) => new(
        DiskNumber: elem.GetProperty("Number").GetUInt32(),
        LocationPath: elem.GetProperty("Location").GetString() ?? string.Empty,
        FriendlyName: elem.GetProperty("FriendlyName").GetString() ?? "Virtual Disk",
        SizeBytes: elem.GetProperty("Size").GetUInt64(),
        IsOffline: elem.GetProperty("IsOffline").GetBoolean());

    private static string NormalizeVhdxPath(string rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath)) return string.Empty;
        var stripped = ReparsePointHelper.StripNtPrefix(rawPath.Trim());
        try
        {
            return Path.GetFullPath(stripped);
        }
        catch
        {
            return stripped;
        }
    }

    private sealed class MutableDiscoveryBuilder(string vhdxPath)
    {
        public string VhdxPath { get; } = vhdxPath;
        public bool ExistsOnDisk { get; set; }
        public ulong? HostFileSizeBytes { get; set; }
        public ulong? VirtualSizeBytes { get; set; }
        public VirtualDiskAllocationType? AllocationType { get; set; }
        public bool IsAutoAttachRegistered { get; set; }
        public string? AutoAttachKeyName { get; set; }
        public bool IsCurrentlyAttached { get; set; }
        public uint? DiskNumber { get; set; }
        public string? VolumeGuidPath { get; set; }
        public List<string> MountPaths { get; } = [];
        public string? FileSystem { get; set; }
        public string? VolumeLabel { get; set; }
        public ulong? TotalVolumeBytes { get; set; }
        public ulong? UsedVolumeBytes { get; set; }
        public ulong? FreeVolumeBytes { get; set; }
        public bool? IsDevDrive { get; set; }
        public bool? IsDevDriveTrusted { get; set; }
        public HashSet<string> Sources { get; } = new(StringComparer.OrdinalIgnoreCase);
        public List<string> Notes { get; } = [];

        public void AttachVolume(VolumeInfo vol)
        {
            VolumeGuidPath ??= vol.VolumeGuidPath;
            FileSystem ??= vol.FileSystem;
            VolumeLabel ??= vol.Label;
            TotalVolumeBytes ??= vol.TotalBytes;
            UsedVolumeBytes ??= vol.UsedBytes;
            FreeVolumeBytes ??= vol.FreeBytes;
            if (vol.DevDrive is { } dd)
            {
                IsDevDrive = dd.IsDevDrive;
                IsDevDriveTrusted = dd.IsTrusted;
            }
            foreach (var mp in vol.MountPaths)
            {
                if (!MountPaths.Contains(mp, StringComparer.OrdinalIgnoreCase))
                {
                    MountPaths.Add(mp);
                }
            }
        }

        public DiscoveredVhdxItem Build()
        {
            var fileName = Path.GetFileName(VhdxPath);
            var display = !string.IsNullOrWhiteSpace(VolumeLabel)
                ? $"{VolumeLabel} ({fileName})"
                : fileName;

            return new DiscoveredVhdxItem(
                Id: $"vhdx:{VhdxPath.ToLowerInvariant()}",
                VhdxPath: VhdxPath,
                DisplayName: display,
                ExistsOnDisk: ExistsOnDisk,
                HostFileSizeBytes: HostFileSizeBytes,
                VirtualSizeBytes: VirtualSizeBytes,
                AllocationType: AllocationType,
                IsAutoAttachRegistered: IsAutoAttachRegistered,
                AutoAttachKeyName: AutoAttachKeyName,
                IsCurrentlyAttached: IsCurrentlyAttached,
                DiskNumber: DiskNumber,
                VolumeGuidPath: VolumeGuidPath,
                MountPaths: MountPaths,
                FileSystem: FileSystem,
                VolumeLabel: VolumeLabel,
                TotalVolumeBytes: TotalVolumeBytes,
                UsedVolumeBytes: UsedVolumeBytes,
                FreeVolumeBytes: FreeVolumeBytes,
                IsDevDrive: IsDevDrive,
                IsDevDriveTrusted: IsDevDriveTrusted,
                DiscoverySources: Sources.OrderBy(s => s, StringComparer.OrdinalIgnoreCase).ToList(),
                Notes: Notes);
        }
    }
}
