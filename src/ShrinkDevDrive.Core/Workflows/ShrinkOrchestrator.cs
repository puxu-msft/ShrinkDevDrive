using System.Diagnostics;
using ShrinkDevDrive.Core.InPlace;
using ShrinkDevDrive.Core.InPlace.ReFs;
using ShrinkDevDrive.Core.InPlace.Vhdx;
using ShrinkDevDrive.Core.Migration;
using ShrinkDevDrive.Core.Native;
using ShrinkDevDrive.Core.Utilities;
using ShrinkDevDrive.Core.VirtualDisk;
using ShrinkDevDrive.Core.Volume;

namespace ShrinkDevDrive.Core.Workflows;

public sealed class ShrinkOrchestrator : IShrinkOrchestrator
{
    private const ulong GptOverheadReserveBytes = 64UL * 1024 * 1024;
    private const ulong RebuildMetadataOverheadBytes = 256UL * 1024 * 1024;

    private readonly IVirtualDiskService _vhdx;
    private readonly IVolumeService _volume;
    private readonly IVolumeLockInspector _lockInspector;
    private readonly HighFidelityMigrator _migrator;
    private readonly MigrationVerifier _verifier;
    private readonly TransactionalSwapManager _swapManager;
    private readonly ReFsInPlaceShrinker _reFsInPlaceShrinker;
    private readonly Func<string, ulong> _freeSpaceProvider;
    private readonly Func<bool> _isAdministratorProvider;

    public ShrinkOrchestrator(
        IVirtualDiskService? vhdx = null,
        IVolumeService? volume = null,
        IVolumeLockInspector? lockInspector = null,
        HighFidelityMigrator? migrator = null,
        MigrationVerifier? verifier = null,
        TransactionalSwapManager? swapManager = null,
        Func<string, ulong>? freeSpaceProvider = null,
        Func<bool>? isAdministratorProvider = null,
        ReFsInPlaceShrinker? reFsInPlaceShrinker = null)
    {
        _vhdx = vhdx ?? new VirtualDiskService();
        _volume = volume ?? new VolumeService();
        _lockInspector = lockInspector ?? new VolumeLockInspector();
        _migrator = migrator ?? new HighFidelityMigrator();
        _verifier = verifier ?? new MigrationVerifier();
        _swapManager = swapManager ?? new TransactionalSwapManager();
        _reFsInPlaceShrinker = reFsInPlaceShrinker ?? new ReFsInPlaceShrinker();
        _freeSpaceProvider = freeSpaceProvider ?? GetHostDirectoryFreeBytes;
        _isAdministratorProvider = isAdministratorProvider ?? PrivilegeManager.IsAdministrator;
    }

    public VhdxInspectionReport Inspect(string vhdxPath, bool attachReadOnlyIfDetached = false)
    {
        var fullPath = Path.GetFullPath(vhdxPath);
        var diskInfo = _vhdx.GetInfo(fullPath);
        var autoAttach = _volume.FindAutoAttachEntry(fullPath);

        var existingPhysicalPath = _vhdx.TryGetPhysicalPath(fullPath);
        var wasAlreadyAttached = !string.IsNullOrEmpty(existingPhysicalPath);
        var physicalPath = existingPhysicalPath;
        var attachedTemporarily = false;

        try
        {
            if (!wasAlreadyAttached && attachReadOnlyIfDetached)
            {
                physicalPath = _vhdx.Attach(fullPath, new VirtualDiskAttachOptions(
                    ReadOnly: true,
                    NoDriveLetter: true,
                    PermanentLifetime: true));
                attachedTemporarily = true;
                Thread.Sleep(500);
            }

            DiskLayoutInfo? layout = null;
            IReadOnlyList<VolumeInfo> volumes = Array.Empty<VolumeInfo>();

            if (!string.IsNullOrEmpty(physicalPath))
            {
                var diskNum = _volume.ParseDiskNumber(physicalPath);
                try
                {
                    layout = _volume.GetDiskLayout(diskNum);
                }
                catch (Exception ex) when (!_isAdministratorProvider() && (ex is UnauthorizedAccessException or System.ComponentModel.Win32Exception))
                {
                    // Non-elevated IOCTL_DISK_GET_DRIVE_LAYOUT_EX returns ERROR_ACCESS_DENIED; fall back to read-only GPT parser below.
                    layout = TryReadDiskLayoutOfflineReadOnly(fullPath, diskNum, physicalPath);
                }

                try
                {
                    volumes = _volume.EnumerateVolumesForDisk(diskNum, queryDevDrive: true);
                }
                catch when (!_isAdministratorProvider())
                {
                    volumes = Array.Empty<VolumeInfo>();
                }
            }

            // Strictly read-only, non-elevated ReFS 3.14 probe (returns null cleanly on non-VHDX / non-GPT / fake test files).
            var reFsProbe = _reFsInPlaceShrinker.TryProbeReadOnly(fullPath);

            return new VhdxInspectionReport(
                DiskInfo: diskInfo,
                WasAlreadyAttached: wasAlreadyAttached,
                PhysicalDrivePath: physicalPath,
                DiskLayout: layout,
                Volumes: volumes,
                AutoAttachEntry: autoAttach,
                ReFsInPlaceSummary: reFsProbe);
        }
        finally
        {
            if (attachedTemporarily)
            {
                try { _vhdx.Detach(fullPath); } catch { /* best effort */ }
            }
        }
    }

    private static DiskLayoutInfo? TryReadDiskLayoutOfflineReadOnly(string vhdxPath, uint diskNum, string physicalPath)
    {
        try
        {
            using var ro = VhdxRawDisk.OpenReadOnly(vhdxPath);
            var gpt = ShrinkDevDrive.Core.InPlace.Gpt.GptDiskParser.Parse(ro);
            if (!gpt.PrimaryHeader.IsValid)
            {
                return null;
            }

            var secSize = gpt.LogicalSectorSizeBytes;
            var parts = gpt.Partitions
                .Select((p, idx) => new PartitionInfo(
                    PartitionNumber: (uint)(idx + 1),
                    Style: PartitionTableStyle.Gpt,
                    StartingOffsetBytes: (long)p.StartingOffsetBytes(secSize),
                    LengthBytes: (long)p.LengthBytes(secSize),
                    PartitionType: p.PartitionTypeGuid,
                    PartitionId: p.UniquePartitionGuid,
                    Name: p.Name))
                .ToList();

            var usableStart = (long)(gpt.PrimaryHeader.FirstUsableLba * secSize);
            var usableLen = gpt.PrimaryHeader.LastUsableLba >= gpt.PrimaryHeader.FirstUsableLba
                ? (long)((gpt.PrimaryHeader.LastUsableLba - gpt.PrimaryHeader.FirstUsableLba + 1) * secSize)
                : 0L;

            return new DiskLayoutInfo(
                DiskNumber: diskNum,
                PhysicalPath: physicalPath,
                Style: PartitionTableStyle.Gpt,
                DiskId: gpt.PrimaryHeader.DiskGuid,
                UsableStartOffsetBytes: usableStart,
                UsableLengthBytes: usableLen,
                Partitions: parts);
        }
        catch
        {
            return null;
        }
    }

    public CompactPlan PlanCompact(CompactWorkflowOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        var fullPath = Path.GetFullPath(options.VhdxPath);
        var isAdmin = _isAdministratorProvider();
        var inspection = Inspect(fullPath, attachReadOnlyIfDetached: false);

        var blockers = new List<PlanBlocker>();
        var warnings = new List<PlanWarning>();
        var occupying = new List<OccupyingProcessInfo>();
        var steps = new List<string>();

        var requiresElevation = options.ReTrimBeforeCompact || inspection.WasAlreadyAttached;
        if (requiresElevation && !isAdmin)
        {
            blockers.Add(new PlanBlocker(
                "ELEVATION_REQUIRED",
                "Compacting an attached VHDX or running ReTrim requires Administrator privileges.",
                "Re-run from an elevated Administrator terminal, or detach the VHDX and pass --no-retrim."));
        }

        if (inspection.DiskInfo.AllocationType == VirtualDiskAllocationType.Fixed)
        {
            warnings.Add(new PlanWarning(
                "FIXED_VHDX",
                "Target VHDX uses Fixed allocation; CompactVirtualDisk cannot reclaim host space on fixed virtual disks."));
        }

        if (inspection.WasAlreadyAttached)
        {
            foreach (var vol in inspection.Volumes)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var occ = _lockInspector.InspectVolumeOccupancy(vol);
                occupying.AddRange(occ.OccupyingProcesses);
                if (occ.IsInUse)
                {
                    blockers.Add(new PlanBlocker(
                        "VOLUME_IN_USE",
                        FormatOccupancyMessage(occ),
                        "Close applications holding handles on this volume before compacting."));
                }
            }
        }

        if (options.ReTrimBeforeCompact)
        {
            steps.Add(inspection.WasAlreadyAttached
                ? "Run ReTrim (TRIM/UNMAP) on mounted volume(s)."
                : "Attach VHDX temporarily without drive letter and run ReTrim (TRIM/UNMAP) on volume(s).");
            steps.Add("Detach VHDX so host BAT blocks can be compacted cleanly.");
        }
        else if (inspection.WasAlreadyAttached)
        {
            steps.Add("Detach VHDX before running CompactVirtualDisk.");
        }

        steps.Add(options.ZeroScan
            ? "Run virtdisk.dll CompactVirtualDisk (with zero-block scan) to reclaim unused host space."
            : "Run virtdisk.dll CompactVirtualDisk (fast trim-only, no zero-block scan).");

        if (inspection.WasAlreadyAttached)
        {
            steps.Add("Re-attach VHDX and preserve mount state.");
        }

        return new CompactPlan(
            VhdxPath: fullPath,
            Inspection: inspection,
            ReTrimPlanned: options.ReTrimBeforeCompact,
            ZeroScanPlanned: options.ZeroScan,
            RequiresElevation: requiresElevation,
            OccupyingProcesses: occupying.DistinctBy(p => p.ProcessId).ToList(),
            Blockers: blockers,
            Warnings: warnings,
            Steps: steps);
    }

    public CompactWorkflowResult Compact(CompactWorkflowOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        var fullPath = Path.GetFullPath(options.VhdxPath);
        var notes = new List<string>();
        var isAdmin = _isAdministratorProvider();
        var wasAttached = !string.IsNullOrEmpty(_vhdx.TryGetPhysicalPath(fullPath));

        if ((options.ReTrimBeforeCompact || wasAttached) && !isAdmin)
        {
            throw new ElevationRequiredException(
                "Compacting an attached VHDX or running ReTrim requires Administrator privileges.");
        }

        var reTrimExecuted = false;
        var hasReFsVolume = false;

        if (wasAttached)
        {
            var existingPhys = _vhdx.TryGetPhysicalPath(fullPath)!;
            var diskNum = _volume.ParseDiskNumber(existingPhys);
            var existingVolumes = _volume.EnumerateVolumesForDisk(diskNum, queryDevDrive: false);
            hasReFsVolume = existingVolumes.Any(v => v.FileSystem.Equals("ReFS", StringComparison.OrdinalIgnoreCase));
            EnsureVolumesNotInUse(existingVolumes);
        }

        if (options.ReTrimBeforeCompact)
        {
            var attachedByUs = false;
            try
            {
                var physicalPath = _vhdx.TryGetPhysicalPath(fullPath);
                if (string.IsNullOrEmpty(physicalPath))
                {
                    physicalPath = _vhdx.Attach(fullPath, new VirtualDiskAttachOptions(
                        ReadOnly: false,
                        NoDriveLetter: true,
                        PermanentLifetime: true));
                    attachedByUs = true;
                    Thread.Sleep(500);
                }

                var diskNum = _volume.ParseDiskNumber(physicalPath);
                var volumes = _volume.EnumerateVolumesForDisk(diskNum, queryDevDrive: false);
                foreach (var vol in volumes)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (vol.FileSystem.Equals("ReFS", StringComparison.OrdinalIgnoreCase))
                    {
                        hasReFsVolume = true;
                    }
                    var target = vol.PrimaryDriveLetter ?? vol.VolumeGuidPath;
                    try
                    {
                        var retrimOutput = _volume.ReTrimVolume(target, cancellationToken);
                        reTrimExecuted = true;
                        notes.Add(string.IsNullOrWhiteSpace(retrimOutput)
                            ? $"ReTrim completed on {vol.FileSystem} volume ({target})."
                            : $"ReTrim completed on {vol.FileSystem} volume ({target}): {retrimOutput.ReplaceLineEndings(" | ")}");
                    }
                    catch (Exception ex)
                    {
                        notes.Add($"ReTrim skipped/failed on {target}: {ex.Message}");
                    }
                }
            }
            finally
            {
                if (attachedByUs || wasAttached)
                {
                    // CompactVirtualDisk requires the disk to be detached for full zero-scan / BAT compaction.
                    try { _vhdx.Detach(fullPath); } catch { /* best effort */ }
                }
            }
        }
        else if (wasAttached)
        {
            _vhdx.Detach(fullPath);
        }

        // Brief settle window for vhdmp handle release.
        Thread.Sleep(300);
        var compactResult = _vhdx.Compact(fullPath, zeroScan: options.ZeroScan);
        if (!string.IsNullOrWhiteSpace(compactResult.Diagnostics))
        {
            notes.Add($"CompactVirtualDisk diagnostics: {compactResult.Diagnostics}");
        }
        if (hasReFsVolume && compactResult.ReclaimedBytes <= 0)
        {
            notes.Add("Note: ReFS on a 32 MiB-block dynamic VHDX frequently pins slabs as unmovable so in-place ReTrim + CompactVirtualDisk may reclaim 0 bytes. Use 'shrinkdevdrive shrink' (RebuildAndMigrate) to reclaim host space and shrink virtual capacity.");
        }

        if (wasAttached)
        {
            try
            {
                _vhdx.Attach(fullPath, new VirtualDiskAttachOptions(
                    ReadOnly: false,
                    NoDriveLetter: false,
                    PermanentLifetime: true,
                    AtBoot: _volume.FindAutoAttachEntry(fullPath) is not null));
                notes.Add("Re-attached VHDX after compaction.");
            }
            catch (Exception ex)
            {
                notes.Add($"Warning: failed to re-attach VHDX after compaction: {ex.Message}");
            }
        }

        return new CompactWorkflowResult(fullPath, reTrimExecuted, compactResult, notes);
    }

    public ShrinkPlan PlanShrink(ShrinkWorkflowOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        var fullPath = Path.GetFullPath(options.VhdxPath);
        var isAdmin = _isAdministratorProvider();
        var blockers = new List<PlanBlocker>();
        var warnings = new List<PlanWarning>();
        var occupying = new List<OccupyingProcessInfo>();
        var steps = new List<string>();

        var inspection = Inspect(fullPath, attachReadOnlyIfDetached: isAdmin);
        var beforeDisk = inspection.DiskInfo;
        var primaryVolume = inspection.Volumes.FirstOrDefault();
        var reFsProbe = inspection.ReFsInPlaceSummary;

        var isNtfs = primaryVolume?.FileSystem.Equals("NTFS", StringComparison.OrdinalIgnoreCase) == true;
        var isReFs = primaryVolume?.FileSystem.Equals("ReFS", StringComparison.OrdinalIgnoreCase) == true
            || reFsProbe?.IsReFs == true;
        var isDevDrive = primaryVolume?.DevDrive?.IsDevDrive == true;

        // A freshly formatted live-mounted VHDX may still hold its new GPT/VBR BAT entries inside vhdmp.sys's pending VHDX log
        // until dismounted; when Windows confirms a single 4 KiB ReFS volume on a real VHDX with PendingLog, treat as ReFsInPlace-eligible!
        var isLivePendingLogReFs4K = inspection.WasAlreadyAttached
            && primaryVolume is not null
            && primaryVolume.FileSystem.Equals("ReFS", StringComparison.OrdinalIgnoreCase)
            && primaryVolume.ClusterSizeBytes == 4096
            && inspection.Volumes.Count == 1
            && reFsProbe is { HasPendingVhdxLog: true, UnsupportedReason: "LIVE_VHDX_PENDING_LOG" };
        var inPlaceEligible = (reFsProbe is { IsReFs: true, SupportsInPlaceShrink: true }) || isLivePendingLogReFs4K;

        // Strategy recommendation:
        // - Single-volume NTFS -> NativeNtfsInPlace
        // - Single-volume ReFS 3.14 (4 KiB cluster, GPT, verified probe or live-mounted pending-log 4K ReFS) -> ReFsInPlace
        // - Unsupported ReFS layout (e.g. 64 KiB cluster, non-3.14, differencing) -> RebuildAndMigrate with explicit warning
        ShrinkStrategy recommendedStrategy;
        if (primaryVolume is not null && isNtfs && inspection.Volumes.Count == 1)
        {
            recommendedStrategy = ShrinkStrategy.NativeNtfsInPlace;
        }
        else if (isReFs && inspection.Volumes.Count <= 1 && inPlaceEligible)
        {
            // When user explicitly requests --downgrade-devdrive below 50 GiB under Auto, reformatting via RebuildAndMigrate is required.
            if (options.Strategy == ShrinkStrategy.Auto
                && isDevDrive
                && options.DowngradeDevDriveToStandardReFs
                && options.TargetVirtualSizeBytes < IVolumeService.DevDriveMinimumBytes)
            {
                recommendedStrategy = ShrinkStrategy.RebuildAndMigrate;
            }
            else
            {
                recommendedStrategy = ShrinkStrategy.ReFsInPlace;
            }
        }
        else
        {
            recommendedStrategy = ShrinkStrategy.RebuildAndMigrate;
            if (options.Strategy == ShrinkStrategy.Auto && isReFs && reFsProbe is { IsReFs: true, SupportsInPlaceShrink: false })
            {
                warnings.Add(new PlanWarning(
                    "REFS_INPLACE_UNSUPPORTED_FALLBACK",
                    $"ReFS in-place shrink is unavailable for this VHDX ({reFsProbe.UnsupportedReason}); Auto strategy will fall back to RebuildAndMigrate."));
            }
        }

        var selectedStrategy = options.Strategy == ShrinkStrategy.Auto
            ? recommendedStrategy
            : options.Strategy;

        // Detached ReFS 3.14 in-place shrink runs purely in user mode without requiring elevation!
        var requiresElevation = !(selectedStrategy == ShrinkStrategy.ReFsInPlace && !inspection.WasAlreadyAttached);

        if (requiresElevation && !isAdmin)
        {
            blockers.Add(new PlanBlocker(
                "ELEVATION_REQUIRED",
                selectedStrategy == ShrinkStrategy.ReFsInPlace
                    ? "Target VHDX is currently attached; Administrator privileges are required to check locks, flush/dismount, detach, shrink in place, and remount."
                    : "Shrinking a VHDX requires Administrator privileges to attach, partition, format, or resize disks.",
                selectedStrategy == ShrinkStrategy.ReFsInPlace
                    ? "Re-run from an elevated Administrator terminal (or detach the VHDX first to run offline ReFS in-place shrink without elevation)."
                    : "Re-run this command from an elevated Administrator PowerShell or terminal."));
        }

        if (options.TargetVirtualSizeBytes >= beforeDisk.VirtualSizeBytes)
        {
            blockers.Add(new PlanBlocker(
                "TARGET_NOT_SMALLER",
                $"Target virtual size ({FormatBytes(options.TargetVirtualSizeBytes)}) must be smaller than current virtual size ({FormatBytes(beforeDisk.VirtualSizeBytes)}).",
                $"Choose a target size smaller than {FormatBytes(beforeDisk.VirtualSizeBytes)}."));
        }

        if (primaryVolume is null && reFsProbe is not { IsReFs: true } && isAdmin)
        {
            blockers.Add(new PlanBlocker(
                "NO_VOLUME_FOUND",
                "No recognized NTFS or ReFS volume was found inside the VHDX.",
                "Ensure the VHDX is initialized and formatted with a Windows volume."));
        }

        if (selectedStrategy == ShrinkStrategy.NativeNtfsInPlace && ((primaryVolume is not null && !isNtfs) || reFsProbe is { IsReFs: true }))
        {
            blockers.Add(new PlanBlocker(
                "INPLACE_REQUIRES_NTFS",
                $"Native NTFS in-place shrink is only supported for NTFS; detected '{primaryVolume?.FileSystem ?? "ReFS"}'.",
                "Use --strategy refs-inplace (or --strategy auto) for ReFS 3.14 volumes, or --strategy rebuild."));
        }

        if (selectedStrategy == ShrinkStrategy.ReFsInPlace)
        {
            if (isNtfs || (reFsProbe is not null && !reFsProbe.IsReFs && !isLivePendingLogReFs4K))
            {
                blockers.Add(new PlanBlocker(
                    "REFS_INPLACE_REQUIRES_REFS",
                    $"ReFS in-place shrink requires a ReFS 3.14 volume; detected '{primaryVolume?.FileSystem ?? "non-ReFS"}'.",
                    "Use --strategy auto or --strategy ntfs-inplace for NTFS volumes."));
            }
            else if (reFsProbe is null)
            {
                blockers.Add(new PlanBlocker(
                    "REFS_INPLACE_UNSUPPORTED",
                    "Could not verify a valid GPT + ReFS 3.14 [MS-VHDX] layout for offline in-place shrink.",
                    "Ensure the file is a valid dynamic/fixed VHDX with a GPT ReFS 3.14 partition, or use --strategy rebuild."));
            }
            else if (!inPlaceEligible)
            {
                blockers.Add(new PlanBlocker(
                    "REFS_INPLACE_UNSUPPORTED",
                    $"ReFS in-place shrink is not supported for this volume: {reFsProbe.UnsupportedReason}",
                    "Use --strategy rebuild to shrink this volume via RebuildAndMigrate."));
            }
        }

        // Dev Drive 50 GiB floor enforcement:
        // In-place shrink never reformats the volume, so shrinking a Dev Drive below 50 GiB is ALWAYS blocked under ReFsInPlace.
        var devDriveFloorApplies = isDevDrive
            && (selectedStrategy == ShrinkStrategy.ReFsInPlace
                || (!options.DowngradeDevDriveToStandardReFs && selectedStrategy == ShrinkStrategy.RebuildAndMigrate));

        if (devDriveFloorApplies && options.TargetVirtualSizeBytes < IVolumeService.DevDriveMinimumBytes)
        {
            var remediation = selectedStrategy == ShrinkStrategy.ReFsInPlace
                ? "In-place shrink does not reformat the volume. Set target size >= 50 GiB, or explicitly switch to '--strategy rebuild --downgrade-devdrive' to rebuild as standard ReFS."
                : "Specify --size 50GiB (or larger), or pass --downgrade-devdrive to rebuild as a standard ReFS volume.";

            blockers.Add(new PlanBlocker(
                "DEV_DRIVE_MIN_SIZE",
                $"Windows requires Dev Drive volumes to be at least 50 GiB ({IVolumeService.DevDriveMinimumBytes:N0} B); requested {FormatBytes(options.TargetVirtualSizeBytes)}.",
                remediation));
        }

        if (isDevDrive && options.DowngradeDevDriveToStandardReFs && selectedStrategy == ShrinkStrategy.RebuildAndMigrate)
        {
            warnings.Add(new PlanWarning(
                "DEV_DRIVE_DOWNGRADE",
                "Target volume will be formatted as standard ReFS instead of a Dev Drive so it can shrink below 50 GiB."));
        }

        var targetDir = Path.GetDirectoryName(fullPath)!;
        var stagingDir = string.IsNullOrWhiteSpace(options.StagingDirectory)
            ? targetDir
            : Path.GetFullPath(options.StagingDirectory);
        var isCrossVolume = !TransactionalSwapManager.AreSameVolume(targetDir, stagingDir);

        ulong? estimatedMinSafe = null;
        InPlaceShrinkPlanSummary? inPlaceSummary = null;
        HostStorageCheck? hostStorageCheck = null;
        string backupDir = targetDir;

        if (selectedStrategy == ShrinkStrategy.ReFsInPlace && isLivePendingLogReFs4K)
        {
            warnings.Add(new PlanWarning(
                "LIVE_MOUNTED_SNAPSHOT_SAMPLING",
                "Target VHDX is newly mounted with unflushed BAT updates in vhdmp.sys internal log; exact container relocation metrics and full ReFS 3.14 checksum verification will execute immediately after clean dismount."));
            var targetFree = _freeSpaceProvider(targetDir);
            var stagingFree = isCrossVolume ? _freeSpaceProvider(stagingDir) : targetFree;
            var estimatedUndo = Math.Max(512UL * 1024 * 1024, (primaryVolume?.UsedBytes ?? 0) + 512UL * 1024 * 1024);
            hostStorageCheck = new HostStorageCheck(
                TargetDirectory: targetDir,
                StagingDirectory: stagingDir,
                BackupDirectory: stagingDir,
                IsCrossVolumeStaging: isCrossVolume,
                TargetDriveFreeBytes: targetFree,
                StagingDriveFreeBytes: stagingFree,
                EstimatedRequiredStagingBytes: estimatedUndo,
                EstimatedRequiredTargetBytes: 0,
                HasSufficientSpace: stagingFree >= estimatedUndo);
        }
        else if (selectedStrategy == ShrinkStrategy.ReFsInPlace && reFsProbe is { IsReFs: true, SupportsInPlaceShrink: true })
        {
            const ulong containerBytes = 64UL * 1024 * 1024;
            if (reFsProbe.ActiveDataContainers > 0 || reFsProbe.ChecksumsFailed == 0)
            {
                var minContainersEstimate = (ulong)(reFsProbe.ActiveDataContainers + reFsProbe.RedoLogBands + 12);
                var inPlaceMinSafe = minContainersEstimate * containerBytes + GptOverheadReserveBytes;
                if (isDevDrive && inPlaceMinSafe < IVolumeService.DevDriveMinimumBytes)
                {
                    inPlaceMinSafe = IVolumeService.DevDriveMinimumBytes;
                }
                estimatedMinSafe = inPlaceMinSafe;
            }
            else if (primaryVolume is not null)
            {
                estimatedMinSafe = EstimateRebuildMinimumSafeBytes(primaryVolume.UsedBytes, devDriveFloorApplies);
            }

            if (options.TargetVirtualSizeBytes < beforeDisk.VirtualSizeBytes)
            {
                try
                {
                    using var roVhdx = VhdxRawDisk.OpenReadOnly(fullPath);
                    var inPlacePlan = _reFsInPlaceShrinker.PlanOnDevice(
                        roVhdx,
                        options.TargetVirtualSizeBytes,
                        reclaimExcessMetadataPools: options.ReclaimExcessMetadataPools,
                        allowLiveMountedSampling: inspection.WasAlreadyAttached,
                        reclaimFreeLowRegionVhdxBlocks: options.ReclaimFreeLowRegionVhdxBlocks);

                    inPlaceSummary = new InPlaceShrinkPlanSummary(
                        OldTotalContainers: inPlacePlan.OldVolumeTotalContainers,
                        TargetTotalContainers: inPlacePlan.TargetVolumeTotalContainers,
                        ContainersToRelocate: inPlacePlan.ContainerRelocations.Count,
                        ContainerRelocationSpanBytes: inPlacePlan.TotalRelocationDataBytes,
                        AllocatedDataToRelocateBytes: inPlacePlan.TotalRelocationAllocatedDataBytes,
                        ReclaimedEmptyContainerAllocBands: inPlacePlan.ReclaimedEmptyContainerAllocBands,
                        ReclaimedEmptySmallAllocBands: inPlacePlan.ReclaimedEmptySmallAllocBands,
                        ReclaimedMetadataPoolBytes: inPlacePlan.ReclaimedMetadataPoolBytes,
                        HighRegionVhdxHostBytes: inPlacePlan.HighRegionVhdxHostBytes,
                        EstimatedHostBytesReclaimed: inPlacePlan.EstimatedHostBytesReclaimed,
                        EstimatedUndoJournalBytes: inPlacePlan.EstimatedUndoJournalBytes,
                        Checkpoint0Relocated: inPlacePlan.Checkpoint0Relocated,
                        Checkpoint1Relocated: inPlacePlan.Checkpoint1Relocated,
                        IsLiveMountedSampling: inPlacePlan.IsLiveMountedSampling,
                        UnmappedLowRegionVhdxBlocks: inPlacePlan.UnmappedLowRegionVhdxBlocks,
                        EstimatedLowRegionHostBytesReclaimed: inPlacePlan.EstimatedLowRegionHostBytesReclaimed,
                        EstimatedHighRegionHostBytesReclaimed: inPlacePlan.EstimatedHighRegionHostBytesReclaimed,
                        EstimatedStage2HostBlocksToMove: inPlacePlan.EstimatedStage2HostBlocksToMove,
                        EstimatedStage2HostMoveBytes: inPlacePlan.EstimatedStage2HostMoveBytes);

                    if (inPlacePlan.IsLiveMountedSampling)
                    {
                        warnings.Add(new PlanWarning(
                            "LIVE_MOUNTED_SNAPSHOT_SAMPLING",
                            "Target VHDX is currently mounted; read-only container relocation estimates reflect a live snapshot and may shift slightly until cleanly flushed and dismounted before execution."));
                    }

                    if (!inPlacePlan.CanProceed)
                    {
                        var onlyTransientLiveMismatch = inspection.WasAlreadyAttached
                            && inPlacePlan.Blockers.All(b =>
                                b.Contains("checksum audit failed", StringComparison.OrdinalIgnoreCase)
                                || b.Contains("Container Table #7 and #8 do not match", StringComparison.OrdinalIgnoreCase));

                        if (onlyTransientLiveMismatch)
                        {
                            if (!warnings.Any(w => w.Code == "LIVE_MOUNTED_SNAPSHOT_SAMPLING"))
                            {
                                warnings.Add(new PlanWarning(
                                    "LIVE_MOUNTED_SNAPSHOT_SAMPLING",
                                    "Target VHDX is currently mounted with unflushed writes in the VHDX log; full strict checksum verification will run immediately after clean dismount."));
                            }
                        }
                        else
                        {
                            foreach (var bMsg in inPlacePlan.Blockers)
                            {
                                var code = bMsg.Contains("Insufficient", StringComparison.OrdinalIgnoreCase)
                                    || bMsg.Contains("too small", StringComparison.OrdinalIgnoreCase)
                                    ? "TARGET_TOO_SMALL_FOR_DATA"
                                    : "REFS_INPLACE_PRECHECK_FAILED";
                                blockers.Add(new PlanBlocker(code, bMsg, "Increase --size or free space inside the volume before shrinking in place."));
                            }
                        }
                    }

                    // Host storage check for Undo Journal (.shrink-undo) only — no full-disk duplicate copy needed!
                    var targetFree = _freeSpaceProvider(targetDir);
                    var stagingFree = isCrossVolume ? _freeSpaceProvider(stagingDir) : targetFree;
                    var requiredUndoBytes = inPlacePlan.EstimatedUndoJournalBytes > 0
                        ? inPlacePlan.EstimatedUndoJournalBytes
                        : 512UL * 1024 * 1024;
                    var hasEnough = stagingFree >= requiredUndoBytes;

                    hostStorageCheck = new HostStorageCheck(
                        TargetDirectory: targetDir,
                        StagingDirectory: stagingDir,
                        BackupDirectory: stagingDir,
                        IsCrossVolumeStaging: isCrossVolume,
                        TargetDriveFreeBytes: targetFree,
                        StagingDriveFreeBytes: stagingFree,
                        EstimatedRequiredStagingBytes: requiredUndoBytes,
                        EstimatedRequiredTargetBytes: 0,
                        HasSufficientSpace: hasEnough);

                    if (!hasEnough)
                    {
                        blockers.Add(new PlanBlocker(
                            "INSUFFICIENT_HOST_SPACE",
                            $"Insufficient free space on '{stagingDir}' for crash-safe Undo Journal: {FormatBytes(stagingFree)} free, ~{FormatBytes(requiredUndoBytes)} required (relocation span + 512 MiB metadata overhead).",
                            "Free up space or specify --staging-dir on another host drive to hold the temporary .shrink-undo journal."));
                    }
                }
                catch (Exception ex)
                {
                    if (inspection.WasAlreadyAttached)
                    {
                        warnings.Add(new PlanWarning(
                            "LIVE_MOUNTED_SNAPSHOT_SAMPLING",
                            $"Live mounted VHDX has unflushed writes in transit ({ex.Message}); full strict checksum audit and relocation planning will run immediately after clean dismount."));
                    }
                    else
                    {
                        blockers.Add(new PlanBlocker(
                            "REFS_INPLACE_PRECHECK_FAILED",
                            $"Read-only ReFS 3.14 in-place pre-check failed: {ex.Message}",
                            "Verify the VHDX is healthy, or use --strategy rebuild."));
                    }
                }
            }
        }
        else if (primaryVolume is not null)
        {
            var rebuildMinSafe = EstimateRebuildMinimumSafeBytes(primaryVolume.UsedBytes, devDriveFloorApplies);
            estimatedMinSafe = rebuildMinSafe;

            if (selectedStrategy == ShrinkStrategy.NativeNtfsInPlace && inspection.DiskLayout is { } layout)
            {
                var dataPart = layout.Partitions.OrderByDescending(p => p.LengthBytes).FirstOrDefault();
                if (dataPart is not null && isAdmin && inspection.WasAlreadyAttached)
                {
                    try
                    {
                        var supported = _volume.GetPartitionSupportedSize(layout.DiskNumber, dataPart.PartitionNumber, cancellationToken);
                        var inPlaceMin = supported.MinimumBytes + GptOverheadReserveBytes;
                        estimatedMinSafe = inPlaceMin;

                        if (options.TargetVirtualSizeBytes < inPlaceMin)
                        {
                            if (options.AllowRebuildFallbackForNtfs)
                            {
                                warnings.Add(new PlanWarning(
                                    "NTFS_FALLBACK_TO_REBUILD",
                                    $"NTFS unmovable clusters limit in-place shrink to {FormatBytes(inPlaceMin)}; shrink will automatically fall back to RebuildAndMigrate."));
                                selectedStrategy = ShrinkStrategy.RebuildAndMigrate;
                                estimatedMinSafe = rebuildMinSafe;
                            }
                            else
                            {
                                blockers.Add(new PlanBlocker(
                                    "NTFS_UNMOVABLE_CLUSTERS",
                                    $"NTFS in-place shrink minimum is {FormatBytes(inPlaceMin)} due to unmovable clusters; requested {FormatBytes(options.TargetVirtualSizeBytes)}.",
                                    "Increase --size or allow RebuildAndMigrate fallback."));
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        warnings.Add(new PlanWarning("SUPPORTED_SIZE_UNAVAILABLE", $"Could not query NTFS supported shrink range during dry-run: {ex.Message}"));
                    }
                }
            }

            if (selectedStrategy == ShrinkStrategy.RebuildAndMigrate && options.TargetVirtualSizeBytes < rebuildMinSafe)
            {
                blockers.Add(new PlanBlocker(
                    "TARGET_TOO_SMALL_FOR_DATA",
                    $"Target virtual size ({FormatBytes(options.TargetVirtualSizeBytes)}) is below the estimated safe minimum ({FormatBytes(rebuildMinSafe)}, based on {FormatBytes(primaryVolume.UsedBytes)} used + 10% + 256 MiB metadata headroom).",
                    $"Increase --size to at least {FormatBytes(rebuildMinSafe)} or free space inside the volume first."));
            }
        }

        if (selectedStrategy == ShrinkStrategy.RebuildAndMigrate)
        {
            var targetFree = _freeSpaceProvider(targetDir);
            var stagingFree = isCrossVolume ? _freeSpaceProvider(stagingDir) : targetFree;
            var estimatedStagingBytes = EstimateStagingHostBytes(beforeDisk, primaryVolume?.UsedBytes, options.TargetVirtualSizeBytes);

            ulong requiredStagingBytes;
            ulong requiredTargetBytes;
            if (!isCrossVolume)
            {
                backupDir = targetDir;
                requiredStagingBytes = estimatedStagingBytes;
                requiredTargetBytes = estimatedStagingBytes;
            }
            else if (targetFree >= estimatedStagingBytes)
            {
                backupDir = targetDir;
                requiredStagingBytes = estimatedStagingBytes;
                requiredTargetBytes = estimatedStagingBytes;
            }
            else
            {
                backupDir = stagingDir;
                requiredStagingBytes = estimatedStagingBytes + beforeDisk.HostFileSizeBytes;
                requiredTargetBytes = 0;
                warnings.Add(new PlanWarning(
                    "CROSS_VOLUME_BACKUP_PLACEMENT",
                    $"Target drive has limited free space ({FormatBytes(targetFree)}); backup VHDX will be moved to staging directory '{stagingDir}' during swap."));
            }

            var hasEnough = isCrossVolume
                ? stagingFree >= requiredStagingBytes && targetFree >= requiredTargetBytes
                : targetFree >= requiredStagingBytes;

            hostStorageCheck = new HostStorageCheck(
                TargetDirectory: targetDir,
                StagingDirectory: stagingDir,
                BackupDirectory: backupDir,
                IsCrossVolumeStaging: isCrossVolume,
                TargetDriveFreeBytes: targetFree,
                StagingDriveFreeBytes: stagingFree,
                EstimatedRequiredStagingBytes: requiredStagingBytes,
                EstimatedRequiredTargetBytes: requiredTargetBytes,
                HasSufficientSpace: hasEnough);

            if (!hasEnough)
            {
                blockers.Add(new PlanBlocker(
                    "INSUFFICIENT_HOST_SPACE",
                    isCrossVolume
                        ? $"Insufficient host free space: staging drive has {FormatBytes(stagingFree)} free (needs ~{FormatBytes(requiredStagingBytes)}), target drive has {FormatBytes(targetFree)} free (needs ~{FormatBytes(requiredTargetBytes)})."
                        : $"Insufficient host free space on target drive: {FormatBytes(targetFree)} free, estimated ~{FormatBytes(requiredStagingBytes)} required for staging VHDX.",
                    "Free up space on the host drive or specify --staging-dir on another drive with sufficient free space."));
            }
        }

        if (inspection.WasAlreadyAttached)
        {
            foreach (var vol in inspection.Volumes)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var occ = _lockInspector.InspectVolumeOccupancy(vol);
                occupying.AddRange(occ.OccupyingProcesses);
                if (occ.IsInUse)
                {
                    if (selectedStrategy == ShrinkStrategy.RebuildAndMigrate && options.AllowOnlineSource)
                    {
                        warnings.Add(new PlanWarning(
                            "ONLINE_SOURCE_MUTATION_RISK",
                            $"Source volume is currently in use ({FormatOccupancyMessage(occ)}). --allow-online-source skips read-only remount; concurrent writes may cause verification mismatch."));
                    }
                    else
                    {
                        blockers.Add(new PlanBlocker(
                            "VOLUME_IN_USE",
                            FormatOccupancyMessage(occ),
                            selectedStrategy == ShrinkStrategy.RebuildAndMigrate
                                ? "Close the occupying processes so the source VHDX can be safely quiesced read-only, or pass --allow-online-source."
                                : "Close the occupying processes so the volume can be cleanly dismounted before in-place shrink."));
                    }
                }
            }
        }

        if (selectedStrategy == ShrinkStrategy.ReFsInPlace)
        {
            if (inspection.WasAlreadyAttached)
            {
                steps.Add("Verify zero occupying processes, flush and cleanly dismount ReFS 3.14 volume, and detach VHDX.");
            }
            else
            {
                steps.Add("Open detached VHDX exclusively in user mode (no Administrator elevation required).");
            }
            steps.Add($"Stage 1: Create WAL-protected Undo Journal (.shrink-undo, ~{FormatBytes(inPlaceSummary?.EstimatedUndoJournalBytes ?? (512UL * 1024 * 1024))}) in '{stagingDir}' covering only overwritten destination slots and metadata (no dead-tail backup).");
            if (inPlaceSummary is { ContainersToRelocate: > 0 })
            {
                steps.Add($"Stage 1: Relocate {inPlaceSummary.ContainersToRelocate:N0} high-band container(s) ({FormatBytes(inPlaceSummary.AllocatedDataToRelocateBytes)} allocated data / {FormatBytes(inPlaceSummary.ContainerRelocationSpanBytes)} span) into compact low free slots via Container Table virtualization.");
            }
            else
            {
                steps.Add("Stage 1: No high-band containers need physical relocation; retain all existing file extents, hardlinks, and Block Cloning CoW references verbatim.");
            }
            if (options.ReclaimExcessMetadataPools && inPlaceSummary is { ReclaimedMetadataPoolBytes: > 0 })
            {
                steps.Add($"Stage 1: Reclaim {inPlaceSummary.ReclaimedEmptyContainerAllocBands + inPlaceSummary.ReclaimedEmptySmallAllocBands:N0} empty metadata reserve pool container(s) ({FormatBytes(inPlaceSummary.ReclaimedMetadataPoolBytes)}) while preserving ReFS Redo Log intact.");
            }
            steps.Add("Stage 1: Rebuild Container Table (#7/#8), Medium/Container/Small Allocators, Integrity State, Checkpoints, Backup Superblocks, and VBR with full CRC-64/NVME & CRC-32C checksums.");
            var lowUnmapStepNote = options.ReclaimFreeLowRegionVhdxBlocks && inPlaceSummary is { UnmappedLowRegionVhdxBlocks: > 0 }
                ? $" and unmap {inPlaceSummary.UnmappedLowRegionVhdxBlocks:N0} provably-free low-region VHDX block(s) (~{FormatBytes(inPlaceSummary.EstimatedLowRegionHostBytesReclaimed)})"
                : string.Empty;
            steps.Add($"Stage 1: Update GPT & Protective MBR in place, update VHDX virtual capacity to {FormatBytes(options.TargetVirtualSizeBytes)}, clear high BAT entries{lowUnmapStepNote}, and run full 13-tree Merkle checksum audit.");
            if (inspection.WasAlreadyAttached || isAdmin)
            {
                steps.Add("Stage 1: Verify real Windows refs.sys mount (read-only) BEFORE committing and deleting Stage 1 Undo Journal (auto-rollback to byte-identical original on any mount error).");
            }
            else
            {
                steps.Add("Stage 1: Commit and delete Stage 1 Undo Journal after full offline GPT & ReFS 3.14 13-tree checksum audit passes (0 mismatches).");
            }
            steps.Add(inPlaceSummary is { EstimatedStage2HostBlocksToMove: > 0 }
                ? $"Stage 2: Crash-safe host VHDX compaction (move {inPlaceSummary.EstimatedStage2HostBlocksToMove:N0} block(s) / {FormatBytes(inPlaceSummary.EstimatedStage2HostMoveBytes)} into unreferenced holes, atomic BAT+Header commit, truncate tail — est. ~{FormatBytes(inPlaceSummary.EstimatedHostBytesReclaimed)} total reclaimed)."
                : $"Stage 2: Crash-safe host VHDX tail truncation (est. ~{FormatBytes(inPlaceSummary?.EstimatedHostBytesReclaimed ?? 0)} total reclaimed) and lightweight offline verification.");
            if (inspection.WasAlreadyAttached)
            {
                steps.Add("Finalize: Re-attach shrunk VHDX Read-Write, restore all mount points, Dev Drive trust state, and verify AT_BOOT registration.");
            }
        }
        else if (selectedStrategy == ShrinkStrategy.NativeNtfsInPlace)
        {
            steps.Add($"Shrink NTFS partition in place to fit within {FormatBytes(options.TargetVirtualSizeBytes)}.");
            steps.Add("Run ReTrim (TRIM/UNMAP) on the NTFS volume.");
            steps.Add("Detach VHDX, execute virtdisk.dll ResizeVirtualDisk, then CompactVirtualDisk.");
            if (inspection.WasAlreadyAttached)
            {
                steps.Add("Re-attach VHDX and preserve mount state.");
            }
        }
        else
        {
            if (inspection.WasAlreadyAttached)
            {
                steps.Add(options.AllowOnlineSource
                    ? "Keep online source VHDX mounted (warning: concurrent writes are not blocked)."
                    : "Quiesce source VHDX: detach RW and re-attach Read-Only (NoDriveLetter) to prevent concurrent mutations.");
            }
            else
            {
                steps.Add("Attach source VHDX Read-Only without drive letter.");
            }

            var targetFsLabel = isNtfs ? "NTFS" : (devDriveFloorApplies ? "Dev Drive (ReFS)" : "ReFS");
            steps.Add($"Create new staging VHDX ({FormatBytes(options.TargetVirtualSizeBytes)}) in '{stagingDir}' with a fresh UniqueId, initialize GPT, and format as {targetFsLabel}.");
            steps.Add("Migrate files via Win32 high-fidelity engine (128-bit FileId hardlinks, symlinks/junctions, ADS, sparse ranges, timestamps, attributes, ACLs).");
            steps.Add(options.VerifyContentHashes
                ? "Verify migration parity (counts, logical bytes, hardlink topology, reparse points, ADS, and SHA-256 content hashes)."
                : "Verify migration parity (counts, logical bytes, hardlink topology, reparse points, and ADS).");
            steps.Add("Detach staging & source VHDXs, then transactionally swap into original path with journaled rollback protection.");
            steps.Add(options.KeepBackup
                ? $"Retain original VHDX backup in '{backupDir}' until manually deleted."
                : "Delete original VHDX backup after post-swap validation succeeds.");
            if (inspection.WasAlreadyAttached)
            {
                steps.Add("Re-attach swapped VHDX, restore all mount points, Dev Drive trust state, and clean up stale AutoAttachVirtualDisks entries.");
            }
        }

        return new ShrinkPlan(
            VhdxPath: fullPath,
            Inspection: inspection,
            RecommendedStrategy: recommendedStrategy,
            SelectedStrategy: selectedStrategy,
            CurrentVirtualSizeBytes: beforeDisk.VirtualSizeBytes,
            CurrentHostFileSizeBytes: beforeDisk.HostFileSizeBytes,
            TargetVirtualSizeBytes: options.TargetVirtualSizeBytes,
            SourceUsedBytes: primaryVolume?.UsedBytes ?? reFsProbe?.AllocatedDataBytes,
            EstimatedMinimumSafeVirtualSizeBytes: estimatedMinSafe,
            IsDevDrive: isDevDrive,
            DevDriveFloorApplies: devDriveFloorApplies,
            RequiresElevation: requiresElevation,
            KeepBackup: selectedStrategy == ShrinkStrategy.RebuildAndMigrate && options.KeepBackup,
            AllowOnlineSource: options.AllowOnlineSource,
            StagingDirectory: stagingDir,
            BackupDirectory: backupDir,
            HostStorageCheck: hostStorageCheck,
            OccupyingProcesses: occupying.DistinctBy(p => p.ProcessId).ToList(),
            Blockers: blockers,
            Warnings: warnings,
            Steps: steps,
            InPlaceSummary: inPlaceSummary);
    }

    public ShrinkWorkflowResult Shrink(
        ShrinkWorkflowOptions options,
        IProgress<MigrationProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        var fullPath = Path.GetFullPath(options.VhdxPath);
        var isAdmin = _isAdministratorProvider();
        var sw = Stopwatch.StartNew();
        var notes = new List<string>();

        // First inspect without attaching if non-admin so detached ReFS 3.14 in-place shrink can run completely non-elevated.
        var inspection = Inspect(fullPath, attachReadOnlyIfDetached: isAdmin);
        var beforeDisk = inspection.DiskInfo;

        if (options.TargetVirtualSizeBytes >= beforeDisk.VirtualSizeBytes)
        {
            throw new ArgumentException(
                $"Target virtual size ({FormatBytes(options.TargetVirtualSizeBytes)}) must be smaller than current virtual size ({FormatBytes(beforeDisk.VirtualSizeBytes)}).");
        }

        var primaryVolume = inspection.Volumes.FirstOrDefault();
        var reFsProbe = inspection.ReFsInPlaceSummary;
        var isNtfs = primaryVolume?.FileSystem.Equals("NTFS", StringComparison.OrdinalIgnoreCase) == true;
        var isReFs = primaryVolume?.FileSystem.Equals("ReFS", StringComparison.OrdinalIgnoreCase) == true
            || reFsProbe?.IsReFs == true;

        var isLivePendingLogReFs4KExec = inspection.WasAlreadyAttached
            && primaryVolume is not null
            && primaryVolume.FileSystem.Equals("ReFS", StringComparison.OrdinalIgnoreCase)
            && primaryVolume.ClusterSizeBytes == 4096
            && inspection.Volumes.Count == 1
            && reFsProbe is { HasPendingVhdxLog: true, UnsupportedReason: "LIVE_VHDX_PENDING_LOG" };
        var inPlaceEligibleExec = (reFsProbe is { IsReFs: true, SupportsInPlaceShrink: true }) || isLivePendingLogReFs4KExec;

        var strategy = options.Strategy;
        if (strategy == ShrinkStrategy.Auto)
        {
            var isDevDriveExec = primaryVolume?.DevDrive?.IsDevDrive == true;
            if (primaryVolume is not null && isNtfs && inspection.Volumes.Count == 1)
            {
                strategy = ShrinkStrategy.NativeNtfsInPlace;
            }
            else if (isReFs && inspection.Volumes.Count <= 1 && inPlaceEligibleExec
                     && !(isDevDriveExec && options.DowngradeDevDriveToStandardReFs && options.TargetVirtualSizeBytes < IVolumeService.DevDriveMinimumBytes))
            {
                strategy = ShrinkStrategy.ReFsInPlace;
            }
            else
            {
                strategy = ShrinkStrategy.RebuildAndMigrate;
                if (isReFs && reFsProbe is { IsReFs: true, SupportsInPlaceShrink: false })
                {
                    notes.Add($"Auto strategy fell back to RebuildAndMigrate because ReFS in-place shrink is unsupported for this volume: {reFsProbe.UnsupportedReason}");
                }
            }
        }

        // Detached ReFS 3.14 in-place shrink runs purely offline without elevation!
        if (strategy == ShrinkStrategy.ReFsInPlace)
        {
            if (inspection.WasAlreadyAttached && !isAdmin)
            {
                throw new ElevationRequiredException(
                    "Target VHDX is currently attached; Administrator privileges are required to dismount, detach, shrink in place, and verify remount.");
            }

            return ExecuteReFsInPlaceShrink(
                fullPath,
                beforeDisk,
                inspection,
                primaryVolume,
                isAdmin,
                options,
                sw,
                notes,
                progress,
                cancellationToken);
        }

        if (!isAdmin)
        {
            throw new ElevationRequiredException(
                "Shrinking a VHDX requires Administrator privileges to attach, partition, format, or resize disks.");
        }

        if (primaryVolume is null)
        {
            throw new InvalidOperationException("No mounted/recognized file system volume found on the VHDX.");
        }

        if (strategy == ShrinkStrategy.NativeNtfsInPlace)
        {
            if (!isNtfs)
            {
                throw new InvalidOperationException(
                    $"NativeNtfsInPlace shrink is only supported on NTFS volumes; detected '{primaryVolume.FileSystem}'. Use ReFsInPlace or RebuildAndMigrate for ReFS/Dev Drive.");
            }

            try
            {
                return ExecuteNtfsInPlaceShrink(fullPath, beforeDisk, inspection, options, sw, notes, cancellationToken);
            }
            catch (Exception ex) when (ex is not VolumeInUseException && options.AllowRebuildFallbackForNtfs)
            {
                notes.Add($"Native NTFS in-place shrink could not reach target size ({ex.Message}); falling back to RebuildAndMigrate.");
                strategy = ShrinkStrategy.RebuildAndMigrate;
            }
        }

        return ExecuteRebuildAndMigrateShrink(
            fullPath,
            beforeDisk,
            inspection,
            primaryVolume,
            options,
            sw,
            notes,
            progress,
            cancellationToken);
    }

    private ShrinkWorkflowResult ExecuteReFsInPlaceShrink(
        string fullPath,
        VirtualDiskInfo beforeDisk,
        VhdxInspectionReport inspection,
        VolumeInfo? sourceVolume,
        bool isAdmin,
        ShrinkWorkflowOptions options,
        Stopwatch sw,
        List<string> notes,
        IProgress<MigrationProgress>? progress,
        CancellationToken cancellationToken)
    {
        var isDevDrive = sourceVolume?.DevDrive?.IsDevDrive == true;
        var wasTrustedDevDrive = sourceVolume?.DevDrive?.IsTrusted == true;
        var originalMountPaths = sourceVolume?.MountPaths.ToList() ?? [];
        var wasAutoAttach = inspection.AutoAttachEntry is not null;

        if (isDevDrive && options.TargetVirtualSizeBytes < IVolumeService.DevDriveMinimumBytes)
        {
            throw new InvalidOperationException(
                $"Windows requires Dev Drive volumes to be at least 50 GiB ({IVolumeService.DevDriveMinimumBytes} B). " +
                "In-place shrink preserves Dev Drive formatting and cannot shrink below 50 GiB; set target >= 50 GiB or switch to '--strategy rebuild --downgrade-devdrive'.");
        }

        var reFsProbe = inspection.ReFsInPlaceSummary;
        var isLivePendingLogReFs4K = inspection.WasAlreadyAttached
            && sourceVolume is not null
            && sourceVolume.FileSystem.Equals("ReFS", StringComparison.OrdinalIgnoreCase)
            && sourceVolume.ClusterSizeBytes == 4096
            && reFsProbe is { HasPendingVhdxLog: true, UnsupportedReason: "LIVE_VHDX_PENDING_LOG" };

        if (!isLivePendingLogReFs4K && (reFsProbe is null || !reFsProbe.IsReFs || !reFsProbe.SupportsInPlaceShrink))
        {
            throw new InvalidOperationException(
                $"ReFS in-place shrink is not supported for '{fullPath}': {reFsProbe?.UnsupportedReason ?? "not a verified ReFS 3.14 GPT VHDX."}");
        }

        var targetDir = Path.GetDirectoryName(fullPath)!;
        var stagingDir = string.IsNullOrWhiteSpace(options.StagingDirectory)
            ? targetDir
            : Path.GetFullPath(options.StagingDirectory);
        Directory.CreateDirectory(stagingDir);

        var isDifferentStagingDir = !string.Equals(
            stagingDir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
            targetDir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
            StringComparison.OrdinalIgnoreCase);
        var undoJournalPath = isDifferentStagingDir
            ? Path.Combine(stagingDir, Path.GetFileName(fullPath) + UndoJournal.DefaultFileExtension)
            : fullPath + UndoJournal.DefaultFileExtension;
        var checkpointPath = ShrinkResumeCheckpoint.GetDefaultPath(fullPath, isDifferentStagingDir ? stagingDir : null);

        var detachedSource = false;
        try
        {
            if (inspection.WasAlreadyAttached)
            {
                EnsureVolumesNotInUse(inspection.Volumes);
                foreach (var vol in inspection.Volumes)
                {
                    _volume.FlushAndDismountVolume(vol.VolumeGuidPath);
                }
                notes.Add("Flushed and cleanly dismounted live ReFS 3.14 volume prior to offline in-place shrink.");

                _vhdx.Detach(fullPath);
                detachedSource = true;
                Thread.Sleep(500);
            }

            // Now that the VHDX is guaranteed cleanly detached (zero unflushed vhdmp log), run strict offline pre-check & Undo Journal space check!
            using (var roVhdx = VhdxRawDisk.OpenReadOnly(fullPath))
            {
                var prePlan = _reFsInPlaceShrinker.PlanOnDevice(
                    roVhdx,
                    options.TargetVirtualSizeBytes,
                    reclaimExcessMetadataPools: options.ReclaimExcessMetadataPools,
                    allowLiveMountedSampling: false,
                    reclaimFreeLowRegionVhdxBlocks: options.ReclaimFreeLowRegionVhdxBlocks);

                if (!prePlan.CanProceed)
                {
                    throw new InvalidOperationException($"ReFS in-place shrink pre-check blocked: {string.Join(" | ", prePlan.Blockers)}");
                }

                var stagingFree = _freeSpaceProvider(stagingDir);
                if (stagingFree < prePlan.EstimatedUndoJournalBytes)
                {
                    throw new IOException(
                        $"Insufficient free space on '{stagingDir}' for Undo Journal: {FormatBytes(stagingFree)} free, ~{FormatBytes(prePlan.EstimatedUndoJournalBytes)} required.");
                }
            }

            var inPlaceProgress = CreateInPlaceProgressAdapter(progress);
            var (mountValidator, preRollbackCleanup, preStage2Detach) = BuildInPlaceMountCallbacks(
                enableMountGate: inspection.WasAlreadyAttached || isAdmin,
                isDevDrive: isDevDrive,
                targetVirtualSizeBytes: options.TargetVirtualSizeBytes,
                faultInjectionHook: options.InPlaceFaultInjectionHook);

            var alignedTargetSize = AlignUp(options.TargetVirtualSizeBytes, 1024UL * 1024);
            var mountMetadata = new ShrinkResumeMountMetadata(
                WasAlreadyAttached: inspection.WasAlreadyAttached,
                OriginalMountPaths: originalMountPaths,
                WasAutoAttach: wasAutoAttach,
                WasTrustedDevDrive: wasTrustedDevDrive,
                IsDevDrive: isDevDrive,
                RestoreDriveLetter: options.RestoreDriveLetter);

            var shrinkRes = _reFsInPlaceShrinker.ShrinkVhdx(new ReFsInPlaceShrinkOptions(
                VhdxPath: fullPath,
                TargetVirtualDiskSizeBytes: alignedTargetSize,
                ReclaimExcessMetadataPools: options.ReclaimExcessMetadataPools,
                CompactHostVhdxFile: true,
                UndoJournalPath: undoJournalPath,
                FaultInjectionHook: options.InPlaceFaultInjectionHook,
                PostShrinkMountValidator: mountValidator,
                PreRollbackCleanup: preRollbackCleanup,
                Progress: inPlaceProgress,
                CancellationToken: cancellationToken,
                ReclaimFreeLowRegionVhdxBlocks: options.ReclaimFreeLowRegionVhdxBlocks,
                PreStage2Detach: preStage2Detach,
                CheckpointPath: checkpointPath,
                PreserveCheckpointOnCancel: options.PreserveCheckpointOnCancel,
                PauseToken: options.PauseToken,
                Stage1CheckpointIntervalContainers: options.Stage1CheckpointIntervalContainers,
                Stage2CompactionBatchSizeBlocks: options.Stage2CompactionBatchSizeBlocks,
                MountMetadata: mountMetadata));

            notes.AddRange(shrinkRes.Notes);

            if (inspection.WasAlreadyAttached)
            {
                FinalizePostInPlaceMountAndAutoAttach(
                    fullPath: fullPath,
                    originalMountPaths: originalMountPaths,
                    restoreDriveLetter: options.RestoreDriveLetter,
                    wasAutoAttach: wasAutoAttach,
                    isDevDrive: isDevDrive,
                    wasTrustedDevDrive: wasTrustedDevDrive,
                    notes: notes);
            }

            var afterDisk = _vhdx.GetInfo(fullPath);
            sw.Stop();

            return BuildInPlaceWorkflowResult(
                fullPath: fullPath,
                virtualSizeBeforeBytes: beforeDisk.VirtualSizeBytes,
                virtualSizeAfterBytes: afterDisk.VirtualSizeBytes,
                hostFileSizeBeforeBytes: beforeDisk.HostFileSizeBytes,
                hostFileSizeAfterBytes: afterDisk.HostFileSizeBytes,
                elapsed: sw.Elapsed,
                notes: notes,
                shrinkRes: shrinkRes);
        }
        catch (Exception ex) when (ex is not ShrinkPausedException and not SimulatedProcessCrashException)
        {
            // ReFsInPlaceShrinker already ran PreRollbackCleanup + UndoJournal.Rollback; if source was originally attached,
            // best-effort re-attach the byte-identical restored original VHDX and restore its mount points!
            // IMPORTANT: Do NOT re-attach on ShrinkPausedException or SimulatedProcessCrashException, because attaching
            // would mutate the VHDX header SequenceNumber/FileWriteGuid and invalidate the saved resume checkpoint fingerprint!
            if (inspection.WasAlreadyAttached && detachedSource && File.Exists(fullPath))
            {
                TryBestEffortReattachRestoredOriginal(fullPath, originalMountPaths, options.RestoreDriveLetter, wasAutoAttach);
            }
            throw;
        }
    }

    public ShrinkWorkflowResult ResumeShrink(
        ResumeWorkflowOptions options,
        IProgress<MigrationProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        var sw = Stopwatch.StartNew();
        var checkpointPath = ShrinkResumeCheckpoint.TryFindForVhdx(options.CheckpointOrVhdxPath, options.StagingDirectory)
            ?? throw new FileNotFoundException(
                $"No resumable shrink checkpoint (.shrink-resume.json) found for '{options.CheckpointOrVhdxPath}'.",
                options.CheckpointOrVhdxPath);

        var checkpoint = ShrinkResumeCheckpoint.Load(checkpointPath);
        var fullPath = Path.GetFullPath(checkpoint.VhdxPath);
        if (!File.Exists(fullPath))
        {
            throw new FileNotFoundException($"Target VHDX referenced by checkpoint does not exist: '{fullPath}'.", fullPath);
        }

        // Strict dirty-resume guard #1: target VHDX MUST be detached before resuming!
        var attachedPhys = _vhdx.TryGetPhysicalPath(fullPath);
        if (!string.IsNullOrEmpty(attachedPhys))
        {
            throw new InvalidOperationException(
                $"Target VHDX '{fullPath}' is currently attached ({attachedPhys}). Detach the disk before resuming to prevent dirty writes or fingerprint corruption.");
        }

        if (checkpoint.Phase == ShrinkResumePhase.Stage1CommittingMetadata)
        {
            throw new ResumeRequiresRollbackException(
                checkpointPath,
                checkpoint.UndoJournalPath,
                $"[{ResumeRequiresRollbackException.DefaultErrorCode}] Checkpoint '{checkpointPath}' was interrupted during Stage 1B metadata commit and cannot be resumed directly. " +
                "Roll back via the Undo Journal (.shrink-undo) to restore the byte-identical original VHDX.");
        }

        var isAdmin = _isAdministratorProvider();
        var restoreMountAfterResume = checkpoint.WasAlreadyAttached && options.RestoreDriveLetter;
        if (restoreMountAfterResume && !isAdmin)
        {
            throw new ElevationRequiredException(
                "This checkpoint was originally attached and requires Administrator privileges to verify remount and restore original drive letters/mount points upon completion (or pass --no-restore-mounts to finish offline without remounting).");
        }

        var notes = new List<string>();
        var inPlaceProgress = CreateInPlaceProgressAdapter(progress);
        var (mountValidator, preRollbackCleanup, preStage2Detach) = BuildInPlaceMountCallbacks(
            enableMountGate: isAdmin,
            isDevDrive: checkpoint.IsDevDrive,
            targetVirtualSizeBytes: checkpoint.TargetVirtualDiskSizeBytes,
            faultInjectionHook: options.InPlaceFaultInjectionHook);

        var shrinkRes = _reFsInPlaceShrinker.ResumeVhdx(new ReFsInPlaceResumeOptions(
            CheckpointPath: checkpointPath,
            FaultInjectionHook: options.InPlaceFaultInjectionHook,
            PostShrinkMountValidator: mountValidator,
            PreRollbackCleanup: preRollbackCleanup,
            PreStage2Detach: preStage2Detach,
            Progress: inPlaceProgress,
            CancellationToken: cancellationToken,
            PauseToken: options.PauseToken,
            PreserveCheckpointOnCancel: options.PreserveCheckpointOnCancel,
            Stage1CheckpointIntervalContainers: options.Stage1CheckpointIntervalContainers,
            Stage2CompactionBatchSizeBlocks: options.Stage2CompactionBatchSizeBlocks));

        notes.AddRange(shrinkRes.Notes);

        if (restoreMountAfterResume)
        {
            FinalizePostInPlaceMountAndAutoAttach(
                fullPath: fullPath,
                originalMountPaths: checkpoint.OriginalMountPaths,
                restoreDriveLetter: options.RestoreDriveLetter,
                wasAutoAttach: checkpoint.WasAutoAttach,
                isDevDrive: checkpoint.IsDevDrive,
                wasTrustedDevDrive: checkpoint.WasTrustedDevDrive,
                notes: notes);
        }

        var afterDisk = _vhdx.GetInfo(fullPath);
        sw.Stop();

        return BuildInPlaceWorkflowResult(
            fullPath: fullPath,
            virtualSizeBeforeBytes: checkpoint.OriginalVirtualDiskSizeBytes > 0 ? checkpoint.OriginalVirtualDiskSizeBytes : shrinkRes.OldVirtualDiskSizeBytes,
            virtualSizeAfterBytes: afterDisk.VirtualSizeBytes,
            hostFileSizeBeforeBytes: checkpoint.OriginalHostFileSizeBytes > 0 ? checkpoint.OriginalHostFileSizeBytes : shrinkRes.OldHostFileSizeBytes,
            hostFileSizeAfterBytes: afterDisk.HostFileSizeBytes,
            elapsed: sw.Elapsed,
            notes: notes,
            shrinkRes: shrinkRes);
    }

    private static IProgress<ReFsInPlaceShrinkProgress>? CreateInPlaceProgressAdapter(IProgress<MigrationProgress>? progress)
    {
        if (progress is null) return null;
        return new InlineSyncProgress<ReFsInPlaceShrinkProgress>(p =>
        {
            var mappedPhase = p.Phase switch
            {
                ReFsInPlaceShrinkPhase.PreCheck => MigrationPhase.PreCheck,
                ReFsInPlaceShrinkPhase.CreatingUndoJournal => MigrationPhase.CreatingUndoJournal,
                ReFsInPlaceShrinkPhase.RelocatingContainers => MigrationPhase.RelocatingContainers,
                ReFsInPlaceShrinkPhase.RebuildingMetadata => MigrationPhase.RebuildingMetadata,
                ReFsInPlaceShrinkPhase.ShrinkingGptAndVhdx => MigrationPhase.ShrinkingGptAndVhdx,
                ReFsInPlaceShrinkPhase.VerifyingMount => MigrationPhase.VerifyingMount,
                ReFsInPlaceShrinkPhase.CompactingHostVhdx => MigrationPhase.CompactingHostVhdx,
                _ => MigrationPhase.Completed
            };

            var isStage2 = p.Phase == ReFsInPlaceShrinkPhase.CompactingHostVhdx;
            progress.Report(new MigrationProgress(
                Phase: mappedPhase,
                DirectoriesProcessed: 0,
                TotalDirectories: 0,
                FilesProcessed: isStage2 ? (long)p.HostBlocksMoved : p.ContainersRelocated,
                TotalFiles: isStage2 ? (long)p.TotalHostBlocksToMove : p.TotalContainersToRelocate,
                HardLinksCreated: 0,
                ReparsePointsCreated: 0,
                BytesCopied: (long)Math.Min(p.BytesRelocated, (ulong)long.MaxValue),
                TotalBytes: (long)Math.Min(p.TotalBytesToRelocate, (ulong)long.MaxValue),
                CurrentRelativePath: p.Message,
                ExplicitPercentOverride: p.PercentComplete));
        });
    }

    private (Action<string>? MountValidator, Action<string>? PreRollbackCleanup, Action<string>? PreStage2Detach) BuildInPlaceMountCallbacks(
        bool enableMountGate,
        bool isDevDrive,
        ulong targetVirtualSizeBytes,
        Action<string>? faultInjectionHook)
    {
        if (!enableMountGate)
        {
            return (null, null, null);
        }

        Action<string> preRollbackCleanup = pathToDetach =>
        {
            if (!string.IsNullOrEmpty(_vhdx.TryGetPhysicalPath(pathToDetach)))
            {
                _vhdx.Detach(pathToDetach);
                Thread.Sleep(400);
            }
        };

        Action<string> preStage2Detach = pathToDetach =>
        {
            var attachedPhys = _vhdx.TryGetPhysicalPath(pathToDetach);
            if (!string.IsNullOrEmpty(attachedPhys))
            {
                try
                {
                    var diskNum = _volume.ParseDiskNumber(attachedPhys);
                    foreach (var v in _volume.EnumerateVolumesForDisk(diskNum, queryDevDrive: false))
                    {
                        try { _volume.FlushAndDismountVolume(v.VolumeGuidPath); } catch { /* read-only volume may skip */ }
                    }
                }
                catch
                {
                    // Best-effort dismount before detach
                }
                _vhdx.Detach(pathToDetach);
                Thread.Sleep(400);
            }
        };

        Action<string> mountValidator = shrunkPath =>
        {
            faultInjectionHook?.Invoke("BeforeMountValidation");

            var roPhys = _vhdx.Attach(shrunkPath, new VirtualDiskAttachOptions(
                ReadOnly: true,
                NoDriveLetter: true,
                PermanentLifetime: true));
            Thread.Sleep(500);
            try
            {
                var diskNum = _volume.ParseDiskNumber(roPhys);
                var mountedVol = _volume.EnumerateVolumesForDisk(diskNum, queryDevDrive: isDevDrive).FirstOrDefault()
                    ?? throw new InvalidOperationException("Shrunk VHDX attached read-only, but Windows refs.sys did not mount a volume.");

                if (!mountedVol.FileSystem.Equals("ReFS", StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidOperationException($"Expected mounted volume to be ReFS after in-place shrink, got '{mountedVol.FileSystem}'.");
                }

                if (mountedVol.TotalBytes > targetVirtualSizeBytes)
                {
                    throw new InvalidOperationException(
                        $"Mounted ReFS volume TotalBytes ({mountedVol.TotalBytes:N0}) exceeds target virtual size ({targetVirtualSizeBytes:N0}).");
                }

                if (isDevDrive && mountedVol.DevDrive?.IsDevDrive != true)
                {
                    throw new InvalidOperationException("Dev Drive attribute was not preserved after ReFS in-place shrink.");
                }

                var volRoot = mountedVol.VolumeGuidPath.EndsWith('\\')
                    ? mountedVol.VolumeGuidPath
                    : mountedVol.VolumeGuidPath + "\\";
                if (Directory.Exists(volRoot))
                {
                    _ = Directory.EnumerateFileSystemEntries(volRoot).Take(1).ToList();
                }

                faultInjectionHook?.Invoke("AfterMountValidation");
            }
            finally
            {
                if (!string.IsNullOrEmpty(_vhdx.TryGetPhysicalPath(shrunkPath)))
                {
                    _vhdx.Detach(shrunkPath);
                    Thread.Sleep(350);
                }
            }
        };

        return (mountValidator, preRollbackCleanup, preStage2Detach);
    }

    private void FinalizePostInPlaceMountAndAutoAttach(
        string fullPath,
        IReadOnlyList<string> originalMountPaths,
        bool restoreDriveLetter,
        bool wasAutoAttach,
        bool isDevDrive,
        bool wasTrustedDevDrive,
        List<string> notes)
    {
        var newPhys = _vhdx.Attach(fullPath, new VirtualDiskAttachOptions(
            ReadOnly: false,
            NoDriveLetter: originalMountPaths.Count > 0 && restoreDriveLetter,
            PermanentLifetime: true,
            AtBoot: wasAutoAttach));
        Thread.Sleep(600);

        var newDiskNum = _volume.ParseDiskNumber(newPhys);
        var mountedVol = _volume.EnumerateVolumesForDisk(newDiskNum, queryDevDrive: true).FirstOrDefault()
            ?? throw new InvalidOperationException("Post-compaction VHDX attached, but Windows refs.sys did not mount a volume.");

        if (!mountedVol.FileSystem.Equals("ReFS", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException($"Expected mounted volume to be ReFS after compaction, got '{mountedVol.FileSystem}'.");
        }

        if (restoreDriveLetter && originalMountPaths.Count > 0)
        {
            RestoreAllMountPoints(mountedVol, originalMountPaths, notes);
        }

        if (isDevDrive)
        {
            if (mountedVol.DevDrive?.IsDevDrive != true)
            {
                throw new InvalidOperationException("Dev Drive attribute was not preserved after ReFS in-place shrink.");
            }

            if (wasTrustedDevDrive && mountedVol.DevDrive?.IsTrusted != true)
            {
                var trustTarget = (restoreDriveLetter ? originalMountPaths.FirstOrDefault() : null)
                    ?? mountedVol.PrimaryDriveLetter
                    ?? mountedVol.VolumeGuidPath;
                _volume.TrustDevDrive(trustTarget, forceDismount: true, CancellationToken.None);
                Thread.Sleep(500);
                notes.Add($"Restored Dev Drive trust state on {trustTarget}.");

                if (restoreDriveLetter && originalMountPaths.Count > 0)
                {
                    var refreshedVol = _volume.EnumerateVolumesForDisk(newDiskNum, queryDevDrive: false).FirstOrDefault();
                    if (refreshedVol is not null)
                    {
                        RestoreAllMountPoints(refreshedVol, originalMountPaths, notes);
                    }
                }
            }
            else if (wasTrustedDevDrive)
            {
                notes.Add("Verified Dev Drive attribute and trusted state preserved natively in place.");
            }
        }

        if (wasAutoAttach)
        {
            var shrunkInfo = _vhdx.GetInfo(fullPath);
            var activeId = shrunkInfo.VirtualDiskId != Guid.Empty
                ? shrunkInfo.VirtualDiskId
                : shrunkInfo.Identifier;
            var pruned = _volume.CleanupStaleAutoAttachEntries(fullPath, activeId);
            notes.Add(pruned > 0
                ? $"Verified AT_BOOT auto-attach and pruned {pruned} stale AutoAttachVirtualDisks entry(ies)."
                : "Verified AT_BOOT auto-attach registration.");
        }
    }

    private void TryBestEffortReattachRestoredOriginal(
        string fullPath,
        IReadOnlyList<string> originalMountPaths,
        bool restoreDriveLetter,
        bool wasAutoAttach)
    {
        try
        {
            if (!string.IsNullOrEmpty(_vhdx.TryGetPhysicalPath(fullPath)))
            {
                _vhdx.Detach(fullPath);
                Thread.Sleep(300);
            }

            var restoredPhys = _vhdx.Attach(fullPath, new VirtualDiskAttachOptions(
                ReadOnly: false,
                NoDriveLetter: originalMountPaths.Count > 0 && restoreDriveLetter,
                PermanentLifetime: true,
                AtBoot: wasAutoAttach));
            Thread.Sleep(400);

            if (restoreDriveLetter && originalMountPaths.Count > 0)
            {
                var restoredDiskNum = _volume.ParseDiskNumber(restoredPhys);
                var restoredVol = _volume.EnumerateVolumesForDisk(restoredDiskNum, queryDevDrive: false).FirstOrDefault();
                if (restoredVol is not null)
                {
                    RestoreAllMountPoints(restoredVol, originalMountPaths, new List<string>());
                }
            }
        }
        catch
        {
            // Never mask the primary exception
        }
    }

    private static ShrinkWorkflowResult BuildInPlaceWorkflowResult(
        string fullPath,
        ulong virtualSizeBeforeBytes,
        ulong virtualSizeAfterBytes,
        ulong hostFileSizeBeforeBytes,
        ulong hostFileSizeAfterBytes,
        TimeSpan elapsed,
        List<string> notes,
        ReFsInPlaceShrinkResult shrinkRes) =>
        new(
            VhdxPath: fullPath,
            ExecutedStrategy: ShrinkStrategy.ReFsInPlace,
            VirtualSizeBeforeBytes: virtualSizeBeforeBytes,
            VirtualSizeAfterBytes: virtualSizeAfterBytes,
            HostFileSizeBeforeBytes: hostFileSizeBeforeBytes,
            HostFileSizeAfterBytes: hostFileSizeAfterBytes,
            BackupVhdxPath: null,
            MigrationReport: null,
            VerificationReport: null,
            TotalDuration: elapsed,
            Notes: notes,
            InPlaceResult: new InPlaceShrinkResultSummary(
                OldTotalContainers: shrinkRes.OldTotalContainers,
                NewTotalContainers: shrinkRes.NewTotalContainers,
                ContainersRelocated: shrinkRes.ContainersRelocated,
                DataBytesRelocated: shrinkRes.DataBytesRelocated,
                ReclaimedEmptyContainerAllocBands: shrinkRes.ReclaimedEmptyContainerAllocBands,
                ReclaimedEmptySmallAllocBands: shrinkRes.ReclaimedEmptySmallAllocBands,
                ReclaimedMetadataPoolBytes: shrinkRes.ReclaimedMetadataPoolBytes,
                PostShrinkChecksumsVerified: shrinkRes.PostShrinkChecksumsVerified,
                PostShrinkChecksumsFailed: shrinkRes.PostShrinkChecksumsFailed,
                MountVerificationPassed: shrinkRes.MountVerificationPassed,
                RolledBack: shrinkRes.RolledBack,
                UnmappedLowRegionVhdxBlocks: shrinkRes.UnmappedLowRegionVhdxBlocks,
                LowRegionHostBytesReclaimed: shrinkRes.LowRegionHostBytesReclaimed,
                Stage2HostBlocksMoved: shrinkRes.Stage2HostBlocksMoved,
                Stage2HostBytesMoved: shrinkRes.Stage2HostBytesMoved,
                Stage1UndoJournalPeakBytes: shrinkRes.Stage1UndoJournalPeakBytes,
                Stage2CompactionCancelled: shrinkRes.Stage2CompactionCancelled,
                ResumedFromCheckpoint: shrinkRes.ResumedFromCheckpoint,
                SkippedAlreadyRelocatedContainers: shrinkRes.SkippedAlreadyRelocatedContainers,
                Stage2ResumedFromCompletedBlocks: shrinkRes.Stage2ResumedFromCompletedBlocks));

    private sealed class InlineSyncProgress<T>(Action<T> handler) : IProgress<T>
    {
        public void Report(T value) => handler(value);
    }

    private ShrinkWorkflowResult ExecuteNtfsInPlaceShrink(
        string fullPath,
        VirtualDiskInfo beforeDisk,
        VhdxInspectionReport inspection,
        ShrinkWorkflowOptions options,
        Stopwatch sw,
        List<string> notes,
        CancellationToken cancellationToken)
    {
        if (inspection.WasAlreadyAttached)
        {
            EnsureVolumesNotInUse(inspection.Volumes);
        }

        var physicalPath = _vhdx.TryGetPhysicalPath(fullPath);
        if (string.IsNullOrEmpty(physicalPath))
        {
            physicalPath = _vhdx.Attach(fullPath, new VirtualDiskAttachOptions(
                ReadOnly: false,
                NoDriveLetter: true,
                PermanentLifetime: true));
            Thread.Sleep(500);
        }

        var diskNum = _volume.ParseDiskNumber(physicalPath);
        var layout = _volume.GetDiskLayout(diskNum);
        var dataPartition = layout.Partitions
            .OrderByDescending(p => p.LengthBytes)
            .FirstOrDefault()
            ?? throw new InvalidOperationException("No data partition found on NTFS VHDX.");

        var supported = _volume.GetPartitionSupportedSize(diskNum, dataPartition.PartitionNumber, cancellationToken);

        if (options.TargetVirtualSizeBytes <= GptOverheadReserveBytes)
        {
            throw new InvalidOperationException("Target virtual size is too small for GPT + NTFS partition.");
        }

        var desiredPartitionBytes = AlignDown(options.TargetVirtualSizeBytes - GptOverheadReserveBytes, 1024UL * 1024);
        if (desiredPartitionBytes < supported.MinimumBytes)
        {
            throw new InvalidOperationException(
                $"NTFS minimum shrinkable partition size is {FormatBytes(supported.MinimumBytes)} due to unmovable clusters; requested partition size is {FormatBytes(desiredPartitionBytes)}.");
        }

        _volume.ResizePartition(diskNum, dataPartition.PartitionNumber, desiredPartitionBytes, cancellationToken);
        notes.Add($"Shrank NTFS partition #{dataPartition.PartitionNumber} to {FormatBytes(desiredPartitionBytes)}.");

        var volumes = _volume.EnumerateVolumesForDisk(diskNum, queryDevDrive: false);
        foreach (var vol in volumes)
        {
            try
            {
                _volume.ReTrimVolume(vol.PrimaryDriveLetter ?? vol.VolumeGuidPath, cancellationToken);
                notes.Add($"ReTrim completed on {vol.VolumeGuidPath}.");
            }
            catch (Exception ex)
            {
                notes.Add($"ReTrim warning: {ex.Message}");
            }

            try { _volume.FlushAndDismountVolume(vol.VolumeGuidPath); } catch { /* best effort before detach */ }
        }

        _vhdx.Detach(fullPath);
        Thread.Sleep(400);

        var alignedTargetVirtual = AlignUp(options.TargetVirtualSizeBytes, 1024UL * 1024);
        _vhdx.Resize(fullPath, alignedTargetVirtual, resizeToSmallestSafe: false);
        notes.Add($"Resized VHDX virtual capacity to {FormatBytes(alignedTargetVirtual)}.");

        var compact = _vhdx.Compact(fullPath, zeroScan: true);
        notes.Add($"Compacted VHDX host file: {FormatBytes(compact.HostFileSizeBeforeBytes)} -> {FormatBytes(compact.HostFileSizeAfterBytes)}.");

        if (inspection.WasAlreadyAttached)
        {
            _vhdx.Attach(fullPath, new VirtualDiskAttachOptions(
                ReadOnly: false,
                NoDriveLetter: false,
                PermanentLifetime: true,
                AtBoot: inspection.AutoAttachEntry is not null));
        }

        var afterDisk = _vhdx.GetInfo(fullPath);
        sw.Stop();

        return new ShrinkWorkflowResult(
            VhdxPath: fullPath,
            ExecutedStrategy: ShrinkStrategy.NativeNtfsInPlace,
            VirtualSizeBeforeBytes: beforeDisk.VirtualSizeBytes,
            VirtualSizeAfterBytes: afterDisk.VirtualSizeBytes,
            HostFileSizeBeforeBytes: beforeDisk.HostFileSizeBytes,
            HostFileSizeAfterBytes: afterDisk.HostFileSizeBytes,
            BackupVhdxPath: null,
            MigrationReport: null,
            VerificationReport: null,
            TotalDuration: sw.Elapsed,
            Notes: notes);
    }

    private ShrinkWorkflowResult ExecuteRebuildAndMigrateShrink(
        string fullPath,
        VirtualDiskInfo beforeDisk,
        VhdxInspectionReport inspection,
        VolumeInfo sourceVolume,
        ShrinkWorkflowOptions options,
        Stopwatch sw,
        List<string> notes,
        IProgress<MigrationProgress>? progress,
        CancellationToken cancellationToken)
    {
        var isDevDrive = sourceVolume.DevDrive?.IsDevDrive == true;
        var wasTrustedDevDrive = sourceVolume.DevDrive?.IsTrusted == true;
        var originalMountPaths = sourceVolume.MountPaths.ToList();
        var wasAutoAttach = inspection.AutoAttachEntry is not null;

        TargetFileSystemKind targetFsKind;
        if (sourceVolume.FileSystem.Equals("NTFS", StringComparison.OrdinalIgnoreCase))
        {
            targetFsKind = TargetFileSystemKind.Ntfs;
        }
        else if (isDevDrive && !options.DowngradeDevDriveToStandardReFs)
        {
            targetFsKind = TargetFileSystemKind.DevDriveReFs;
            if (options.TargetVirtualSizeBytes < IVolumeService.DevDriveMinimumBytes)
            {
                throw new InvalidOperationException(
                    $"Windows enforces a minimum size of 50 GiB ({IVolumeService.DevDriveMinimumBytes} bytes) for Dev Drive volumes. " +
                    $"Requested {FormatBytes(options.TargetVirtualSizeBytes)}. Either target >= 50 GiB or enable DowngradeDevDriveToStandardReFs to create a standard ReFS volume.");
            }
        }
        else
        {
            targetFsKind = TargetFileSystemKind.ReFs;
            if (isDevDrive && options.DowngradeDevDriveToStandardReFs)
            {
                notes.Add("Source is a Dev Drive; downgraded target to standard ReFS as requested to allow size below 50 GiB.");
            }
        }

        var requiredMinBytes = EstimateRebuildMinimumSafeBytes(sourceVolume.UsedBytes, targetFsKind == TargetFileSystemKind.DevDriveReFs);
        if (options.TargetVirtualSizeBytes < requiredMinBytes)
        {
            throw new InvalidOperationException(
                $"Target virtual size ({FormatBytes(options.TargetVirtualSizeBytes)}) is smaller than estimated safe minimum ({FormatBytes(requiredMinBytes)}, based on {FormatBytes(sourceVolume.UsedBytes)} used + 10% + 256 MiB overhead).");
        }

        var targetDir = Path.GetDirectoryName(fullPath)!;
        var stagingDir = string.IsNullOrWhiteSpace(options.StagingDirectory)
            ? targetDir
            : Path.GetFullPath(options.StagingDirectory);
        Directory.CreateDirectory(stagingDir);

        var isCrossVolume = !TransactionalSwapManager.AreSameVolume(targetDir, stagingDir);
        var targetFree = _freeSpaceProvider(targetDir);
        var stagingFree = isCrossVolume ? _freeSpaceProvider(stagingDir) : targetFree;
        var estimatedStagingBytes = EstimateStagingHostBytes(beforeDisk, sourceVolume.UsedBytes, options.TargetVirtualSizeBytes);

        string? explicitBackupPath = null;
        if (!isCrossVolume)
        {
            if (targetFree < estimatedStagingBytes)
            {
                throw new IOException(
                    $"Insufficient host free space on '{targetDir}': {FormatBytes(targetFree)} free, ~{FormatBytes(estimatedStagingBytes)} required for staging VHDX. Use --staging-dir on another volume.");
            }
        }
        else
        {
            var baseNameForBackup = Path.GetFileNameWithoutExtension(fullPath);
            var extForBackup = Path.GetExtension(fullPath);
            if (targetFree < estimatedStagingBytes)
            {
                var requiredOnStaging = estimatedStagingBytes + beforeDisk.HostFileSizeBytes;
                if (stagingFree < requiredOnStaging)
                {
                    throw new IOException(
                        $"Insufficient free space on staging drive '{stagingDir}': {FormatBytes(stagingFree)} free, ~{FormatBytes(requiredOnStaging)} required for staging + cross-volume backup.");
                }
                explicitBackupPath = Path.Combine(stagingDir, $"{baseNameForBackup}.shrink-backup-{DateTime.UtcNow:yyyyMMddHHmmss}{extForBackup}");
                notes.Add($"Cross-volume staging active: backup VHDX will be stored in '{stagingDir}' due to limited target drive space.");
            }
            else if (stagingFree < estimatedStagingBytes)
            {
                throw new IOException(
                    $"Insufficient free space on staging drive '{stagingDir}': {FormatBytes(stagingFree)} free, ~{FormatBytes(estimatedStagingBytes)} required.");
            }
        }

        var baseName = Path.GetFileNameWithoutExtension(fullPath);
        var stagingPath = Path.Combine(stagingDir, $"{baseName}.shrink-staging-{Guid.NewGuid():N}.vhdx");
        var sourceAttachedReadOnlyByUs = false;
        var sourceSwitchedFromRwToRo = false;
        var sourceDetachedForSwap = false;
        var stagingAttached = false;

        MigrationReport migrationReport;
        VerificationReport verificationReport;

        try
        {
            var srcPhysical = _vhdx.TryGetPhysicalPath(fullPath);
            if (!string.IsNullOrEmpty(srcPhysical))
            {
                if (!options.AllowOnlineSource)
                {
                    var curDiskNum = _volume.ParseDiskNumber(srcPhysical);
                    var curVolumes = _volume.EnumerateVolumesForDisk(curDiskNum, queryDevDrive: false);
                    EnsureVolumesNotInUse(curVolumes);

                    foreach (var curVol in curVolumes)
                    {
                        try { _volume.FlushAndDismountVolume(curVol.VolumeGuidPath); } catch { /* EnsureVolumesNotInUse already validated; Detach handles remaining flush */ }
                    }

                    try
                    {
                        _vhdx.Detach(fullPath);
                        Thread.Sleep(300);
                    }
                    catch (Exception ex)
                    {
                        var occ = curVolumes.SelectMany(v => _lockInspector.InspectVolumeOccupancy(v).OccupyingProcesses)
                            .DistinctBy(p => p.ProcessId)
                            .ToList();
                        throw new VolumeInUseException(
                            $"Could not detach source VHDX to remount Read-Only before migration: {ex.Message}. Close occupying processes or pass --allow-online-source.",
                            occ,
                            ex);
                    }

                    srcPhysical = _vhdx.Attach(fullPath, new VirtualDiskAttachOptions(
                        ReadOnly: true,
                        NoDriveLetter: true,
                        PermanentLifetime: true));
                    sourceAttachedReadOnlyByUs = true;
                    sourceSwitchedFromRwToRo = true;
                    Thread.Sleep(500);
                    notes.Add("Quiesced source VHDX by remounting Read-Only (NoDriveLetter) for consistent migration.");
                }
                else
                {
                    notes.Add("WARNING: --allow-online-source enabled; migrating from live RW mounted source without read-only quiesce.");
                }
            }
            else
            {
                srcPhysical = _vhdx.Attach(fullPath, new VirtualDiskAttachOptions(
                    ReadOnly: true,
                    NoDriveLetter: true,
                    PermanentLifetime: true));
                sourceAttachedReadOnlyByUs = true;
                Thread.Sleep(500);
            }

            var srcDiskNum = _volume.ParseDiskNumber(srcPhysical);
            var liveSrcVolume = _volume.EnumerateVolumesForDisk(srcDiskNum, queryDevDrive: false).FirstOrDefault()
                ?? throw new InvalidOperationException("Failed to locate mounted source volume.");

            // 2. Create staging VHDX with a fresh UniqueId to prevent disk signature collision while both are attached.
            var alignedTargetSize = AlignUp(options.TargetVirtualSizeBytes, 1024UL * 1024);
            _vhdx.CreateVhdx(new VirtualDiskCreateOptions(
                Path: stagingPath,
                VirtualSizeBytes: alignedTargetSize,
                Dynamic: beforeDisk.AllocationType != VirtualDiskAllocationType.Fixed,
                BlockSizeBytes: beforeDisk.BlockSizeBytes,
                LogicalSectorSizeBytes: beforeDisk.LogicalSectorSizeBytes > 0 ? beforeDisk.LogicalSectorSizeBytes : 512,
                PhysicalSectorSizeBytes: beforeDisk.PhysicalSectorSizeBytes > 0 ? beforeDisk.PhysicalSectorSizeBytes : 4096,
                UniqueId: Guid.NewGuid()));

            // 3. Attach staging VHDX without drive letter, initialize GPT, and format.
            var dstPhysical = _vhdx.Attach(stagingPath, new VirtualDiskAttachOptions(
                ReadOnly: false,
                NoDriveLetter: true,
                PermanentLifetime: true));
            stagingAttached = true;
            Thread.Sleep(500);

            var dstDiskNum = _volume.ParseDiskNumber(dstPhysical);
            var dstVolume = _volume.InitializePartitionAndFormat(new FormatDiskRequest(
                DiskNumber: dstDiskNum,
                FileSystemKind: targetFsKind,
                Label: sourceVolume.Label,
                AllocationUnitSizeBytes: sourceVolume.ClusterSizeBytes > 0 ? sourceVolume.ClusterSizeBytes : null,
                AssignDriveLetter: false), cancellationToken);

            notes.Add($"Created & formatted staging {targetFsKind} VHDX ({FormatBytes(alignedTargetSize)}, cluster={dstVolume.ClusterSizeBytes} B).");

            // 4. High-fidelity migration directly between \\?\Volume{GUID}\ roots (no drive-letter pollution).
            var migrationOptions = options.MigrationOptions ?? new MigrationOptions(
                PreserveAcls: true,
                PreserveOwner: true,
                PreserveAlternateDataStreams: true,
                PreserveSparseFiles: true,
                PreserveTimestamps: true,
                PreserveAttributes: true,
                RemapInternalAbsoluteLinks: false);

            migrationReport = _migrator.Migrate(
                liveSrcVolume.VolumeGuidPath,
                dstVolume.VolumeGuidPath,
                migrationOptions,
                progress,
                cancellationToken);

            // 5. Post-migration verification BEFORE touching the original VHDX.
            verificationReport = _verifier.Verify(
                liveSrcVolume.VolumeGuidPath,
                dstVolume.VolumeGuidPath,
                migrationOptions,
                verifyContentHashes: options.VerifyContentHashes,
                cancellationToken: cancellationToken);

            if (!verificationReport.Passed)
            {
                var summary = string.Join("; ", verificationReport.Mismatches.Take(5).Select(m => $"{m.Category}@{m.RelativePath}: {m.Details}"));
                throw new InvalidOperationException(
                    $"Post-migration verification failed with {verificationReport.Mismatches.Count} mismatch(es). Original VHDX was NOT modified. First issues: {summary}");
            }

            notes.Add($"Verification passed: {verificationReport.DestinationFiles} files, {verificationReport.HardLinkGroupsVerified} hardlink groups, {verificationReport.ReparsePointsVerified} reparse points, {verificationReport.FilesHashed} SHA-256 hashes.");

            // 6. Flush & cleanly dismount destination volume (critical for ReFS / Dev Drive lazy checkpoints!)
            // before detaching both staging and source VHDXs for transactional file swap.
            _volume.FlushAndDismountVolume(dstVolume.VolumeGuidPath);
            notes.Add("Flushed and cleanly dismounted staging volume prior to detach.");

            _vhdx.Detach(stagingPath);
            stagingAttached = false;

            _vhdx.Detach(fullPath);
            sourceAttachedReadOnlyByUs = false;
            sourceDetachedForSwap = true;
            Thread.Sleep(400);

            // 7. Transactional swap with pre-rollback detach guard, full mount-point restoration, Dev Drive trust, and AutoAttach cleanup.
            var swapJournal = _swapManager.ExecuteSwap(
                originalPath: fullPath,
                newPath: stagingPath,
                explicitBackupPath: explicitBackupPath,
                postSwapValidator: swappedPath =>
                {
                    if (!inspection.WasAlreadyAttached)
                    {
                        _ = _vhdx.GetInfo(swappedPath);
                        return;
                    }

                    var newPhys = _vhdx.Attach(swappedPath, new VirtualDiskAttachOptions(
                        ReadOnly: false,
                        NoDriveLetter: originalMountPaths.Count > 0 && options.RestoreDriveLetter,
                        PermanentLifetime: true,
                        AtBoot: wasAutoAttach));
                    Thread.Sleep(500);

                    var newDiskNum = _volume.ParseDiskNumber(newPhys);
                    var mountedVol = _volume.EnumerateVolumesForDisk(newDiskNum, queryDevDrive: true).FirstOrDefault()
                        ?? throw new InvalidOperationException("Swapped VHDX attached, but no volume appeared.");

                    if (options.RestoreDriveLetter && originalMountPaths.Count > 0)
                    {
                        RestoreAllMountPoints(mountedVol, originalMountPaths, notes);
                    }

                    if (targetFsKind == TargetFileSystemKind.DevDriveReFs && wasTrustedDevDrive)
                    {
                        var trustTarget = (options.RestoreDriveLetter ? originalMountPaths.FirstOrDefault() : null)
                            ?? mountedVol.PrimaryDriveLetter
                            ?? mountedVol.VolumeGuidPath;
                        _volume.TrustDevDrive(trustTarget, forceDismount: true, cancellationToken);
                        Thread.Sleep(500);
                        notes.Add($"Restored Dev Drive trust state on {trustTarget}.");

                        // Re-verify mount points remain bound after fsutil devdrv trust /f force-dismount.
                        if (options.RestoreDriveLetter && originalMountPaths.Count > 0)
                        {
                            var refreshedVol = _volume.EnumerateVolumesForDisk(newDiskNum, queryDevDrive: false).FirstOrDefault();
                            if (refreshedVol is not null)
                            {
                                RestoreAllMountPoints(refreshedVol, originalMountPaths, notes);
                            }
                        }
                    }

                    if (wasAutoAttach)
                    {
                        var swappedInfo = _vhdx.GetInfo(swappedPath);
                        var activeId = swappedInfo.VirtualDiskId != Guid.Empty
                            ? swappedInfo.VirtualDiskId
                            : swappedInfo.Identifier;
                        var pruned = _volume.CleanupStaleAutoAttachEntries(fullPath, activeId);
                        notes.Add(pruned > 0
                            ? $"Re-registered AT_BOOT auto-attach and pruned {pruned} stale AutoAttachVirtualDisks entry(ies)."
                            : "Re-registered AT_BOOT auto-attach.");
                    }
                },
                preRollbackCleanup: swappedPath =>
                {
                    if (!string.IsNullOrEmpty(_vhdx.TryGetPhysicalPath(swappedPath)))
                    {
                        _vhdx.Detach(swappedPath);
                        Thread.Sleep(300);
                    }
                },
                deleteBackupOnCommit: !options.KeepBackup);

            var afterDisk = _vhdx.GetInfo(fullPath);
            sw.Stop();

            return new ShrinkWorkflowResult(
                VhdxPath: fullPath,
                ExecutedStrategy: ShrinkStrategy.RebuildAndMigrate,
                VirtualSizeBeforeBytes: beforeDisk.VirtualSizeBytes,
                VirtualSizeAfterBytes: afterDisk.VirtualSizeBytes,
                HostFileSizeBeforeBytes: beforeDisk.HostFileSizeBytes,
                HostFileSizeAfterBytes: afterDisk.HostFileSizeBytes,
                BackupVhdxPath: options.KeepBackup ? swapJournal.BackupPath : null,
                MigrationReport: migrationReport,
                VerificationReport: verificationReport,
                TotalDuration: sw.Elapsed,
                Notes: notes);
        }
        catch
        {
            if (stagingAttached)
            {
                try { _vhdx.Detach(stagingPath); } catch { /* best effort */ }
            }
            if (File.Exists(stagingPath))
            {
                try { File.Delete(stagingPath); } catch { /* best effort */ }
            }

            if (inspection.WasAlreadyAttached && (sourceSwitchedFromRwToRo || sourceDetachedForSwap))
            {
                try
                {
                    if (!string.IsNullOrEmpty(_vhdx.TryGetPhysicalPath(fullPath)))
                    {
                        _vhdx.Detach(fullPath);
                        Thread.Sleep(300);
                    }

                    if (File.Exists(fullPath))
                    {
                        var restoredPhys = _vhdx.Attach(fullPath, new VirtualDiskAttachOptions(
                            ReadOnly: false,
                            NoDriveLetter: originalMountPaths.Count > 0 && options.RestoreDriveLetter,
                            PermanentLifetime: true,
                            AtBoot: wasAutoAttach));
                        Thread.Sleep(400);

                        if (options.RestoreDriveLetter && originalMountPaths.Count > 0)
                        {
                            var restoredDiskNum = _volume.ParseDiskNumber(restoredPhys);
                            var restoredVol = _volume.EnumerateVolumesForDisk(restoredDiskNum, queryDevDrive: false).FirstOrDefault();
                            if (restoredVol is not null)
                            {
                                RestoreAllMountPoints(restoredVol, originalMountPaths, new List<string>());
                            }
                        }
                    }
                }
                catch
                {
                    // Never mask the primary exception during best-effort recovery.
                }
            }
            else if (sourceAttachedReadOnlyByUs)
            {
                try { _vhdx.Detach(fullPath); } catch { /* best effort */ }
            }

            throw;
        }
    }

    private void EnsureVolumesNotInUse(IReadOnlyList<VolumeInfo> volumes)
    {
        var allProcs = new Dictionary<int, OccupyingProcessInfo>();
        var lockedReports = new List<VolumeOccupancyReport>();

        foreach (var vol in volumes)
        {
            var report = _lockInspector.InspectVolumeOccupancy(vol);
            if (report.IsInUse)
            {
                lockedReports.Add(report);
                foreach (var p in report.OccupyingProcesses)
                {
                    allProcs.TryAdd(p.ProcessId, p);
                }
            }
        }

        if (lockedReports.Count > 0)
        {
            var msg = string.Join("; ", lockedReports.Select(FormatOccupancyMessage));
            throw new VolumeInUseException(
                $"Cannot proceed because the target volume is currently in use: {msg}",
                allProcs.Values.OrderBy(p => p.ProcessId).ToList());
        }
    }

    private void RestoreAllMountPoints(VolumeInfo mountedVol, IReadOnlyList<string> desiredMountPaths, List<string> notes)
    {
        foreach (var mp in desiredMountPaths)
        {
            var normalizedMp = mp.EndsWith('\\') ? mp : mp + "\\";
            var alreadyMounted = mountedVol.MountPaths.Any(existing =>
                string.Equals(existing.EndsWith('\\') ? existing : existing + "\\", normalizedMp, StringComparison.OrdinalIgnoreCase));

            if (!alreadyMounted)
            {
                if (normalizedMp.Length > 3)
                {
                    // Folder mount points leave a stale host reparse point pointing to the old volume GUID after detach;
                    // clear it before binding the new volume so SetVolumeMountPointW does not fail with ERROR_DIR_NOT_EMPTY.
                    try { _volume.RemoveMountPoint(normalizedMp); } catch { /* may not exist or already cleared */ }
                    Directory.CreateDirectory(normalizedMp);
                }

                _volume.AddMountPoint(normalizedMp, mountedVol.VolumeGuidPath);
                notes.Add($"Restored mount point '{normalizedMp}'.");
            }
        }
    }

    private static string FormatOccupancyMessage(VolumeOccupancyReport report)
    {
        if (report.OccupyingProcesses.Count == 0)
        {
            return $"Volume '{report.TargetPath}' has open handles ({report.DiagnosticMessage ?? report.LockProbeStatus.ToString()}).";
        }

        var procSummary = string.Join(", ", report.OccupyingProcesses.Take(5).Select(p => $"{p.ProcessName} (PID {p.ProcessId})"));
        var extra = report.OccupyingProcesses.Count > 5 ? $" and {report.OccupyingProcesses.Count - 5} more" : string.Empty;
        return $"Volume '{report.TargetPath}' is in use by: {procSummary}{extra}.";
    }

    public static ulong EstimateRebuildMinimumSafeBytes(ulong usedBytes, bool devDriveFloorApplies)
    {
        var dataWithMargin = usedBytes + (usedBytes / 10) + RebuildMetadataOverheadBytes;
        var floor = devDriveFloorApplies ? IVolumeService.DevDriveMinimumBytes : 512UL * 1024 * 1024;
        return Math.Max(dataWithMargin, floor);
    }

    public static ulong EstimateStagingHostBytes(VirtualDiskInfo diskInfo, ulong? sourceUsedBytes, ulong targetVirtualSizeBytes)
    {
        if (diskInfo.AllocationType == VirtualDiskAllocationType.Fixed)
        {
            return targetVirtualSizeBytes + (64UL * 1024 * 1024);
        }

        if (sourceUsedBytes is { } used)
        {
            var estimated = used + (used * 15 / 100) + RebuildMetadataOverheadBytes;
            return Math.Min(Math.Max(estimated, 256UL * 1024 * 1024), targetVirtualSizeBytes + (64UL * 1024 * 1024));
        }

        return Math.Min(diskInfo.HostFileSizeBytes, targetVirtualSizeBytes + (64UL * 1024 * 1024));
    }

    private static ulong GetHostDirectoryFreeBytes(string directoryPath)
    {
        var probePath = directoryPath;
        while (!string.IsNullOrEmpty(probePath) && !Directory.Exists(probePath))
        {
            probePath = Path.GetDirectoryName(probePath);
        }

        var root = string.IsNullOrEmpty(probePath) ? Path.GetPathRoot(Path.GetFullPath(directoryPath))! : probePath;
        if (Kernel32Native.GetDiskFreeSpaceExW(root, out var freeToCaller, out _, out _))
        {
            return freeToCaller;
        }

        var drive = new DriveInfo(Path.GetPathRoot(Path.GetFullPath(directoryPath))!);
        return (ulong)Math.Max(0, drive.AvailableFreeSpace);
    }

    private static ulong AlignDown(ulong value, ulong alignment) => value / alignment * alignment;
    private static ulong AlignUp(ulong value, ulong alignment) => ((value + alignment - 1) / alignment) * alignment;

    public static string FormatBytes(ulong bytes) => ByteSizeParser.FormatBinary(bytes);

    public static string FormatBytes(long bytes) => ByteSizeParser.FormatBinary(bytes);
}
