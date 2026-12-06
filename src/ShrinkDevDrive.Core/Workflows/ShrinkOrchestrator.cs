using System.Diagnostics;
using ShrinkDevDrive.Core.Discovery;
using ShrinkDevDrive.Core.InPlace;
using ShrinkDevDrive.Core.InPlace.ReFs;
using ShrinkDevDrive.Core.InPlace.Vhdx;
using ShrinkDevDrive.Core.Ipc;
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
    public const int PlanSummaryMaxUninspectableProcesses = 15;
    private const int PlanSummaryMaxOccupiedPathsPerProcess = 3;
    private const int PlanSummaryMaxCommandLineLength = 160;

    private readonly IVirtualDiskService _vhdx;
    private readonly IVolumeService _volume;
    private readonly IVolumeLockInspector _lockInspector;
    private readonly HighFidelityMigrator _migrator;
    private readonly MigrationVerifier _verifier;
    private readonly TransactionalSwapManager _swapManager;
    private readonly ReFsInPlaceShrinker _reFsInPlaceShrinker;
    private readonly Func<string, ulong> _freeSpaceProvider;
    private readonly Func<bool> _isAdministratorProvider;
    private readonly Func<(string? OwnerSid, int? SessionId)>? _requestorIdentityProvider;

    internal TimeSpan DetachHeartbeatInterval { get; set; } = TimeSpan.FromSeconds(2);
    internal IReadOnlyList<int> AttachSharingViolationRetryDelaysMs { get; set; } = [200, 400, 800];

    public ShrinkOrchestrator(
        IVirtualDiskService? vhdx = null,
        IVolumeService? volume = null,
        IVolumeLockInspector? lockInspector = null,
        HighFidelityMigrator? migrator = null,
        MigrationVerifier? verifier = null,
        TransactionalSwapManager? swapManager = null,
        Func<string, ulong>? freeSpaceProvider = null,
        Func<bool>? isAdministratorProvider = null,
        ReFsInPlaceShrinker? reFsInPlaceShrinker = null,
        Func<(string? OwnerSid, int? SessionId)>? requestorIdentityProvider = null)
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
        _requestorIdentityProvider = requestorIdentityProvider;
    }

    public VhdxInspectionReport Inspect(string vhdxPath, bool attachReadOnlyIfDetached = false)
    {
        var fullPath = Path.GetFullPath(vhdxPath);
        return InspectCore(
            fullPath,
            attachReadOnlyIfDetached,
            targetSizeForInPlacePlan: null,
            strategyHint: ShrinkStrategy.Auto,
            reclaimExcessMetadataPools: true,
            reclaimFreeLowRegionVhdxBlocks: true,
            downgradeDevDrive: false,
            prepareOfflineWriteAudit: false,
            out _,
            out _,
            out _);
    }

    private VhdxInspectionReport InspectCore(
        string fullPath,
        bool attachReadOnlyIfDetached,
        ulong? targetSizeForInPlacePlan,
        ShrinkStrategy strategyHint,
        bool reclaimExcessMetadataPools,
        bool reclaimFreeLowRegionVhdxBlocks,
        bool downgradeDevDrive,
        bool prepareOfflineWriteAudit,
        out ReFsInPlaceShrinkPlan? combinedInPlacePlan,
        out ReFsInPlaceShrinker.PreparedOfflineShrinkAudit? preparedOfflineAudit,
        out Exception? combinedPlanException)
    {
        combinedInPlacePlan = null;
        preparedOfflineAudit = null;
        combinedPlanException = null;

        var diskInfo = _vhdx.GetInfo(fullPath);
        var autoAttach = _volume.FindAutoAttachEntry(fullPath);

        var existingPhysicalPath = ResolvePhysicalDrivePathWithNonElevatedFallback(fullPath);
        var wasAlreadyAttached = !string.IsNullOrEmpty(existingPhysicalPath);
        var physicalPath = existingPhysicalPath;
        var attachedTemporarily = false;

        DiskLayoutInfo? layout = null;
        IReadOnlyList<VolumeInfo> volumes = Array.Empty<VolumeInfo>();
        var needOfflineGptLayoutFallback = false;
        uint fallbackDiskNum = 0;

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

            if (!string.IsNullOrEmpty(physicalPath))
            {
                var diskNum = _volume.ParseDiskNumber(physicalPath);
                try
                {
                    layout = _volume.GetDiskLayout(diskNum);
                }
                catch (Exception ex) when (!_isAdministratorProvider() && (ex is UnauthorizedAccessException or System.ComponentModel.Win32Exception))
                {
                    // Non-elevated IOCTL_DISK_GET_DRIVE_LAYOUT_EX returns ERROR_ACCESS_DENIED;
                    // defer building DiskLayoutInfo to reuse the single GPT parse from TryProbeAndPlanReadOnlyInternal below.
                    needOfflineGptLayoutFallback = true;
                    fallbackDiskNum = diskNum;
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
        }
        finally
        {
            if (attachedTemporarily)
            {
                try { _vhdx.Detach(fullPath); } catch { /* best effort */ }
            }
        }

        // Single-open strictly read-only ReFS 3.14 probe (+ combined in-place shrink plan when applicable),
        // eliminating duplicate VhdxRawDisk.OpenReadOnly and duplicate full B+ tree scans across Inspect -> PlanShrink / Shrink!
        var primaryVol = volumes.FirstOrDefault();
        var isNtfsVol = primaryVol?.FileSystem.Equals("NTFS", StringComparison.OrdinalIgnoreCase) == true;
        var isDevDriveVol = primaryVol?.DevDrive?.IsDevDrive == true;
        var shouldComputePlan = targetSizeForInPlacePlan.HasValue
            && targetSizeForInPlacePlan.Value < diskInfo.VirtualSizeBytes
            && !isNtfsVol
            && strategyHint is ShrinkStrategy.Auto or ShrinkStrategy.ReFsInPlace
            && !(strategyHint == ShrinkStrategy.Auto
                && isDevDriveVol
                && downgradeDevDrive
                && targetSizeForInPlacePlan.Value < IVolumeService.DevDriveMinimumBytes);

        var (reFsProbe, inPlacePlan) = _reFsInPlaceShrinker.TryProbeAndPlanReadOnlyInternal(
            fullPath,
            shouldComputePlan ? targetSizeForInPlacePlan : null,
            reclaimExcessMetadataPools,
            allowLiveMountedSampling: wasAlreadyAttached,
            reclaimFreeLowRegionVhdxBlocks,
            prepareOfflineWriteAudit: prepareOfflineWriteAudit && !wasAlreadyAttached && shouldComputePlan,
            out var parsedGpt,
            out preparedOfflineAudit,
            out combinedPlanException);

        // Whenever the VHDX is currently attached/mounted online, the volume is NOT cleanly dismounted
        // and any read-only probe/plan is live-mounted snapshot sampling — even when HasPendingVhdxLog == false
        // (e.g., freshly mounted with zero new writes yet).
        if (wasAlreadyAttached)
        {
            if (reFsProbe is not null && reFsProbe.IsCleanlyDismounted)
            {
                reFsProbe = reFsProbe with { IsCleanlyDismounted = false };
            }

            if (inPlacePlan is not null && !inPlacePlan.IsLiveMountedSampling)
            {
                inPlacePlan = inPlacePlan with { IsLiveMountedSampling = true };
            }
        }

        combinedInPlacePlan = inPlacePlan;

        if (needOfflineGptLayoutFallback && layout is null && !string.IsNullOrEmpty(physicalPath))
        {
            layout = parsedGpt is not null
                ? BuildDiskLayoutFromGpt(parsedGpt, fallbackDiskNum, physicalPath)
                : TryReadDiskLayoutOfflineReadOnly(fullPath, fallbackDiskNum, physicalPath);
        }

        return new VhdxInspectionReport(
            DiskInfo: diskInfo,
            WasAlreadyAttached: wasAlreadyAttached,
            PhysicalDrivePath: physicalPath,
            DiskLayout: layout,
            Volumes: volumes,
            AutoAttachEntry: autoAttach,
            ReFsInPlaceSummary: reFsProbe);
    }

    private static DiskLayoutInfo? BuildDiskLayoutFromGpt(
        ShrinkDevDrive.Core.InPlace.Gpt.GptDiskLayout gpt,
        uint diskNum,
        string physicalPath)
    {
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

    private static DiskLayoutInfo? TryReadDiskLayoutOfflineReadOnly(string vhdxPath, uint diskNum, string physicalPath)
    {
        try
        {
            using var ro = VhdxRawDisk.OpenReadOnly(vhdxPath);
            var gpt = ShrinkDevDrive.Core.InPlace.Gpt.GptDiskParser.Parse(ro);
            return BuildDiskLayoutFromGpt(gpt, diskNum, physicalPath);
        }
        catch
        {
            return null;
        }
    }

    public VhdxLockInspectionReport InspectLocks(string vhdxOrVolumePath, string? stagingDirectory = null) =>
        InspectLocks(vhdxOrVolumePath, stagingDirectory, probeActiveVolumeLock: false);

    public VhdxLockInspectionReport InspectLocks(string vhdxOrVolumePath, string? stagingDirectory, bool probeActiveVolumeLock)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(vhdxOrVolumePath);
        var isAdmin = _isAdministratorProvider();
        var hasDebugPriv = PrivilegeManager.GetTokenPrivileges()
            .Any(p => p.Name.Equals(AdvApi32Native.SeDebugPrivilege, StringComparison.OrdinalIgnoreCase) && p.IsEnabled);

        var trimmed = vhdxOrVolumePath.Trim();
        var isVolumeInput = IsVolumePathInput(trimmed);

        string? resolvedVhdxPath = null;
        string? physicalPath = null;
        var isAttached = false;
        var volumeEnumFailed = false;
        IReadOnlyList<VolumeInfo> volumes;

        if (isVolumeInput)
        {
            var vol = _volume.GetVolumeInfo(trimmed, queryDevDrive: true);
            if (vol is null)
            {
                throw new FileNotFoundException($"Target volume or mount path was not found: '{vhdxOrVolumePath}'.", vhdxOrVolumePath);
            }

            volumes = [vol];
            isAttached = true;
            if (vol.DiskNumber is { } dn)
            {
                physicalPath = $@"\\.\PhysicalDrive{dn}";
                resolvedVhdxPath = TryFindMountedVhdxPathByDiskNumber(dn);
            }
        }
        else
        {
            var fullPath = Path.GetFullPath(trimmed);
            if (!File.Exists(fullPath))
            {
                throw new FileNotFoundException($"Virtual disk file not found: '{fullPath}'.", fullPath);
            }

            resolvedVhdxPath = fullPath;
            physicalPath = ResolvePhysicalDrivePathWithNonElevatedFallback(fullPath);
            isAttached = !string.IsNullOrEmpty(physicalPath);

            if (isAttached)
            {
                try
                {
                    var diskNum = _volume.ParseDiskNumber(physicalPath!);
                    volumes = _volume.EnumerateVolumesForDisk(diskNum, queryDevDrive: true);
                }
                catch
                {
                    volumes = Array.Empty<VolumeInfo>();
                    volumeEnumFailed = true;
                }
            }
            else
            {
                volumes = Array.Empty<VolumeInfo>();
            }
        }

        var reports = new List<VolumeOccupancyReport>(volumes.Count);
        foreach (var vol in volumes)
        {
            reports.Add(_lockInspector.InspectVolumeOccupancy(vol, stagingDirectory, probeActiveVolumeLock));
        }

        return AggregateLockInspectionReport(
            inputPath: vhdxOrVolumePath,
            vhdxPath: resolvedVhdxPath,
            isAttached: isAttached,
            physicalDrivePath: physicalPath,
            isAdmin: isAdmin,
            hasDebugPriv: hasDebugPriv,
            volumeReports: reports,
            volumeEnumerationFailed: volumeEnumFailed);
    }

    private (string? OwnerSid, int? SessionId) ResolveExplicitRequestorIdentity(
        TerminateProcessTarget target,
        string? explicitOwnerSid = null,
        int? explicitSessionId = null)
    {
        var providerId = _requestorIdentityProvider?.Invoke();
        var ambientId = ProcessSafetyGuard.CurrentRequestorIdentity;

        var ownerSid = !string.IsNullOrWhiteSpace(explicitOwnerSid)
            ? explicitOwnerSid.Trim()
            : !string.IsNullOrWhiteSpace(target.RequestorOwnerSid)
                ? target.RequestorOwnerSid.Trim()
                : !string.IsNullOrWhiteSpace(providerId?.OwnerSid)
                    ? providerId.Value.OwnerSid!.Trim()
                    : !string.IsNullOrWhiteSpace(ambientId?.OwnerSid)
                        ? ambientId.Value.OwnerSid!.Trim()
                        : null;

        var sessionId = explicitSessionId
            ?? target.RequestorSessionId
            ?? providerId?.SessionId
            ?? ambientId?.SessionId;

        return (ownerSid, sessionId);
    }

    public TerminatedProcessOutcome TerminateOccupyingProcess(
        string vhdxOrVolumePath,
        TerminateProcessTarget target,
        string? stagingDirectory = null,
        CancellationToken cancellationToken = default) =>
        TerminateOccupyingProcess(
            vhdxOrVolumePath,
            target,
            stagingDirectory,
            boundVolumeGuidPaths: null,
            requestorOwnerSid: null,
            requestorSessionId: null,
            cancellationToken: cancellationToken);

    public TerminatedProcessOutcome TerminateOccupyingProcess(
        string vhdxOrVolumePath,
        TerminateProcessTarget target,
        string? stagingDirectory,
        IReadOnlyCollection<string>? boundVolumeGuidPaths,
        string? requestorOwnerSid,
        int? requestorSessionId,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(vhdxOrVolumePath);
        ArgumentNullException.ThrowIfNull(target);
        cancellationToken.ThrowIfCancellationRequested();
        PrivilegeManager.ThrowIfUnrestoredTemporaryPrivilege();

        // SR-15: Re-inspect target volume right now and intersect approved (PID, CreationTimeFileTime)
        // with currently occupying processes on verified bound volumes; require explicit caller SID/session!
        var liveReport = InspectLocks(vhdxOrVolumePath, stagingDirectory, probeActiveVolumeLock: false);
        if (!liveReport.IsAttached)
        {
            return new TerminatedProcessOutcome(target.ProcessId, target.ExpectedProcessName ?? $"PID {target.ProcessId}", false,
                $"Refused: target '{vhdxOrVolumePath}' is not attached.");
        }

        var liveVolumeGuidSet = liveReport.Volumes
            .Where(v => !string.IsNullOrWhiteSpace(v.VolumeGuidPath))
            .Select(v => NormalizeVolumeGuidKey(v.VolumeGuidPath!))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        if (liveVolumeGuidSet.Count == 0)
        {
            return new TerminatedProcessOutcome(target.ProcessId, target.ExpectedProcessName ?? $"PID {target.ProcessId}", false,
                $"Refused (fail-closed): target '{vhdxOrVolumePath}' has no verified live volume GUIDs to bind process termination (SR-15).");
        }

        var requestedBoundSet = (boundVolumeGuidPaths ?? target.BoundVolumeGuidPaths ?? Array.Empty<string>())
            .Where(g => !string.IsNullOrWhiteSpace(g))
            .Select(NormalizeVolumeGuidKey)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        // SR-15: Hard-reject empty BoundVolumeGuidPaths on standalone process termination too —
        // NEVER silently substitute all live volumes!
        if (requestedBoundSet.Count == 0)
        {
            return new TerminatedProcessOutcome(
                target.ProcessId,
                target.ExpectedProcessName ?? $"PID {target.ProcessId}",
                false,
                $"Refused (fail-closed, BOUND_VOLUME_GUIDS_REQUIRED): standalone process termination on '{vhdxOrVolumePath}' requires non-empty BoundVolumeGuidPaths bound to the approved target volume(s); empty volume bindings cannot default to all live volumes (SR-15).");
        }

        if (!requestedBoundSet.IsSubsetOf(liveVolumeGuidSet))
        {
            return new TerminatedProcessOutcome(target.ProcessId, target.ExpectedProcessName ?? $"PID {target.ProcessId}", false,
                $"Refused (fail-closed): approved bound volume GUID(s) do not match live volumes on target '{vhdxOrVolumePath}' (BOUND_VOLUME_MISMATCH, SR-15).");
        }

        var effectiveBoundSet = requestedBoundSet;
        var liveOccupiers = liveReport.Volumes
            .Where(v => !string.IsNullOrWhiteSpace(v.VolumeGuidPath)
                && effectiveBoundSet.Contains(NormalizeVolumeGuidKey(v.VolumeGuidPath!)))
            .SelectMany(v => v.OccupyingProcesses)
            .GroupBy(p => p.ProcessId)
            .ToDictionary(g => g.Key, g => g.First());

        var protectedAncestors = ProcessSafetyGuard.GetCurrentProcessAndAncestors();
        var scmResult = ProcessSafetyGuard.QueryActiveServiceProcessMapChecked();
        var (resolvedOwnerSid, resolvedSessionId) = ResolveExplicitRequestorIdentity(
            target,
            requestorOwnerSid,
            requestorSessionId);

        return ProcessSafetyGuard.TryTerminateVerifiedProcess(
            target,
            liveOccupiers,
            protectedAncestors,
            scmResult,
            callerOwnerSid: resolvedOwnerSid,
            callerSessionId: resolvedSessionId,
            requireExplicitCallerIdentity: true);
    }

    public DetachWorkflowResult DetachVhdx(DetachWorkflowOptions options, CancellationToken cancellationToken = default) =>
        DetachVhdx(options, progress: null, cancellationToken);

    public DetachWorkflowResult DetachVhdx(
        DetachWorkflowOptions options,
        IProgress<MigrationProgress>? progress,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        PrivilegeManager.ThrowIfUnrestoredTemporaryPrivilege();
        if (!_isAdministratorProvider())
        {
            throw new ElevationRequiredException("Detaching a mounted VHDX requires Administrator privileges.");
        }

        var fullPath = Path.GetFullPath(options.VhdxPath);
        if (!File.Exists(fullPath))
        {
            throw new FileNotFoundException($"Virtual disk file not found: '{fullPath}'.", fullPath);
        }

        var notes = new List<string>();

        // SR-14 & SR-17: Pin the verified attached virtual disk handle BEFORE guardrails, process termination,
        // and volume dismount, holding the SAME kernel virtual disk object through DetachVirtualDisk!
        // OpenVerifiedAttachedHandle throws on QueryFailed and returns null only when confirmed Detached.
        using var verifiedDisk = _vhdx.OpenVerifiedAttachedHandle(fullPath);
        if (verifiedDisk is null)
        {
            notes.Add("VHDX is already detached.");
            return new DetachWorkflowResult(
                VhdxPath: fullPath,
                WasAttached: false,
                Detached: true,
                ForceDismountUsed: false,
                DismountedVolumes: Array.Empty<string>(),
                DisconnectedProcesses: Array.Empty<OccupyingProcessInfo>(),
                TerminatedProcesses: Array.Empty<TerminatedProcessOutcome>(),
                Notes: notes,
                VolumeStates: Array.Empty<VolumeDismountState>());
        }

        var physicalPath = verifiedDisk.PhysicalPath;
        var lockReport = InspectLocks(fullPath, options.StagingDirectory, probeActiveVolumeLock: !options.ForceDismount);

        // SR-15 & SR-17: Enforce ForceDismount safety guardrails BEFORE ANY process termination side effects!
        if (options.ForceDismount)
        {
            if (!lockReport.CanForceDismount || lockReport.ForceDismountSafetyBlockers.Count > 0)
            {
                var reason = lockReport.ForceDismountSafetyBlockers.Count > 0
                    ? string.Join("; ", lockReport.ForceDismountSafetyBlockers)
                    : "Safety guardrails could not be verified (fail-closed).";
                throw new InvalidOperationException($"Refusing to force-dismount '{fullPath}' due to safety guardrails: {reason}");
            }
        }

        var terminatedOutcomes = new List<TerminatedProcessOutcome>();

        // 1. SR-15: Verified termination STRICTLY bound to explicit preview/caller-provided
        //    (ProcessId, CreationTimeFileTime) instances, non-empty verified BoundVolumeGuidPaths,
        //    and explicit requestor Owner SID / Session ID — NEVER skip volume binding when empty and
        //    NEVER dynamically expand the kill set or silently fall back to executing process SID!
        if (options.TerminateUserProcesses && (options.ProcessTargetsToTerminate is null || options.ProcessTargetsToTerminate.Count == 0))
        {
            throw new ArgumentException(
                "EXPLICIT_PROCESS_TARGETS_REQUIRED: Batch process termination during DetachVhdx requires an explicit preview-bound ProcessTargetsToTerminate list of (ProcessId, CreationTimeFileTime); dynamic execution-time kill expansion is forbidden (SR-15).",
                nameof(options));
        }

        var verifiedTargets = new List<TerminateProcessTarget>();
        var seenTargetKeys = new HashSet<(int Pid, long CreationTime)>();
        if (options.ProcessTargetsToTerminate is { Count: > 0 })
        {
            foreach (var t in options.ProcessTargetsToTerminate)
            {
                if (seenTargetKeys.Add((t.ProcessId, t.CreationTimeFileTime)))
                {
                    verifiedTargets.Add(t);
                }
            }
        }

        var diskNum = _volume.ParseDiskNumber(physicalPath);
        if (verifiedTargets.Count > 0)
        {
            var liveVolumesForKill = _volume.EnumerateVolumesForDisk(diskNum, queryDevDrive: false);
            var liveVolumeGuidSet = liveVolumesForKill
                .Where(v => !string.IsNullOrWhiteSpace(v.VolumeGuidPath))
                .Select(v => NormalizeVolumeGuidKey(v.VolumeGuidPath))
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
            var reportVolumeGuidSet = lockReport.Volumes
                .Where(v => !string.IsNullOrWhiteSpace(v.VolumeGuidPath))
                .Select(v => NormalizeVolumeGuidKey(v.VolumeGuidPath!))
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            if (liveVolumeGuidSet.Count == 0 || reportVolumeGuidSet.Count == 0 || !liveVolumeGuidSet.SetEquals(reportVolumeGuidSet))
            {
                throw new InvalidOperationException(
                    $"BOUND_VOLUME_MISMATCH: Refusing to terminate processes for '{fullPath}' because live target disk {diskNum} volumes ({liveVolumeGuidSet.Count}) could not be verified consistent with inspected volumes ({reportVolumeGuidSet.Count}) (SR-15).");
            }

            var optionsBoundSet = (options.BoundVolumeGuidPaths ?? Array.Empty<string>())
                .Where(v => !string.IsNullOrWhiteSpace(v))
                .Select(NormalizeVolumeGuidKey)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            var protectedAncestors = ProcessSafetyGuard.GetCurrentProcessAndAncestors();
            var scmResult = ProcessSafetyGuard.QueryActiveServiceProcessMapChecked();

            foreach (var target in verifiedTargets.OrderBy(t => t.ProcessId))
            {
                cancellationToken.ThrowIfCancellationRequested();

                var targetBoundSet = (target.BoundVolumeGuidPaths ?? Array.Empty<string>())
                    .Where(v => !string.IsNullOrWhiteSpace(v))
                    .Select(NormalizeVolumeGuidKey)
                    .ToHashSet(StringComparer.OrdinalIgnoreCase);

                HashSet<string> effectiveBoundSet;
                if (optionsBoundSet.Count > 0 && targetBoundSet.Count > 0)
                {
                    effectiveBoundSet = new HashSet<string>(optionsBoundSet.Intersect(targetBoundSet, StringComparer.OrdinalIgnoreCase), StringComparer.OrdinalIgnoreCase);
                    if (effectiveBoundSet.Count == 0)
                    {
                        throw new InvalidOperationException(
                            $"BOUND_VOLUME_MISMATCH: Approved BoundVolumeGuidPaths on DetachWorkflowOptions and target PID {target.ProcessId} have empty intersection (SR-15).");
                    }
                }
                else if (optionsBoundSet.Count > 0)
                {
                    effectiveBoundSet = optionsBoundSet;
                }
                else if (targetBoundSet.Count > 0)
                {
                    effectiveBoundSet = targetBoundSet;
                }
                else
                {
                    throw new ArgumentException(
                        "BOUND_VOLUME_GUIDS_REQUIRED: Process termination during DetachVhdx requires non-empty BoundVolumeGuidPaths bound to the approved target volume(s); empty volume bindings cannot skip verification (SR-15).",
                        nameof(options));
                }

                if (!effectiveBoundSet.IsSubsetOf(liveVolumeGuidSet))
                {
                    var unknownGuids = string.Join(", ", effectiveBoundSet.Except(liveVolumeGuidSet, StringComparer.OrdinalIgnoreCase));
                    throw new InvalidOperationException(
                        $"BOUND_VOLUME_MISMATCH: Approved BoundVolumeGuidPaths [{unknownGuids}] do not match live volumes on target VHDX disk {diskNum} (SR-15).");
                }

                var liveOccupiers = lockReport.Volumes
                    .Where(v => !string.IsNullOrWhiteSpace(v.VolumeGuidPath)
                        && effectiveBoundSet.Contains(NormalizeVolumeGuidKey(v.VolumeGuidPath!)))
                    .SelectMany(v => v.OccupyingProcesses)
                    .GroupBy(p => p.ProcessId)
                    .ToDictionary(g => g.Key, g => g.First());

                var (resolvedOwnerSid, resolvedSessionId) = ResolveExplicitRequestorIdentity(target);
                var outcome = ProcessSafetyGuard.TryTerminateVerifiedProcess(
                    target,
                    liveOccupiers,
                    protectedAncestors,
                    scmResult,
                    callerOwnerSid: resolvedOwnerSid,
                    callerSessionId: resolvedSessionId,
                    requireExplicitCallerIdentity: true);
                terminatedOutcomes.Add(outcome);
                notes.Add(outcome.StatusMessage);
            }

            if (terminatedOutcomes.Any(t => t.Terminated))
            {
                Thread.Sleep(400);
                lockReport = InspectLocks(fullPath, options.StagingDirectory, probeActiveVolumeLock: !options.ForceDismount);
            }
        }

        var volumes = _volume.EnumerateVolumesForDisk(diskNum, queryDevDrive: false);
        if (options.ForceDismount && volumes.Count == 0)
        {
            throw new InvalidOperationException(
                $"Refusing to force-dismount '{fullPath}': could not enumerate volumes on disk {diskNum} (fail-closed).");
        }

        if (!options.ForceDismount && lockReport.AnyVolumeInUse)
        {
            var summary = string.Join("; ", lockReport.Volumes.Where(v => v.IsInUse).Select(FormatOccupancyMessage));
            throw new VolumeInUseException(
                $"Cannot gently detach '{fullPath}' because volume(s) are currently in use: {summary}",
                lockReport.OccupyingProcesses,
                volumeReports: lockReport.Volumes);
        }

        // 2 & 3. Tracked Dismount + OFFLINE + Detach on the ALREADY-PINNED verifiedDisk handle
        //        with full per-volume ONLINE + mount-point verification compensation on failure/cancellation (SR-14 & SR-17)
        var safetyContext = options.ForceDismount
            ? BuildForceDismountSafetyContext(options.StagingDirectory, expectedDiskNumber: diskNum)
            : new ForceDismountSafetyContext(StagingDirectory: options.StagingDirectory, ExpectedDiskNumber: diskNum);
        IReadOnlyList<OccupyingProcessInfo> disconnectedProcesses = options.ForceDismount
            ? lockReport.OccupyingProcesses
            : Array.Empty<OccupyingProcessInfo>();

        var volumeStates = DismountAndDetachWithCompensation(
            fullPath: fullPath,
            volumes: volumes,
            forceDismount: options.ForceDismount,
            safetyContext: safetyContext,
            notes: notes,
            cancellationToken: cancellationToken,
            verifiedDisk: verifiedDisk,
            progress: progress);

        var dismountedVolumes = volumes.Select(v => v.PrimaryDriveLetter ?? v.VolumeGuidPath).ToList();
        notes.Add(options.ForceDismount
            ? $"Force-flushed, invalidated open handles (FSCTL_DISMOUNT_VOLUME + verified IOCTL_VOLUME_OFFLINE) on {dismountedVolumes.Count} volume(s); {disconnectedProcesses.Count} known occupying process(es) disconnected without terminating host processes."
            : $"Cleanly flushed and dismounted {dismountedVolumes.Count} volume(s).");
        notes.Add("Verified virtual disk is fully detached (GetAttachStatus == Detached). Offline user-mode ReFS in-place shrink is now unlocked without UAC.");

        return new DetachWorkflowResult(
            VhdxPath: fullPath,
            WasAttached: true,
            Detached: true,
            ForceDismountUsed: options.ForceDismount,
            DismountedVolumes: dismountedVolumes,
            DisconnectedProcesses: disconnectedProcesses,
            TerminatedProcesses: terminatedOutcomes,
            Notes: notes,
            VolumeStates: volumeStates);
    }

    private string? ResolvePhysicalDrivePathWithNonElevatedFallback(string fullPath)
    {
        var physicalPath = _vhdx.TryGetPhysicalPath(fullPath);
        if (!string.IsNullOrEmpty(physicalPath))
        {
            return physicalPath;
        }

        if (_isAdministratorProvider() || _vhdx is not VirtualDiskService || !File.Exists(fullPath))
        {
            return null;
        }

        var (succeeded, mounted, _) = VhdxDiscoveryService.TryGetMountedVirtualDisksWithStatus(CancellationToken.None);
        if (!succeeded)
        {
            return null;
        }

        var match = mounted.FirstOrDefault(d =>
            !d.IsOffline
            && !string.IsNullOrWhiteSpace(d.LocationPath)
            && string.Equals(
                Path.GetFullPath(ReparsePointHelper.StripNtPrefix(d.LocationPath.Trim())),
                fullPath,
                StringComparison.OrdinalIgnoreCase));

        return match is not null ? $@"\\.\PhysicalDrive{match.DiskNumber}" : null;
    }

    private string? TryFindMountedVhdxPathByDiskNumber(uint diskNumber)
    {
        if (_vhdx is not VirtualDiskService)
        {
            return null;
        }

        var (succeeded, mounted, _) = VhdxDiscoveryService.TryGetMountedVirtualDisksWithStatus(CancellationToken.None);
        if (!succeeded)
        {
            return null;
        }

        var match = mounted.FirstOrDefault(d => d.DiskNumber == diskNumber && !string.IsNullOrWhiteSpace(d.LocationPath));
        return match is not null
            ? Path.GetFullPath(ReparsePointHelper.StripNtPrefix(match.LocationPath.Trim()))
            : null;
    }

    private static string NormalizeVolumeGuidKey(string volumeGuidPath)
    {
        var trimmed = volumeGuidPath.Trim();
        return trimmed.EndsWith('\\') ? trimmed : trimmed + "\\";
    }

    internal void EnsureDiskVolumesOnlineVerified(
        uint diskNumber,
        IReadOnlyCollection<string>? expectedVolumeGuids,
        bool requireAtLeastOneVolume = true,
        IReadOnlyCollection<string>? expectedMountPaths = null)
    {
        // SR-14: Refuse empty expectedVolumeGuids strictly BEFORE issuing ANY IOCTL_VOLUME_ONLINE!
        var normalizedExpected = expectedVolumeGuids?
            .Where(g => !string.IsNullOrWhiteSpace(g))
            .Select(NormalizeVolumeGuidKey)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList() ?? [];
        if (normalizedExpected.Count == 0)
        {
            throw new ArgumentException(
                $"EXPECTED_VOLUMES_REQUIRED: Refusing to issue IOCTL_VOLUME_ONLINE on disk {diskNumber} without an explicit non-empty expectedVolumeGuids set (SR-14).",
                nameof(expectedVolumeGuids));
        }

        var outcomes = _volume.EnsureDiskVolumesOnlineChecked(
            diskNumber,
            normalizedExpected,
            requireAtLeastOneVolume,
            expectedMountPaths is { Count: > 0 } ? expectedMountPaths : null);
        var failed = outcomes.Where(o => !o.OnlineSucceeded).ToList();
        if (failed.Count > 0)
        {
            var details = string.Join("; ", failed.Select(f => $"{f.VolumeGuidPath}: {f.Diagnostic ?? $"Win32 error {f.Win32ErrorCode}"}"));
            throw new InvalidOperationException(
                $"Failed to verify {failed.Count} volume(s)/mount(s) online on disk {diskNumber}: {details}");
        }
    }

    private void EnsureDiskVolumesOnlineIfExpectedOrVerifyAlreadyMounted(
        uint diskNumber,
        IReadOnlyCollection<string>? expectedVolumeGuids,
        IReadOnlyCollection<string>? expectedMountPaths = null)
    {
        var normalizedExpected = expectedVolumeGuids?
            .Where(g => !string.IsNullOrWhiteSpace(g))
            .Select(NormalizeVolumeGuidKey)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList() ?? [];
        if (normalizedExpected.Count > 0)
        {
            EnsureDiskVolumesOnlineVerified(
                diskNumber,
                normalizedExpected,
                requireAtLeastOneVolume: true,
                expectedMountPaths: expectedMountPaths);
            return;
        }

        // SR-14: When no expectedVolumeGuids were known prior to attach (e.g. originally detached VHDX or resume),
        // perform a read-only probe first rather than blindly firing IOCTL_VOLUME_ONLINE with an empty set!
        var alreadyMounted = _volume.EnumerateVolumesForDisk(diskNumber, queryDevDrive: false);
        if (alreadyMounted.Count == 0)
        {
            throw new InvalidOperationException(
                $"EXPECTED_VOLUMES_REQUIRED: Disk {diskNumber} has no mounted volumes after attach and no explicit expectedVolumeGuids set was recorded; refusing blind IOCTL_VOLUME_ONLINE (SR-14).");
        }
    }

    private static bool IsVolumePathInput(string trimmed)
    {
        if (trimmed.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if ((trimmed.Length == 2 && char.IsLetter(trimmed[0]) && trimmed[1] == ':')
            || (trimmed.Length == 3 && char.IsLetter(trimmed[0]) && trimmed[1] == ':' && trimmed[2] == '\\'))
        {
            return true;
        }

        return Directory.Exists(trimmed);
    }

    private static VhdxLockInspectionReport AggregateLockInspectionReport(
        string inputPath,
        string? vhdxPath,
        bool isAttached,
        string? physicalDrivePath,
        bool isAdmin,
        bool hasDebugPriv,
        IReadOnlyList<VolumeOccupancyReport> volumeReports,
        bool volumeEnumerationFailed = false)
    {
        var mergedProcs = new Dictionary<int, OccupyingProcessInfo>();
        foreach (var report in volumeReports)
        {
            foreach (var p in report.OccupyingProcesses)
            {
                if (!mergedProcs.TryGetValue(p.ProcessId, out var existing))
                {
                    mergedProcs[p.ProcessId] = p;
                }
                else
                {
                    var paths = (existing.OccupiedPaths ?? Array.Empty<string>())
                        .Concat(p.OccupiedPaths ?? Array.Empty<string>())
                        .Distinct(StringComparer.OrdinalIgnoreCase)
                        .Take(20)
                        .ToList();
                    var kinds = (existing.HandleKinds ?? Array.Empty<VolumeHandleKind>())
                        .Concat(p.HandleKinds ?? Array.Empty<VolumeHandleKind>())
                        .Distinct()
                        .ToList();
                    mergedProcs[p.ProcessId] = existing with
                    {
                        HandleCount = existing.HandleCount + p.HandleCount,
                        TotalMatchedHandles = existing.TotalMatchedHandles + p.TotalMatchedHandles,
                        OccupiedPaths = paths,
                        HandleKinds = kinds,
                        CreationTimeFileTime = existing.CreationTimeFileTime ?? p.CreationTimeFileTime,
                        OwnerSid = existing.OwnerSid ?? p.OwnerSid
                    };
                }
            }
        }

        var mergedReasons = volumeReports
            .SelectMany(r => r.Reasons ?? Array.Empty<VolumeOccupancyReason>())
            .DistinctBy(r => $"{r.Code}|{r.Message}")
            .ToList();

        var uninspectableByPid = new Dictionary<int, UninspectableProcessInfo>();
        var maxUninspectableCount = 0;
        foreach (var r in volumeReports)
        {
            if (r.UninspectableProcessCount > maxUninspectableCount)
            {
                maxUninspectableCount = r.UninspectableProcessCount;
            }
            if (r.UninspectableProcesses is not null)
            {
                foreach (var u in r.UninspectableProcesses)
                {
                    uninspectableByPid.TryAdd(u.ProcessId, u);
                }
            }
        }

        var safetyBlockers = volumeReports
            .SelectMany(r => r.ForceDismountSafetyBlockers ?? Array.Empty<string>())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (volumeEnumerationFailed)
        {
            const string enumMsg = "枚举虚拟磁盘关联卷失败，按安全原则（fail-closed）拒绝强制卸载。";
            safetyBlockers.Add(enumMsg);
            mergedReasons.Add(new VolumeOccupancyReason("SAFETY_VOLUME_ENUM_FAILED", "卷枚举失败", enumMsg, VolumeOccupancyReasonSeverity.Blocker));
        }
        else if (isAttached && volumeReports.Count == 0)
        {
            const string emptyVolMsg = "虚拟磁盘已挂载但未能枚举出可校验卷，按安全原则（fail-closed）拒绝强制卸载。";
            safetyBlockers.Add(emptyVolMsg);
            mergedReasons.Add(new VolumeOccupancyReason("SAFETY_NO_VERIFIED_VOLUMES", "未枚举到受检卷", emptyVolMsg, VolumeOccupancyReasonSeverity.Blocker));
        }

        var incompleteReasons = volumeReports
            .Where(r => r.IsScanIncomplete && !string.IsNullOrWhiteSpace(r.ScanIncompleteReason))
            .Select(r => r.ScanIncompleteReason!)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var anyInUse = volumeReports.Any(r => r.IsInUse);
        var requiresElevScan = volumeReports.Any(r => r.RequiresElevationForFullHandleScan);
        var canForceDismount = isAttached && !volumeEnumerationFailed && volumeReports.Count > 0
            && safetyBlockers.Count == 0 && volumeReports.All(r => r.CanForceDismount);

        return new VhdxLockInspectionReport(
            InputPath: inputPath,
            VhdxPath: vhdxPath,
            IsAttached: isAttached,
            PhysicalDrivePath: physicalDrivePath,
            IsAdministrator: isAdmin,
            HasElevatedHandleScanPrivilege: hasDebugPriv,
            Volumes: volumeReports,
            OccupyingProcesses: mergedProcs.Values
                .OrderByDescending(p => p.TotalMatchedHandles)
                .ThenBy(p => p.ProcessId)
                .ToList(),
            Reasons: mergedReasons,
            UninspectableProcessCount: Math.Max(maxUninspectableCount, uninspectableByPid.Count),
            UninspectableProcesses: uninspectableByPid.Values
                .OrderByDescending(u => VolumeLockInspector.IsKnownLockSuspect(u.ProcessName, u.ServiceNames))
                .ThenByDescending(u => u.FileHandleCount)
                .ThenBy(u => u.ProcessId)
                .ToList(),
            RequiresElevationForFullHandleScan: requiresElevScan,
            AnyVolumeInUse: anyInUse,
            CanForceDismount: canForceDismount,
            ForceDismountSafetyBlockers: safetyBlockers,
            AnyScanIncomplete: incompleteReasons.Count > 0,
            ScanIncompleteReasons: incompleteReasons);
    }

    /// <summary>
    /// Trims and deduplicates a <see cref="VhdxLockInspectionReport"/> attached to a <see cref="ShrinkPlan"/>
    /// or <see cref="CompactPlan"/> dry-run summary:
    /// 1) Caps top-level <c>UninspectableProcesses</c> to the most representative <see cref="PlanSummaryMaxUninspectableProcesses"/> entries
    ///    while preserving exact <c>UninspectableProcessCount</c>;
    /// 2) Strips duplicated per-volume <c>UninspectableProcesses</c>, <c>Reasons</c>, and redundant per-volume
    ///    <c>OccupyingProcesses</c> details already aggregated at the report root (keeping minimal PID bindings only when multi-volume);
    /// 3) Caps per-process <c>OccupiedPaths</c> preview length (full details remain available via dedicated <c>locks</c> inspection).
    /// </summary>
    internal static VhdxLockInspectionReport TrimLockReportForPlanSummary(VhdxLockInspectionReport report)
    {
        var trimmedTopOccupying = report.OccupyingProcesses
            .Select(p =>
            {
                var trimmedPaths = p.OccupiedPaths is { Count: > PlanSummaryMaxOccupiedPathsPerProcess }
                    ? p.OccupiedPaths.Take(PlanSummaryMaxOccupiedPathsPerProcess).ToList()
                    : p.OccupiedPaths;
                var trimmedCmdLine = !string.IsNullOrEmpty(p.CommandLine) && p.CommandLine.Length > PlanSummaryMaxCommandLineLength
                    ? p.CommandLine[..(PlanSummaryMaxCommandLineLength - 3)] + "..."
                    : p.CommandLine;
                return p with
                {
                    OccupiedPaths = trimmedPaths,
                    CommandLine = trimmedCmdLine,
                    OwnerSid = null
                };
            })
            .ToList();

        var trimmedUninspectable = report.UninspectableProcesses.Count > PlanSummaryMaxUninspectableProcesses
            ? report.UninspectableProcesses.Take(PlanSummaryMaxUninspectableProcesses).ToList()
            : report.UninspectableProcesses;

        var isMultiVolume = report.Volumes.Count > 1;
        var trimmedVolumes = report.Volumes
            .Select(v => v with
            {
                OccupyingProcesses = isMultiVolume
                    ? v.OccupyingProcesses
                        .Select(p => new OccupyingProcessInfo(
                            ProcessId: p.ProcessId,
                            ProcessName: p.ProcessName,
                            DisplayName: null,
                            ExecutablePath: null,
                            DetectionSource: p.DetectionSource,
                            IsSystemOrCritical: p.IsSystemOrCritical,
                            HandleCount: p.HandleCount,
                            TotalMatchedHandles: p.TotalMatchedHandles))
                        .ToList()
                    : Array.Empty<OccupyingProcessInfo>(),
                DiagnosticMessage = null,
                Reasons = null,
                UninspectableProcesses = null,
                ForceDismountSafetyBlockers = null,
                ScanIncompleteReason = null
            })
            .ToList();

        return report with
        {
            Volumes = trimmedVolumes,
            OccupyingProcesses = trimmedTopOccupying,
            UninspectableProcesses = trimmedUninspectable
        };
    }

    /// <summary>
    /// Builds compact top-level plan occupying-process entries when <c>LockReport</c> already carries
    /// the complete occupying-process details, avoiding duplicate verbose command lines and handle arrays in JSON
    /// while preserving the top-level <c>OccupiedPaths</c> preview (capped at <see cref="PlanSummaryMaxOccupiedPathsPerProcess"/>)
    /// for CLI/script JSON contract compatibility.
    /// </summary>
    private static IReadOnlyList<OccupyingProcessInfo> BuildCompactPlanOccupyingSummary(
        IReadOnlyList<OccupyingProcessInfo> rawOccupying,
        VhdxLockInspectionReport? lockReport)
    {
        var distinct = rawOccupying.DistinctBy(p => p.ProcessId).ToList();
        if (lockReport is null || distinct.Count == 0)
        {
            return distinct;
        }

        return distinct
            .Select(p =>
            {
                var trimmedPaths = p.OccupiedPaths is { Count: > PlanSummaryMaxOccupiedPathsPerProcess }
                    ? p.OccupiedPaths.Take(PlanSummaryMaxOccupiedPathsPerProcess).ToList()
                    : p.OccupiedPaths;
                return new OccupyingProcessInfo(
                    ProcessId: p.ProcessId,
                    ProcessName: p.ProcessName,
                    DisplayName: null,
                    ExecutablePath: null,
                    DetectionSource: p.DetectionSource,
                    CommandLine: null,
                    SessionId: null,
                    IsSystemOrCritical: p.IsSystemOrCritical,
                    HandleCount: p.HandleCount,
                    OccupiedPaths: trimmedPaths,
                    TotalMatchedHandles: p.TotalMatchedHandles,
                    HandleKinds: null,
                    ServiceNames: null,
                    CreationTimeFileTime: null,
                    OwnerSid: null);
            })
            .ToList();
    }

    private static ForceDismountSafetyContext BuildForceDismountSafetyContext(string? stagingDirectory, uint? expectedDiskNumber)
    {
        var pagefileProbe = VolumeLockInspector.QueryActivePagefilePathsChecked();
        var nestedProbe = VolumeLockInspector.FindNestedMountedVhdxPathsChecked(null, provider: null);
        return new ForceDismountSafetyContext(
            StagingDirectory: stagingDirectory,
            ActivePagefilePaths: pagefileProbe.Items,
            NestedMountedVhdxPaths: nestedProbe.Items,
            ExpectedDiskNumber: expectedDiskNumber,
            ActivePagefilesProbeFailed: !pagefileProbe.Succeeded,
            NestedVhdxProbeFailed: !nestedProbe.Succeeded);
    }

    private IReadOnlyList<VolumeDismountState> DismountAndDetachWithCompensation(
        string fullPath,
        IReadOnlyList<VolumeInfo> volumes,
        bool forceDismount,
        ForceDismountSafetyContext safetyContext,
        List<string> notes,
        CancellationToken cancellationToken,
        IVerifiedVirtualDiskHandle? verifiedDisk = null,
        IProgress<MigrationProgress>? progress = null)
    {
        // SR-17: Hold a pinned verified virtual disk handle across all volume dismounts through DetachVirtualDisk
        // so the virtual disk object being detached is guaranteed identical to the verified attached disk!
        using var ownedVerifiedDisk = verifiedDisk is null
            ? _vhdx.OpenVerifiedAttachedHandle(fullPath)
            : null;
        var activeVerifiedDisk = verifiedDisk ?? ownedVerifiedDisk;

        var effectiveExpectedDisk = safetyContext.ExpectedDiskNumber;
        if (activeVerifiedDisk is not null)
        {
            var pinnedDiskNum = _volume.ParseDiskNumber(activeVerifiedDisk.PhysicalPath);
            if (effectiveExpectedDisk.HasValue && effectiveExpectedDisk.Value != pinnedDiskNum)
            {
                throw new InvalidOperationException(
                    $"Refusing to dismount/detach '{fullPath}': pinned virtual disk number ({pinnedDiskNum}) does not match expected disk number ({effectiveExpectedDisk.Value}) (SR-17).");
            }
            effectiveExpectedDisk = pinnedDiskNum;
        }

        var fileName = Path.GetFileName(fullPath);
        var states = new List<VolumeDismountState>(volumes.Count);
        var offlined = new List<VolumeDismountState>();
        uint? diskOfflinedNumber = null;
        try
        {
            if (volumes.Count > 0)
            {
                ReportStageProgress(
                    progress,
                    MigrationPhase.PreCheck,
                    1,
                    forceDismount
                        ? $"Flushing, dismounting, and taking {volumes.Count} volume(s) offline on '{fileName}'..."
                        : $"Flushing and cleanly dismounting {volumes.Count} volume(s) on '{fileName}'...");
            }

            foreach (var vol in volumes)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var perVolSafetyCtx = safetyContext with
                {
                    ExpectedDiskNumber = effectiveExpectedDisk,
                    ExpectedExtentStartOffsetBytes = vol.DiskExtentStartOffsetBytes,
                    ExpectedExtentLengthBytes = vol.DiskExtentLengthBytes
                };
                var st = _volume.FlushAndDismountVolumeTracked(vol.VolumeGuidPath, forceDismount, perVolSafetyCtx);
                if ((st.OriginalMountPaths is null || st.OriginalMountPaths.Count == 0) && vol.MountPaths.Count > 0)
                {
                    st = st with { OriginalMountPaths = vol.MountPaths };
                }
                states.Add(st);
                if (st.Offlined)
                {
                    offlined.Add(st);
                }
            }

            // When force-dismounting and every volume has completed Flush + FSCTL_DISMOUNT_VOLUME + IOCTL_VOLUME_OFFLINE,
            // best-effort take the virtual physical disk itself offline via IOCTL_DISK_SET_DISK_ATTRIBUTES (non-persistent)
            // to prompt Windows PnP/VDS to release the device stack faster before DetachVirtualDisk.
            if (forceDismount && effectiveExpectedDisk.HasValue && volumes.Count > 0)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var (diskOffOk, diskOffErr, diskOffDiag) = _volume.TrySetDiskOffline(effectiveExpectedDisk.Value);
                if (diskOffOk)
                {
                    diskOfflinedNumber = effectiveExpectedDisk.Value;
                    notes.Add($"Set PhysicalDrive{diskOfflinedNumber.Value} offline (IOCTL_DISK_SET_DISK_ATTRIBUTES) prior to DetachVirtualDisk.");
                }
                else if (diskOffErr.HasValue || !string.IsNullOrWhiteSpace(diskOffDiag))
                {
                    notes.Add($"Optional PhysicalDrive{effectiveExpectedDisk.Value} offline before detach skipped: {diskOffDiag ?? $"Win32 error {diskOffErr}"}");
                }
            }

            cancellationToken.ThrowIfCancellationRequested();
            var detachSw = Stopwatch.StartNew();
            RunWithDetachHeartbeat(progress, fileName, () =>
            {
                if (activeVerifiedDisk is not null)
                {
                    activeVerifiedDisk.Detach();
                }
                else
                {
                    _vhdx.Detach(fullPath);
                }
            });
            detachSw.Stop();

            var detachedConfirmed = false;
            VirtualDiskAttachStatus lastStatus = new(VirtualDiskAttachQueryState.QueryFailed, null);
            for (var attempt = 0; attempt < 10; attempt++)
            {
                lastStatus = activeVerifiedDisk is not null
                    ? activeVerifiedDisk.GetAttachStatus()
                    : _vhdx.GetAttachStatus(fullPath);
                if (lastStatus.IsConfirmedDetached)
                {
                    detachedConfirmed = true;
                    break;
                }
                if (lastStatus.State == VirtualDiskAttachQueryState.QueryFailed)
                {
                    throw new InvalidOperationException(
                        $"DetachVirtualDisk returned for '{fullPath}', but post-detach status query failed (cannot confirm detached): {lastStatus.Diagnostic}");
                }
                Thread.Sleep(200);
            }

            if (!detachedConfirmed)
            {
                throw new InvalidOperationException(
                    $"DetachVirtualDisk returned without error for '{fullPath}', but the virtual disk still reports attached at '{lastStatus.PhysicalPath}'.");
            }

            ReportStageProgress(
                progress,
                MigrationPhase.PreCheck,
                2,
                $"Detached virtual disk '{fileName}' ({detachSw.Elapsed.TotalSeconds:F1}s).");

            return states;
        }
        catch (Exception primaryEx)
        {
            if (diskOfflinedNumber.HasValue || offlined.Count > 0)
            {
                var compSegments = new List<string>();
                if (diskOfflinedNumber.HasValue)
                {
                    var diskComp = CompensateOfflinedDisk(diskOfflinedNumber.Value, notes);
                    compSegments.Add(diskComp);
                }
                if (offlined.Count > 0)
                {
                    compSegments.Add(CompensateOfflinedVolumes(offlined, notes));
                }

                var compReport = string.Join("; ", compSegments);
                if (primaryEx is OperationCanceledException)
                {
                    throw new OperationCanceledException(
                        $"{primaryEx.Message} [Offline volume compensation: {compReport}]",
                        primaryEx,
                        cancellationToken);
                }
                throw new InvalidOperationException(
                    $"{primaryEx.Message} [Offline volume compensation: {compReport}]",
                    primaryEx);
            }
            throw;
        }
    }

    private string CompensateOfflinedDisk(uint diskNumber, List<string> notes)
    {
        try
        {
            var (onlineOk, onlineErr, onlineDiag) = _volume.TrySetDiskOnline(diskNumber);
            var msg = onlineOk
                ? $@"\\.\PhysicalDrive{diskNumber}: DISK ONLINE restored"
                : $@"\\.\PhysicalDrive{diskNumber}: DISK ONLINE FAILED ({onlineDiag ?? (onlineErr.HasValue ? $"Win32 error {onlineErr.Value}" : "unknown error")})";
            notes.Add($"Compensation for previously offlined disk -> {msg}");
            return msg;
        }
        catch (Exception ex)
        {
            var msg = $@"\\.\PhysicalDrive{diskNumber}: DISK ONLINE EXCEPTION ({ex.Message})";
            notes.Add($"Compensation for previously offlined disk -> {msg}");
            return msg;
        }
    }

    private void RunWithDetachHeartbeat(
        IProgress<MigrationProgress>? progress,
        string fileName,
        Action detachAction)
    {
        if (progress is null)
        {
            detachAction();
            return;
        }

        var sw = Stopwatch.StartNew();
        ReportStageProgress(
            progress,
            MigrationPhase.PreCheck,
            1.5,
            $"Detaching virtual disk '{fileName}' (waiting for Windows kernel/PnP flush)...");

        var interval = DetachHeartbeatInterval;
        if (interval <= TimeSpan.Zero)
        {
            interval = TimeSpan.FromSeconds(2);
        }

        var gate = new object();
        var finished = false;
        using var timer = new Timer(_ =>
        {
            lock (gate)
            {
                if (finished)
                {
                    return;
                }

                var elapsedSeconds = Math.Max(1, (int)Math.Round(sw.Elapsed.TotalSeconds));
                try
                {
                    ReportStageProgress(
                        progress,
                        MigrationPhase.PreCheck,
                        1.5,
                        $"Detaching virtual disk '{fileName}' (waiting for Windows kernel/PnP flush: {elapsedSeconds}s elapsed)...");
                }
                catch
                {
                    // Never allow progress observer exceptions to crash the timer callback.
                }
            }
        }, null, interval, interval);

        try
        {
            detachAction();
        }
        finally
        {
            lock (gate)
            {
                finished = true;
            }
            timer.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
        }
    }

    private static void ReportStageProgress(
        IProgress<MigrationProgress>? progress,
        MigrationPhase phase,
        double percentOverride,
        string message)
    {
        progress?.Report(new MigrationProgress(
            Phase: phase,
            DirectoriesProcessed: 0,
            TotalDirectories: 0,
            FilesProcessed: 0,
            TotalFiles: 0,
            HardLinksCreated: 0,
            ReparsePointsCreated: 0,
            BytesCopied: 0,
            TotalBytes: 0,
            CurrentRelativePath: message,
            ExplicitPercentOverride: percentOverride));
    }

    internal static bool IsTransientSharingViolation(Exception ex)
    {
        const int errorSharingViolation = 32;
        for (var cur = ex; cur is not null; cur = cur.InnerException)
        {
            if (cur is System.ComponentModel.Win32Exception wex && wex.NativeErrorCode == errorSharingViolation)
            {
                return true;
            }
            if (cur is IOException ioEx && (ioEx.HResult & 0xFFFF) == errorSharingViolation)
            {
                return true;
            }
        }
        return false;
    }

    internal string AttachWithSharingViolationRetry(
        string vhdxPath,
        VirtualDiskAttachOptions options,
        List<string>? notes = null,
        CancellationToken cancellationToken = default)
    {
        var delays = AttachSharingViolationRetryDelaysMs;
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                var physicalPath = _vhdx.Attach(vhdxPath, options);
                if (attempt > 0)
                {
                    notes?.Add($"AttachVirtualDisk succeeded on attempt {attempt + 1} after {attempt} transient ERROR_SHARING_VIOLATION (32) retry(ies).");
                }
                return physicalPath;
            }
            catch (Exception ex) when (attempt < delays.Count && IsTransientSharingViolation(ex))
            {
                cancellationToken.ThrowIfCancellationRequested();
                var delayMs = Math.Max(0, delays[attempt]);
                if (delayMs > 0)
                {
                    Thread.Sleep(delayMs);
                }
            }
        }
    }

    private string CompensateOfflinedVolumes(IReadOnlyList<VolumeDismountState> offlinedStates, List<string> notes)
    {
        var outcomes = new List<string>(offlinedStates.Count);
        foreach (var st in offlinedStates)
        {
            try
            {
                var online = _volume.SetVolumeOnline(st.VolumeGuidPath);
                if (!online.OnlineSucceeded)
                {
                    var failMsg = $"{st.VolumeGuidPath}: ONLINE FAILED ({online.Diagnostic ?? $"Win32 error {online.Win32ErrorCode}"})";
                    outcomes.Add(failMsg);
                    notes.Add($"Compensation for previously offlined volume -> {failMsg}");
                    continue;
                }

                // SR-14: Verify any previously recorded mount points genuinely recovered accessibility after ONLINE!
                var mountFailures = new List<string>();
                if (st.OriginalMountPaths is { Count: > 0 })
                {
                    foreach (var mp in st.OriginalMountPaths.Where(m => !string.IsNullOrWhiteSpace(m)))
                    {
                        var (accessible, mountDiag) = _volume.VerifyVolumeMountPointAccessible(mp, st.VolumeGuidPath);
                        if (!accessible)
                        {
                            mountFailures.Add($"{mp} ({mountDiag ?? "not accessible"})");
                        }
                    }
                }

                var msg = mountFailures.Count == 0
                    ? $"{st.VolumeGuidPath}: ONLINE restored"
                    : $"{st.VolumeGuidPath}: ONLINE restored, but mount point verification failed: {string.Join(", ", mountFailures)}";
                outcomes.Add(msg);
                notes.Add($"Compensation for previously offlined volume -> {msg}");
            }
            catch (Exception ex)
            {
                var msg = $"{st.VolumeGuidPath}: ONLINE EXCEPTION ({ex.Message})";
                outcomes.Add(msg);
                notes.Add($"Compensation for previously offlined volume -> {msg}");
            }
        }
        return string.Join("; ", outcomes);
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

        VhdxLockInspectionReport? lockReport = null;
        if (inspection.WasAlreadyAttached)
        {
            var volumeReports = new List<VolumeOccupancyReport>(inspection.Volumes.Count);
            foreach (var vol in inspection.Volumes)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var occ = _lockInspector.InspectVolumeOccupancy(vol, stagingDirectory: null, options.ProbeActiveVolumeLock, cancellationToken);
                volumeReports.Add(occ);
                occupying.AddRange(occ.OccupyingProcesses);
            }

            lockReport = AggregateLockInspectionReport(
                inputPath: fullPath,
                vhdxPath: fullPath,
                isAttached: true,
                physicalDrivePath: inspection.PhysicalDrivePath,
                isAdmin: isAdmin,
                hasDebugPriv: PrivilegeManager.GetTokenPrivileges().Any(p => p.Name.Equals(AdvApi32Native.SeDebugPrivilege, StringComparison.OrdinalIgnoreCase) && p.IsEnabled),
                volumeReports: volumeReports);

            if (lockReport.AnyVolumeInUse)
            {
                var summary = string.Join("; ", volumeReports.Where(r => r.IsInUse).Select(FormatOccupancyMessage));
                if (options.ForceDismount)
                {
                    if (!lockReport.CanForceDismount)
                    {
                        blockers.Add(new PlanBlocker(
                            "FORCE_DISMOUNT_UNSAFE",
                            $"Cannot enable ForceDismount on '{fullPath}': {string.Join("; ", lockReport.ForceDismountSafetyBlockers)}",
                            "Close occupying processes manually; protected volumes cannot be force-dismounted."));
                    }
                    else
                    {
                        warnings.Add(new PlanWarning(
                            "FORCE_DISMOUNT_ENABLED",
                            $"Force dismount enabled (--force-dismount): ShrinkDevDrive will flush buffers, invalidate all open handles via FSCTL_DISMOUNT_VOLUME + IOCTL_VOLUME_OFFLINE, and detach the VHDX without killing host processes. Affected: {summary}"));
                    }
                }
                else
                {
                    blockers.Add(new PlanBlocker(
                        "VOLUME_IN_USE",
                        summary,
                        $"Close the occupying processes, run 'shrinkdevdrive detach \"{fullPath}\" --force' to detach first, or pass --force-dismount to flush and invalidate open handles."));
                }
            }
        }

        if (options.ReTrimBeforeCompact)
        {
            steps.Add(inspection.WasAlreadyAttached
                ? "Run ReTrim (TRIM/UNMAP) on mounted volume(s)."
                : "Attach VHDX temporarily without drive letter and run ReTrim (TRIM/UNMAP) on volume(s).");
            steps.Add(options.ForceDismount && inspection.WasAlreadyAttached
                ? "Force-flush, invalidate open handles (FSCTL_DISMOUNT_VOLUME + IOCTL_VOLUME_OFFLINE), and detach VHDX so host BAT blocks can be compacted cleanly."
                : "Detach VHDX so host BAT blocks can be compacted cleanly.");
        }
        else if (inspection.WasAlreadyAttached)
        {
            steps.Add(options.ForceDismount
                ? "Force-flush, invalidate open handles (FSCTL_DISMOUNT_VOLUME + IOCTL_VOLUME_OFFLINE), and detach VHDX before running CompactVirtualDisk."
                : "Detach VHDX before running CompactVirtualDisk.");
        }

        steps.Add(options.ZeroScan
            ? "Run virtdisk.dll CompactVirtualDisk (with zero-block scan) to reclaim unused host space."
            : "Run virtdisk.dll CompactVirtualDisk (fast trim-only, no zero-block scan).");

        if (inspection.WasAlreadyAttached)
        {
            steps.Add("Re-attach VHDX and preserve mount state.");
        }

        var trimmedCompactLockReport = lockReport is not null ? TrimLockReportForPlanSummary(lockReport) : null;

        return new CompactPlan(
            VhdxPath: fullPath,
            Inspection: inspection,
            ReTrimPlanned: options.ReTrimBeforeCompact,
            ZeroScanPlanned: options.ZeroScan,
            RequiresElevation: requiresElevation,
            OccupyingProcesses: BuildCompactPlanOccupyingSummary(occupying, trimmedCompactLockReport),
            Blockers: blockers,
            Warnings: warnings,
            Steps: steps,
            ForceDismountEnabled: options.ForceDismount,
            LockReport: trimmedCompactLockReport);
    }

    public CompactWorkflowResult Compact(CompactWorkflowOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        PrivilegeManager.ThrowIfUnrestoredTemporaryPrivilege();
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
        IReadOnlyList<VolumeInfo> existingVolumes = Array.Empty<VolumeInfo>();

        if (wasAttached)
        {
            var existingPhys = _vhdx.TryGetPhysicalPath(fullPath)!;
            var diskNum = _volume.ParseDiskNumber(existingPhys);
            existingVolumes = _volume.EnumerateVolumesForDisk(diskNum, queryDevDrive: false);
            hasReFsVolume = existingVolumes.Any(v => v.FileSystem.Equals("ReFS", StringComparison.OrdinalIgnoreCase));
            if (options.ForceDismount)
            {
                EnsureForceDismountSafe(existingVolumes, stagingDirectory: null);
            }
            else
            {
                EnsureVolumesNotInUse(existingVolumes);
            }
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
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        notes.Add($"ReTrim skipped/failed on {target}: {ex.Message}");
                    }
                }

                if (wasAttached && options.ForceDismount)
                {
                    var safetyCtx = BuildForceDismountSafetyContext(stagingDirectory: null, expectedDiskNumber: diskNum);
                    DismountAndDetachWithCompensation(fullPath, volumes, forceDismount: true, safetyCtx, notes, cancellationToken);
                    attachedByUs = false;
                    notes.Add("Force-flushed and dismounted mounted volume(s) via FSCTL_DISMOUNT_VOLUME + verified IOCTL_VOLUME_OFFLINE prior to detach.");
                }
            }
            finally
            {
                if ((attachedByUs || wasAttached) && _vhdx.GetAttachStatus(fullPath).IsConfirmedAttached)
                {
                    try { _vhdx.Detach(fullPath); } catch { /* best effort */ }
                }
            }
        }
        else if (wasAttached)
        {
            var existingPhys = _vhdx.TryGetPhysicalPath(fullPath);
            uint? existingDiskNum = !string.IsNullOrEmpty(existingPhys) ? _volume.ParseDiskNumber(existingPhys) : null;
            var safetyCtx = options.ForceDismount
                ? BuildForceDismountSafetyContext(stagingDirectory: null, expectedDiskNumber: existingDiskNum)
                : new ForceDismountSafetyContext(StagingDirectory: null, ExpectedDiskNumber: existingDiskNum);
            DismountAndDetachWithCompensation(fullPath, existingVolumes, options.ForceDismount, safetyCtx, notes, cancellationToken);
            if (options.ForceDismount)
            {
                notes.Add("Force-flushed and dismounted mounted volume(s) via FSCTL_DISMOUNT_VOLUME + verified IOCTL_VOLUME_OFFLINE prior to detach.");
            }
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
                var reattachedPhys = AttachWithSharingViolationRetry(
                    fullPath,
                    new VirtualDiskAttachOptions(
                        ReadOnly: false,
                        NoDriveLetter: false,
                        PermanentLifetime: true,
                        AtBoot: _volume.FindAutoAttachEntry(fullPath) is not null),
                    notes,
                    cancellationToken);
                if (options.ForceDismount)
                {
                    Thread.Sleep(400);
                    var expectedVolGuids = existingVolumes
                        .Select(v => v.VolumeGuidPath)
                        .Where(g => !string.IsNullOrWhiteSpace(g))
                        .ToList();
                    var expectedMounts = existingVolumes
                        .SelectMany(v => v.MountPaths)
                        .Where(m => !string.IsNullOrWhiteSpace(m))
                        .Distinct(StringComparer.OrdinalIgnoreCase)
                        .ToList();
                    EnsureDiskVolumesOnlineVerified(
                        _volume.ParseDiskNumber(reattachedPhys),
                        expectedVolGuids,
                        requireAtLeastOneVolume: true,
                        expectedMountPaths: expectedMounts);
                }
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

        var inspection = InspectCore(
            fullPath,
            attachReadOnlyIfDetached: isAdmin,
            targetSizeForInPlacePlan: options.TargetVirtualSizeBytes,
            strategyHint: options.Strategy,
            reclaimExcessMetadataPools: options.ReclaimExcessMetadataPools,
            reclaimFreeLowRegionVhdxBlocks: options.ReclaimFreeLowRegionVhdxBlocks,
            downgradeDevDrive: options.DowngradeDevDriveToStandardReFs,
            prepareOfflineWriteAudit: false,
            out var combinedInPlacePlan,
            out _,
            out var combinedPlanException);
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
        var isCrossVolume = !FileIdentityHelper.AreSameVolumeByHandle(targetDir, stagingDir);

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
                    if (combinedPlanException is not null)
                    {
                        throw combinedPlanException;
                    }

                    ReFsInPlaceShrinkPlan inPlacePlan;
                    if (combinedInPlacePlan is not null)
                    {
                        inPlacePlan = combinedInPlacePlan;
                    }
                    else
                    {
                        using var roVhdx = VhdxRawDisk.OpenReadOnly(fullPath);
                        inPlacePlan = _reFsInPlaceShrinker.PlanOnDevice(
                            roVhdx,
                            options.TargetVirtualSizeBytes,
                            reclaimExcessMetadataPools: options.ReclaimExcessMetadataPools,
                            allowLiveMountedSampling: inspection.WasAlreadyAttached,
                            reclaimFreeLowRegionVhdxBlocks: options.ReclaimFreeLowRegionVhdxBlocks);
                    }

                    var isLiveMountedSampling = inspection.WasAlreadyAttached || inPlacePlan.IsLiveMountedSampling;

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
                        IsLiveMountedSampling: isLiveMountedSampling,
                        UnmappedLowRegionVhdxBlocks: inPlacePlan.UnmappedLowRegionVhdxBlocks,
                        EstimatedLowRegionHostBytesReclaimed: inPlacePlan.EstimatedLowRegionHostBytesReclaimed,
                        EstimatedHighRegionHostBytesReclaimed: inPlacePlan.EstimatedHighRegionHostBytesReclaimed,
                        EstimatedStage2HostBlocksToMove: inPlacePlan.EstimatedStage2HostBlocksToMove,
                        EstimatedStage2HostMoveBytes: inPlacePlan.EstimatedStage2HostMoveBytes,
                        EstimatedRequiredTargetHostBytes: inPlacePlan.EstimatedRequiredTargetHostBytes);

                    if (isLiveMountedSampling && !warnings.Any(w => w.Code == "LIVE_MOUNTED_SNAPSHOT_SAMPLING"))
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

                    // Dual-volume host storage check (SR-11): target VHDX volume (newly allocated low blocks)
                    // AND staging volume (Stage 1 WAL pre-images + BAT/redo-log/checkpoint framing).
                    var targetFree = _freeSpaceProvider(targetDir);
                    var stagingFree = isCrossVolume ? _freeSpaceProvider(stagingDir) : targetFree;
                    var requiredUndoBytes = inPlacePlan.EstimatedUndoJournalBytes > 0
                        ? inPlacePlan.EstimatedUndoJournalBytes
                        : 512UL * 1024 * 1024;
                    var requiredTargetBytes = inPlacePlan.EstimatedRequiredTargetHostBytes;
                    var hasEnough = isCrossVolume
                        ? (stagingFree >= requiredUndoBytes && targetFree >= requiredTargetBytes)
                        : (targetFree >= checked(requiredUndoBytes + requiredTargetBytes));

                    hostStorageCheck = new HostStorageCheck(
                        TargetDirectory: targetDir,
                        StagingDirectory: stagingDir,
                        BackupDirectory: stagingDir,
                        IsCrossVolumeStaging: isCrossVolume,
                        TargetDriveFreeBytes: targetFree,
                        StagingDriveFreeBytes: stagingFree,
                        EstimatedRequiredStagingBytes: requiredUndoBytes,
                        EstimatedRequiredTargetBytes: requiredTargetBytes,
                        HasSufficientSpace: hasEnough);

                    if (!hasEnough)
                    {
                        blockers.Add(new PlanBlocker(
                            "INSUFFICIENT_HOST_SPACE",
                            isCrossVolume
                                ? $"Insufficient host free space: staging drive '{stagingDir}' has {FormatBytes(stagingFree)} free (needs ~{FormatBytes(requiredUndoBytes)} WAL), target drive '{targetDir}' has {FormatBytes(targetFree)} free (needs ~{FormatBytes(requiredTargetBytes)} for newly allocated low blocks)."
                                : $"Insufficient free space on '{stagingDir}' for crash-safe Undo Journal + low-slot allocations: {FormatBytes(targetFree)} free, ~{FormatBytes(checked(requiredUndoBytes + requiredTargetBytes))} required.",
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

        VhdxLockInspectionReport? lockReport = null;
        if (inspection.WasAlreadyAttached)
        {
            var volumeReports = new List<VolumeOccupancyReport>(inspection.Volumes.Count);
            foreach (var vol in inspection.Volumes)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var occ = _lockInspector.InspectVolumeOccupancy(vol, stagingDir, options.ProbeActiveVolumeLock, cancellationToken);
                volumeReports.Add(occ);
                occupying.AddRange(occ.OccupyingProcesses);
            }

            lockReport = AggregateLockInspectionReport(
                inputPath: fullPath,
                vhdxPath: fullPath,
                isAttached: true,
                physicalDrivePath: inspection.PhysicalDrivePath,
                isAdmin: isAdmin,
                hasDebugPriv: PrivilegeManager.GetTokenPrivileges().Any(p => p.Name.Equals(AdvApi32Native.SeDebugPrivilege, StringComparison.OrdinalIgnoreCase) && p.IsEnabled),
                volumeReports: volumeReports);

            if (lockReport.AnyVolumeInUse)
            {
                var summary = string.Join("; ", volumeReports.Where(r => r.IsInUse).Select(FormatOccupancyMessage));
                if (options.ForceDismount)
                {
                    if (!lockReport.CanForceDismount)
                    {
                        blockers.Add(new PlanBlocker(
                            "FORCE_DISMOUNT_UNSAFE",
                            $"Cannot enable ForceDismount on '{fullPath}': {string.Join("; ", lockReport.ForceDismountSafetyBlockers)}",
                            "Close occupying processes manually; protected volumes cannot be force-dismounted."));
                    }
                    else
                    {
                        warnings.Add(new PlanWarning(
                            "FORCE_DISMOUNT_ENABLED",
                            $"Force dismount enabled (--force-dismount): ShrinkDevDrive will flush buffers, invalidate all open handles via FSCTL_DISMOUNT_VOLUME + IOCTL_VOLUME_OFFLINE, and detach the VHDX without killing host processes. Affected: {summary}"));
                    }
                }
                else if (selectedStrategy == ShrinkStrategy.RebuildAndMigrate && options.AllowOnlineSource)
                {
                    warnings.Add(new PlanWarning(
                        "ONLINE_SOURCE_MUTATION_RISK",
                        $"Source volume is currently in use ({summary}). --allow-online-source skips read-only remount; concurrent writes may cause verification mismatch."));
                }
                else
                {
                    blockers.Add(new PlanBlocker(
                        "VOLUME_IN_USE",
                        summary,
                        selectedStrategy == ShrinkStrategy.RebuildAndMigrate
                            ? $"Close the occupying processes, run 'shrinkdevdrive detach \"{fullPath}\" --force' first, pass --force-dismount to invalidate open handles cleanly, or pass --allow-online-source."
                            : $"Close the occupying processes, run 'shrinkdevdrive detach \"{fullPath}\" --force' to detach first (enabling non-elevated offline ReFS in-place shrink), or pass --force-dismount to flush and invalidate open handles."));
                }
            }
        }

        if (selectedStrategy == ShrinkStrategy.ReFsInPlace)
        {
            if (inspection.WasAlreadyAttached)
            {
                steps.Add(options.ForceDismount
                    ? "Force-flush, invalidate open handles (FSCTL_DISMOUNT_VOLUME + IOCTL_VOLUME_OFFLINE), and detach VHDX prior to offline ReFS 3.14 in-place shrink."
                    : "Verify zero occupying processes, flush and cleanly dismount ReFS 3.14 volume, and detach VHDX.");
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

        var trimmedShrinkLockReport = lockReport is not null ? TrimLockReportForPlanSummary(lockReport) : null;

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
            OccupyingProcesses: BuildCompactPlanOccupyingSummary(occupying, trimmedShrinkLockReport),
            Blockers: blockers,
            Warnings: warnings,
            Steps: steps,
            InPlaceSummary: inPlaceSummary,
            ForceDismountEnabled: options.ForceDismount,
            LockReport: trimmedShrinkLockReport);
    }

    public ShrinkWorkflowResult Shrink(
        ShrinkWorkflowOptions options,
        IProgress<MigrationProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        PrivilegeManager.ThrowIfUnrestoredTemporaryPrivilege();
        var fullPath = Path.GetFullPath(options.VhdxPath);
        var isAdmin = _isAdministratorProvider();
        var sw = Stopwatch.StartNew();
        var notes = new List<string>();

        // First inspect without attaching if non-admin so detached ReFS 3.14 in-place shrink can run completely non-elevated.
        // R3-03: Never pass a cross-handle shared read-only preparedAudit into ShrinkVhdx; capture only the read-only plan
        // for pre-flight host space checks and let ShrinkVhdx execute its authoritative strict audit under FileShare.None!
        var inspection = InspectCore(
            fullPath,
            attachReadOnlyIfDetached: isAdmin,
            targetSizeForInPlacePlan: options.TargetVirtualSizeBytes,
            strategyHint: options.Strategy,
            reclaimExcessMetadataPools: options.ReclaimExcessMetadataPools,
            reclaimFreeLowRegionVhdxBlocks: options.ReclaimFreeLowRegionVhdxBlocks,
            downgradeDevDrive: options.DowngradeDevDriveToStandardReFs,
            prepareOfflineWriteAudit: false,
            out var preCapturedDetachedPlan,
            out _,
            out _);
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
                cancellationToken,
                preCapturedDetachedPlan);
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
            catch (NtfsInPlaceUnmovableClusterException ex) when (options.AllowRebuildFallbackForNtfs)
            {
                // SR-25: Automatic fallback to RebuildAndMigrate is ONLY allowed when NTFS in-place
                // refused BEFORE ResizePartition mutated the disk due to unmovable clusters!
                // Never fall back after disk mutation, on cancellation, or on VolumeInUseException.
                notes.Add($"Native NTFS in-place shrink could not reach target size before mutating disk ({ex.Message}); falling back to RebuildAndMigrate.");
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
        CancellationToken cancellationToken,
        ReFsInPlaceShrinkPlan? preCapturedDetachedPlan = null)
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
        var stagingOpt = isDifferentStagingDir ? stagingDir : null;
        var undoJournalPath = FileIdentityHelper.GetDisambiguatedSidecarPath(fullPath, UndoJournal.DefaultFileExtension, stagingOpt);
        var checkpointPath = ShrinkResumeCheckpoint.GetDefaultPath(fullPath, stagingOpt);

        var expectedVolumeGuids = inspection.Volumes
            .Select(v => v.VolumeGuidPath)
            .Where(g => !string.IsNullOrWhiteSpace(g))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var detachedSource = false;
        try
        {
            if (inspection.WasAlreadyAttached)
            {
                uint? srcDiskNum = !string.IsNullOrEmpty(inspection.PhysicalDrivePath)
                    ? _volume.ParseDiskNumber(inspection.PhysicalDrivePath)
                    : null;
                var safetyCtx = options.ForceDismount
                    ? BuildForceDismountSafetyContext(stagingDir, expectedDiskNumber: srcDiskNum)
                    : new ForceDismountSafetyContext(StagingDirectory: stagingDir, ExpectedDiskNumber: srcDiskNum);
                if (options.ForceDismount)
                {
                    EnsureForceDismountSafe(inspection.Volumes, stagingDir);
                    DismountAndDetachWithCompensation(fullPath, inspection.Volumes, forceDismount: true, safetyCtx, notes, cancellationToken, progress: progress);
                    notes.Add("Force-flushed, invalidated open handles (FSCTL_DISMOUNT_VOLUME + verified IOCTL_VOLUME_OFFLINE), and dismounted live ReFS 3.14 volume prior to offline in-place shrink.");
                }
                else
                {
                    EnsureVolumesNotInUse(inspection.Volumes);
                    DismountAndDetachWithCompensation(fullPath, inspection.Volumes, forceDismount: false, safetyCtx, notes, cancellationToken, progress: progress);
                    notes.Add("Flushed and cleanly dismounted live ReFS 3.14 volume prior to offline in-place shrink.");
                }

                detachedSource = true;
                Thread.Sleep(500);
            }

            // R3-03 & Post-Prod Opt #1: ShrinkVhdx ALWAYS executes its authoritative strict 13-tree audit and
            // VerifyExclusiveDiskSpaceBudgetOrThrow inside its continuously held exclusive FileShare.None handle.
            // Reuse an already-captured offline plan for fast pre-flight checks when detached, and NEVER open
            // a redundant extra VhdxRawDisk.OpenReadOnly + full 13-tree PlanOnDevice pass right after Detach!
            if (!inspection.WasAlreadyAttached && preCapturedDetachedPlan is not null)
            {
                if (!preCapturedDetachedPlan.CanProceed)
                {
                    throw new InvalidOperationException($"ReFS in-place shrink pre-check blocked: {string.Join(" | ", preCapturedDetachedPlan.Blockers)}");
                }

                var isCrossVol = !FileIdentityHelper.AreSameVolumeByHandle(targetDir, stagingDir);
                var targetFree = _freeSpaceProvider(targetDir);
                var stagingFree = isCrossVol ? _freeSpaceProvider(stagingDir) : targetFree;
                var requiredTarget = preCapturedDetachedPlan.EstimatedRequiredTargetHostBytes;
                var requiredWal = preCapturedDetachedPlan.EstimatedUndoJournalBytes;
                var enoughSpace = isCrossVol
                    ? (stagingFree >= requiredWal && targetFree >= requiredTarget)
                    : (targetFree >= checked(requiredWal + requiredTarget));
                if (!enoughSpace)
                {
                    throw new IOException(
                        isCrossVol
                            ? $"Insufficient free space: staging '{stagingDir}' has {FormatBytes(stagingFree)} free (needs ~{FormatBytes(requiredWal)} WAL), target '{targetDir}' has {FormatBytes(targetFree)} free (needs ~{FormatBytes(requiredTarget)} low blocks)."
                            : $"Insufficient free space on '{stagingDir}' for Undo Journal + low blocks: {FormatBytes(targetFree)} free, ~{FormatBytes(checked(requiredWal + requiredTarget))} required.");
                }
            }

            var inPlaceProgress = CreateInPlaceProgressAdapter(progress);
            var (mountValidator, preRollbackCleanup, preStage2Detach) = BuildInPlaceMountCallbacks(
                enableMountGate: inspection.WasAlreadyAttached || isAdmin,
                isDevDrive: isDevDrive,
                targetVirtualSizeBytes: options.TargetVirtualSizeBytes,
                faultInjectionHook: options.InPlaceFaultInjectionHook,
                expectedVolumeGuids: expectedVolumeGuids);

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

            VirtualDiskInfo? finalizedDiskInfo = null;
            if (inspection.WasAlreadyAttached)
            {
                finalizedDiskInfo = FinalizePostInPlaceMountAndAutoAttach(
                    fullPath: fullPath,
                    originalMountPaths: originalMountPaths,
                    restoreDriveLetter: options.RestoreDriveLetter,
                    wasAutoAttach: wasAutoAttach,
                    isDevDrive: isDevDrive,
                    wasTrustedDevDrive: wasTrustedDevDrive,
                    notes: notes,
                    expectedVolumeGuids: expectedVolumeGuids,
                    progress: progress,
                    cancellationToken: cancellationToken);
            }

            var afterVirtualBytes = finalizedDiskInfo?.VirtualSizeBytes ?? shrinkRes.NewVirtualDiskSizeBytes;
            var afterHostBytes = finalizedDiskInfo?.HostFileSizeBytes ?? shrinkRes.NewHostFileSizeBytes;
            if (afterVirtualBytes == 0 || afterHostBytes == 0)
            {
                var afterDisk = _vhdx.GetInfo(fullPath);
                afterVirtualBytes = afterDisk.VirtualSizeBytes;
                afterHostBytes = afterDisk.HostFileSizeBytes;
            }
            sw.Stop();

            return BuildInPlaceWorkflowResult(
                fullPath: fullPath,
                virtualSizeBeforeBytes: beforeDisk.VirtualSizeBytes,
                virtualSizeAfterBytes: afterVirtualBytes,
                hostFileSizeBeforeBytes: beforeDisk.HostFileSizeBytes,
                hostFileSizeAfterBytes: afterHostBytes,
                elapsed: sw.Elapsed,
                notes: notes,
                shrinkRes: shrinkRes);
        }
        catch (Exception ex) when (ex is not ShrinkPausedException
                                    and not SimulatedProcessCrashException
                                    and not Stage2CompactionFailedException)
        {
            // SR-03 & R2-09: ONLY best-effort re-attach the original VHDX when Stage 1 actually rolled back cleanly
            // (i.e., NO pending checkpoint and NO pending Undo Journal remain on disk!).
            // Never remount on Stage2CompactionFailedException (Stage 1 already committed!), ShrinkPausedException,
            // SimulatedProcessCrashException, or when any unresolved transaction artifact remains on disk, because
            // attaching would mutate the VHDX header SequenceNumber/FileWriteGuid and break safe resume/recovery!
            var stage1CleanlyRolledBack = !File.Exists(checkpointPath) && !File.Exists(undoJournalPath);
            if (stage1CleanlyRolledBack && inspection.WasAlreadyAttached && detachedSource && File.Exists(fullPath))
            {
                TryBestEffortReattachRestoredOriginal(fullPath, originalMountPaths, options.RestoreDriveLetter, wasAutoAttach, expectedVolumeGuids);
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
        PrivilegeManager.ThrowIfUnrestoredTemporaryPrivilege();
        var sw = Stopwatch.StartNew();
        var checkpointPath = ShrinkResumeCheckpoint.TryFindForVhdx(options.CheckpointOrVhdxPath, options.StagingDirectory)
            ?? throw new FileNotFoundException(
                $"No resumable shrink checkpoint (.shrink-resume.json) found for '{options.CheckpointOrVhdxPath}'.",
                options.CheckpointOrVhdxPath);

        var checkpoint = ShrinkResumeCheckpoint.Load(checkpointPath);
        var fullPath = Path.GetFullPath(checkpoint.VhdxPath);
        var effectivePath = checkpoint.EffectiveVhdxPath;
        if (!File.Exists(effectivePath))
        {
            throw new FileNotFoundException($"Target VHDX referenced by checkpoint does not exist: '{effectivePath}'.", effectivePath);
        }

        // Strict dirty-resume guard #1: target VHDX MUST be detached before resuming!
        var attachedPhys = _vhdx.TryGetPhysicalPath(effectivePath) ?? _vhdx.TryGetPhysicalPath(fullPath);
        if (!string.IsNullOrEmpty(attachedPhys))
        {
            throw new InvalidOperationException(
                $"Target VHDX '{effectivePath}' is currently attached ({attachedPhys}). Detach the disk before resuming to prevent dirty writes or fingerprint corruption.");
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

        VirtualDiskInfo? finalizedDiskInfo = null;
        if (restoreMountAfterResume)
        {
            finalizedDiskInfo = FinalizePostInPlaceMountAndAutoAttach(
                fullPath: fullPath,
                originalMountPaths: checkpoint.OriginalMountPaths,
                restoreDriveLetter: options.RestoreDriveLetter,
                wasAutoAttach: checkpoint.WasAutoAttach,
                isDevDrive: checkpoint.IsDevDrive,
                wasTrustedDevDrive: checkpoint.WasTrustedDevDrive,
                notes: notes,
                progress: progress,
                cancellationToken: cancellationToken);
        }

        var afterVirtualBytes = finalizedDiskInfo?.VirtualSizeBytes ?? shrinkRes.NewVirtualDiskSizeBytes;
        var afterHostBytes = finalizedDiskInfo?.HostFileSizeBytes ?? shrinkRes.NewHostFileSizeBytes;
        if (afterVirtualBytes == 0 || afterHostBytes == 0)
        {
            var afterDisk = _vhdx.GetInfo(fullPath);
            afterVirtualBytes = afterDisk.VirtualSizeBytes;
            afterHostBytes = afterDisk.HostFileSizeBytes;
        }
        sw.Stop();

        return BuildInPlaceWorkflowResult(
            fullPath: fullPath,
            virtualSizeBeforeBytes: checkpoint.OriginalVirtualDiskSizeBytes > 0 ? checkpoint.OriginalVirtualDiskSizeBytes : shrinkRes.OldVirtualDiskSizeBytes,
            virtualSizeAfterBytes: afterVirtualBytes,
            hostFileSizeBeforeBytes: checkpoint.OriginalHostFileSizeBytes > 0 ? checkpoint.OriginalHostFileSizeBytes : shrinkRes.OldHostFileSizeBytes,
            hostFileSizeAfterBytes: afterHostBytes,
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
        Action<string>? faultInjectionHook,
        IReadOnlyCollection<string>? expectedVolumeGuids = null)
    {
        if (!enableMountGate)
        {
            return (null, null, null);
        }

        var mountValidatorAttached = false;

        Action<string> preRollbackCleanup = pathToDetach =>
        {
            if (mountValidatorAttached || !string.IsNullOrEmpty(_vhdx.TryGetPhysicalPath(pathToDetach)))
            {
                _vhdx.Detach(pathToDetach);
                mountValidatorAttached = false;
                Thread.Sleep(400);
            }
        };

        Action<string> preStage2Detach = pathToDetach =>
        {
            if (!mountValidatorAttached)
            {
                return;
            }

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
            mountValidatorAttached = false;
        };

        Action<string> mountValidator = shrunkPath =>
        {
            faultInjectionHook?.Invoke("BeforeMountValidation");

            var roPhys = AttachWithSharingViolationRetry(shrunkPath, new VirtualDiskAttachOptions(
                ReadOnly: true,
                NoDriveLetter: true,
                PermanentLifetime: true));
            mountValidatorAttached = true;
            Thread.Sleep(500);
            try
            {
                var diskNum = _volume.ParseDiskNumber(roPhys);
                EnsureDiskVolumesOnlineIfExpectedOrVerifyAlreadyMounted(diskNum, expectedVolumeGuids);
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
                if (mountValidatorAttached)
                {
                    _vhdx.Detach(shrunkPath);
                    mountValidatorAttached = false;
                    Thread.Sleep(350);
                }
            }
        };

        return (mountValidator, preRollbackCleanup, preStage2Detach);
    }

    private VirtualDiskInfo? FinalizePostInPlaceMountAndAutoAttach(
        string fullPath,
        IReadOnlyList<string> originalMountPaths,
        bool restoreDriveLetter,
        bool wasAutoAttach,
        bool isDevDrive,
        bool wasTrustedDevDrive,
        List<string> notes,
        IReadOnlyCollection<string>? expectedVolumeGuids = null,
        IProgress<MigrationProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var fileName = Path.GetFileName(fullPath);
        ReportStageProgress(
            progress,
            MigrationPhase.VerifyingMount,
            97,
            $"Re-attaching shrunk virtual disk '{fileName}' and restoring mount points...");

        var newPhys = AttachWithSharingViolationRetry(
            fullPath,
            new VirtualDiskAttachOptions(
                ReadOnly: false,
                NoDriveLetter: originalMountPaths.Count > 0 && restoreDriveLetter,
                PermanentLifetime: true,
                AtBoot: wasAutoAttach),
            notes,
            cancellationToken);
        Thread.Sleep(600);

        var newDiskNum = _volume.ParseDiskNumber(newPhys);
        EnsureDiskVolumesOnlineIfExpectedOrVerifyAlreadyMounted(newDiskNum, expectedVolumeGuids);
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

        VirtualDiskInfo? refreshedInfo = null;
        if (wasAutoAttach)
        {
            refreshedInfo = _vhdx.GetInfo(fullPath);
            var activeId = refreshedInfo.VirtualDiskId != Guid.Empty
                ? refreshedInfo.VirtualDiskId
                : refreshedInfo.Identifier;
            var pruned = _volume.CleanupStaleAutoAttachEntries(fullPath, activeId);
            notes.Add(pruned > 0
                ? $"Verified AT_BOOT auto-attach and pruned {pruned} stale AutoAttachVirtualDisks entry(ies)."
                : "Verified AT_BOOT auto-attach registration.");
        }

        ReportStageProgress(
            progress,
            MigrationPhase.Completed,
            100,
            $"Re-attached '{fileName}' and restored volume mount state.");

        return refreshedInfo;
    }

    private void TryBestEffortReattachRestoredOriginal(
        string fullPath,
        IReadOnlyList<string> originalMountPaths,
        bool restoreDriveLetter,
        bool wasAutoAttach,
        IReadOnlyCollection<string>? expectedVolumeGuids = null)
    {
        try
        {
            if (!string.IsNullOrEmpty(_vhdx.TryGetPhysicalPath(fullPath)))
            {
                _vhdx.Detach(fullPath);
                Thread.Sleep(300);
            }

            var restoredPhys = AttachWithSharingViolationRetry(fullPath, new VirtualDiskAttachOptions(
                ReadOnly: false,
                NoDriveLetter: originalMountPaths.Count > 0 && restoreDriveLetter,
                PermanentLifetime: true,
                AtBoot: wasAutoAttach));
            Thread.Sleep(400);

            var restoredDiskNum = _volume.ParseDiskNumber(restoredPhys);
            EnsureDiskVolumesOnlineIfExpectedOrVerifyAlreadyMounted(restoredDiskNum, expectedVolumeGuids);

            if (restoreDriveLetter && originalMountPaths.Count > 0)
            {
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
            if (options.ForceDismount)
            {
                EnsureForceDismountSafe(inspection.Volumes, options.StagingDirectory);
            }
            else
            {
                EnsureVolumesNotInUse(inspection.Volumes);
            }
        }

        // SR-25: Use tri-state GetAttachStatus (never conflate QueryFailed with Detached!)
        var initialAttachStatus = _vhdx.GetAttachStatus(fullPath);
        if (initialAttachStatus.State == VirtualDiskAttachQueryState.QueryFailed)
        {
            throw new InvalidOperationException(
                $"Cannot determine attach state for NTFS VHDX '{fullPath}' before ResizePartition: {initialAttachStatus.Diagnostic ?? $"Win32 error {initialAttachStatus.Win32ErrorCode}"}");
        }

        var physicalPath = initialAttachStatus.PhysicalPath;
        if (!initialAttachStatus.IsConfirmedAttached || string.IsNullOrEmpty(physicalPath))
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
            throw new NtfsInPlaceUnmovableClusterException(
                $"NTFS minimum shrinkable partition size is {FormatBytes(supported.MinimumBytes)} due to unmovable clusters; requested partition size is {FormatBytes(desiredPartitionBytes)}.");
        }

        cancellationToken.ThrowIfCancellationRequested();

        // SR-25: Capture stable disk, partition, and VHDX identities BEFORE invoking ResizePartition!
        // Once ResizePartition is initiated, the Storage provider may have already committed even if the call
        // cancels, returns non-zero, or throws. NEVER fall back automatically to RebuildAndMigrate past this
        // boundary — always verify live attach state via tri-state GetAttachStatus and stable disk/partition
        // identity, and report RecoveryRequired whenever state is mutated or unconfirmed!
        var expectedDiskId = layout.DiskId;
        var expectedDiskStyle = layout.Style;
        var expectedPartitionNumber = dataPartition.PartitionNumber;
        var expectedPartitionId = dataPartition.PartitionId;
        var expectedPartitionStartOffsetBytes = dataPartition.StartingOffsetBytes;
        var expectedVhdxId = beforeDisk.VirtualDiskId != Guid.Empty ? beforeDisk.VirtualDiskId : beforeDisk.Identifier;
        var originalPartitionBytes = (ulong)Math.Max(0L, dataPartition.LengthBytes);
        var originalVhdxVirtualBytes = beforeDisk.VirtualSizeBytes;
        var resizePartitionIntentRecorded = true;
        var resizePartitionReturned = false;
        var vhdxResizeIntentRecorded = false;
        var vhdxResizeReturned = false;

        try
        {
            _volume.ResizePartition(diskNum, dataPartition.PartitionNumber, desiredPartitionBytes, cancellationToken);
            resizePartitionReturned = true;
            notes.Add($"Shrank NTFS partition #{dataPartition.PartitionNumber} to {FormatBytes(desiredPartitionBytes)}.");

            var volumes = _volume.EnumerateVolumesForDisk(diskNum, queryDevDrive: false);
            foreach (var vol in volumes)
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    _volume.ReTrimVolume(vol.PrimaryDriveLetter ?? vol.VolumeGuidPath, cancellationToken);
                    notes.Add($"ReTrim completed on {vol.VolumeGuidPath}.");
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    notes.Add($"ReTrim warning: {ex.Message}");
                }
            }

            var expectedNtfsVolGuids = volumes.Select(v => v.VolumeGuidPath).Where(g => !string.IsNullOrWhiteSpace(g)).ToList();
            var expectedNtfsMountPaths = volumes
                .SelectMany(v => v.MountPaths)
                .Where(m => !string.IsNullOrWhiteSpace(m))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            var safetyCtx = options.ForceDismount
                ? BuildForceDismountSafetyContext(options.StagingDirectory, expectedDiskNumber: diskNum)
                : new ForceDismountSafetyContext(StagingDirectory: options.StagingDirectory, ExpectedDiskNumber: diskNum);
            DismountAndDetachWithCompensation(fullPath, volumes, options.ForceDismount, safetyCtx, notes, cancellationToken);
            Thread.Sleep(400);

            cancellationToken.ThrowIfCancellationRequested();
            var alignedTargetVirtual = AlignUp(options.TargetVirtualSizeBytes, 1024UL * 1024);
            vhdxResizeIntentRecorded = true;
            _vhdx.Resize(fullPath, alignedTargetVirtual, resizeToSmallestSafe: false);
            vhdxResizeReturned = true;
            notes.Add($"Resized VHDX virtual capacity to {FormatBytes(alignedTargetVirtual)}.");

            var compact = _vhdx.Compact(fullPath, zeroScan: true);
            notes.Add($"Compacted VHDX host file: {FormatBytes(compact.HostFileSizeBeforeBytes)} -> {FormatBytes(compact.HostFileSizeAfterBytes)}.");

            if (inspection.WasAlreadyAttached)
            {
                var reattachedPhys = AttachWithSharingViolationRetry(
                    fullPath,
                    new VirtualDiskAttachOptions(
                        ReadOnly: false,
                        NoDriveLetter: false,
                        PermanentLifetime: true,
                        AtBoot: inspection.AutoAttachEntry is not null),
                    notes,
                    cancellationToken);
                Thread.Sleep(400);
                var reattachedDisk = _volume.ParseDiskNumber(reattachedPhys);
                if (options.ForceDismount)
                {
                    EnsureDiskVolumesOnlineVerified(
                        reattachedDisk,
                        expectedNtfsVolGuids,
                        requireAtLeastOneVolume: expectedNtfsVolGuids.Count > 0,
                        expectedMountPaths: expectedNtfsMountPaths);
                }
                var verifiedVols = _volume.EnumerateVolumesForDisk(reattachedDisk, queryDevDrive: false);
                if (verifiedVols.Count == 0)
                {
                    throw new InvalidOperationException($"Re-attached NTFS VHDX on disk {reattachedDisk}, but no mounted volumes became accessible.");
                }
            }
        }
        catch (Exception ex) when (resizePartitionIntentRecorded)
        {
            // SR-25: Re-verify live state via tri-state GetAttachStatus (NEVER misreport QueryFailed as Detached!)
            // AND verify stable disk/partition/VHDX identities before trusting any live read-back size.
            ulong? observedPartitionBytes = null;
            ulong? observedVhdxVirtualBytes = null;
            string? vhdxIdentityMismatchNote = null;
            string? partitionIdentityNote = null;
            VirtualDiskAttachStatus liveAttachStatus;

            try
            {
                var liveVhdxInfo = _vhdx.GetInfo(fullPath);
                var liveVhdxId = liveVhdxInfo.VirtualDiskId != Guid.Empty ? liveVhdxInfo.VirtualDiskId : liveVhdxInfo.Identifier;
                if (expectedVhdxId != Guid.Empty && liveVhdxId == Guid.Empty)
                {
                    // SR-25: When an expected VHDX identity existed before mutation, double-empty read-back IDs
                    // MUST be reported honestly as Unknown / unverified (NEVER as confirmed capacity)!
                    vhdxIdentityMismatchNote = $"VHDX identity unverified (expected {expectedVhdxId}, observed empty VirtualDiskId and empty Identifier; SR-25)";
                }
                else if (expectedVhdxId != Guid.Empty && liveVhdxId != expectedVhdxId)
                {
                    vhdxIdentityMismatchNote = $"VHDX identity mismatch (expected {expectedVhdxId}, observed {liveVhdxId})";
                }
                else
                {
                    observedVhdxVirtualBytes = liveVhdxInfo.VirtualSizeBytes;
                }
            }
            catch (Exception infoEx)
            {
                vhdxIdentityMismatchNote = $"VHDX info read-back failed ({infoEx.Message})";
            }

            try
            {
                liveAttachStatus = _vhdx.GetAttachStatus(fullPath);
            }
            catch (Exception statusEx)
            {
                liveAttachStatus = new VirtualDiskAttachStatus(
                    VirtualDiskAttachQueryState.QueryFailed,
                    null,
                    null,
                    statusEx.Message);
            }

            string attachStateSummary = liveAttachStatus.State switch
            {
                VirtualDiskAttachQueryState.Attached when !string.IsNullOrEmpty(liveAttachStatus.PhysicalPath)
                    => $"Attached ({liveAttachStatus.PhysicalPath})",
                VirtualDiskAttachQueryState.Detached
                    => "Detached",
                _ => $"QueryFailed ({liveAttachStatus.Diagnostic ?? $"Win32 error {liveAttachStatus.Win32ErrorCode?.ToString() ?? "unknown"}"})"
            };

            if (liveAttachStatus.IsConfirmedAttached)
            {
                try
                {
                    var liveDiskNum = _volume.ParseDiskNumber(liveAttachStatus.PhysicalPath!);
                    var liveLayout = _volume.GetDiskLayout(liveDiskNum);

                    var diskIdentityMatches = liveLayout.Style == expectedDiskStyle
                        && (expectedDiskId == Guid.Empty || liveLayout.DiskId == expectedDiskId);

                    if (!diskIdentityMatches)
                    {
                        partitionIdentityNote =
                            $"disk identity mismatch on disk {liveDiskNum} (expected style={expectedDiskStyle}, diskId={expectedDiskId}; observed style={liveLayout.Style}, diskId={liveLayout.DiskId}) — refused to trust foreign disk";
                    }
                    else
                    {
                        PartitionInfo? livePart;
                        if (expectedPartitionId != Guid.Empty)
                        {
                            livePart = liveLayout.Partitions.FirstOrDefault(p =>
                                p.PartitionId == expectedPartitionId
                                && p.Style == expectedDiskStyle
                                && p.StartingOffsetBytes == expectedPartitionStartOffsetBytes);
                            if (livePart is null)
                            {
                                partitionIdentityNote =
                                    $"stable partition identity mismatch on disk {liveDiskNum} (expected partitionId={expectedPartitionId}, offset={expectedPartitionStartOffsetBytes} not found)";
                            }
                        }
                        else
                        {
                            livePart = liveLayout.Partitions.FirstOrDefault(p =>
                                p.PartitionNumber == expectedPartitionNumber
                                && p.Style == expectedDiskStyle
                                && p.StartingOffsetBytes == expectedPartitionStartOffsetBytes);
                            if (livePart is null)
                            {
                                partitionIdentityNote =
                                    $"stable MBR partition identity mismatch on disk {liveDiskNum} (expected #{expectedPartitionNumber} at offset={expectedPartitionStartOffsetBytes} not found)";
                            }
                        }

                        if (livePart is not null)
                        {
                            observedPartitionBytes = (ulong)Math.Max(0L, livePart.LengthBytes);
                        }
                    }
                }
                catch (Exception layoutEx)
                {
                    partitionIdentityNote = $"live disk layout read-back failed ({layoutEx.Message})";
                }
            }
            else if (liveAttachStatus.State == VirtualDiskAttachQueryState.QueryFailed)
            {
                partitionIdentityNote = "attach status QueryFailed — cannot determine whether disk is attached or mutated";
            }

            var partitionOutcome = observedPartitionBytes.HasValue
                ? (observedPartitionBytes.Value < originalPartitionBytes
                    ? $"committed ({FormatBytes(originalPartitionBytes)} -> {FormatBytes(observedPartitionBytes.Value)})"
                    : $"unchanged at {FormatBytes(observedPartitionBytes.Value)}")
                : partitionIdentityNote is not null
                    ? $"unknown ({partitionIdentityNote})"
                    : (resizePartitionReturned
                        ? $"returned for target {FormatBytes(desiredPartitionBytes)} (live read-back unavailable)"
                        : "unknown (interrupted during ResizePartition; live read-back unavailable)");

            var vhdxOutcome = observedVhdxVirtualBytes.HasValue
                ? (observedVhdxVirtualBytes.Value < originalVhdxVirtualBytes
                    ? $"committed ({FormatBytes(originalVhdxVirtualBytes)} -> {FormatBytes(observedVhdxVirtualBytes.Value)})"
                    : $"unchanged at {FormatBytes(observedVhdxVirtualBytes.Value)}")
                : vhdxIdentityMismatchNote is not null
                    ? $"unknown ({vhdxIdentityMismatchNote})"
                    : (vhdxResizeReturned
                        ? "returned (live read-back unavailable)"
                        : (vhdxResizeIntentRecorded ? "unknown (interrupted during ResizeVirtualDisk)" : "not started"));

            var stateSummary =
                $"RecoveryRequired: NTFS in-place shrink was interrupted AFTER ResizePartition mutation intent was recorded " +
                $"(partition #{expectedPartitionNumber} [diskId={expectedDiskId}, partitionId={expectedPartitionId}]: {partitionOutcome}; " +
                $"VHDX capacity: {vhdxOutcome}; attachStatus={attachStateSummary}). " +
                "Refusing automatic RebuildAndMigrate fallback on a potentially mutated or unverified disk. Re-inspect the disk before taking recovery action.";

            if (ex is OperationCanceledException)
            {
                throw TerminalStateMetadata.Attach(
                    new OperationCanceledException($"{stateSummary} Cause: {ex.Message}", ex, cancellationToken),
                    WorkerTerminalState.RecoveryRequired,
                    errorCode: "NTFS_INPLACE_INTERRUPTED");
            }
            throw TerminalStateMetadata.Attach(
                new InvalidOperationException($"{stateSummary} Cause: {ex.Message}", ex),
                WorkerTerminalState.RecoveryRequired,
                errorCode: "NTFS_INPLACE_INTERRUPTED");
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

        var isCrossVolume = !FileIdentityHelper.AreSameVolumeByHandle(targetDir, stagingDir);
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
                    var safetyCtx = options.ForceDismount
                        ? BuildForceDismountSafetyContext(stagingDir, expectedDiskNumber: curDiskNum)
                        : new ForceDismountSafetyContext(StagingDirectory: stagingDir, ExpectedDiskNumber: curDiskNum);
                    if (options.ForceDismount)
                    {
                        EnsureForceDismountSafe(curVolumes, stagingDir);
                        DismountAndDetachWithCompensation(fullPath, curVolumes, forceDismount: true, safetyCtx, notes, cancellationToken);
                        notes.Add("Force-flushed and dismounted live source volume(s) via FSCTL_DISMOUNT_VOLUME + verified IOCTL_VOLUME_OFFLINE before Read-Only quiesce.");
                    }
                    else
                    {
                        EnsureVolumesNotInUse(curVolumes);
                        try
                        {
                            DismountAndDetachWithCompensation(fullPath, curVolumes, forceDismount: false, safetyCtx, notes, cancellationToken);
                        }
                        catch (Exception ex) when (ex is not OperationCanceledException)
                        {
                            var occ = curVolumes.SelectMany(v => _lockInspector.InspectVolumeOccupancy(v, stagingDir, probeActiveVolumeLock: false).OccupyingProcesses)
                                .DistinctBy(p => p.ProcessId)
                                .ToList();
                            throw new VolumeInUseException(
                                $"Could not detach source VHDX to remount Read-Only before migration: {ex.Message}. Close occupying processes or pass --allow-online-source.",
                                occ,
                                ex);
                        }
                    }

                    Thread.Sleep(300);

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
            VolumeInfo dstVolume;
            try
            {
                dstVolume = _volume.InitializePartitionAndFormat(new FormatDiskRequest(
                    DiskNumber: dstDiskNum,
                    FileSystemKind: targetFsKind,
                    Label: sourceVolume.Label,
                    AllocationUnitSizeBytes: sourceVolume.ClusterSizeBytes > 0 ? sourceVolume.ClusterSizeBytes : null,
                    AssignDriveLetter: false), cancellationToken);
            }
            catch (OperationCanceledException oce)
            {
                // SR-18: Child subprocess exit does NOT prove Storage provider left the disk untouched;
                // explicitly read back live disk/partition/volume state before propagating!
                var postCancelObservation = ObservePostCancelStorageDiskState(dstDiskNum, "InitializePartitionAndFormat");
                notes.Add(postCancelObservation);
                var wrapped = new OperationCanceledException(
                    $"STORAGE_PROVIDER_POST_STATE_VERIFICATION_REQUIRED: Staging partition/format on disk {dstDiskNum} was cancelled; {postCancelObservation} Cause: {oce.Message}",
                    oce,
                    cancellationToken);
                throw TerminalStateMetadata.Attach(
                    wrapped,
                    WorkerTerminalState.RecoveryRequired,
                    "STORAGE_PROVIDER_POST_STATE_VERIFICATION_REQUIRED");
            }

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

                    var newPhys = AttachWithSharingViolationRetry(
                        swappedPath,
                        new VirtualDiskAttachOptions(
                            ReadOnly: false,
                            NoDriveLetter: originalMountPaths.Count > 0 && options.RestoreDriveLetter,
                            PermanentLifetime: true,
                            AtBoot: wasAutoAttach),
                        notes,
                        cancellationToken);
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
                        var restoredPhys = AttachWithSharingViolationRetry(
                            fullPath,
                            new VirtualDiskAttachOptions(
                                ReadOnly: false,
                                NoDriveLetter: originalMountPaths.Count > 0 && options.RestoreDriveLetter,
                                PermanentLifetime: true,
                                AtBoot: wasAutoAttach));
                        Thread.Sleep(400);

                        var restoredDiskNum = _volume.ParseDiskNumber(restoredPhys);
                        EnsureDiskVolumesOnlineVerified(restoredDiskNum, [sourceVolume.VolumeGuidPath], requireAtLeastOneVolume: true);

                        if (options.RestoreDriveLetter && originalMountPaths.Count > 0)
                        {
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

    internal string ObservePostCancelStorageDiskState(uint diskNumber, string operationName)
    {
        string layoutSummary;
        try
        {
            var layout = _volume.GetDiskLayout(diskNumber);
            layoutSummary = $"diskStyle={layout.Style}, diskId={layout.DiskId}, partitionCount={layout.Partitions.Count}";
        }
        catch (Exception ex)
        {
            layoutSummary = $"disk layout read-back failed ({ex.Message})";
        }

        string volumesSummary;
        try
        {
            var vols = _volume.EnumerateVolumesForDisk(diskNumber, queryDevDrive: false);
            volumesSummary = vols.Count == 0
                ? "mountedVolumes=0"
                : $"mountedVolumes={vols.Count} [{string.Join(", ", vols.Select(v => $"{v.VolumeGuidPath}({v.FileSystem})"))}]";
        }
        catch (Exception ex)
        {
            volumesSummary = $"volume enumeration failed ({ex.Message})";
        }

        return $"Post-cancel live Storage read-back for {operationName} on disk {diskNumber}: {layoutSummary}; {volumesSummary} (child process exit alone does not confirm unmodified disk state, SR-18).";
    }

    private void EnsureForceDismountSafe(IReadOnlyList<VolumeInfo> volumes, string? stagingDirectory)
    {
        if (volumes.Count == 0)
        {
            throw new InvalidOperationException(
                "Refusing ForceDismount (fail-closed): no enumerable volumes found on attached virtual disk to verify safety guardrails.");
        }

        var blockers = new List<string>();
        foreach (var vol in volumes)
        {
            var report = _lockInspector.InspectVolumeOccupancy(vol, stagingDirectory, probeActiveVolumeLock: false);
            if (!report.CanForceDismount)
            {
                if (report.ForceDismountSafetyBlockers is { Count: > 0 })
                {
                    blockers.AddRange(report.ForceDismountSafetyBlockers);
                }
                else
                {
                    blockers.Add($"Safety guardrails refused ForceDismount on '{vol.VolumeGuidPath}'.");
                }
            }
        }

        if (blockers.Count > 0)
        {
            throw new InvalidOperationException(
                $"Refusing ForceDismount due to safety guardrails: {string.Join("; ", blockers.Distinct(StringComparer.OrdinalIgnoreCase))}");
        }
    }

    private void EnsureVolumesNotInUse(IReadOnlyList<VolumeInfo> volumes)
    {
        var allProcs = new Dictionary<int, OccupyingProcessInfo>();
        var lockedReports = new List<VolumeOccupancyReport>();

        foreach (var vol in volumes)
        {
            // Execution-time lock gate explicitly verifies active volume lock as well as passive handle evidence.
            var report = _lockInspector.InspectVolumeOccupancy(vol, stagingDirectory: null, probeActiveVolumeLock: true);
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
                allProcs.Values.OrderBy(p => p.ProcessId).ToList(),
                volumeReports: lockedReports);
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

            // SR-14: Verify restored/existing mount point genuinely resolves and is accessible on the target volume!
            var (accessible, mountDiag) = _volume.VerifyVolumeMountPointAccessible(normalizedMp, mountedVol.VolumeGuidPath);
            if (!accessible)
            {
                throw new InvalidOperationException(
                    $"Mount point '{normalizedMp}' failed accessibility verification for volume '{mountedVol.VolumeGuidPath}': {mountDiag}");
            }
        }
    }

    private static string FormatOccupancyMessage(VolumeOccupancyReport report)
    {
        if (report.OccupyingProcesses.Count == 0)
        {
            if (report.UninspectableProcessCount > 0)
            {
                return $"Volume '{report.TargetPath}' has open handles ({report.DiagnosticMessage ?? report.LockProbeStatus.ToString()}); {report.UninspectableProcessCount} protected/elevated process(es) could not be scanned at current privilege level.";
            }
            return $"Volume '{report.TargetPath}' has open handles ({report.DiagnosticMessage ?? report.LockProbeStatus.ToString()}).";
        }

        var procSummary = string.Join(", ", report.OccupyingProcesses.Take(5).Select(p =>
        {
            var handles = p.TotalMatchedHandles > 0 ? $", {p.TotalMatchedHandles} handles" : string.Empty;
            var samplePath = p.OccupiedPaths is { Count: > 0 } ? $" [{p.OccupiedPaths[0]}]" : string.Empty;
            return $"{p.ProcessName} (PID {p.ProcessId}{handles}){samplePath}";
        }));
        var extra = report.OccupyingProcesses.Count > 5 ? $" and {report.OccupyingProcesses.Count - 5} more" : string.Empty;
        var uninspectable = report.RequiresElevationForFullHandleScan && report.UninspectableProcessCount > 0
            ? $" (+{report.UninspectableProcessCount} elevated/system process(es) not scanned without Admin)"
            : string.Empty;
        return $"Volume '{report.TargetPath}' is in use by: {procSummary}{extra}{uninspectable}.";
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
