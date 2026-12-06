using ShrinkDevDrive.Core.InPlace.ReFs;
using ShrinkDevDrive.Core.Migration;
using ShrinkDevDrive.Core.VirtualDisk;
using ShrinkDevDrive.Core.Volume;

namespace ShrinkDevDrive.Core.Workflows;

public enum ShrinkStrategy
{
    Auto,
    NativeNtfsInPlace,
    ReFsInPlace,
    RebuildAndMigrate
}

public sealed record VhdxInspectionReport(
    VirtualDiskInfo DiskInfo,
    bool WasAlreadyAttached,
    string? PhysicalDrivePath,
    DiskLayoutInfo? DiskLayout,
    IReadOnlyList<VolumeInfo> Volumes,
    AutoAttachVirtualDiskEntry? AutoAttachEntry,
    ReFsOfflineProbeSummary? ReFsInPlaceSummary = null);

public sealed class NtfsInPlaceUnmovableClusterException(string message) : InvalidOperationException(message);

public sealed record VhdxLockInspectionReport(
    string InputPath,
    string? VhdxPath,
    bool IsAttached,
    string? PhysicalDrivePath,
    bool IsAdministrator,
    bool HasElevatedHandleScanPrivilege,
    IReadOnlyList<VolumeOccupancyReport> Volumes,
    IReadOnlyList<OccupyingProcessInfo> OccupyingProcesses,
    IReadOnlyList<VolumeOccupancyReason> Reasons,
    int UninspectableProcessCount,
    IReadOnlyList<UninspectableProcessInfo> UninspectableProcesses,
    bool RequiresElevationForFullHandleScan,
    bool AnyVolumeInUse,
    bool CanForceDismount,
    IReadOnlyList<string> ForceDismountSafetyBlockers,
    bool AnyScanIncomplete = false,
    IReadOnlyList<string>? ScanIncompleteReasons = null);

public sealed record DetachWorkflowOptions(
    string VhdxPath,
    bool ForceDismount = false,
    bool TerminateUserProcesses = false,
    IReadOnlyList<TerminateProcessTarget>? ProcessTargetsToTerminate = null,
    string? StagingDirectory = null,
    IReadOnlyCollection<string>? BoundVolumeGuidPaths = null);

public sealed record DetachWorkflowResult(
    string VhdxPath,
    bool WasAttached,
    bool Detached,
    bool ForceDismountUsed,
    IReadOnlyList<string> DismountedVolumes,
    IReadOnlyList<OccupyingProcessInfo> DisconnectedProcesses,
    IReadOnlyList<TerminatedProcessOutcome> TerminatedProcesses,
    IReadOnlyList<string> Notes,
    IReadOnlyList<VolumeDismountState>? VolumeStates = null);

public sealed record CompactWorkflowOptions(
    string VhdxPath,
    bool ReTrimBeforeCompact = true,
    bool ZeroScan = true,
    bool ForceDismount = false,
    bool ProbeActiveVolumeLock = false);

public sealed record CompactWorkflowResult(
    string VhdxPath,
    bool ReTrimExecuted,
    VirtualDiskCompactResult CompactResult,
    IReadOnlyList<string> Notes);

public sealed record ShrinkWorkflowOptions(
    string VhdxPath,
    ulong TargetVirtualSizeBytes,
    ShrinkStrategy Strategy = ShrinkStrategy.Auto,
    bool AllowRebuildFallbackForNtfs = true,
    bool VerifyContentHashes = true,
    bool KeepBackup = true,
    bool RestoreDriveLetter = true,
    bool DowngradeDevDriveToStandardReFs = false,
    bool AllowOnlineSource = false,
    string? StagingDirectory = null,
    MigrationOptions? MigrationOptions = null,
    bool ReclaimExcessMetadataPools = true,
    Action<string>? InPlaceFaultInjectionHook = null,
    bool ReclaimFreeLowRegionVhdxBlocks = true,
    bool PreserveCheckpointOnCancel = false,
    CancellationToken PauseToken = default,
    int Stage1CheckpointIntervalContainers = 0,
    int Stage2CompactionBatchSizeBlocks = 32,
    bool ForceDismount = false,
    bool ProbeActiveVolumeLock = false);

public sealed record ResumeWorkflowOptions(
    string CheckpointOrVhdxPath,
    bool RestoreDriveLetter = true,
    string? StagingDirectory = null,
    bool PreserveCheckpointOnCancel = false,
    CancellationToken PauseToken = default,
    Action<string>? InPlaceFaultInjectionHook = null,
    int Stage1CheckpointIntervalContainers = 0,
    int Stage2CompactionBatchSizeBlocks = 32);

public sealed record InPlaceShrinkResultSummary(
    ulong OldTotalContainers,
    ulong NewTotalContainers,
    int ContainersRelocated,
    ulong DataBytesRelocated,
    int ReclaimedEmptyContainerAllocBands,
    int ReclaimedEmptySmallAllocBands,
    ulong ReclaimedMetadataPoolBytes,
    int PostShrinkChecksumsVerified,
    int PostShrinkChecksumsFailed,
    bool MountVerificationPassed,
    bool RolledBack,
    ulong UnmappedLowRegionVhdxBlocks = 0,
    ulong LowRegionHostBytesReclaimed = 0,
    ulong Stage2HostBlocksMoved = 0,
    ulong Stage2HostBytesMoved = 0,
    ulong Stage1UndoJournalPeakBytes = 0,
    bool Stage2CompactionCancelled = false,
    bool ResumedFromCheckpoint = false,
    int SkippedAlreadyRelocatedContainers = 0,
    ulong Stage2ResumedFromCompletedBlocks = 0);

public sealed record ShrinkWorkflowResult(
    string VhdxPath,
    ShrinkStrategy ExecutedStrategy,
    ulong VirtualSizeBeforeBytes,
    ulong VirtualSizeAfterBytes,
    ulong HostFileSizeBeforeBytes,
    ulong HostFileSizeAfterBytes,
    string? BackupVhdxPath,
    MigrationReport? MigrationReport,
    VerificationReport? VerificationReport,
    TimeSpan TotalDuration,
    IReadOnlyList<string> Notes,
    InPlaceShrinkResultSummary? InPlaceResult = null);

public interface IShrinkOrchestrator
{
    VhdxInspectionReport Inspect(string vhdxPath, bool attachReadOnlyIfDetached = false);

    VhdxLockInspectionReport InspectLocks(string vhdxOrVolumePath, string? stagingDirectory = null);

    VhdxLockInspectionReport InspectLocks(string vhdxOrVolumePath, string? stagingDirectory, bool probeActiveVolumeLock) =>
        InspectLocks(vhdxOrVolumePath, stagingDirectory);

    TerminatedProcessOutcome TerminateOccupyingProcess(
        string vhdxOrVolumePath,
        TerminateProcessTarget target,
        string? stagingDirectory = null,
        CancellationToken cancellationToken = default) =>
        throw new NotSupportedException("Verified process termination is not implemented by this orchestrator.");

    DetachWorkflowResult DetachVhdx(DetachWorkflowOptions options, CancellationToken cancellationToken = default);

    DetachWorkflowResult DetachVhdx(
        DetachWorkflowOptions options,
        IProgress<MigrationProgress>? progress,
        CancellationToken cancellationToken = default) =>
        DetachVhdx(options, cancellationToken);

    CompactPlan PlanCompact(CompactWorkflowOptions options, CancellationToken cancellationToken = default);

    CompactWorkflowResult Compact(CompactWorkflowOptions options, CancellationToken cancellationToken = default);

    ShrinkPlan PlanShrink(ShrinkWorkflowOptions options, CancellationToken cancellationToken = default);

    ShrinkWorkflowResult Shrink(
        ShrinkWorkflowOptions options,
        IProgress<MigrationProgress>? progress = null,
        CancellationToken cancellationToken = default);

    ShrinkWorkflowResult ResumeShrink(
        ResumeWorkflowOptions options,
        IProgress<MigrationProgress>? progress = null,
        CancellationToken cancellationToken = default);
}
