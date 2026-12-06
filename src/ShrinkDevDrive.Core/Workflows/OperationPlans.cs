using ShrinkDevDrive.Core.Volume;

namespace ShrinkDevDrive.Core.Workflows;

public sealed record PlanBlocker(
    string Code,
    string Message,
    string? Remediation = null);

public sealed record PlanWarning(
    string Code,
    string Message);

public sealed record HostStorageCheck(
    string TargetDirectory,
    string StagingDirectory,
    string BackupDirectory,
    bool IsCrossVolumeStaging,
    ulong TargetDriveFreeBytes,
    ulong StagingDriveFreeBytes,
    ulong EstimatedRequiredStagingBytes,
    ulong EstimatedRequiredTargetBytes,
    bool HasSufficientSpace);

public sealed record CompactPlan(
    string VhdxPath,
    VhdxInspectionReport Inspection,
    bool ReTrimPlanned,
    bool ZeroScanPlanned,
    bool RequiresElevation,
    IReadOnlyList<OccupyingProcessInfo> OccupyingProcesses,
    IReadOnlyList<PlanBlocker> Blockers,
    IReadOnlyList<PlanWarning> Warnings,
    IReadOnlyList<string> Steps,
    bool ForceDismountEnabled = false,
    VhdxLockInspectionReport? LockReport = null)
{
    public bool CanProceed => Blockers.Count == 0;
}

public sealed record InPlaceShrinkPlanSummary(
    ulong OldTotalContainers,
    ulong TargetTotalContainers,
    int ContainersToRelocate,
    ulong ContainerRelocationSpanBytes,
    ulong AllocatedDataToRelocateBytes,
    int ReclaimedEmptyContainerAllocBands,
    int ReclaimedEmptySmallAllocBands,
    ulong ReclaimedMetadataPoolBytes,
    ulong HighRegionVhdxHostBytes,
    ulong EstimatedHostBytesReclaimed,
    ulong EstimatedUndoJournalBytes,
    bool Checkpoint0Relocated,
    bool Checkpoint1Relocated,
    bool IsLiveMountedSampling,
    ulong UnmappedLowRegionVhdxBlocks = 0,
    ulong EstimatedLowRegionHostBytesReclaimed = 0,
    ulong EstimatedHighRegionHostBytesReclaimed = 0,
    ulong EstimatedStage2HostBlocksToMove = 0,
    ulong EstimatedStage2HostMoveBytes = 0,
    ulong EstimatedRequiredTargetHostBytes = 0);

public sealed record ShrinkPlan(
    string VhdxPath,
    VhdxInspectionReport Inspection,
    ShrinkStrategy RecommendedStrategy,
    ShrinkStrategy SelectedStrategy,
    ulong CurrentVirtualSizeBytes,
    ulong CurrentHostFileSizeBytes,
    ulong TargetVirtualSizeBytes,
    ulong? SourceUsedBytes,
    ulong? EstimatedMinimumSafeVirtualSizeBytes,
    bool IsDevDrive,
    bool DevDriveFloorApplies,
    bool RequiresElevation,
    bool KeepBackup,
    bool AllowOnlineSource,
    string StagingDirectory,
    string BackupDirectory,
    HostStorageCheck? HostStorageCheck,
    IReadOnlyList<OccupyingProcessInfo> OccupyingProcesses,
    IReadOnlyList<PlanBlocker> Blockers,
    IReadOnlyList<PlanWarning> Warnings,
    IReadOnlyList<string> Steps,
    InPlaceShrinkPlanSummary? InPlaceSummary = null,
    bool ForceDismountEnabled = false,
    VhdxLockInspectionReport? LockReport = null)
{
    public bool CanProceed => Blockers.Count == 0;
}
