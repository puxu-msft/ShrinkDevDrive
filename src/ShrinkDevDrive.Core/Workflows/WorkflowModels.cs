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

public sealed record CompactWorkflowOptions(
    string VhdxPath,
    bool ReTrimBeforeCompact = true,
    bool ZeroScan = true);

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
    bool ReclaimFreeLowRegionVhdxBlocks = true);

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
    bool Stage2CompactionCancelled = false);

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

    CompactPlan PlanCompact(CompactWorkflowOptions options, CancellationToken cancellationToken = default);

    CompactWorkflowResult Compact(CompactWorkflowOptions options, CancellationToken cancellationToken = default);

    ShrinkPlan PlanShrink(ShrinkWorkflowOptions options, CancellationToken cancellationToken = default);

    ShrinkWorkflowResult Shrink(
        ShrinkWorkflowOptions options,
        IProgress<MigrationProgress>? progress = null,
        CancellationToken cancellationToken = default);
}
