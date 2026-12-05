namespace ShrinkDevDrive.Core.InPlace.ReFs;

public enum ReFsInPlaceShrinkPhase
{
    PreCheck,
    CreatingUndoJournal,
    RelocatingContainers,
    RebuildingMetadata,
    ShrinkingGptAndVhdx,
    VerifyingMount,
    Completed
}

public sealed record ReFsInPlaceShrinkProgress(
    ReFsInPlaceShrinkPhase Phase,
    double PercentComplete,
    int ContainersRelocated,
    int TotalContainersToRelocate,
    ulong BytesRelocated,
    ulong TotalBytesToRelocate,
    string Message);

public sealed record ReFsOfflineProbeSummary(
    bool IsReFs,
    string? Version,
    uint ClusterSizeBytes,
    ulong TotalContainers,
    ulong TotalClusters,
    ulong PartitionOffsetBytes,
    ulong PartitionLengthBytes,
    bool SupportsInPlaceShrink,
    string? UnsupportedReason,
    bool IsCleanlyDismounted,
    bool HasPendingVhdxLog,
    int ChecksumsVerified,
    int ChecksumsFailed,
    int ActiveDataContainers,
    ulong AllocatedDataBytes,
    int EmptyContainerAllocPoolBands,
    int EmptySmallAllocPoolBands,
    ulong ReclaimableMetadataPoolBytes,
    int RedoLogBands);

public sealed record ReFsInPlaceShrinkOptions(
    string VhdxPath,
    ulong TargetVirtualDiskSizeBytes,
    bool ReclaimExcessMetadataPools = true,
    bool CompactHostVhdxFile = true,
    string? UndoJournalPath = null,
    Action<string>? FaultInjectionHook = null,
    Action<string>? PostShrinkMountValidator = null,
    Action<string>? PreRollbackCleanup = null,
    IProgress<ReFsInPlaceShrinkProgress>? Progress = null,
    CancellationToken CancellationToken = default);

public sealed record ReFsContainerRelocationPlan(
    ulong ContainerId,
    uint ContainerFlags,
    ulong SourceBand,
    ulong DestinationBand,
    ulong AllocatedClusters);

public sealed record ReFsInPlaceShrinkPlan(
    bool CanProceed,
    IReadOnlyList<string> Blockers,
    ulong OldVirtualDiskSizeBytes,
    ulong TargetVirtualDiskSizeBytes,
    ulong OldVolumeTotalContainers,
    ulong TargetVolumeTotalContainers,
    ulong OldVolumeTotalClusters,
    ulong TargetVolumeTotalClusters,
    ulong OldPartitionOffsetBytes,
    ulong OldPartitionLengthBytes,
    ulong NewPartitionLengthBytes,
    Guid TargetPartitionGuid,
    IReadOnlyList<ReFsContainerRelocationPlan> ContainerRelocations,
    int ReclaimedEmptyContainerAllocBands,
    int ReclaimedEmptySmallAllocBands,
    bool Checkpoint0Relocated,
    bool Checkpoint1Relocated,
    ulong TotalRelocationDataBytes,
    ulong TotalRelocationAllocatedDataBytes = 0,
    ulong ReclaimedMetadataPoolBytes = 0,
    ulong HighRegionVhdxHostBytes = 0,
    ulong EstimatedHostBytesReclaimed = 0,
    ulong EstimatedUndoJournalBytes = 0,
    bool IsLiveMountedSampling = false);

public sealed record ReFsInPlaceShrinkResult(
    bool Succeeded,
    ulong OldVirtualDiskSizeBytes,
    ulong NewVirtualDiskSizeBytes,
    ulong OldHostFileSizeBytes,
    ulong NewHostFileSizeBytes,
    ulong OldTotalContainers,
    ulong NewTotalContainers,
    int ContainersRelocated,
    ulong DataBytesRelocated,
    int ReclaimedEmptyContainerAllocBands,
    int ReclaimedEmptySmallAllocBands,
    int PostShrinkChecksumsVerified,
    int PostShrinkChecksumsFailed,
    bool RolledBack,
    int RollbackEntriesReplayed,
    IReadOnlyList<string> Notes,
    bool MountVerificationPassed = false,
    ulong ReclaimedMetadataPoolBytes = 0);
