namespace ShrinkDevDrive.Core.InPlace.Vhdx;

public enum VhdxBatPayloadState : byte
{
    NotPresent = 0,
    Undefined = 1,
    Zero = 2,
    Unmapped = 3,
    FullyPresent = 6,
    PartiallyPresent = 7
}

public sealed record VhdxHeaderInfo(
    int SlotIndex,
    ulong FileOffset,
    bool IsValidSignature,
    bool IsChecksumValid,
    uint StoredChecksum,
    uint ComputedChecksum,
    ulong SequenceNumber,
    Guid FileWriteGuid,
    Guid DataWriteGuid,
    Guid LogGuid,
    ushort LogVersion,
    ushort Version,
    uint LogLength,
    ulong LogOffset);

public sealed record VhdxRegionEntry(
    Guid Guid,
    ulong FileOffset,
    uint Length,
    bool IsRequired);

public sealed record VhdxRegionTableInfo(
    int SlotIndex,
    ulong FileOffset,
    bool IsValidSignature,
    bool IsChecksumValid,
    uint StoredChecksum,
    uint ComputedChecksum,
    IReadOnlyList<VhdxRegionEntry> Entries);

public sealed record VhdxMetadataEntry(
    Guid ItemId,
    uint RelativeOffset,
    uint Length,
    bool IsUser,
    bool IsVirtualDisk,
    bool IsRequired,
    uint RawFlags = 0,
    uint Reserved2 = 0);

public sealed record VhdxBatBlockMapping(
    ulong PayloadBlockIndex,
    int BatEntryIndex,
    VhdxBatPayloadState State,
    ulong HostFileOffsetBytes);

public sealed record VhdxRawSummary(
    string FilePath,
    ulong HostFileSizeBytes,
    string Creator,
    VhdxHeaderInfo ActiveHeader,
    VhdxHeaderInfo Header1,
    VhdxHeaderInfo Header2,
    VhdxRegionTableInfo RegionTable1,
    VhdxRegionTableInfo RegionTable2,
    ulong BatRegionOffset,
    uint BatRegionLength,
    ulong MetadataRegionOffset,
    uint MetadataRegionLength,
    uint BlockSizeBytes,
    bool LeaveBlocksAllocated,
    bool HasParent,
    ulong VirtualDiskSizeBytes,
    uint LogicalSectorSizeBytes,
    uint PhysicalSectorSizeBytes,
    Guid Page83Data,
    ulong ChunkRatio,
    ulong TotalPayloadBlocks,
    ulong TotalBatEntries,
    ulong PresentPayloadBlocks,
    ulong MaxPresentHostBlockEndOffset,
    bool HasPendingLog);

public sealed record VhdxTruncateResult(
    ulong OldVirtualDiskSizeBytes,
    ulong NewVirtualDiskSizeBytes,
    ulong OldHostFileSizeBytes,
    ulong NewHostFileSizeBytes,
    ulong FreedHighBatBlocks,
    ulong RelocatedHostBlocks);

public sealed record VhdxLogicalShrinkResult(
    ulong OldVirtualDiskSizeBytes,
    ulong NewVirtualDiskSizeBytes,
    ulong HostFileSizeBytes,
    ulong FreedHighBatBlocks,
    ulong UnmappedLowBatBlocks);

public sealed record VhdxHostBlockMove(
    ulong PayloadBlockIndex,
    int BatEntryIndex,
    ulong SourceHostOffset,
    ulong DestinationHostOffset);

public sealed record VhdxHostCompactionPlan(
    ulong MinPayloadHostOffset,
    ulong CurrentHostFileSizeBytes,
    ulong ProjectedHostFileSizeBytes,
    IReadOnlyList<VhdxHostBlockMove> Moves,
    ulong TotalBytesToMove);

public sealed record VhdxHostCompactionBatchCommitted(
    int BatchNumber,
    int BatchBlocksMoved,
    ulong CumulativeBlocksMoved,
    ulong TotalBlocksToMove,
    ulong CumulativeBytesMoved,
    VhdxHeaderInfo ActiveHeader,
    ulong HostFileSizeBytes);

public sealed record VhdxHostCompactionResult(
    ulong TotalBlocksMovedThisRun,
    ulong TotalBytesMovedThisRun,
    ulong CumulativeBlocksMoved,
    ulong TotalPlannedBlocks,
    int BatchesCommitted,
    ulong HostFileSizeBeforeBytes,
    ulong HostFileSizeAfterBytes,
    bool TruncatedHostTail,
    bool PausedOrCancelled);

public sealed record VhdxLogSectorUpdate(
    ulong FileOffset,
    byte[] Sector4K);

public sealed record VhdxLogZeroRange(
    ulong FileOffset,
    ulong ZeroLength);

public enum VhdxLogDescriptorKind
{
    Data = 1,
    Zero = 2
}

/// <summary>
/// Ordered [MS-VHDX] 2.3.2 log descriptor preserving exact on-disk sequence of Data ("desc") and Zero ("zero") operations (R3-01).
/// </summary>
public sealed record VhdxLogDescriptor(
    VhdxLogDescriptorKind Kind,
    ulong FileOffset,
    ulong ByteLength,
    byte[]? Sector4K = null);

public sealed record VhdxParsedLogEntry(
    ulong LogRegionOffset,
    uint EntryLength,
    uint Tail,
    ulong SequenceNumber,
    Guid LogGuid,
    ulong FlushedFileOffset,
    ulong LastFileOffset,
    bool IsChecksumValid,
    IReadOnlyList<VhdxLogSectorUpdate> Sectors,
    IReadOnlyList<VhdxLogZeroRange>? ZeroRanges = null,
    IReadOnlyList<VhdxLogDescriptor>? Descriptors = null);
