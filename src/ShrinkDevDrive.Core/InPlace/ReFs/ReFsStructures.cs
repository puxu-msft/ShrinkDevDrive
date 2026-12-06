using System.Collections;

namespace ShrinkDevDrive.Core.InPlace.ReFs;

/// <summary>
/// Compact, fixed-memory bitset representing visited physical bands (e.g., 1,048,576 bands on a 64 TiB volume
/// occupy only 128 KiB total with O(1) Add/Contains and zero GC reference overhead, SR-04).
/// </summary>
internal sealed class BandBitSet : IReadOnlySet<ulong>
{
    private const ulong MaxBitsetBands = 16_777_216UL; // 2 MiB hard upper bound
    private readonly ulong[] _words;
    private readonly ulong _capacityBands;
    private HashSet<ulong>? _overflow;
    private int _count;

    public BandBitSet(ulong totalBands)
    {
        _capacityBands = Math.Min(Math.Max(totalBands, 64UL), MaxBitsetBands);
        _words = new ulong[(_capacityBands + 63UL) / 64UL];
    }

    public int Count => _count;

    public bool Add(ulong band)
    {
        if (band < _capacityBands)
        {
            var wordIdx = (int)(band >> 6);
            var mask = 1UL << (int)(band & 63);
            if ((_words[wordIdx] & mask) != 0)
            {
                return false;
            }
            _words[wordIdx] |= mask;
            _count++;
            return true;
        }

        _overflow ??= [];
        if (_overflow.Add(band))
        {
            _count++;
            return true;
        }
        return false;
    }

    public bool Contains(ulong item)
    {
        if (item < _capacityBands)
        {
            return (_words[(int)(item >> 6)] & (1UL << (int)(item & 63))) != 0;
        }
        return _overflow is not null && _overflow.Contains(item);
    }

    public IEnumerator<ulong> GetEnumerator()
    {
        for (var w = 0; w < _words.Length; w++)
        {
            var word = _words[w];
            while (word != 0)
            {
                var tz = System.Numerics.BitOperations.TrailingZeroCount(word);
                yield return ((ulong)w << 6) | (uint)tz;
                word &= word - 1;
            }
        }
        if (_overflow is not null)
        {
            foreach (var b in _overflow)
            {
                yield return b;
            }
        }
    }

    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

    public bool IsProperSubsetOf(IEnumerable<ulong> other)
    {
        var otherSet = other as ISet<ulong> ?? new HashSet<ulong>(other);
        return _count < otherSet.Count && IsSubsetOf(otherSet);
    }

    public bool IsProperSupersetOf(IEnumerable<ulong> other)
    {
        var otherSet = other as ISet<ulong> ?? new HashSet<ulong>(other);
        return _count > otherSet.Count && IsSupersetOf(otherSet);
    }

    public bool IsSubsetOf(IEnumerable<ulong> other)
    {
        var otherSet = other as ISet<ulong> ?? new HashSet<ulong>(other);
        foreach (var b in this)
        {
            if (!otherSet.Contains(b)) return false;
        }
        return true;
    }

    public bool IsSupersetOf(IEnumerable<ulong> other)
    {
        foreach (var b in other)
        {
            if (!Contains(b)) return false;
        }
        return true;
    }

    public bool Overlaps(IEnumerable<ulong> other)
    {
        foreach (var b in other)
        {
            if (Contains(b)) return true;
        }
        return false;
    }

    public bool SetEquals(IEnumerable<ulong> other)
    {
        var otherSet = other as ISet<ulong> ?? new HashSet<ulong>(other);
        return _count == otherSet.Count && IsSubsetOf(otherSet);
    }
}

public sealed record ReFsVbr(
    ulong SectorOffsetInVolume,
    string Signature,
    string FsrsSignature,
    ushort Length,
    ushort StoredChecksum,
    ushort ComputedChecksum,
    ulong TotalSectors,
    uint BytesPerSector,
    uint SectorsPerCluster,
    byte MajorVersion,
    byte MinorVersion,
    ulong VolumeSerialNumber,
    ulong BytesPerContainer,
    byte[] RawBytes)
{
    public bool IsValidSignature => Signature == "ReFS" && FsrsSignature == "FSRS";
    public bool IsChecksumValid => IsValidSignature && StoredChecksum == ComputedChecksum;
    public uint BytesPerCluster => BytesPerSector * SectorsPerCluster;
    public ulong TotalClusters => SectorsPerCluster == 0 ? 0 : TotalSectors / SectorsPerCluster;
    public uint MetadataPageSizeBytes => BytesPerCluster == 4096 ? 16384u : BytesPerCluster;
    public uint ClustersPerMetadataPage => BytesPerCluster == 0 ? 0 : MetadataPageSizeBytes / BytesPerCluster;
    public uint ClustersPerContainer => BytesPerCluster == 0 ? 0 : (uint)(BytesPerContainer / BytesPerCluster);
    public ulong TotalContainers => ClustersPerContainer == 0 ? 0 : TotalClusters / ClustersPerContainer;
    public int ContainerShift => BytesPerCluster == 4096 ? 15 : 11;
    public ulong ContainerClusterMask => BytesPerCluster == 4096 ? 0x3FFFUL : 0x3FFUL;
}

public sealed record ReFsPageHeader(
    string Signature,
    uint FixedFlags,
    ulong SequenceOrVersion,
    Guid VolumeSignature,
    ulong Lcn0,
    ulong Lcn1,
    ulong Lcn2,
    ulong Lcn3,
    ulong TableIdLow,
    ulong TableIdHigh)
{
    public const int SizeBytes = 0x50;

    public ulong[] GetActiveLcns(int count)
    {
        var all = new[] { Lcn0, Lcn1, Lcn2, Lcn3 };
        var take = Math.Clamp(count, 1, 4);
        var result = new ulong[take];
        Array.Copy(all, result, take);
        return result;
    }
}

public sealed record ReFsPageReference(
    ulong Lcn0,
    ulong Lcn1,
    ulong Lcn2,
    ulong Lcn3,
    ushort Flags,
    byte ChecksumType,
    byte ChecksumOffsetInRef,
    ushort ChecksumLength,
    ushort ChecksumAllocatedLength,
    byte[] StoredChecksum,
    byte[] RawBytes)
{
    public bool IsEmpty => Lcn0 == 0 && Lcn1 == 0 && Lcn2 == 0 && Lcn3 == 0;
}

public sealed record ReFsSuperblock(
    string Role,
    ulong PhysicalLcn,
    int PageSizeBytes,
    ReFsPageHeader Header,
    Guid SuperblockGuid,
    ulong Unknown60,
    ulong VirtualClock,
    uint CheckpointsOffset,
    uint CheckpointsCount,
    uint SelfDescriptorOffset,
    uint SelfDescriptorLength,
    IReadOnlyList<ulong> CheckpointLcns,
    ReFsPageReference SelfDescriptor,
    bool IsSelfChecksumValid,
    ReFsChecksumAlgorithm MatchedAlgorithm,
    bool MatchedSkipRange,
    byte[] RawBytes);

public sealed record ReFsCheckpointRootEntry(
    int RootIndex,
    uint EntryOffsetInChkp,
    uint EntryLength,
    ReFsPageReference PageRef);

public sealed record ReFsCheckpoint(
    int SlotIndex,
    ulong PhysicalLcn,
    int PageSizeBytes,
    ReFsPageHeader Header,
    ushort MajorVersion,
    ushort MinorVersion,
    uint SelfDescriptorOffset,
    uint SelfDescriptorLength,
    ulong VirtualClock,
    ulong AllocatorClock,
    ReFsPageReference SelfDescriptor,
    bool IsSelfChecksumValid,
    ReFsChecksumAlgorithm MatchedAlgorithm,
    bool MatchedSkipRange,
    IReadOnlyList<ReFsCheckpointRootEntry> Roots,
    byte[] RawBytes);

public sealed record ReFsBPlusRow(
    int RowIndex,
    int RowOffsetInNode,
    uint RawOffsetEntry,
    uint RowLength,
    ushort RowFlags,
    bool IsDeleted,
    byte[] Key,
    byte[] Value);

public enum ReFsAuditCompleteness
{
    ValidComplete,
    Invalid,
    Incomplete
}

public sealed record ReFsBPlusPage(
    ulong VirtualOrPhysicalLcn,
    ulong ResolvedPhysicalLcn,
    bool IsPhysicalAddressed,
    ReFsPageHeader Header,
    uint TableHeaderDataOffset,
    byte[] TableDescriptorBytes,
    byte TreeLevel,
    byte NodeFlags,
    uint DataAreaStart,
    uint DataAreaEnd,
    uint FreeDataBytes,
    uint RowOffsetsStart,
    uint RowCount,
    uint RowOffsetsEnd,
    bool IsChecksumValid,
    string? ChecksumNote,
    IReadOnlyList<ReFsBPlusRow> Rows,
    IReadOnlyList<ulong>? ResolvedPhysicalLcns = null,
    IReadOnlyList<string>? StructuralErrors = null)
{
    public IReadOnlyList<ulong> AllResolvedPhysicalLcns =>
        ResolvedPhysicalLcns is { Count: > 0 }
            ? ResolvedPhysicalLcns
            : [ResolvedPhysicalLcn, ResolvedPhysicalLcn + 1, ResolvedPhysicalLcn + 2, ResolvedPhysicalLcn + 3];
}

public sealed record ReFsContainerMapping(
    ulong ContainerId,
    ulong PhysicalStartCluster,
    ulong PhysicalLengthClusters,
    ulong SecondaryStartOrFlags,
    uint RowValueLength,
    byte[] RawKey,
    byte[] RawValue);

/// <summary>
/// Allocation-free 32-byte value-type Container Table row used during high-throughput 64 TiB scanning
/// (1,048,575 rows fit in 32 MiB with zero GC object references).
/// </summary>
internal readonly struct ReFsCompactContainerEntry
{
    private const uint HasFlags14Bit = 0x8000_0000u;

    public readonly ulong ContainerId;
    public readonly ulong PhysicalStartCluster;
    public readonly ulong PhysicalLengthClusters;
    private readonly uint _packedRowValueLength;
    public readonly uint Flags14;

    public uint RowValueLength => _packedRowValueLength & ~HasFlags14Bit;
    public bool HasFlags14 => (_packedRowValueLength & HasFlags14Bit) != 0;

    public ReFsCompactContainerEntry(
        ulong containerId,
        ulong physicalStartCluster,
        ulong physicalLengthClusters,
        uint rowValueLength,
        uint flags14,
        bool hasFlags14)
    {
        ContainerId = containerId;
        PhysicalStartCluster = physicalStartCluster;
        PhysicalLengthClusters = physicalLengthClusters;
        _packedRowValueLength = (rowValueLength & ~HasFlags14Bit) | (hasFlags14 ? HasFlags14Bit : 0u);
        Flags14 = flags14;
    }
}

public sealed record ReFsTreeAudit(
    int RootIndex,
    ulong TableIdLow,
    ulong TableIdHigh,
    bool IsPhysicalAddressed,
    ulong RootLcn,
    int TotalPagesVisited,
    int InternalPages,
    int LeafPages,
    int LiveRows,
    int DeletedRows,
    int ChecksumPassed,
    int ChecksumFailed,
    byte[] RootTableDescriptorBytes,
    IReadOnlyList<string> Errors,
    ReFsAuditCompleteness Completeness = ReFsAuditCompleteness.ValidComplete);

public sealed record ReFsChecksumFailure(
    string Context,
    ulong Lcn,
    byte ChecksumType,
    string StoredHex,
    string ExpectedHex,
    string? ProbeHit);

public sealed record ReFsPhysicalBandSummary(
    ulong TotalContainers,
    ulong MappedContainerCount,
    ulong HighestMappedPhysicalContainerIndex,
    ulong ContainersAtOrAboveThreshold,
    IReadOnlyDictionary<ulong, ReFsContainerMapping> PhysicalStartClusterToContainer);

public sealed record ReFsVolumeSnapshot(
    ulong PartitionOffsetBytes,
    ulong PartitionLengthBytes,
    ReFsVbr PrimaryVbr,
    ReFsVbr BackupVbr,
    ReFsSuperblock PrimarySuperblock,
    ReFsSuperblock BackupSuperblock1,
    ReFsSuperblock BackupSuperblock2,
    IReadOnlyList<ReFsCheckpoint> Checkpoints,
    ReFsCheckpoint ActiveCheckpoint,
    IReadOnlyList<ReFsTreeAudit> Trees,
    IReadOnlyList<ReFsContainerMapping> ContainerTable7,
    IReadOnlyList<ReFsContainerMapping> ContainerTable8,
    bool ContainerTablesMatch,
    int TotalChecksumsVerified,
    int TotalChecksumsFailed,
    IReadOnlyList<ReFsChecksumFailure> ChecksumFailures,
    IReadOnlyList<string> DiagnosticNotes,
    IReadOnlySet<ulong>? VisitedSystemTreeBands = null,
    ReFsAuditCompleteness Completeness = ReFsAuditCompleteness.ValidComplete,
    IReadOnlySet<ulong>? VisitedNonRebuiltSystemBands = null,
    bool AllSuperblocksConsistent = true)
{
    public bool IsValidAndComplete =>
        Completeness == ReFsAuditCompleteness.ValidComplete
        && TotalChecksumsFailed == 0
        && ContainerTablesMatch
        && AllSuperblocksConsistent
        && AllCheckpointsStructurallyValid
        && (StandbyTrees is null || !StandbyTrees.Any(t => t.Completeness != ReFsAuditCompleteness.ValidComplete))
        && (ClusterOwnerMap is null || (!ClusterOwnerMap.BudgetExceeded && ClusterOwnerMap.OwnershipConflicts.Count == 0))
        && (NonTreeExtentAuditErrors is null || NonTreeExtentAuditErrors.Count == 0)
        && (RebuiltToNonRebuiltClusterConflicts is null || RebuiltToNonRebuiltClusterConflicts.Count == 0)
        && (CrossBandSegmentedPageErrors is null || CrossBandSegmentedPageErrors.Count == 0);

    public IReadOnlyList<ReFsTreeAudit>? StandbyTrees { get; init; }
    internal ReFsPhysicalClusterOwnerMap? ClusterOwnerMap { get; init; }
    internal IReadOnlyList<string>? NonTreeExtentAuditErrors { get; init; }
    internal List<ReFsCompactContainerEntry>? CompactContainerTable7 { get; init; }
    internal bool CompactContainerTable7SortedByCid { get; init; }
    internal Dictionary<ulong, (byte[] RawKey, byte[] RawValue)>? RetainedRawContainerRows { get; init; }
    internal IReadOnlyDictionary<int, List<ReFsBPlusPage>>? CollectedTreePages { get; init; }
    internal IReadOnlyDictionary<int, List<ulong>>? TreeVisitedPhysicalLcns { get; init; }
    internal bool AllCheckpointsStructurallyValid { get; init; } = true;
    internal IReadOnlySet<ulong>? RebuiltToNonRebuiltClusterConflicts { get; init; }
    internal IReadOnlyList<string>? CrossBandSegmentedPageErrors { get; init; }
}
