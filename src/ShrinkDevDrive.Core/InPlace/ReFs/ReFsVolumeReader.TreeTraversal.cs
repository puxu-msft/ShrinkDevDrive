using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace ShrinkDevDrive.Core.InPlace.ReFs;

public sealed partial class ReFsVolumeReader
{
    private readonly record struct VerifiedLeafKey(
        ulong Lcn0,
        ulong Lcn1,
        ulong Lcn2,
        ulong Lcn3,
        byte ChecksumType,
        ulong ChecksumValue);

    private readonly record struct VerifiedLeafInfo(
        ulong Plcn0,
        ulong Plcn1,
        ulong Plcn2,
        ulong Plcn3,
        int LiveRows,
        int DeletedRows,
        int CompactRowStart,
        int CompactRowCount,
        IReadOnlyList<ReFsPageReference>? ObjectSubtreeRefs = null,
        IReadOnlyList<(ulong PlcnStart, ulong ClusterLength)>? DecodedExtents = null);

    private static VerifiedLeafKey MakeVerifiedLeafKey(ReFsPageReference pr)
    {
        ulong ckVal = 0;
        if (pr.StoredChecksum.Length >= 8)
        {
            ckVal = BinaryPrimitives.ReadUInt64LittleEndian(pr.StoredChecksum.AsSpan(0, 8));
        }
        else if (pr.StoredChecksum.Length >= 4)
        {
            ckVal = BinaryPrimitives.ReadUInt32LittleEndian(pr.StoredChecksum.AsSpan(0, 4));
        }
        return new VerifiedLeafKey(pr.Lcn0, pr.Lcn1, pr.Lcn2, pr.Lcn3, pr.ChecksumType, ckVal);
    }

    private readonly struct BandSink
    {
        private readonly BandBitSet? _bitSet;
        private readonly HashSet<ulong>? _hashSet;

        public BandSink(BandBitSet? bitSet)
        {
            _bitSet = bitSet;
            _hashSet = null;
        }

        public BandSink(HashSet<ulong>? hashSet)
        {
            _bitSet = null;
            _hashSet = hashSet;
        }

        public void Add(ulong band)
        {
            _bitSet?.Add(band);
            _hashSet?.Add(band);
        }
    }

    private sealed class DfsFrame
    {
        public readonly ulong ParentLcn;
        public readonly byte ParentLevel;
        public readonly List<ReFsPageReference> Children;
        public int NextChildIndex;

        public DfsFrame(ulong parentLcn, byte parentLevel, List<ReFsPageReference> children)
        {
            ParentLcn = parentLcn;
            ParentLevel = parentLevel;
            Children = children;
            NextChildIndex = 0;
        }
    }

    private enum ContainerExtractionMode
    {
        None = 0,
        FullMappings = 1,
        CompactEntries = 2
    }

    private struct LevelWorkItem
    {
        public ReFsPageReference Ref;
        public int? ParentLevel;
        public int OriginalIndex;
        public ulong SortKey;
    }

    internal ReFsTreeAudit TraverseTree(
        int rootIndex,
        ReFsPageReference rootRef,
        bool isPhysicalAddressed,
        ReFsVbr vbr,
        IReadOnlyDictionary<ulong, ReFsContainerMapping> containerMap,
        List<ReFsBPlusPage>? collectedPages,
        bool collectPages,
        HashSet<ulong> visitedSystemTreeBands,
        HashSet<ulong>? visitedNonRebuiltBands,
        ref int verifiedCount,
        List<ReFsChecksumFailure> globalFailures,
        int maxPages,
        bool strictChecksumMode)
    {
        var lookup = new ContainerAddressLookup(containerMap);
        return TraverseTreeCore(
            rootIndex,
            rootRef,
            isPhysicalAddressed,
            vbr,
            lookup,
            collectedPages,
            collectPages,
            ContainerExtractionMode.None,
            fullContainerOutput: null,
            compactContainerOutput: null,
            sharedCompactScratch: null,
            retainRawRowFilter: null,
            retainedRawRows: null,
            new BandSink(visitedSystemTreeBands),
            new BandSink(visitedNonRebuiltBands),
            visitedPhysicalLcns: null,
            rebuiltPhysicalLcnCollector: null,
            rebuiltBandFilterCollector: null,
            rebuiltConflictLookup: null,
            rebuiltBandFilterLookup: null,
            crossOwnerConflicts: null,
            crossBandSegmentedErrors: null,
            checkCrossBandSegmented: false,
            ownerMap: null,
            isStandbyCheckpoint: false,
            objectTableLeafCollector: null,
            recordVerifiedLeaves: null,
            reuseVerifiedLeaves: null,
            reuseCompactSource: null,
            ref verifiedCount,
            globalFailures,
            maxPages,
            strictChecksumMode);
    }

    /// <summary>
    /// Bounded-memory streaming DFS B+ tree auditor (SR-04) with a bounded host-offset-sorted leaf batch
    /// window (LeafBatchWindowCapacity = 16,384) and parallel CRC-64 chunk verification:
    /// - Explicit DFS stack holds only O(height * fanout) references (~50 KiB) instead of O(N) BFS queues;
    /// - Active DFS path set guarantees O(height) cycle detection;
    /// - Band-granular <see cref="SparsePhysicalClusterBitset"/> provides 100% exact page &amp; physical-cluster
    ///   alias deduplication across the entire tree (NEVER silently drops tracking past 65,536 pages; returns
    ///   <see cref="ReFsAuditCompleteness.Incomplete"/> if the hard memory budget is exceeded);
    /// - Rejects 0-live-child internal pages (TreeLevel &gt; 0) as Invalid;
    /// - Feeds every resolved physical cluster into the global <see cref="ReFsPhysicalClusterOwnerMap"/> (SR-06 &amp; SR-07).
    /// </summary>
    private ReFsTreeAudit TraverseTreeCore(
        int rootIndex,
        ReFsPageReference rootRef,
        bool isPhysicalAddressed,
        ReFsVbr vbr,
        ContainerAddressLookup containerLookup,
        List<ReFsBPlusPage>? collectedPages,
        bool collectPages,
        ContainerExtractionMode containerMode,
        List<ReFsContainerMapping>? fullContainerOutput,
        List<ReFsCompactContainerEntry>? compactContainerOutput,
        List<ReFsCompactContainerEntry>? sharedCompactScratch,
        Func<ulong, uint, bool>? retainRawRowFilter,
        Dictionary<ulong, (byte[] RawKey, byte[] RawValue)>? retainedRawRows,
        BandSink visitedSystemTreeBands,
        BandSink nonRebuiltBandSink,
        List<ulong>? visitedPhysicalLcns,
        HashSet<ulong>? rebuiltPhysicalLcnCollector,
        BandBitSet? rebuiltBandFilterCollector,
        HashSet<ulong>? rebuiltConflictLookup,
        BandBitSet? rebuiltBandFilterLookup,
        HashSet<ulong>? crossOwnerConflicts,
        List<string>? crossBandSegmentedErrors,
        bool checkCrossBandSegmented,
        ReFsPhysicalClusterOwnerMap? ownerMap,
        bool isStandbyCheckpoint,
        List<ReFsPageReference>? objectTableLeafCollector,
        Dictionary<VerifiedLeafKey, VerifiedLeafInfo>? recordVerifiedLeaves,
        Dictionary<VerifiedLeafKey, VerifiedLeafInfo>? reuseVerifiedLeaves,
        List<ReFsCompactContainerEntry>? reuseCompactSource,
        ref int verifiedCount,
        List<ReFsChecksumFailure> globalFailures,
        int maxPages,
        bool strictChecksumMode)
    {
        var errors = new List<string>();
        var activePathLcns = new HashSet<ulong>();
        var seenPageKeys = new SparsePhysicalClusterBitset(MaxAliasTrackingBandsForTest, MaxAliasTrackingEntriesForTest);
        var seenPhysicalClusters = new SparsePhysicalClusterBitset(MaxAliasTrackingBandsForTest, MaxAliasTrackingEntriesForTest);
        var aliasTrackingBudgetExceeded = false;
        var dfsStack = new Stack<DfsFrame>();
        var leafBatch = new List<LevelWorkItem>(Math.Min(LeafBatchWindowCapacity, 256));

        var totalPages = 0;
        var internalPages = 0;
        var leafPages = 0;
        var liveRows = 0;
        var deletedRows = 0;
        var ckPassed = 0;
        var ckFailed = 0;
        ulong tableIdLow = 0;
        ulong tableIdHigh = 0;
        byte[] rootDesc = [];
        var cpc = vbr.ClustersPerContainer;
        var pageSize = (int)vbr.MetadataPageSizeBytes;
        var clustersPerPage = (int)vbr.ClustersPerMetadataPage;
        var hitCap = false;
        var remainingPendingAfterCap = 0;

        var slab = ArrayPool<byte>.Shared.Rent(pageSize * BatchChunkPages);
        var chunkPlcns = new ulong[BatchChunkPages * clustersPerPage];
        var chunkReadErrors = new Exception?[BatchChunkPages];
        var chunkVerifyResults = new ChecksumVerifyOutcome[BatchChunkPages];
        var localVerifiedCount = verifiedCount;

        int CountPendingInStack()
        {
            var rem = leafBatch.Count;
            foreach (var f in dfsStack)
            {
                rem += f.Children.Count - f.NextChildIndex;
            }
            return rem;
        }

        void RecordResolvedClusters(ulong pageLcn, ReadOnlySpan<ulong> plcnsSpan, ref List<string>? pageErrors)
        {
            var firstPlcn = plcnsSpan[0];
            var isContiguous4 = clustersPerPage == 4
                && plcnsSpan[1] == firstPlcn + 1
                && plcnsSpan[2] == firstPlcn + 2
                && plcnsSpan[3] == firstPlcn + 3;

            if (isContiguous4 && cpc > 0 && (firstPlcn % cpc) + 4 <= cpc)
            {
                var physAdd = seenPhysicalClusters.TryAddContiguous4(firstPlcn);
                if (physAdd == SparseBitsetAddResult.AlreadyPresent)
                {
                    (pageErrors ??= []).Add($"Root #{rootIndex}: physical cluster alias detected at PLCN 0x{firstPlcn:X} (page LCN 0x{pageLcn:X}, SR-04).");
                }
                else if (physAdd == SparseBitsetAddResult.BudgetExceeded)
                {
                    aliasTrackingBudgetExceeded = true;
                }

                if (ownerMap is not null)
                {
                    if (isStandbyCheckpoint)
                    {
                        ownerMap.ClaimStandbyTreeContiguous4(firstPlcn, rootIndex);
                    }
                    else
                    {
                        ownerMap.ClaimActiveTreeContiguous4(firstPlcn, rootIndex);
                    }
                }

                var band = firstPlcn / cpc;
                visitedSystemTreeBands.Add(band);
                nonRebuiltBandSink.Add(band);
                rebuiltBandFilterCollector?.Add(band);

                if (rebuiltConflictLookup is not null
                    && (rebuiltBandFilterLookup is null || rebuiltBandFilterLookup.Contains(band)))
                {
                    for (var c = 0; c < 4; c++)
                    {
                        if (rebuiltConflictLookup.Contains(firstPlcn + (ulong)c))
                        {
                            crossOwnerConflicts?.Add(firstPlcn + (ulong)c);
                        }
                    }
                }

                if (visitedPhysicalLcns is not null)
                {
                    for (var c = 0; c < 4; c++) visitedPhysicalLcns.Add(firstPlcn + (ulong)c);
                }
                if (rebuiltPhysicalLcnCollector is not null)
                {
                    for (var c = 0; c < 4; c++) rebuiltPhysicalLcnCollector.Add(firstPlcn + (ulong)c);
                }
                return;
            }

            var firstBand = cpc > 0 ? firstPlcn / cpc : 0UL;
            for (var c = 0; c < clustersPerPage; c++)
            {
                var plcn = plcnsSpan[c];

                // SR-04: 100% exact physical-cluster deduplication inside this tree (catches virtual->physical aliasing!)
                var physAdd = seenPhysicalClusters.TryAdd(plcn);
                if (physAdd == SparseBitsetAddResult.AlreadyPresent)
                {
                    (pageErrors ??= []).Add($"Root #{rootIndex}: physical cluster alias detected at PLCN 0x{plcn:X} (page LCN 0x{pageLcn:X}, SR-04).");
                }
                else if (physAdd == SparseBitsetAddResult.BudgetExceeded)
                {
                    aliasTrackingBudgetExceeded = true;
                }

                // SR-07: Claim cluster in global single-source physical ownership map across both Checkpoints!
                if (ownerMap is not null)
                {
                    if (isStandbyCheckpoint)
                    {
                        ownerMap.ClaimStandbyTreeCluster(plcn, rootIndex);
                    }
                    else
                    {
                        ownerMap.ClaimActiveTreeCluster(plcn, rootIndex);
                    }
                }

                if (cpc > 0)
                {
                    var band = plcn / cpc;
                    visitedSystemTreeBands.Add(band);
                    nonRebuiltBandSink.Add(band);
                    rebuiltBandFilterCollector?.Add(band);
                    if (checkCrossBandSegmented && band != firstBand)
                    {
                        var msg = $"Root #{rootIndex}: rebuilt page 0x{pageLcn:X} spans multiple physical bands ({firstBand} vs {band}); cross-band segmented pages are unsupported (SR-06).";
                        (pageErrors ??= []).Add(msg);
                        crossBandSegmentedErrors?.Add(msg);
                    }
                    if (rebuiltConflictLookup is not null
                        && (rebuiltBandFilterLookup is null || rebuiltBandFilterLookup.Contains(band))
                        && rebuiltConflictLookup.Contains(plcn))
                    {
                        crossOwnerConflicts?.Add(plcn);
                    }
                }
                else if (rebuiltConflictLookup is not null && rebuiltConflictLookup.Contains(plcn))
                {
                    crossOwnerConflicts?.Add(plcn);
                }
                visitedPhysicalLcns?.Add(plcn);
                rebuiltPhysicalLcnCollector?.Add(plcn);
            }
        }

        bool TryTrackPageVisit(ulong lcn, ulong? parentLcn)
        {
            if (activePathLcns.Contains(lcn))
            {
                errors.Add(parentLcn.HasValue
                    ? $"Root #{rootIndex}: cycle detected from parent 0x{parentLcn.Value:X} back to ancestor LCN 0x{lcn:X}."
                    : $"Root #{rootIndex}: cycle detected at LCN 0x{lcn:X}.");
                return false;
            }

            // SR-04: 100% exact sparse-bitset alias tracking (never silently drop tracking past 65,536 pages!)
            var addRes = seenPageKeys.TryAdd(lcn);
            if (addRes == SparseBitsetAddResult.AlreadyPresent)
            {
                errors.Add(parentLcn.HasValue
                    ? $"Root #{rootIndex}: duplicate/aliased child reference to LCN 0x{lcn:X} from parent 0x{parentLcn.Value:X}."
                    : $"Root #{rootIndex}: duplicate/aliased page reference to LCN 0x{lcn:X}.");
                return false;
            }
            if (addRes == SparseBitsetAddResult.BudgetExceeded)
            {
                aliasTrackingBudgetExceeded = true;
                hitCap = true;
                return false;
            }
            return true;
        }

        void FlushLeafBatch()
        {
            if (leafBatch.Count == 0)
            {
                return;
            }

            var processCount = leafBatch.Count;
            if (maxPages > 0 && totalPages + processCount > maxPages)
            {
                processCount = Math.Max(0, maxPages - totalPages);
                hitCap = true;
                remainingPendingAfterCap += leafBatch.Count - processCount;
            }

            if (processCount == 0)
            {
                leafBatch.Clear();
                return;
            }

            // Trim batch if capped before sorting so we process exact logical prefix
            if (processCount < leafBatch.Count)
            {
                leafBatch.RemoveRange(processCount, leafBatch.Count - processCount);
            }

            if (leafBatch.Count > 1)
            {
                leafBatch.Sort((a, b) =>
                {
                    var cmp = a.SortKey.CompareTo(b.SortKey);
                    return cmp != 0 ? cmp : a.OriginalIndex.CompareTo(b.OriginalIndex);
                });
            }

            var batchCollectedPages = collectPages && collectedPages is not null ? new ReFsBPlusPage?[processCount] : null;
            var batchFullContainers = containerMode == ContainerExtractionMode.FullMappings ? new List<ReFsContainerMapping>?[processCount] : null;
            var useFlatCompactScratch = containerMode == ContainerExtractionMode.CompactEntries;
            var batchCompactScratch = useFlatCompactScratch ? (sharedCompactScratch ?? new List<ReFsCompactContainerEntry>()) : null;
            batchCompactScratch?.Clear();
            var batchCompactRanges = useFlatCompactScratch ? new (int Start, int Count)[processCount] : null;
            var batchErrors = new List<string>?[processCount];
            var batchFailures = new ReFsChecksumFailure?[processCount];
            var batchLeafMeta = recordVerifiedLeaves is not null
                ? new (VerifiedLeafKey Key, ulong P0, ulong P1, ulong P2, ulong P3, int Live, int Del, bool Valid, List<ReFsPageReference>? SubRefs, List<(ulong PlcnStart, ulong Len)>? Extents)?[processCount]
                : null;
            List<(ReFsPageReference Ref, byte ParentLevel)>? unexpectedChildSlot = null;

            for (var chunkStart = 0; chunkStart < leafBatch.Count; chunkStart += BatchChunkPages)
            {
                var chunkLen = Math.Min(BatchChunkPages, leafBatch.Count - chunkStart);

                // Phase 1: Sequential I/O in ascending host-file / PLCN order into pooled 1 MiB slab
                for (var k = 0; k < chunkLen; k++)
                {
                    var item = leafBatch[chunkStart + k];
                    chunkReadErrors[k] = null;
                    try
                    {
                        ResolveAndReadPageBytes(
                            item.Ref,
                            isPhysicalAddressed,
                            vbr,
                            containerLookup,
                            slab.AsSpan(k * pageSize, pageSize),
                            chunkPlcns.AsSpan(k * clustersPerPage, clustersPerPage),
                            strictZeroComponentReject: strictChecksumMode);
                    }
                    catch (Exception ex)
                    {
                        chunkReadErrors[k] = ex;
                    }
                }

                // Phase 2: Parallel CPU CRC-64 verification
                var allowProbe = !strictChecksumMode;
                if (chunkLen >= ParallelChecksumMinBatch)
                {
                    Parallel.For(0, chunkLen, k =>
                    {
                        if (chunkReadErrors[k] is not null) return;
                        var item = leafBatch[chunkStart + k];
                        chunkVerifyResults[k] = VerifyExternalChecksum(
                            $"MSB+@{item.Ref.Lcn0:X}",
                            item.Ref.Lcn0,
                            slab.AsSpan(k * pageSize, pageSize),
                            item.Ref,
                            allowDiagnosticProbeFallback: allowProbe);
                    });
                }
                else
                {
                    for (var k = 0; k < chunkLen; k++)
                    {
                        if (chunkReadErrors[k] is not null) continue;
                        var item = leafBatch[chunkStart + k];
                        chunkVerifyResults[k] = VerifyExternalChecksum(
                            $"MSB+@{item.Ref.Lcn0:X}",
                            item.Ref.Lcn0,
                            slab.AsSpan(k * pageSize, pageSize),
                            item.Ref,
                            allowDiagnosticProbeFallback: allowProbe);
                    }
                }

                // Phase 3: Parse & validate pages on calling thread
                for (var k = 0; k < chunkLen; k++)
                {
                    var item = leafBatch[chunkStart + k];
                    var origIdx = item.OriginalIndex;

                    if (chunkReadErrors[k] is { } readEx)
                    {
                        (batchErrors[origIdx] ??= []).Add($"Root #{rootIndex}: failed reading LCN 0x{item.Ref.Lcn0:X}: {readEx.Message}");
                        continue;
                    }

                    var plcnsSpan = chunkPlcns.AsSpan(k * clustersPerPage, clustersPerPage);
                    RecordResolvedClusters(item.Ref.Lcn0, plcnsSpan, ref batchErrors[origIdx]);

                    var verify = chunkVerifyResults[k];
                    if (verify.Failure is not null)
                    {
                        ckFailed++;
                        batchFailures[origIdx] = verify.Failure;
                    }
                    else
                    {
                        ckPassed++;
                        localVerifiedCount++;
                    }

                    var raw = slab.AsSpan(k * pageSize, pageSize);
                    totalPages++;
                    var liveBefore = liveRows;
                    var delBefore = deletedRows;
                    var isValidLeaf = false;
                    List<ReFsPageReference>? leafSubRefs = null;
                    List<(ulong PlcnStart, ulong Len)>? leafExtents = null;

                    if (batchCollectedPages is not null)
                    {
                        var page = ParseFullBPlusPage(item.Ref, isPhysicalAddressed, raw, plcnsSpan.ToArray(), verify.IsValid, verify.Note);
                        if (page.StructuralErrors is { Count: > 0 })
                        {
                            var errList = batchErrors[origIdx] ??= [];
                            foreach (var se in page.StructuralErrors) errList.Add($"Root #{rootIndex}: {se}");
                        }
                        if (item.ParentLevel.HasValue && page.TreeLevel >= item.ParentLevel.Value)
                        {
                            (batchErrors[origIdx] ??= []).Add($"Root #{rootIndex}: child LCN 0x{item.Ref.Lcn0:X} TreeLevel ({page.TreeLevel}) >= parent TreeLevel ({item.ParentLevel.Value}).");
                        }
                        batchCollectedPages[origIdx] = page;
                        if (page.TreeLevel == 0)
                        {
                            leafPages++;
                            isValidLeaf = verify.Failure is null && (batchErrors[origIdx] is null || batchErrors[origIdx]!.Count == 0);
                            foreach (var row in page.Rows)
                            {
                                if (row.IsDeleted) deletedRows++;
                                else liveRows++;
                            }
                            if (batchFullContainers is not null)
                            {
                                var list = new List<ReFsContainerMapping>(page.Rows.Count);
                                ExtractFullContainerRowsFromSpan(raw, item.Ref.Lcn0, list);
                                batchFullContainers[origIdx] = list;
                            }
                            else if (batchCompactScratch is not null && batchCompactRanges is not null)
                            {
                                var start = batchCompactScratch.Count;
                                ExtractCompactContainerRowsFromSpan(raw, cpc, batchCompactScratch, retainRawRowFilter, retainedRawRows);
                                batchCompactRanges[origIdx] = (start, batchCompactScratch.Count - start);
                            }
                        }
                        else
                        {
                            internalPages++;
                            (batchErrors[origIdx] ??= []).Add($"Root #{rootIndex}: expected leaf page under Level-1 parent, found TreeLevel={page.TreeLevel} at LCN 0x{item.Ref.Lcn0:X}.");
                        }
                    }
                    else
                    {
                        List<ReFsContainerMapping>? dummyFull = null;
                        ref var fullSlotRef = ref (batchFullContainers is not null ? ref batchFullContainers[origIdx] : ref dummyFull);
                        var compactStart = batchCompactScratch?.Count ?? 0;
                        var leavesBefore = leafPages;
                        unexpectedChildSlot = null;
                        var captureLeafHints = rootIndex == 0 && batchLeafMeta is not null;
                        if (captureLeafHints)
                        {
                            leafSubRefs = new List<ReFsPageReference>();
                            leafExtents = new List<(ulong PlcnStart, ulong Len)>();
                        }
                        ParseStreamingPage(
                            rootIndex,
                            item.Ref,
                            item.ParentLevel,
                            isRootSlot: false,
                            raw,
                            cpc,
                            containerMode,
                            retainRawRowFilter,
                            retainedRawRows,
                            ref tableIdLow,
                            ref tableIdHigh,
                            ref rootDesc,
                            ref internalPages,
                            ref leafPages,
                            ref liveRows,
                            ref deletedRows,
                            ref batchErrors[origIdx],
                            ref unexpectedChildSlot,
                            ref fullSlotRef,
                            batchCompactScratch,
                            objectTableLeafCollector,
                            ownerMap,
                            vbr,
                            containerLookup,
                            isStandbyCheckpoint,
                            strictChecksumMode,
                            leafSubRefs,
                            leafExtents);
                        isValidLeaf = leafPages > leavesBefore
                            && verify.Failure is null
                            && (batchErrors[origIdx] is null || batchErrors[origIdx]!.Count == 0);
                        if (batchCompactScratch is not null && batchCompactRanges is not null)
                        {
                            var added = batchCompactScratch.Count - compactStart;
                            if (added > 0) batchCompactRanges[origIdx] = (compactStart, added);
                        }
                    }

                    if (batchLeafMeta is not null && isValidLeaf)
                    {
                        var p0 = plcnsSpan[0];
                        var p1 = clustersPerPage > 1 ? plcnsSpan[1] : p0;
                        var p2 = clustersPerPage > 2 ? plcnsSpan[2] : p0;
                        var p3 = clustersPerPage > 3 ? plcnsSpan[3] : p0;
                        batchLeafMeta[origIdx] = (
                            MakeVerifiedLeafKey(item.Ref),
                            p0,
                            p1,
                            p2,
                            p3,
                            liveRows - liveBefore,
                            deletedRows - delBefore,
                            true,
                            leafSubRefs is { Count: > 0 } ? leafSubRefs : null,
                            leafExtents is { Count: > 0 } ? leafExtents : null);
                    }
                }
            }

            // Commit batch outputs in exact logical OriginalIndex order!
            var committedCompactStarts = batchLeafMeta is not null && batchCompactRanges is not null
                ? new int[processCount]
                : null;
            if (batchCompactScratch is not null && batchCompactRanges is not null && batchCompactScratch.Count > 0 && compactContainerOutput is not null)
            {
                var totalBatchCompact = 0;
                for (var idx = 0; idx < processCount; idx++) totalBatchCompact += batchCompactRanges[idx].Count;
                if (totalBatchCompact > 0)
                {
                    var dstBase = compactContainerOutput.Count;
                    CollectionsMarshal.SetCount(compactContainerOutput, dstBase + totalBatchCompact);
                    var dstSpan = CollectionsMarshal.AsSpan(compactContainerOutput);
                    var srcSpan = CollectionsMarshal.AsSpan(batchCompactScratch);
                    var writePos = dstBase;
                    for (var idx = 0; idx < processCount; idx++)
                    {
                        if (committedCompactStarts is not null) committedCompactStarts[idx] = writePos;
                        var (start, count) = batchCompactRanges[idx];
                        if (count > 0)
                        {
                            srcSpan.Slice(start, count).CopyTo(dstSpan.Slice(writePos, count));
                            writePos += count;
                        }
                    }
                }
            }

            for (var idx = 0; idx < processCount; idx++)
            {
                if (batchFailures[idx] is { } f) globalFailures.Add(f);
                if (batchErrors[idx] is { } errs) errors.AddRange(errs);
                if (batchCollectedPages is not null && batchCollectedPages[idx] is { } cp) collectedPages!.Add(cp);
                if (batchFullContainers is not null && batchFullContainers[idx] is { } fc) fullContainerOutput!.AddRange(fc);
                if (batchLeafMeta is not null && batchLeafMeta[idx] is { Valid: true } meta)
                {
                    var cStart = committedCompactStarts is not null ? committedCompactStarts[idx] : 0;
                    var cCount = batchCompactRanges is not null ? batchCompactRanges[idx].Count : 0;
                    recordVerifiedLeaves![meta.Key] = new VerifiedLeafInfo(
                        meta.P0, meta.P1, meta.P2, meta.P3,
                        meta.Live, meta.Del, cStart, cCount,
                        meta.SubRefs, meta.Extents);
                }
            }

            leafBatch.Clear();
        }

        // Helper to read & process a single root or internal node on the DFS spine (height <= ~4!)
        List<ReFsPageReference>? ReadSingleSpinePage(ReFsPageReference pageRef, int? parentLevel, bool isRootSlot, out byte resolvedTreeLevel)
        {
            resolvedTreeLevel = 0;
            var rawSpan = slab.AsSpan(0, pageSize);
            var plcnSpan = chunkPlcns.AsSpan(0, clustersPerPage);

            try
            {
                ResolveAndReadPageBytes(
                    pageRef,
                    isPhysicalAddressed,
                    vbr,
                    containerLookup,
                    rawSpan,
                    plcnSpan,
                    strictZeroComponentReject: strictChecksumMode);
            }
            catch (Exception ex)
            {
                errors.Add($"Root #{rootIndex}: failed reading LCN 0x{pageRef.Lcn0:X}: {ex.Message}");
                return null;
            }

            List<string>? pageErrors = null;
            RecordResolvedClusters(pageRef.Lcn0, plcnSpan, ref pageErrors);

            var verify = VerifyExternalChecksum(
                $"MSB+@{pageRef.Lcn0:X}",
                pageRef.Lcn0,
                rawSpan,
                pageRef,
                allowDiagnosticProbeFallback: !strictChecksumMode);
            if (verify.Failure is not null)
            {
                ckFailed++;
                globalFailures.Add(verify.Failure);
            }
            else
            {
                ckPassed++;
                localVerifiedCount++;
            }

            totalPages++;

            List<ReFsPageReference>? childRefs = null;
            if (collectPages && collectedPages is not null)
            {
                var page = ParseFullBPlusPage(pageRef, isPhysicalAddressed, rawSpan, plcnSpan.ToArray(), verify.IsValid, verify.Note);
                if (page.StructuralErrors is { Count: > 0 })
                {
                    foreach (var se in page.StructuralErrors) (pageErrors ??= []).Add($"Root #{rootIndex}: {se}");
                }
                if (parentLevel.HasValue && page.TreeLevel >= parentLevel.Value)
                {
                    (pageErrors ??= []).Add($"Root #{rootIndex}: child LCN 0x{pageRef.Lcn0:X} TreeLevel ({page.TreeLevel}) >= parent TreeLevel ({parentLevel.Value}).");
                }
                if (isRootSlot)
                {
                    tableIdLow = page.Header.TableIdLow;
                    tableIdHigh = page.Header.TableIdHigh;
                    rootDesc = page.TableDescriptorBytes;
                }

                collectedPages.Add(page);
                resolvedTreeLevel = page.TreeLevel;

                if (page.TreeLevel == 0)
                {
                    leafPages++;
                    foreach (var row in page.Rows)
                    {
                        if (row.IsDeleted) deletedRows++;
                        else liveRows++;
                    }
                    if (containerMode == ContainerExtractionMode.FullMappings && fullContainerOutput is not null)
                    {
                        ExtractFullContainerRowsFromSpan(rawSpan, pageRef.Lcn0, fullContainerOutput);
                    }
                    else if (containerMode == ContainerExtractionMode.CompactEntries && compactContainerOutput is not null)
                    {
                        ExtractCompactContainerRowsFromSpan(rawSpan, cpc, compactContainerOutput, retainRawRowFilter, retainedRawRows);
                    }
                }
                else
                {
                    internalPages++;
                    childRefs = new List<ReFsPageReference>(page.Rows.Count);
                    foreach (var row in page.Rows)
                    {
                        if (row.IsDeleted)
                        {
                            deletedRows++;
                            continue;
                        }
                        liveRows++;
                        if (row.Value.Length < 0x28)
                        {
                            (pageErrors ??= []).Add($"Root #{rootIndex}: internal page LCN 0x{pageRef.Lcn0:X} row {row.RowIndex} has short child value length ({row.Value.Length} < 40).");
                            continue;
                        }
                        var childRef = ParsePageReference(row.Value, 0, row.Value.Length);
                        if (childRef.IsEmpty)
                        {
                            (pageErrors ??= []).Add($"Root #{rootIndex}: internal page LCN 0x{pageRef.Lcn0:X} row {row.RowIndex} has empty child page reference.");
                            continue;
                        }
                        childRefs.Add(childRef);
                    }
                    // SR-04: Internal page (TreeLevel > 0) with 0 live child references MUST be marked Invalid!
                    if (childRefs.Count == 0)
                    {
                        (pageErrors ??= []).Add($"Root #{rootIndex}: internal page LCN 0x{pageRef.Lcn0:X} (TreeLevel={page.TreeLevel}) contains zero live child references.");
                    }
                }
            }
            else
            {
                List<(ReFsPageReference Ref, byte ParentLevel)>? streamChildren = null;
                List<ReFsContainerMapping>? fullSlot = null;
                ParseStreamingPage(
                    rootIndex,
                    pageRef,
                    parentLevel,
                    isRootSlot,
                    rawSpan,
                    cpc,
                    containerMode,
                    retainRawRowFilter,
                    retainedRawRows,
                    ref tableIdLow,
                    ref tableIdHigh,
                    ref rootDesc,
                    ref internalPages,
                    ref leafPages,
                    ref liveRows,
                    ref deletedRows,
                    ref pageErrors,
                    ref streamChildren,
                    ref fullSlot,
                    compactContainerOutput,
                    objectTableLeafCollector,
                    ownerMap,
                    vbr,
                    containerLookup,
                    isStandbyCheckpoint,
                    strictChecksumMode,
                    leafSubtreeCapture: null,
                    leafExtentCapture: null);

                if (fullSlot is not null && fullContainerOutput is not null)
                {
                    fullContainerOutput.AddRange(fullSlot);
                }

                if (streamChildren is not null)
                {
                    resolvedTreeLevel = streamChildren.Count > 0 ? streamChildren[0].ParentLevel : (byte)1;
                    childRefs = new List<ReFsPageReference>(streamChildren.Count);
                    foreach (var sc in streamChildren) childRefs.Add(sc.Ref);
                }
            }

            if (pageErrors is not null)
            {
                errors.AddRange(pageErrors);
            }

            return childRefs;
        }

        try
        {
            if (!rootRef.IsEmpty)
            {
                if (maxPages > 0 && totalPages >= maxPages)
                {
                    hitCap = true;
                    remainingPendingAfterCap = 1;
                }
                else if (TryTrackPageVisit(rootRef.Lcn0, parentLcn: null))
                {
                    activePathLcns.Add(rootRef.Lcn0);
                    var rootChildren = ReadSingleSpinePage(rootRef, parentLevel: null, isRootSlot: true, out var rootLevel);
                    if (rootChildren is { Count: > 0 } && rootLevel > 0)
                    {
                        dfsStack.Push(new DfsFrame(rootRef.Lcn0, rootLevel, rootChildren));
                    }
                    else
                    {
                        activePathLcns.Remove(rootRef.Lcn0);
                    }
                }
            }

            while (dfsStack.Count > 0 && !hitCap)
            {
                var frame = dfsStack.Peek();
                if (frame.NextChildIndex >= frame.Children.Count)
                {
                    dfsStack.Pop();
                    activePathLcns.Remove(frame.ParentLcn);
                    continue;
                }

                // Fast bounded-memory leaf batcher for Level-1 frames whose children are all leaves!
                if (frame.ParentLevel == 1)
                {
                    var siblingSeen = new HashSet<ulong>(frame.Children.Count);
                    while (frame.NextChildIndex < frame.Children.Count)
                    {
                        var childRef = frame.Children[frame.NextChildIndex++];
                        if (childRef.IsEmpty)
                        {
                            errors.Add($"Root #{rootIndex}: encountered empty child page reference under parent 0x{frame.ParentLcn:X}.");
                            continue;
                        }
                        if (!siblingSeen.Add(childRef.Lcn0))
                        {
                            errors.Add($"Root #{rootIndex}: duplicate child reference to LCN 0x{childRef.Lcn0:X} within parent 0x{frame.ParentLcn:X}.");
                            continue;
                        }
                        if (!TryTrackPageVisit(childRef.Lcn0, frame.ParentLcn))
                        {
                            continue;
                        }

                        // SR-04 COW Merkle Leaf Reuse (Standby only): if this exact 48-byte PageReference (LCN0..3 + CRC-64)
                        // was ALREADY read, CRC-64 verified, and structurally validated as a valid leaf in Active Root #rootIndex,
                        // enforce Standby physical-cluster alias + ownership checks in O(1) without redundant disk re-reads!
                        if (reuseVerifiedLeaves is not null
                            && reuseVerifiedLeaves.TryGetValue(MakeVerifiedLeafKey(childRef), out var reusedLeaf))
                        {
                            if (leafBatch.Count > 0)
                            {
                                FlushLeafBatch();
                                if (hitCap) break;
                            }
                            if (maxPages > 0 && totalPages >= maxPages)
                            {
                                hitCap = true;
                                remainingPendingAfterCap++;
                                break;
                            }

                            chunkPlcns[0] = reusedLeaf.Plcn0;
                            if (clustersPerPage > 1) chunkPlcns[1] = reusedLeaf.Plcn1;
                            if (clustersPerPage > 2) chunkPlcns[2] = reusedLeaf.Plcn2;
                            if (clustersPerPage > 3) chunkPlcns[3] = reusedLeaf.Plcn3;
                            List<string>? reuseErrs = null;
                            RecordResolvedClusters(childRef.Lcn0, chunkPlcns.AsSpan(0, clustersPerPage), ref reuseErrs);
                            if (reuseErrs is not null) errors.AddRange(reuseErrs);

                            totalPages++;
                            leafPages++;
                            liveRows += reusedLeaf.LiveRows;
                            deletedRows += reusedLeaf.DeletedRows;
                            ckPassed++;
                            localVerifiedCount++;

                            if (compactContainerOutput is not null
                                && reuseCompactSource is not null
                                && reusedLeaf.CompactRowCount > 0)
                            {
                                var dstBase = compactContainerOutput.Count;
                                CollectionsMarshal.SetCount(compactContainerOutput, dstBase + reusedLeaf.CompactRowCount);
                                CollectionsMarshal.AsSpan(reuseCompactSource)
                                    .Slice(reusedLeaf.CompactRowStart, reusedLeaf.CompactRowCount)
                                    .CopyTo(CollectionsMarshal.AsSpan(compactContainerOutput).Slice(dstBase, reusedLeaf.CompactRowCount));
                            }
                            if (objectTableLeafCollector is not null && reusedLeaf.ObjectSubtreeRefs is { Count: > 0 })
                            {
                                objectTableLeafCollector.AddRange(reusedLeaf.ObjectSubtreeRefs);
                            }
                            if (ownerMap is not null && reusedLeaf.DecodedExtents is { Count: > 0 })
                            {
                                foreach (var (plcnStart, lenCl) in reusedLeaf.DecodedExtents)
                                {
                                    ownerMap.RecordNonTreeExtentRange(plcnStart, lenCl, isStandbyCheckpoint);
                                }
                            }
                            continue;
                        }

                        var sortKey = ResolvePageSortKey(childRef.Lcn0, isPhysicalAddressed, vbr, containerLookup);
                        leafBatch.Add(new LevelWorkItem
                        {
                            Ref = childRef,
                            ParentLevel = frame.ParentLevel,
                            OriginalIndex = leafBatch.Count,
                            SortKey = sortKey
                        });

                        if (leafBatch.Count >= LeafBatchWindowCapacity)
                        {
                            FlushLeafBatch();
                            if (hitCap) break;
                        }
                    }

                    if (!hitCap)
                    {
                        dfsStack.Pop();
                        activePathLcns.Remove(frame.ParentLcn);
                    }
                    continue;
                }

                // Internal spine child (ParentLevel >= 2): keep accumulating leaves up to LeafBatchWindowCapacity
                // so multi-subtree leaves (e.g., MedAlloc/ContAlloc/Object) sort together in one forward disk sweep!
                if (maxPages > 0 && totalPages + leafBatch.Count >= maxPages)
                {
                    FlushLeafBatch();
                    hitCap = true;
                    break;
                }

                var nextChild = frame.Children[frame.NextChildIndex++];
                if (nextChild.IsEmpty)
                {
                    errors.Add($"Root #{rootIndex}: encountered empty child page reference under parent 0x{frame.ParentLcn:X}.");
                    continue;
                }
                if (!TryTrackPageVisit(nextChild.Lcn0, frame.ParentLcn))
                {
                    continue;
                }

                activePathLcns.Add(nextChild.Lcn0);
                var grandChildren = ReadSingleSpinePage(nextChild, parentLevel: frame.ParentLevel, isRootSlot: false, out var childLevel);
                if (grandChildren is { Count: > 0 } && childLevel > 0 && childLevel < frame.ParentLevel)
                {
                    dfsStack.Push(new DfsFrame(nextChild.Lcn0, childLevel, grandChildren));
                }
                else
                {
                    activePathLcns.Remove(nextChild.Lcn0);
                }
            }

            if (!hitCap && leafBatch.Count > 0)
            {
                FlushLeafBatch();
            }

            if (hitCap)
            {
                remainingPendingAfterCap += CountPendingInStack();
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(slab);
        }

        verifiedCount = localVerifiedCount;

        ReFsAuditCompleteness treeCompleteness;
        if (ckFailed > 0 || errors.Count > 0)
        {
            treeCompleteness = ReFsAuditCompleteness.Invalid;
        }
        else if (aliasTrackingBudgetExceeded)
        {
            errors.Add($"Root #{rootIndex}: exact sparse-bitset alias tracking exceeded hard memory/entry budget; cannot certify ValidComplete (SR-04).");
            treeCompleteness = ReFsAuditCompleteness.Incomplete;
        }
        else if (hitCap && remainingPendingAfterCap > 0)
        {
            errors.Add($"Root #{rootIndex}: tree traversal incomplete (capped at {maxPages} pages with {remainingPendingAfterCap} queued).");
            treeCompleteness = ReFsAuditCompleteness.Incomplete;
        }
        else
        {
            treeCompleteness = ReFsAuditCompleteness.ValidComplete;
        }

        return new ReFsTreeAudit(
            RootIndex: rootIndex,
            TableIdLow: tableIdLow,
            TableIdHigh: tableIdHigh,
            IsPhysicalAddressed: isPhysicalAddressed,
            RootLcn: rootRef.Lcn0,
            TotalPagesVisited: totalPages,
            InternalPages: internalPages,
            LeafPages: leafPages,
            LiveRows: liveRows,
            DeletedRows: deletedRows,
            ChecksumPassed: ckPassed,
            ChecksumFailed: ckFailed,
            RootTableDescriptorBytes: rootDesc,
            Errors: errors,
            Completeness: treeCompleteness);
    }

    private ulong ResolvePageSortKey(
        ulong lcn0,
        bool isPhysicalAddressed,
        ReFsVbr vbr,
        in ContainerAddressLookup containerLookup)
    {
        ulong plcn0;
        if (isPhysicalAddressed)
        {
            plcn0 = lcn0;
        }
        else
        {
            var cid = lcn0 >> vbr.ContainerShift;
            if (!containerLookup.TryGetPhysicalStartCluster(cid, out var physStart))
            {
                return ulong.MaxValue;
            }
            plcn0 = physStart + (lcn0 & vbr.ContainerClusterMask);
        }

        if (_hostOffsetResolver is not null && plcn0 < vbr.TotalClusters)
        {
            var volOff = plcn0 * vbr.BytesPerCluster;
            if (volOff < _partitionLengthBytes
                && _hostOffsetResolver.TryGetHostFileOffset(_partitionOffsetBytes + volOff, out var hostOffset))
            {
                return hostOffset;
            }
        }

        return plcn0;
    }

}
