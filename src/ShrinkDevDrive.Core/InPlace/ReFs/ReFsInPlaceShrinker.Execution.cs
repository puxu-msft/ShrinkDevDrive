using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.InteropServices;
using ShrinkDevDrive.Core.InPlace.Gpt;
using ShrinkDevDrive.Core.InPlace.Vhdx;
using ShrinkDevDrive.Core.Ipc;
using ShrinkDevDrive.Core.Native;

namespace ShrinkDevDrive.Core.InPlace.ReFs;

public sealed partial class ReFsInPlaceShrinker
{
    internal static bool IsLogicalZeroUnallocatedBatState(VhdxBatPayloadState state)
        => state is VhdxBatPayloadState.NotPresent or VhdxBatPayloadState.Zero or VhdxBatPayloadState.Unmapped;

    /// <summary>
    /// Copies one 64 MiB ReFS container band in sparse-aware 4 MiB chunks clipped to VHDX payload block boundaries.
    /// When the destination VHDX payload block was unallocated logical-zero (NotPresent/Zero/Unmapped) at the start
    /// of this container copy, any all-zero chunk is skipped without allocating a host 32 MiB block or rewriting
    /// freshly zero-filled tail bytes. Pre-existing FullyPresent destination blocks always receive explicit zero
    /// writes (with their pre-image already protected in the WAL) so byte-level correctness is 100% preserved.
    /// </summary>
    internal static (ulong LogicalBytesProcessed, ulong SkippedZeroWriteBytes, ulong ActualWriteBytes) CopyContainerBandWithSparseZeroSkip(
        IVirtualBlockDevice device,
        ulong srcDiskOffset,
        ulong dstDiskOffset,
        ulong totalBandBytes,
        byte[] copyBuffer,
        Action? checkPauseOrCancel = null)
    {
        ArgumentNullException.ThrowIfNull(device);
        ArgumentNullException.ThrowIfNull(copyBuffer);
        if (copyBuffer.Length == 0)
        {
            throw new ArgumentException("Copy buffer must be non-empty.", nameof(copyBuffer));
        }

        if (totalBandBytes == 0)
        {
            return (0UL, 0UL, 0UL);
        }

        var journaledDevice = device as JournaledVhdxDevice;
        var vhdx = device as VhdxRawDisk ?? journaledDevice?.UnderlyingVhdx;

        ulong logicalBytesProcessed = 0;
        ulong skippedZeroWriteBytes = 0;
        ulong actualWriteBytes = 0;

        if (vhdx is null)
        {
            for (ulong off = 0; off < totalBandBytes; off += (ulong)copyBuffer.Length)
            {
                checkPauseOrCancel?.Invoke();
                var len = (int)Math.Min((ulong)copyBuffer.Length, totalBandBytes - off);
                var slice = copyBuffer.AsSpan(0, len);
                device.Read(srcDiskOffset + off, slice);
                device.Write(dstDiskOffset + off, slice);
                logicalBytesProcessed += (ulong)len;
                actualWriteBytes += (ulong)len;
            }
            return (logicalBytesProcessed, skippedZeroWriteBytes, actualWriteBytes);
        }

        var blockSize = (ulong)vhdx.BlockSizeBytes;
        var firstDstBlk = dstDiskOffset / blockSize;
        var lastDstBlk = checked(dstDiskOffset + totalBandBytes - 1) / blockSize;
        var dstBlockCount = checked((int)(lastDstBlk - firstDstBlk + 1));
        var dstBlockInitiallyUnallocatedZero = new bool[dstBlockCount];
        for (var bi = 0; bi < dstBlockCount; bi++)
        {
            var mapping = vhdx.GetPayloadBlockMapping(firstDstBlk + (ulong)bi);
            dstBlockInitiallyUnallocatedZero[bi] = IsLogicalZeroUnallocatedBatState(mapping.State);
        }

        ulong offset = 0;
        while (offset < totalBandBytes)
        {
            checkPauseOrCancel?.Invoke();

            var curSrc = srcDiskOffset + offset;
            var curDst = dstDiskOffset + offset;
            var remBand = totalBandBytes - offset;
            var remDstBlk = blockSize - (curDst % blockSize);
            var remSrcBlk = blockSize - (curSrc % blockSize);
            var subLen = (int)Math.Min(Math.Min(remBand, (ulong)copyBuffer.Length), Math.Min(remDstBlk, remSrcBlk));

            var dstBlkIdx = curDst / blockSize;
            var dstCanSkipZero = dstBlockInitiallyUnallocatedZero[dstBlkIdx - firstDstBlk];
            var srcMapping = vhdx.GetPayloadBlockMapping(curSrc / blockSize);
            var srcIsUnallocatedZero = IsLogicalZeroUnallocatedBatState(srcMapping.State);

            if (srcIsUnallocatedZero)
            {
                if (dstCanSkipZero)
                {
                    skippedZeroWriteBytes += (ulong)subLen;
                }
                else
                {
                    var slice = copyBuffer.AsSpan(0, subLen);
                    slice.Clear();
                    if (journaledDevice is not null)
                    {
                        journaledDevice.WritePreJournaled(curDst, slice);
                    }
                    else
                    {
                        device.Write(curDst, slice);
                    }
                    actualWriteBytes += (ulong)subLen;
                }
            }
            else
            {
                var slice = copyBuffer.AsSpan(0, subLen);
                device.Read(curSrc, slice);
                if (dstCanSkipZero && slice.IndexOfAnyExcept((byte)0) < 0)
                {
                    skippedZeroWriteBytes += (ulong)subLen;
                }
                else
                {
                    if (journaledDevice is not null)
                    {
                        journaledDevice.WritePreJournaled(curDst, slice);
                    }
                    else
                    {
                        device.Write(curDst, slice);
                    }
                    actualWriteBytes += (ulong)subLen;
                }
            }

            offset += (ulong)subLen;
            logicalBytesProcessed += (ulong)subLen;
        }

        return (logicalBytesProcessed, skippedZeroWriteBytes, actualWriteBytes);
    }

    /// <summary>
    /// Executes the full ReFS 3.14 + GPT in-place shrink directly on an IVirtualBlockDevice
    /// (used both by ShrinkVhdx and by offline MemoryBlockDevice dry-run verification against real snapshots).
    /// </summary>
    public ReFsInPlaceShrinkResult ShrinkReFsAndGptOnDevice(
        IVirtualBlockDevice device,
        ulong targetVirtualDiskSizeBytes,
        bool reclaimExcessMetadataPools = true,
        Action<string>? faultInjectionHook = null,
        List<string>? externalNotes = null,
        IProgress<ReFsInPlaceShrinkProgress>? progress = null,
        CancellationToken cancellationToken = default)
        => ShrinkReFsAndGptOnDeviceInternal(
            device,
            targetVirtualDiskSizeBytes,
            reclaimExcessMetadataPools,
            faultInjectionHook,
            externalNotes,
            progress,
            progressScaleMaxForReloc: 70.0,
            cancellationToken).Result;

    private (ReFsInPlaceShrinkResult Result, HashSet<ulong> ProvablyFreeBands, ulong PartitionOffsetBytes, ulong BytesPerContainer) ShrinkReFsAndGptOnDeviceInternal(
        IVirtualBlockDevice device,
        ulong targetVirtualDiskSizeBytes,
        bool reclaimExcessMetadataPools,
        Action<string>? faultInjectionHook,
        List<string>? externalNotes,
        IProgress<ReFsInPlaceShrinkProgress>? progress,
        double progressScaleMaxForReloc,
        CancellationToken cancellationToken,
        Stage1CheckpointCoordinator? checkpointCoordinator = null,
        PreparedOfflineShrinkAudit? preparedAudit = null)
    {
        var notes = externalNotes ?? [];
        if (checkpointCoordinator is null)
        {
            cancellationToken.ThrowIfCancellationRequested();
        }

        GptDiskLayout gpt;
        ReFsVolumeReader reader;
        ReFsVolumeSnapshot snap;
        ReFsInPlaceShrinkPlan plan;
        ComputedRelocationModel computed;

        if (preparedAudit is not null && preparedAudit.Computed is not null)
        {
            Interlocked.Increment(ref _preWriteAuditReuseCount);
            gpt = preparedAudit.Gpt;
            plan = preparedAudit.Plan;
            snap = preparedAudit.Snapshot;
            computed = preparedAudit.Computed;
            reader = new ReFsVolumeReader(device, plan.OldPartitionOffsetBytes, plan.OldPartitionLengthBytes);
        }
        else
        {
            gpt = GptDiskParser.Parse(device);
            var dataPart = gpt.Partitions.FirstOrDefault(p => p.PartitionTypeGuid == GptDiskLayout.BasicDataPartitionTypeGuid);
            if (dataPart is null)
            {
                var earlyBlockers = new List<string>(GptDiskParser.ValidateForWrite(gpt));
                if (device is VhdxRawDisk rawVhdx) earlyBlockers.AddRange(rawVhdx.ValidateGeometryForWrite());
                throw new InvalidOperationException($"In-place shrink plan blocked: {string.Join(" | ", earlyBlockers.Count > 0 ? earlyBlockers : ["No GPT Basic Data Partition found."])}");
            }

            var partOff0 = dataPart.StartingOffsetBytes(gpt.LogicalSectorSizeBytes);
            var partLen0 = dataPart.LengthBytes(gpt.LogicalSectorSizeBytes);
            reader = new ReFsVolumeReader(device, partOff0, partLen0);
            var primaryVbr = reader.ReadPrimaryVbr();
            var estTargetContainers = ComputeTargetTotalContainersEstimate(gpt, dataPart, primaryVbr, targetVirtualDiskSizeBytes);

            // Single strict 13-tree baseline audit: captures compact CT7/CT8 + raw rows for surviving/relocated bands
            // + planning tree pages + physical LCNs in ONE pass (eliminates 3-4 redundant full-tree scans!).
            Interlocked.Increment(ref _readSnapshotInvocations);
            snap = reader.ReadSnapshotInternal(
                traverseAllTrees: true,
                strictChecksumMode: true,
                compactContainerTables: true,
                retainRawForTargetContainers: estTargetContainers,
                collectPagesForRoots: PlanCollectedPageRoots,
                collectVisitedPhysicalLcnsForRoots: RebuiltPhysicalLcnRoots,
                preReadPrimaryVbr: primaryVbr);

            plan = PlanOnDeviceCore(
                device,
                gpt,
                reader,
                snap,
                targetVirtualDiskSizeBytes,
                reclaimExcessMetadataPools,
                allowLiveMountedSampling: false,
                reclaimFreeLowRegionVhdxBlocks: true,
                needRawContainerRows: true,
                out var computedOut,
                stage1CheckpointIntervalOverride: checkpointCoordinator?.CheckpointIntervalOverride ?? 0);

            if (!plan.CanProceed)
            {
                throw new InvalidOperationException($"In-place shrink plan blocked: {string.Join(" | ", plan.Blockers)}");
            }
            if (!snap.IsValidAndComplete)
            {
                var errDetail = string.Join("; ", snap.Trees.SelectMany(t => t.Errors).Take(5));
                throw new InvalidDataException(
                    $"Full 13-tree baseline audit failed (completeness={snap.Completeness}, checksumFailures={snap.TotalChecksumsFailed}, ctMatch={snap.ContainerTablesMatch}, supbConsistent={snap.AllSuperblocksConsistent}): {errDetail}");
            }
            computed = computedOut ?? throw new InvalidOperationException("Internal error: relocation model was not produced for a valid shrink plan.");
        }

        var sectorSize = gpt.LogicalSectorSizeBytes;
        var partOff = plan.OldPartitionOffsetBytes;
        var vbr = snap.PrimaryVbr;
        var cpc = vbr.ClustersPerContainer; // 16,384
        var targetContainers = plan.TargetVolumeTotalContainers;
        var targetClusters = plan.TargetVolumeTotalClusters;

        // SR-11: Re-verify full worst-case BAT/WAL/target space budget strictly under this exclusive handle
        // BEFORE mutating a single byte on disk (refusing logical drive-root fallback if volume probe fails)!
        if (device is JournaledVhdxDevice jdevBudget)
        {
            VerifyExclusiveDiskSpaceBudgetOrThrow(
                jdevBudget.UnderlyingVhdx.FilePath,
                jdevBudget.Journal.JournalPath,
                jdevBudget.Journal.CurrentJournalSizeBytes,
                plan);
        }

        checkpointCoordinator?.InitializeOrValidatePlan(computed.Relocations);

        var volumeSig = BinaryPrimitives.ReadUInt32LittleEndian(snap.PrimarySuperblock.RawBytes.AsSpan(0x0C, 4));
        var newVClock = snap.ActiveCheckpoint.VirtualClock + 2;
        var newAClock = snap.ActiveCheckpoint.AllocatorClock + 2;
        var journaledDevice = device as JournaledVhdxDevice;

        // ------------------------------------------------------------------
        // STEP 1: Copy physical container payloads for all relocated containers
        //         using 4 MiB sparse-aware chunks + 1 WAL barrier per 64 MiB container
        //         with adaptive checkpointing and seamless resume skip
        // ------------------------------------------------------------------
        var copyBuf = new byte[ContainerCopyChunkBytes]; // 4 MiB sparse-aware copy buffer
        var totalRelocCount = computed.Relocations.Count;
        var totalExpectedBytes = computed.TotalRelocationDataBytes;
        var startContainerIndex = checkpointCoordinator?.InitialCompletedContainers ?? 0;
        var bandBytesConst = cpc * ClusterSize4K;

        ulong bytesCopied = 0;
        ulong totalSkippedZeroWriteBytes = 0;
        for (var preIdx = 0; preIdx < startContainerIndex && preIdx < totalRelocCount; preIdx++)
        {
            if (computed.Relocations[preIdx].AllocatedClusters > 0)
            {
                bytesCopied += bandBytesConst;
            }
        }

        var relocatedIdx = startContainerIndex;
        var relocStartPct = progressScaleMaxForReloc < 60.0 ? 8.0 : 15.0;
        var relocSpanPct = progressScaleMaxForReloc - relocStartPct;
        var initialPct = totalExpectedBytes > 0
            ? relocStartPct + relocSpanPct * ((double)bytesCopied / totalExpectedBytes)
            : relocStartPct + relocSpanPct * ((double)relocatedIdx / Math.Max(1, totalRelocCount));

        progress?.Report(new ReFsInPlaceShrinkProgress(
            ReFsInPlaceShrinkPhase.RelocatingContainers,
            Math.Min(progressScaleMaxForReloc, initialPct),
            relocatedIdx,
            totalRelocCount,
            bytesCopied,
            totalExpectedBytes,
            totalRelocCount > 0
                ? startContainerIndex > 0
                    ? $"Stage 1 (Resume): Skipping {startContainerIndex}/{totalRelocCount} already-relocated container(s), resuming remaining {totalRelocCount - startContainerIndex}..."
                    : $"Stage 1: Relocating {totalRelocCount} high-band container(s) ({totalExpectedBytes / OneMiB:N0} MiB span)..."
                : "Stage 1: No high-band containers require physical relocation."));

        for (var i = startContainerIndex; i < totalRelocCount; i++)
        {
            if (checkpointCoordinator is not null)
            {
                checkpointCoordinator.CheckPauseOrCancelBeforeContainer(relocatedIdx);
            }
            else
            {
                cancellationToken.ThrowIfCancellationRequested();
            }

            var reloc = computed.Relocations[i];
            if (reloc.AllocatedClusters > 0)
            {
                var srcVolOff = reloc.SourceBand * cpc * ClusterSize4K;
                var dstVolOff = reloc.DestinationBand * cpc * ClusterSize4K;
                var totalBandBytes = cpc * ClusterSize4K;

                // WAL barrier: pre-journal any FullyPresent slice of the 64 MiB destination band and flush UndoJournal ONCE before mutating target sectors!
                journaledDevice?.PreJournalVirtualRangeAndFlush(partOff + dstVolOff, totalBandBytes);

                var currentRelocatedIdx = relocatedIdx;
                var (logicalProcessed, skippedZeroBytes, _) = CopyContainerBandWithSparseZeroSkip(
                    device,
                    partOff + srcVolOff,
                    partOff + dstVolOff,
                    totalBandBytes,
                    copyBuf,
                    checkPauseOrCancel: checkpointCoordinator is not null
                        ? () => checkpointCoordinator.CheckPauseOrCancelDuringContainer(currentRelocatedIdx)
                        : () => cancellationToken.ThrowIfCancellationRequested());
                bytesCopied += logicalProcessed;
                totalSkippedZeroWriteBytes += skippedZeroBytes;
            }
            relocatedIdx++;
            var pct = totalExpectedBytes > 0
                ? relocStartPct + relocSpanPct * ((double)bytesCopied / totalExpectedBytes)
                : relocStartPct + relocSpanPct * ((double)relocatedIdx / Math.Max(1, totalRelocCount));
            progress?.Report(new ReFsInPlaceShrinkProgress(
                ReFsInPlaceShrinkPhase.RelocatingContainers,
                Math.Min(progressScaleMaxForReloc, pct),
                relocatedIdx,
                totalRelocCount,
                bytesCopied,
                totalExpectedBytes,
                $"Stage 1: Relocated container 0x{reloc.ContainerId:X} (Band {reloc.SourceBand} -> {reloc.DestinationBand}) [{relocatedIdx}/{totalRelocCount}]"));

            checkpointCoordinator?.OnContainerCompleted(relocatedIdx, faultInjectionHook);
        }

        var sparseSkipNote = totalSkippedZeroWriteBytes > 0
            ? $" (skipped {totalSkippedZeroWriteBytes:N0} all-zero bytes targeting unallocated VHDX blocks)"
            : string.Empty;
        notes.Add(startContainerIndex > 0
            ? $"Relocated remaining {totalRelocCount - startContainerIndex} container(s) (skipped {startContainerIndex} already completed; total {bytesCopied:N0} bytes){sparseSkipNote}."
            : $"Relocated {computed.Relocations.Count} container(s) ({bytesCopied:N0} bytes copied){sparseSkipNote}.");
        faultInjectionHook?.Invoke("AfterContainerRelocation");

        // Enter Stage 1B atomic metadata commit barrier: refuse half-written resume past this point (must rollback via UndoJournal)
        if (checkpointCoordinator is not null)
        {
            checkpointCoordinator.TransitionToStage1CommittingMetadata(relocatedIdx, faultInjectionHook);
        }
        else
        {
            cancellationToken.ThrowIfCancellationRequested();
        }

        progress?.Report(new ReFsInPlaceShrinkProgress(
            ReFsInPlaceShrinkPhase.RebuildingMetadata,
            progressScaleMaxForReloc < 60.0 ? 56.0 : 74.0,
            totalRelocCount,
            totalRelocCount,
            bytesCopied,
            totalExpectedBytes,
            "Stage 1: Rebuilding Container Table (#7/#8), Medium/Container/Small Allocators, Checkpoints, Superblocks, and VBR..."));

        // ------------------------------------------------------------------
        // STEP 2: Apply band state transitions in memory to produce final
        //         Container Table, MediumAlloc, ContainerAlloc, SmallAlloc, and IntegrityState
        // ------------------------------------------------------------------
        var finalBands = computed.FinalBandsByIndex; // length = targetContainers (0 .. targetContainers - 1)
        var finalCtMap = new Dictionary<ulong, ReFsContainerMapping>((int)targetContainers);
        var finalCtRows = new List<ReFsBuiltLeafRow>((int)targetContainers);

        ulong maxCid = 0;
        for (ulong b = 0; b < targetContainers; b++)
        {
            var st = finalBands[b];
            var valCopy = (byte[])st.RawContainerValue.Clone();
            // Update f14 flags and physical start cluster in Container Table row value
            BinaryPrimitives.WriteUInt32LittleEndian(valCopy.AsSpan(0x14, 4), st.Flags14);
            var physStart = b * cpc;
            BinaryPrimitives.WriteUInt64LittleEndian(valCopy.AsSpan(valCopy.Length - 16, 8), physStart);
            BinaryPrimitives.WriteUInt64LittleEndian(valCopy.AsSpan(valCopy.Length - 8, 8), cpc);

            st.RawContainerValue = valCopy;
            if (st.ContainerId > maxCid) maxCid = st.ContainerId;

            finalCtMap[st.ContainerId] = new ReFsContainerMapping(
                st.ContainerId, physStart, cpc, 0, (uint)valCopy.Length, st.RawContainerKey, valCopy);
            finalCtRows.Add(new ReFsBuiltLeafRow(st.RawContainerKey, valCopy));
        }

        // Sort Container Table leaf rows strictly by ContainerId ascending
        finalCtRows.Sort((a, b) =>
            BinaryPrimitives.ReadUInt64LittleEndian(a.Key.AsSpan(0, 8))
                .CompareTo(BinaryPrimitives.ReadUInt64LittleEndian(b.Key.AsSpan(0, 8))));

        // Validate 1-to-1 bijection
        if (finalCtRows.Count != (int)targetContainers)
        {
            throw new InvalidOperationException($"Internal invariant violation: CT row count {finalCtRows.Count} != targetContainers {targetContainers}.");
        }

        // ------------------------------------------------------------------
        // STEP 3: Update ContainerAlloc pool bitmaps (free old Root#1/#2/#11 pages,
        //         allocate fresh low-band pages for rebuilt Root#11, Root#1, Root#2)
        // ------------------------------------------------------------------
        var containerAllocBitmaps = computed.FinalContainerAllocBitmaps; // PLCN-start -> 2048B bitmap (already relocated & reclaimed)
        var containerAllocBandToCid = new Dictionary<ulong, ulong>();
        for (ulong b = 0; b < targetContainers; b++)
        {
            if (finalBands[b].Flags14 == FlagContainerAllocPool)
            {
                containerAllocBandToCid[b] = finalBands[b].ContainerId;
            }
        }

        // Free old pages of Root#1 (MedAlloc), Root#2 (ContainerAlloc), Root#11 (IntegrityState) from ContainerAlloc bitmaps
        var oldMedPages = GetOrCollectTreePages(reader, snap, 1, isPhysical: false, vbr);
        var oldCaPages = GetOrCollectTreePages(reader, snap, 2, isPhysical: false, vbr);
        var oldR11Pages = GetOrCollectTreePages(reader, snap, 11, isPhysical: false, vbr);

        // Map old PLCNs through any ContainerAlloc band relocation before clearing their 4-cluster bits
        var caRelocOldBandToNewBand = computed.Relocations
            .Where(r => r.ContainerFlags == FlagContainerAllocPool)
            .ToDictionary(r => r.SourceBand, r => r.DestinationBand);

        // SR-06: Verify zero cross-tree ownership conflicts & cross-band segmented pages BEFORE clearing ANY old bit!
        if (snap.RebuiltToNonRebuiltClusterConflicts is { Count: > 0 })
        {
            throw new InvalidDataException(
                $"Refusing to clear rebuilt metadata page bits: detected {snap.RebuiltToNonRebuiltClusterConflicts.Count} cluster(s) shared with non-rebuilt/fixed system owners (e.g. LCN 0x{snap.RebuiltToNonRebuiltClusterConflicts.First():X}).");
        }
        if (snap.CrossBandSegmentedPageErrors is { Count: > 0 })
        {
            throw new InvalidDataException(snap.CrossBandSegmentedPageErrors[0]);
        }

        var smallAllocBandStartsForConflict = computed.FinalSmallAllocBitmaps.Keys.ToHashSet();

        // SR-06: Clear old Root#1/#2/#11 pages by EVERY resolved physical LCN (all 4 individual clusters),
        // proving exclusive ownership (unique across rebuilt pages, single-band non-segmented, disjoint from SmallAlloc,
        // disjoint from non-rebuilt trees/CHKP/SUPB/VBR, and bit currently set to 1 in ContainerAlloc bitmap)!
        var clearedCaClusters = new HashSet<ulong>();
        foreach (var oldPage in oldMedPages.Concat(oldCaPages).Concat(oldR11Pages))
        {
            var resolved = oldPage.AllResolvedPhysicalLcns;
            if (resolved.Count != (int)vbr.ClustersPerMetadataPage)
            {
                throw new InvalidDataException(
                    $"Rebuilt ContainerAlloc page 0x{oldPage.VirtualOrPhysicalLcn:X} resolved {resolved.Count} cluster(s), expected {vbr.ClustersPerMetadataPage} (SR-06).");
            }
            var pageBand = resolved[0] / cpc;
            foreach (var plcn in resolved)
            {
                if (!clearedCaClusters.Add(plcn))
                {
                    throw new InvalidDataException($"Duplicate cluster 0x{plcn:X} claimed by multiple rebuilt ContainerAlloc metadata pages.");
                }
                if (snap.ClusterOwnerMap is { } caOwnerMap
                    && !caOwnerMap.IsRebuiltClusterExclusiveForClearing(plcn, isSmallAllocPool: false, out var caConflict))
                {
                    throw new InvalidDataException($"Refusing to clear ContainerAlloc cluster 0x{plcn:X}: {caConflict}");
                }
                var oldBand = plcn / cpc;
                if (oldBand != pageBand)
                {
                    throw new InvalidDataException($"Rebuilt ContainerAlloc page 0x{oldPage.VirtualOrPhysicalLcn:X} spans multiple bands ({pageBand} vs {oldBand}); cross-band segmented pages are unsupported (SR-06).");
                }
                var offsetInBand = (int)(plcn % cpc);
                if (offsetInBand < 0 || offsetInBand >= (int)cpc)
                {
                    throw new InvalidDataException($"ContainerAlloc cluster offset {offsetInBand} out of bounds for band {oldBand}.");
                }
                var mappedBand = caRelocOldBandToNewBand.TryGetValue(oldBand, out var nb) ? nb : oldBand;
                var bandStart = mappedBand * cpc;
                if (smallAllocBandStartsForConflict.Contains(bandStart))
                {
                    throw new InvalidDataException($"Refusing to clear ContainerAlloc cluster 0x{plcn:X}: mapped band {mappedBand} is owned by SmallAlloc (SR-06/SR-07).");
                }
                if (containerAllocBitmaps.TryGetValue(bandStart, out var bm))
                {
                    if ((bm[offsetInBand >> 3] & (1 << (offsetInBand & 7))) == 0)
                    {
                        throw new InvalidDataException(
                            $"Refusing to clear ContainerAlloc cluster 0x{plcn:X} (band {mappedBand} + {offsetInBand}): allocation bit is already 0 (ownership inconsistency, SR-06).");
                    }
                    ClearBits(bm, offsetInBand, 1);
                }
            }
        }

        // Helper to allocate a 4-cluster aligned virtual page from the retained ContainerAlloc pool
        (ulong LogicalLcn, ulong PhysicalLcn) AllocateContainerAllocPage()
        {
            foreach (var kv in containerAllocBitmaps.OrderBy(x => x.Key))
            {
                var bandStart = kv.Key;
                var band = bandStart / cpc;
                var bm = kv.Value;
                var freeOffset = FindAlignedFreeRun(bm, runLen: 4, alignment: 4);
                if (freeOffset >= 0)
                {
                    SetBits(bm, freeOffset, 4);
                    var cid = containerAllocBandToCid[band];
                    var vlcn = (cid << vbr.ContainerShift) | (uint)freeOffset;
                    var plcn = bandStart + (uint)freeOffset;
                    return (vlcn, plcn);
                }
            }
            throw new InvalidOperationException("ContainerAlloc pool ran out of free 16 KiB metadata pages during shrink.");
        }

        // 3A. Rebuild Root #11 (TableId = 0x0F, Integrity State) clamped to [0, targetClusters)
        var r11RootOrig = oldR11Pages[0];
        var r11Rows = new List<ReFsBuiltLeafRow>();
        foreach (var oldRow in oldR11Pages.Where(p => p.TreeLevel == 0).SelectMany(p => p.Rows).Where(r => !r.IsDeleted))
        {
            if (oldRow.Key.Length == 16 && oldRow.Value.Length >= 24)
            {
                var st = BinaryPrimitives.ReadUInt64LittleEndian(oldRow.Key.AsSpan(0, 8));
                var ln = BinaryPrimitives.ReadUInt64LittleEndian(oldRow.Key.AsSpan(8, 8));
                if (st >= targetClusters) continue;
                var clampedLen = Math.Min(ln, targetClusters - st);
                var newKey = (byte[])oldRow.Key.Clone();
                var newVal = (byte[])oldRow.Value.Clone();
                BinaryPrimitives.WriteUInt64LittleEndian(newKey.AsSpan(8, 8), clampedLen);
                BinaryPrimitives.WriteUInt64LittleEndian(newVal.AsSpan(8, 8), clampedLen);
                r11Rows.Add(new ReFsBuiltLeafRow(newKey, newVal, oldRow.RowFlags));
            }
            else
            {
                r11Rows.Add(new ReFsBuiltLeafRow(oldRow.Key, oldRow.Value, oldRow.RowFlags));
            }
        }
        var builtR11 = ReFsBPlusTreeBuilder.Build(
            r11Rows,
            r11RootOrig.TableDescriptorBytes,
            ReFsTreeKind.Generic,
            volumeSig,
            newVClock,
            tableIdHigh: 0x0F,
            AllocateContainerAllocPage);
        WriteBuiltTree(device, partOff, builtR11);

        // 3B. Rebuild Root #1 (Medium Allocator, TableId = 0x21)
        var medLeafRows = BuildMediumAllocatorLeafRows(finalBands, targetContainers, cpc, out var medTotalFree, out var medSystemReserved);
        var medRootDesc = BuildMediumAllocatorRootDescriptor(
            oldMedPages[0].TableDescriptorBytes,
            targetClusters,
            medTotalFree,
            medSystemReserved);
        var builtMed = ReFsBPlusTreeBuilder.Build(
            medLeafRows,
            medRootDesc,
            ReFsTreeKind.Allocator,
            volumeSig,
            newVClock,
            tableIdHigh: ReFsVolumeReader.MediumAllocatorTableId,
            AllocateContainerAllocPage);
        WriteBuiltTree(device, partOff, builtMed);

        // 3C. Rebuild Root #2 (Container Allocator, TableId = 0x20) using exact page count pre-allocation
        var caDescTemplate = (byte[])oldCaPages[0].TableDescriptorBytes.Clone();
        // Estimate pages needed for ContainerAlloc itself (with sorted bitmap rows for every retained 0x4200 band)
        var caDraftRows = BuildAllocatorBitmapLeafRows(containerAllocBitmaps, cpc, rowField14: 0x0118, out _, out _);
        var caNeededPages = ReFsBPlusTreeBuilder.EstimateTotalPages(caDraftRows, caDescTemplate.Length, ReFsTreeKind.Allocator);
        var caPreAllocatedPages = new Queue<(ulong Vlcn, ulong Plcn)>();
        for (var i = 0; i < caNeededPages; i++)
        {
            caPreAllocatedPages.Enqueue(AllocateContainerAllocPage());
        }
        // Now bitmaps include Root#2's own pages! Rebuild final leaf rows & summary counts.
        var caFinalRows = BuildAllocatorBitmapLeafRows(containerAllocBitmaps, cpc, rowField14: 0x0118, out var caTotalManaged, out var caTotalFree);
        // Verify page estimate didn't change (it cannot: each bitmap row is fixed 2072B regardless of bit values!)
        BinaryPrimitives.WriteUInt64LittleEndian(caDescTemplate.AsSpan(0x30, 8), caTotalManaged);
        BinaryPrimitives.WriteUInt64LittleEndian(caDescTemplate.AsSpan(0x38, 8), caTotalFree);
        var builtCa = ReFsBPlusTreeBuilder.Build(
            caFinalRows,
            caDescTemplate,
            ReFsTreeKind.Allocator,
            volumeSig,
            newVClock,
            tableIdHigh: ReFsVolumeReader.ContainerAllocatorTableId,
            () => caPreAllocatedPages.Dequeue());
        WriteBuiltTree(device, partOff, builtCa);

        // ------------------------------------------------------------------
        // STEP 4: Rebuild SmallAlloc pool + Container Table #7/#8 + SmallAlloc #12 (Physical-addressed)
        // ------------------------------------------------------------------
        var oldSaPages = GetOrCollectTreePages(reader, snap, 12, isPhysical: true, vbr);
        var ct7TreeAudit = snap.Trees.First(t => t.RootIndex == 7);
        var ct8TreeAudit = snap.Trees.First(t => t.RootIndex == 8);

        var smallAllocBitmaps = computed.FinalSmallAllocBitmaps; // PLCN-start -> 2048B bitmap (only retained low 0x4001 bands)

        // SR-06: Clear old CT7 / CT8 / SmallAlloc pages by EVERY resolved physical LCN individually, proving exclusive
        // ownership (disjoint from clearedCaClusters, disjoint from ContainerAlloc bands, single-band, bit == 1)!
        var containerAllocBandStartsForConflict = containerAllocBitmaps.Keys.ToHashSet();
        var clearedSaClusters = new HashSet<ulong>();
        void ClearOldSaCluster(ulong plcn)
        {
            if (!clearedSaClusters.Add(plcn))
            {
                throw new InvalidDataException($"Duplicate cluster 0x{plcn:X} claimed by multiple rebuilt SmallAlloc metadata pages.");
            }
            if (snap.ClusterOwnerMap is { } saOwnerMap
                && !saOwnerMap.IsRebuiltClusterExclusiveForClearing(plcn, isSmallAllocPool: true, out var saConflict))
            {
                throw new InvalidDataException($"Refusing to clear SmallAlloc cluster 0x{plcn:X}: {saConflict}");
            }
            if (clearedCaClusters.Contains(plcn))
            {
                throw new InvalidDataException($"Cluster 0x{plcn:X} claimed by BOTH ContainerAlloc and SmallAlloc rebuilt trees (SR-06/SR-07).");
            }
            var bandStart = (plcn / cpc) * cpc;
            var offsetInBand = (int)(plcn % cpc);
            if (offsetInBand < 0 || offsetInBand >= (int)cpc)
            {
                throw new InvalidDataException($"SmallAlloc cluster offset {offsetInBand} out of bounds for cluster 0x{plcn:X}.");
            }
            if (containerAllocBandStartsForConflict.Contains(bandStart))
            {
                throw new InvalidDataException($"Refusing to clear SmallAlloc cluster 0x{plcn:X}: band {plcn / cpc} is owned by ContainerAlloc (SR-06/SR-07).");
            }
            if (smallAllocBitmaps.TryGetValue(bandStart, out var bm))
            {
                if ((bm[offsetInBand >> 3] & (1 << (offsetInBand & 7))) == 0)
                {
                    throw new InvalidDataException(
                        $"Refusing to clear SmallAlloc cluster 0x{plcn:X} (band {plcn / cpc} + {offsetInBand}): allocation bit is already 0 (ownership inconsistency, SR-06).");
                }
                ClearBits(bm, offsetInBand, 1);
            }
        }

        if (snap.TreeVisitedPhysicalLcns is not null
            && snap.TreeVisitedPhysicalLcns.TryGetValue(7, out var ct7Plcns)
            && snap.TreeVisitedPhysicalLcns.TryGetValue(8, out var ct8Plcns))
        {
            foreach (var plcn in ct7Plcns) ClearOldSaCluster(plcn);
            foreach (var plcn in ct8Plcns) ClearOldSaCluster(plcn);
        }
        else
        {
            var oldCt7Pages = GetOrCollectTreePages(reader, snap, 7, isPhysical: true, vbr);
            var oldCt8Pages = GetOrCollectTreePages(reader, snap, 8, isPhysical: true, vbr);
            foreach (var oldPage in oldCt7Pages.Concat(oldCt8Pages))
            {
                foreach (var plcn in oldPage.AllResolvedPhysicalLcns)
                {
                    ClearOldSaCluster(plcn);
                }
            }
        }

        foreach (var oldPage in oldSaPages)
        {
            foreach (var plcn in oldPage.AllResolvedPhysicalLcns)
            {
                ClearOldSaCluster(plcn);
            }
        }

        (ulong LogicalLcn, ulong PhysicalLcn) AllocateSmallAllocPage()
        {
            foreach (var kv in smallAllocBitmaps.OrderBy(x => x.Key))
            {
                var freeOff = FindAlignedFreeRun(kv.Value, runLen: 4, alignment: 4);
                if (freeOff >= 0)
                {
                    SetBits(kv.Value, freeOff, 4);
                    var plcn = kv.Key + (ulong)freeOff;
                    return (plcn, plcn);
                }
            }
            throw new InvalidOperationException("SmallAlloc pool ran out of free physical 16 KiB pages during shrink.");
        }

        // 4A. Build Root #7 (CT1) and Root #8 (CT2)
        var ct7Desc = (byte[])ct7TreeAudit.RootTableDescriptorBytes.Clone();
        BinaryPrimitives.WriteUInt64LittleEndian(ct7Desc.AsSpan(0x20, 8), targetContainers);
        BinaryPrimitives.WriteUInt64LittleEndian(ct7Desc.AsSpan(0x28, 8), maxCid);

        var ct8Desc = (byte[])ct8TreeAudit.RootTableDescriptorBytes.Clone();
        BinaryPrimitives.WriteUInt64LittleEndian(ct8Desc.AsSpan(0x20, 8), targetContainers);
        BinaryPrimitives.WriteUInt64LittleEndian(ct8Desc.AsSpan(0x28, 8), maxCid);

        var builtCt7 = ReFsBPlusTreeBuilder.Build(
            finalCtRows,
            ct7Desc,
            ReFsTreeKind.ContainerTable,
            volumeSig,
            newVClock,
            tableIdHigh: ReFsVolumeReader.ContainerTablePrimaryId,
            AllocateSmallAllocPage);
        WriteBuiltTree(device, partOff, builtCt7);

        var builtCt8 = ReFsBPlusTreeBuilder.Build(
            finalCtRows,
            ct8Desc,
            ReFsTreeKind.ContainerTable,
            volumeSig,
            newVClock,
            tableIdHigh: ReFsVolumeReader.ContainerTableSecondaryId,
            AllocateSmallAllocPage);
        WriteBuiltTree(device, partOff, builtCt8);

        // 4B. Build Root #12 (Small Allocator, TableId = 0x22)
        var saDescTemplate = (byte[])oldSaPages[0].TableDescriptorBytes.Clone();
        var saDraftRows = BuildSmallAllocatorLeafRows(computed.SmallAllocBootShortRow, smallAllocBitmaps, cpc, out _, out _);
        var saNeededPages = ReFsBPlusTreeBuilder.EstimateTotalPages(saDraftRows, saDescTemplate.Length, ReFsTreeKind.Allocator);
        var saPreAllocated = new Queue<(ulong Plcn1, ulong Plcn2)>();
        for (var i = 0; i < saNeededPages; i++)
        {
            saPreAllocated.Enqueue(AllocateSmallAllocPage());
        }
        var saFinalRows = BuildSmallAllocatorLeafRows(computed.SmallAllocBootShortRow, smallAllocBitmaps, cpc, out var saTotalManaged, out var saTotalFree);
        BinaryPrimitives.WriteUInt64LittleEndian(saDescTemplate.AsSpan(0x30, 8), saTotalManaged);
        BinaryPrimitives.WriteUInt64LittleEndian(saDescTemplate.AsSpan(0x38, 8), saTotalFree);
        var builtSa = ReFsBPlusTreeBuilder.Build(
            saFinalRows,
            saDescTemplate,
            ReFsTreeKind.Allocator,
            volumeSig,
            newVClock,
            tableIdHigh: ReFsVolumeReader.SmallAllocatorTableId,
            () => saPreAllocated.Dequeue());
        WriteBuiltTree(device, partOff, builtSa);

        notes.Add(
            $"Rebuilt B+ trees: CT7={builtCt7.AllPages.Count}p, CT8={builtCt8.AllPages.Count}p, " +
            $"MedAlloc={builtMed.AllPages.Count}p, ContAlloc={builtCa.AllPages.Count}p, SmallAlloc={builtSa.AllPages.Count}p, R11={builtR11.AllPages.Count}p.");

        // ------------------------------------------------------------------
        // STEP 5: Rewrite both Checkpoints (CHKP#0 & CHKP#1), Primary & Backup SUPBs, and Primary & Backup VBRs
        // ------------------------------------------------------------------
        var chkp0Lcn = computed.FinalChkp0Lcn;
        var chkp1Lcn = computed.FinalChkp1Lcn;

        // SR-05: Strict pre-write assertion that CHKP#0 and CHKP#1 are non-zero, non-overlapping, and strictly within targetClusters!
        if (chkp0Lcn == 0 || chkp1Lcn == 0
            || chkp0Lcn + 4 > targetClusters || chkp1Lcn + 4 > targetClusters
            || Math.Abs((long)chkp0Lcn - (long)chkp1Lcn) < 4)
        {
            throw new InvalidDataException(
                $"Invalid or overlapping Checkpoint target LCNs: CHKP#0=0x{chkp0Lcn:X}, CHKP#1=0x{chkp1Lcn:X}, targetClusters=0x{targetClusters:X}.");
        }

        var chkpTemplate = (byte[])snap.ActiveCheckpoint.RawBytes.Clone();
        // Update the 6 rebuilt Root PageReferences in the Checkpoint template
        PatchCheckpointRootRef(chkpTemplate, snap.ActiveCheckpoint.Roots[1], builtMed.RootPage.PageRef);
        PatchCheckpointRootRef(chkpTemplate, snap.ActiveCheckpoint.Roots[2], builtCa.RootPage.PageRef);
        PatchCheckpointRootRef(chkpTemplate, snap.ActiveCheckpoint.Roots[7], builtCt7.RootPage.PageRef);
        PatchCheckpointRootRef(chkpTemplate, snap.ActiveCheckpoint.Roots[8], builtCt8.RootPage.PageRef);
        PatchCheckpointRootRef(chkpTemplate, snap.ActiveCheckpoint.Roots[11], builtR11.RootPage.PageRef);
        PatchCheckpointRootRef(chkpTemplate, snap.ActiveCheckpoint.Roots[12], builtSa.RootPage.PageRef);

        // Write CHKP#0 (vClock) and CHKP#1 (vClock + 1), Primary & Backup SUPBs, and Primary & Backup VBRs
        // under ONE WAL batch barrier so all 7 structures are pre-journaled and flushed before mutation.
        var chkp0Page = FinalizeCheckpointPage(chkpTemplate, chkp0Lcn, newVClock, newAClock, snap.ActiveCheckpoint.SelfDescriptorOffset, snap.ActiveCheckpoint.SelfDescriptorLength);
        var chkp1Page = FinalizeCheckpointPage(chkpTemplate, chkp1Lcn, newVClock + 1, newAClock + 1, snap.ActiveCheckpoint.SelfDescriptorOffset, snap.ActiveCheckpoint.SelfDescriptorLength);

        // Update Primary SUPB (0x1E) and write new Backup SUPB1 (targetClusters - 2) and Backup SUPB2 (targetClusters - 3)
        var supbTemplate = (byte[])snap.PrimarySuperblock.RawBytes.Clone();
        var chkpListOff = (int)snap.PrimarySuperblock.CheckpointsOffset;
        BinaryPrimitives.WriteUInt64LittleEndian(supbTemplate.AsSpan(chkpListOff + 0, 8), chkp0Lcn);
        BinaryPrimitives.WriteUInt64LittleEndian(supbTemplate.AsSpan(chkpListOff + 8, 8), chkp1Lcn);

        var primarySupbBytes = FinalizeSuperblockPage(supbTemplate, ReFsVolumeReader.PrimarySuperblockLcn, snap.PrimarySuperblock.SelfDescriptorOffset, snap.PrimarySuperblock.SelfDescriptorLength);
        var backupSupb1Bytes = FinalizeSuperblockPage(supbTemplate, targetClusters - 2, snap.PrimarySuperblock.SelfDescriptorOffset, snap.PrimarySuperblock.SelfDescriptorLength);
        var backupSupb2Bytes = FinalizeSuperblockPage(supbTemplate, targetClusters - 3, snap.PrimarySuperblock.SelfDescriptorOffset, snap.PrimarySuperblock.SelfDescriptorLength);

        // Update Primary VBR (sector 0) and write new Backup VBR (last sector of shrunk volume)
        var newTotalSectors = targetClusters * vbr.SectorsPerCluster;
        var vbrBytes = (byte[])vbr.RawBytes.Clone();
        BinaryPrimitives.WriteUInt64LittleEndian(vbrBytes.AsSpan(0x18, 8), newTotalSectors);
        var newVbrCk = ReFsChecksums.ComputeVbrChecksum(vbrBytes, vbr.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(vbrBytes.AsSpan(0x16, 2), newVbrCk);

        var coreWrites = new (ulong VirtualOffset, byte[] Data)[]
        {
            (partOff + chkp0Lcn * ClusterSize4K, chkp0Page),
            (partOff + chkp1Lcn * ClusterSize4K, chkp1Page),
            (partOff + ReFsVolumeReader.PrimarySuperblockLcn * ClusterSize4K, primarySupbBytes),
            (partOff + (targetClusters - 2) * ClusterSize4K, backupSupb1Bytes),
            (partOff + (targetClusters - 3) * ClusterSize4K, backupSupb2Bytes),
            (partOff, vbrBytes),
            (partOff + (newTotalSectors - 1) * vbr.BytesPerSector, vbrBytes)
        };

        if (journaledDevice is not null)
        {
            journaledDevice.PreJournalVirtualRangesAndFlush(coreWrites.Select(w => (w.VirtualOffset, w.Data.Length)));
            foreach (var (vOff, data) in coreWrites)
            {
                journaledDevice.WritePreJournaled(vOff, data);
            }
        }
        else
        {
            foreach (var (vOff, data) in coreWrites)
            {
                device.Write(vOff, data);
            }
        }

        faultInjectionHook?.Invoke("AfterReFsMetadataWrite");

        // ------------------------------------------------------------------
        // STEP 6: Full Read-Back Self-Verification (re-parsing on-disk MediumAlloc/CA/SA bitmaps, CT #7/#8,
        //         all 3 SUPBs, BOTH CHKPs, global cluster ownership map, & all 13 trees) BEFORE updating GPT (SR-05)!
        // ------------------------------------------------------------------
        var verifyReader = new ReFsVolumeReader(device, partOff, plan.NewPartitionLengthBytes);
        var postSnap = verifyReader.ReadSnapshotInternal(
            traverseAllTrees: true,
            strictChecksumMode: true,
            compactContainerTables: true,
            collectPagesForRoots: PlanCollectedPageRoots);
        if (!postSnap.IsValidAndComplete)
        {
            var detail = string.Join("; ", postSnap.ChecksumFailures.Take(5).Select(f => $"{f.Context}@0x{f.Lcn:X}")
                .Concat(postSnap.Trees.SelectMany(t => t.Errors).Take(5))
                .Concat((postSnap.StandbyTrees ?? []).SelectMany(t => t.Errors).Take(3))
                .Concat(postSnap.ClusterOwnerMap?.OwnershipConflicts.Take(3) ?? []));
            throw new InvalidDataException(
                $"Post-shrink ReFS self-audit failed (completeness={postSnap.Completeness}, checksumFailures={postSnap.TotalChecksumsFailed}, ctMatch={postSnap.ContainerTablesMatch}, supbConsistent={postSnap.AllSuperblocksConsistent}, chkpsValid={postSnap.AllCheckpointsStructurallyValid}): {detail}");
        }

        // SR-05: Explicitly verify all 3 SUPBs point to exact (chkp0Lcn, chkp1Lcn), both distinct CHKP pages passed,
        // AND re-parse ON-DISK MediumAlloc / ContainerAlloc / SmallAlloc bitmaps against postSnap.ClusterOwnerMap!
        if (postSnap.PrimarySuperblock.CheckpointLcns.Count < 2
            || postSnap.PrimarySuperblock.CheckpointLcns[0] != chkp0Lcn
            || postSnap.PrimarySuperblock.CheckpointLcns[1] != chkp1Lcn
            || postSnap.BackupSuperblock1.CheckpointLcns.Count < 2
            || postSnap.BackupSuperblock1.CheckpointLcns[0] != chkp0Lcn
            || postSnap.BackupSuperblock1.CheckpointLcns[1] != chkp1Lcn
            || postSnap.BackupSuperblock2.CheckpointLcns.Count < 2
            || postSnap.BackupSuperblock2.CheckpointLcns[0] != chkp0Lcn
            || postSnap.BackupSuperblock2.CheckpointLcns[1] != chkp1Lcn
            || postSnap.Checkpoints.Count < 2
            || !postSnap.Checkpoints.All(c => c.IsSelfChecksumValid))
        {
            throw new InvalidDataException(
                $"Post-shrink SUPB/CHKP consistency audit failed (expected CHKP#0=0x{chkp0Lcn:X}, CHKP#1=0x{chkp1Lcn:X}).");
        }
        VerifyPostShrinkSystemClusterAllocations(finalBands, targetContainers, cpc, chkp0Lcn, chkp1Lcn);
        VerifyPostShrinkOnDiskAllocations(postSnap, verifyReader, targetContainers, cpc, chkp0Lcn, chkp1Lcn);
        var postCompactCt7 = postSnap.CompactContainerTable7 is { } postCt7List
            ? CollectionsMarshal.AsSpan(postCt7List)
            : ReadOnlySpan<ReFsCompactContainerEntry>.Empty;
        if ((ulong)postCompactCt7.Length != targetContainers)
        {
            throw new InvalidDataException(
                $"Post-shrink Container Table invariant failed: match={postSnap.ContainerTablesMatch}, count={postCompactCt7.Length}, expected={targetContainers}.");
        }
        for (var i = 0; i < postCompactCt7.Length; i++)
        {
            ref readonly var c = ref postCompactCt7[i];
            if (c.PhysicalStartCluster + c.PhysicalLengthClusters > targetClusters)
            {
                throw new InvalidDataException($"Post-shrink container 0x{c.ContainerId:X} still maps beyond targetClusters (physStart=0x{c.PhysicalStartCluster:X}).");
            }
        }
        notes.Add($"Post-shrink ReFS self-audit passed: {postSnap.TotalChecksumsVerified:N0} checksums verified, 0 failed.");

        // ------------------------------------------------------------------
        // STEP 7: In-Place GPT + Protective MBR Update
        // ------------------------------------------------------------------
        var newTotalDiskSectors = targetVirtualDiskSizeBytes / sectorSize;
        var newPartSectors = plan.NewPartitionLengthBytes / sectorSize;
        var gptRes = GptDiskEditor.ShrinkPartitionAndPrepareDiskEnd(
            device,
            plan.TargetPartitionGuid,
            newPartSectors,
            newTotalDiskSectors);
        notes.Add($"GPT updated: partition EndingLba {gptRes.OldPartitionEndingLba} -> {gptRes.NewPartitionEndingLba}, BackupGPT at LBA {gptRes.NewBackupHeaderLba}.");

        faultInjectionHook?.Invoke("AfterGptUpdate");

        var reclaimedPoolBytes = (ulong)(computed.ReclaimedContainerAllocBands.Count + computed.ReclaimedSmallAllocBands.Count)
            * cpc * ClusterSize4K;

        var finalCaBands = containerAllocBitmaps.Keys.Select(k => k / cpc).ToHashSet();
        var finalSaBands = smallAllocBitmaps.Keys.Select(k => k / cpc).ToHashSet();
        var provablyFreeBands = ComputeProvablyFreeLowBands(
            finalBands,
            targetContainers,
            computed.Relocations,
            chkp0Lcn / cpc,
            chkp1Lcn / cpc,
            finalCaBands,
            finalSaBands,
            postSnap.VisitedSystemTreeBands);

        var result = new ReFsInPlaceShrinkResult(
            Succeeded: true,
            OldVirtualDiskSizeBytes: plan.OldVirtualDiskSizeBytes,
            NewVirtualDiskSizeBytes: targetVirtualDiskSizeBytes,
            OldHostFileSizeBytes: 0,
            NewHostFileSizeBytes: 0,
            OldTotalContainers: vbr.TotalContainers,
            NewTotalContainers: targetContainers,
            ContainersRelocated: computed.Relocations.Count,
            DataBytesRelocated: bytesCopied,
            ReclaimedEmptyContainerAllocBands: computed.ReclaimedContainerAllocBands.Count,
            ReclaimedEmptySmallAllocBands: computed.ReclaimedSmallAllocBands.Count,
            PostShrinkChecksumsVerified: postSnap.TotalChecksumsVerified,
            PostShrinkChecksumsFailed: postSnap.TotalChecksumsFailed,
            RolledBack: false,
            RollbackEntriesReplayed: 0,
            Notes: notes,
            MountVerificationPassed: false,
            ReclaimedMetadataPoolBytes: reclaimedPoolBytes);

        return (result, provablyFreeBands, partOff, vbr.BytesPerContainer);
    }

}
