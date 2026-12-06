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
    /// <summary>
    /// Plans an offline in-place ReFS 3.14 shrink on any IVirtualBlockDevice (VhdxRawDisk or MemoryBlockDevice).
    /// Set allowLiveMountedSampling=true for strictly read-only dry-run planning on a currently mounted VHDX.
    /// </summary>
    public ReFsInPlaceShrinkPlan PlanOnDevice(
        IVirtualBlockDevice device,
        ulong targetVirtualDiskSizeBytes,
        bool reclaimExcessMetadataPools = true,
        bool allowLiveMountedSampling = false,
        bool reclaimFreeLowRegionVhdxBlocks = true)
    {
        ArgumentNullException.ThrowIfNull(device);
        var gpt = GptDiskParser.Parse(device);
        var dataPart = gpt.Partitions.FirstOrDefault(p => p.PartitionTypeGuid == GptDiskLayout.BasicDataPartitionTypeGuid);
        if (dataPart is null)
        {
            var earlyBlockers = new List<string>(GptDiskParser.ValidateForWrite(gpt));
            if (device is VhdxRawDisk rawVhdx && !allowLiveMountedSampling)
            {
                earlyBlockers.AddRange(rawVhdx.ValidateGeometryForWrite());
            }
            return EmptyBlockedPlan(device.VirtualDiskSizeBytes, targetVirtualDiskSizeBytes, earlyBlockers.Count > 0 ? earlyBlockers : ["No GPT Basic Data Partition found."]);
        }

        var sectorSize = gpt.LogicalSectorSizeBytes;
        var partOffset = dataPart.StartingOffsetBytes(sectorSize);
        var partLen = dataPart.LengthBytes(sectorSize);
        var reader = new ReFsVolumeReader(device, partOffset, partLen);
        // SR-04, SR-07, SR-12: Offline planning traverses ALL 13 trees with strict canonical checksum verification!
        Interlocked.Increment(ref _readSnapshotInvocations);
        var snap = reader.ReadSnapshotInternal(
            traverseAllTrees: true,
            onlyRootIndices: allowLiveMountedSampling ? PlanningRootIndices : null,
            strictChecksumMode: !allowLiveMountedSampling,
            compactContainerTables: true,
            collectPagesForRoots: PlanCollectedPageRoots,
            collectVisitedPhysicalLcnsForRoots: RebuiltPhysicalLcnRoots);

        return PlanOnDeviceCore(
            device,
            gpt,
            reader,
            snap,
            targetVirtualDiskSizeBytes,
            reclaimExcessMetadataPools,
            allowLiveMountedSampling,
            reclaimFreeLowRegionVhdxBlocks,
            needRawContainerRows: false,
            out _);
    }

    internal PreparedOfflineShrinkAudit PrepareOfflineShrinkAudit(
        VhdxRawDisk vhdx,
        ulong targetVirtualDiskSizeBytes,
        bool reclaimExcessMetadataPools,
        bool reclaimFreeLowRegionVhdxBlocks)
    {
        ArgumentNullException.ThrowIfNull(vhdx);
        var gpt = GptDiskParser.Parse(vhdx);
        var dataPart = gpt.Partitions.FirstOrDefault(p => p.PartitionTypeGuid == GptDiskLayout.BasicDataPartitionTypeGuid);
        if (dataPart is null)
        {
            var earlyBlockers = new List<string>(GptDiskParser.ValidateForWrite(gpt));
            earlyBlockers.AddRange(vhdx.ValidateGeometryForWrite());
            var blocked = EmptyBlockedPlan(vhdx.VirtualDiskSizeBytes, targetVirtualDiskSizeBytes, earlyBlockers.Count > 0 ? earlyBlockers : ["No GPT Basic Data Partition found."]);
            throw new InvalidOperationException($"ReFS in-place shrink pre-check blocked: {string.Join(" | ", blocked.Blockers)}");
        }

        var sectorSize = gpt.LogicalSectorSizeBytes;
        var partOffset = dataPart.StartingOffsetBytes(sectorSize);
        var partLen = dataPart.LengthBytes(sectorSize);
        var reader = new ReFsVolumeReader(vhdx, partOffset, partLen);
        var vbr = reader.ReadPrimaryVbr();
        var estTargetContainers = ComputeTargetTotalContainersEstimate(gpt, dataPart, vbr, targetVirtualDiskSizeBytes);

        Interlocked.Increment(ref _readSnapshotInvocations);
        var snap = reader.ReadSnapshotInternal(
            traverseAllTrees: true,
            onlyRootIndices: null,
            strictChecksumMode: true,
            compactContainerTables: true,
            retainRawForTargetContainers: estTargetContainers,
            collectPagesForRoots: PlanCollectedPageRoots,
            collectVisitedPhysicalLcnsForRoots: RebuiltPhysicalLcnRoots,
            preReadPrimaryVbr: vbr);

        var plan = PlanOnDeviceCore(
            vhdx,
            gpt,
            reader,
            snap,
            targetVirtualDiskSizeBytes,
            reclaimExcessMetadataPools,
            allowLiveMountedSampling: false,
            reclaimFreeLowRegionVhdxBlocks,
            needRawContainerRows: true,
            out var computed);

        return new PreparedOfflineShrinkAudit
        {
            Plan = plan,
            Gpt = gpt,
            Snapshot = snap,
            Computed = computed,
            TargetVirtualDiskSizeBytes = targetVirtualDiskSizeBytes,
            ReclaimExcessMetadataPools = reclaimExcessMetadataPools,
            CapturedFileIdentity = vhdx.FileIdentity,
            CapturedHeader = vhdx.ActiveHeader,
            CapturedHostFileSizeBytes = vhdx.HostFileSizeBytes,
            // R3-03: Only a continuously held exclusive writable handle may bind to CapturedExclusiveDisk.
            CapturedExclusiveDisk = vhdx.IsReadOnly ? null : vhdx
        };
    }

    private ReFsInPlaceShrinkPlan PlanOnDeviceCore(
        IVirtualBlockDevice device,
        GptDiskLayout gpt,
        ReFsVolumeReader reader,
        ReFsVolumeSnapshot snap,
        ulong targetVirtualDiskSizeBytes,
        bool reclaimExcessMetadataPools,
        bool allowLiveMountedSampling,
        bool reclaimFreeLowRegionVhdxBlocks,
        bool needRawContainerRows,
        out ComputedRelocationModel? computedModel,
        int stage1CheckpointIntervalOverride = 0)
    {
        computedModel = null;
        var blockers = new List<string>();

        var gptErrors = GptDiskParser.ValidateForWrite(gpt);
        if (gptErrors.Count > 0)
        {
            blockers.AddRange(gptErrors);
        }

        var rawVhdxUnderlying = device as VhdxRawDisk ?? (device as JournaledVhdxDevice)?.UnderlyingVhdx;
        if (rawVhdxUnderlying is not null && !allowLiveMountedSampling)
        {
            var vhdxGeoErrors = rawVhdxUnderlying.ValidateGeometryForWrite();
            if (vhdxGeoErrors.Count > 0)
            {
                blockers.AddRange(vhdxGeoErrors);
            }
        }

        var dataPart = gpt.Partitions.FirstOrDefault(p => p.PartitionTypeGuid == GptDiskLayout.BasicDataPartitionTypeGuid);
        if (dataPart is null)
        {
            return EmptyBlockedPlan(device.VirtualDiskSizeBytes, targetVirtualDiskSizeBytes, blockers.Count > 0 ? blockers : ["No GPT Basic Data Partition found."]);
        }

        var sectorSize = gpt.LogicalSectorSizeBytes;
        if (targetVirtualDiskSizeBytes >= device.VirtualDiskSizeBytes)
        {
            blockers.Add($"Target virtual size ({targetVirtualDiskSizeBytes:N0}) must be smaller than current virtual size ({device.VirtualDiskSizeBytes:N0}).");
        }
        if (targetVirtualDiskSizeBytes % OneMiB != 0)
        {
            blockers.Add("Target virtual size must be 1 MiB aligned.");
        }

        var arrayBytes = checked((ulong)gpt.PrimaryHeader.NumberOfPartitionEntries * gpt.PrimaryHeader.SizeOfPartitionEntry);
        var arraySectors = checked((arrayBytes + sectorSize - 1) / sectorSize);
        var newTotalDiskSectors = targetVirtualDiskSizeBytes / sectorSize;
        var newLastUsableLba = newTotalDiskSectors > arraySectors + 2 ? newTotalDiskSectors - arraySectors - 2 : 0;

        if (newLastUsableLba <= dataPart.StartingLba + 16384)
        {
            blockers.Add("Target virtual disk size is too small to hold GPT and data partition.");
        }

        foreach (var other in gpt.Partitions)
        {
            if (other.UniquePartitionGuid != dataPart.UniquePartitionGuid && other.EndingLba > newLastUsableLba)
            {
                blockers.Add($"Other partition '{other.Name}' ends at LBA {other.EndingLba}, exceeding new LastUsableLba {newLastUsableLba}.");
            }
        }

        var partOffset = dataPart.StartingOffsetBytes(sectorSize);
        var partLen = dataPart.LengthBytes(sectorSize);
        var vbr = snap.PrimaryVbr;

        if (vbr.MajorVersion != 3 || vbr.MinorVersion != 14)
        {
            blockers.Add($"Unsupported ReFS version {vbr.MajorVersion}.{vbr.MinorVersion}; this engine targets ReFS 3.14.");
        }
        if (vbr.BytesPerCluster != ClusterSize4K)
        {
            blockers.Add($"Unsupported ReFS cluster size {vbr.BytesPerCluster}; currently verified for 4 KiB clusters.");
        }
        if (vbr.BytesPerContainer != 64UL * 1024 * 1024)
        {
            blockers.Add($"Unsupported ReFS container size {vbr.BytesPerContainer:N0} B (expected 64 MiB).");
        }
        if (snap.TotalChecksumsFailed > 0)
        {
            blockers.Add($"Baseline ReFS metadata checksum audit failed ({snap.TotalChecksumsFailed} mismatch(es)).");
        }
        if (!snap.ContainerTablesMatch)
        {
            blockers.Add("Container Table #7 and #8 do not match.");
        }
        if (!allowLiveMountedSampling)
        {
            if (!snap.AllSuperblocksConsistent)
            {
                blockers.Add("Primary/Backup Superblocks are inconsistent or have invalid/aliased Checkpoint pointers.");
            }
            if (!snap.AllCheckpointsStructurallyValid)
            {
                var chkpDiag = string.Join("; ", snap.DiagnosticNotes.Where(n => n.Contains("CHKP", StringComparison.OrdinalIgnoreCase) || n.Contains("Checkpoint", StringComparison.OrdinalIgnoreCase)).Take(4));
                blockers.Add($"Active/Standby Checkpoint 13-root structural validation failed: {chkpDiag}");
            }
            if (snap.RebuiltToNonRebuiltClusterConflicts is { Count: > 0 })
            {
                blockers.Add($"Detected {snap.RebuiltToNonRebuiltClusterConflicts.Count} physical cluster ownership conflict(s) across system owners (e.g. LCN 0x{snap.RebuiltToNonRebuiltClusterConflicts.First():X}).");
            }
            if (snap.ClusterOwnerMap is { } preOwnerMap)
            {
                if (preOwnerMap.BudgetExceeded)
                {
                    blockers.Add("Global physical cluster ownership map exceeded tracking budget; audit is Incomplete (SR-04/SR-07).");
                }
                if (preOwnerMap.OwnershipConflicts.Count > 0)
                {
                    blockers.AddRange(preOwnerMap.OwnershipConflicts.Take(4));
                }
            }
            if (snap.StandbyTrees is { Count: > 0 })
            {
                var badStandby = snap.StandbyTrees.Where(t => t.Completeness != ReFsAuditCompleteness.ValidComplete).ToList();
                if (badStandby.Count > 0)
                {
                    var sbSummary = string.Join("; ", badStandby.SelectMany(t => t.Errors).Take(4));
                    blockers.Add($"Standby Checkpoint tree audit failed ({badStandby.Count} invalid/incomplete tree(s)): {sbSummary} (SR-04).");
                }
            }
            if (snap.NonTreeExtentAuditErrors is { Count: > 0 })
            {
                blockers.AddRange(snap.NonTreeExtentAuditErrors.Take(4));
            }
            if (snap.CrossBandSegmentedPageErrors is { Count: > 0 })
            {
                blockers.Add(snap.CrossBandSegmentedPageErrors[0]);
            }
            if (snap.Completeness != ReFsAuditCompleteness.ValidComplete)
            {
                var treeErrSummary = string.Join("; ", snap.Trees.SelectMany(t => t.Errors).Take(5));
                blockers.Add($"Baseline ReFS 13-tree Merkle audit is {snap.Completeness}: {treeErrSummary}");
            }
        }

        var containerIndexTree = snap.Trees.FirstOrDefault(t => t.RootIndex == 10);
        var hasDirtyCi = containerIndexTree is not null && containerIndexTree.LiveRows > 0;
        var hasPendingVhdxLog = rawVhdxUnderlying is not null && rawVhdxUnderlying.HasPendingLog;
        var isLiveSample = allowLiveMountedSampling && (hasDirtyCi || hasPendingVhdxLog);

        if (!allowLiveMountedSampling)
        {
            // SR-04: Root #10 (Container Index) MUST NEVER be skipped in strict offline audit!
            if (containerIndexTree is null)
            {
                blockers.Add("Container Index (Root #10) was not audited in strict offline mode.");
            }
            else if (containerIndexTree.Completeness != ReFsAuditCompleteness.ValidComplete)
            {
                blockers.Add($"Container Index (Root #10) audit failed ({containerIndexTree.Completeness}): {string.Join("; ", containerIndexTree.Errors.Take(3))}");
            }
            else if (hasDirtyCi)
            {
                blockers.Add($"Container Index (Root #10) is non-empty ({containerIndexTree.LiveRows} rows); volume was not cleanly dismounted.");
            }
        }

        var newPartSectors = newLastUsableLba >= dataPart.StartingLba ? newLastUsableLba - dataPart.StartingLba + 1 : 0;
        var newPartBytes = newPartSectors * sectorSize;
        var targetTotalContainers = (newPartSectors / vbr.SectorsPerCluster) / vbr.ClustersPerContainer;
        var targetTotalClusters = targetTotalContainers * vbr.ClustersPerContainer;

        if (targetTotalContainers < 16)
        {
            blockers.Add($"Target volume would only have {targetTotalContainers} containers (< 16 minimum).");
        }
        if (targetTotalContainers >= vbr.TotalContainers)
        {
            blockers.Add($"Target container count ({targetTotalContainers}) is not smaller than current ({vbr.TotalContainers}).");
        }

        if (blockers.Count > 0)
        {
            return new ReFsInPlaceShrinkPlan(
                CanProceed: false,
                Blockers: blockers,
                OldVirtualDiskSizeBytes: device.VirtualDiskSizeBytes,
                TargetVirtualDiskSizeBytes: targetVirtualDiskSizeBytes,
                OldVolumeTotalContainers: vbr.TotalContainers,
                TargetVolumeTotalContainers: targetTotalContainers,
                OldVolumeTotalClusters: vbr.TotalClusters,
                TargetVolumeTotalClusters: targetTotalClusters,
                OldPartitionOffsetBytes: partOffset,
                OldPartitionLengthBytes: partLen,
                NewPartitionLengthBytes: newPartBytes,
                TargetPartitionGuid: dataPart.UniquePartitionGuid,
                ContainerRelocations: [],
                ReclaimedEmptyContainerAllocBands: 0,
                ReclaimedEmptySmallAllocBands: 0,
                Checkpoint0Relocated: false,
                Checkpoint1Relocated: false,
                TotalRelocationDataBytes: 0,
                IsLiveMountedSampling: isLiveSample);
        }

        var buildPlan = ComputeRelocationPlanCore(
            reader,
            snap,
            vbr,
            targetTotalContainers,
            reclaimExcessMetadataPools,
            needRawContainerRows,
            out var planBlockers);
        computedModel = buildPlan;

        if (planBlockers.Count > 0)
        {
            blockers.AddRange(planBlockers);
        }

        ulong totalAllocDataBytes = 0;
        foreach (var reloc in buildPlan.Relocations)
        {
            totalAllocDataBytes += reloc.AllocatedClusters * ClusterSize4K;
        }

        var cpc = vbr.ClustersPerContainer;
        var bandBytes = vbr.BytesPerContainer;
        var reclaimedPoolBytes = (ulong)(buildPlan.ReclaimedContainerAllocBands.Count + buildPlan.ReclaimedSmallAllocBands.Count)
            * bandBytes;

        ulong highRegionVhdxHostBytes = 0;
        ulong unmappedLowRegionVhdxBlocks = 0;
        ulong estimatedLowRegionHostBytesReclaimed = 0;
        ulong estimatedHighRegionHostBytesReclaimed = 0;
        ulong estimatedHostReclaim = 0;
        ulong estimatedStage2HostBlocksToMove = 0;
        ulong estimatedStage2HostMoveBytes = 0;
        ulong estimatedRequiredTargetHostBytes = 0;
        ulong estimatedUndoBytes;

        if (rawVhdxUnderlying is { } vhdxDev)
        {
            var blockSize = (ulong)vhdxDev.BlockSizeBytes;
            var newPayloadBlocks = VhdxRawDisk.ComputePayloadBlockCount(targetVirtualDiskSizeBytes, vhdxDev.BlockSizeBytes);

            var lowPresentBlocks = new List<(ulong PayloadIdx, int BatIdx, ulong HostOffset)>();
            foreach (var blk in vhdxDev.EnumeratePresentBlocks())
            {
                if (blk.PayloadBlockIndex >= newPayloadBlocks)
                {
                    highRegionVhdxHostBytes += blockSize;
                }
                else
                {
                    lowPresentBlocks.Add((blk.PayloadBlockIndex, blk.BatEntryIndex, blk.HostFileOffsetBytes));
                }
            }

            // Compute exact Stage 1 relocation destination pre-image bytes (only FullyPresent slices)
            // and exact newly allocated low-region VHDX blocks (NotPresent destination/tail/GPT blocks).
            ulong relocPreImageBytes = 0;
            var newlyAllocatedLowBlocks = new HashSet<ulong>();
            foreach (var reloc in buildPlan.Relocations)
            {
                if (reloc.AllocatedClusters == 0) continue;
                var vStart = partOffset + reloc.DestinationBand * bandBytes;
                var vEnd = vStart + bandBytes;
                var cur = vStart;
                while (cur < vEnd)
                {
                    var blkIdx = cur / blockSize;
                    var inBlk = cur % blockSize;
                    var chunk = Math.Min(vEnd - cur, blockSize - inBlk);
                    if (blkIdx < newPayloadBlocks)
                    {
                        var mapping = vhdxDev.GetPayloadBlockMapping(blkIdx);
                        if (mapping.State == VhdxBatPayloadState.FullyPresent)
                        {
                            relocPreImageBytes += chunk;
                        }
                        else
                        {
                            newlyAllocatedLowBlocks.Add(blkIdx);
                        }
                    }
                    cur += chunk;
                }
            }

            // Tail Backup SUPB/VBR & Backup GPT writes at the new disk end may allocate up to 1-2 new blocks if currently NotPresent
            var newTailStart = partOffset + (targetTotalContainers - 1) * bandBytes + (cpc - 4) * ClusterSize4K;
            var newTailBlk = newTailStart / blockSize;
            if (newTailBlk < newPayloadBlocks && vhdxDev.GetPayloadBlockMapping(newTailBlk).State != VhdxBatPayloadState.FullyPresent)
            {
                newlyAllocatedLowBlocks.Add(newTailBlk);
            }
            if (newPayloadBlocks > 0)
            {
                var backupGptBlk = newPayloadBlocks - 1;
                if (vhdxDev.GetPayloadBlockMapping(backupGptBlk).State != VhdxBatPayloadState.FullyPresent)
                {
                    newlyAllocatedLowBlocks.Add(backupGptBlk);
                }
            }

            // Compute provably-free low bands and low-region unmappable VHDX blocks (using complete 13-tree visited set!)
            HashSet<ulong> lowBlocksToUnmapSet = [];
            if (reclaimFreeLowRegionVhdxBlocks && !vhdxDev.LeaveBlocksAllocated && blockers.Count == 0)
            {
                var finalCaBands = buildPlan.FinalContainerAllocBitmaps.Keys.Select(k => k / cpc).ToHashSet();
                var finalSaBands = buildPlan.FinalSmallAllocBitmaps.Keys.Select(k => k / cpc).ToHashSet();
                var provablyFreeBands = ComputeProvablyFreeLowBands(
                    buildPlan.FinalBandsByIndex,
                    targetTotalContainers,
                    buildPlan.Relocations,
                    buildPlan.FinalChkp0Lcn / cpc,
                    buildPlan.FinalChkp1Lcn / cpc,
                    finalCaBands,
                    finalSaBands,
                    visitedSystemTreeBands: snap.VisitedNonRebuiltSystemBands);

                var unmappableLowBlocks = FindUnmappableLowRegionVhdxBlocks(
                    partOffset,
                    targetTotalContainers,
                    bandBytes,
                    vhdxDev.BlockSizeBytes,
                    targetVirtualDiskSizeBytes,
                    provablyFreeBands,
                    blk => vhdxDev.GetPayloadBlockMapping(blk).State);

                unmappedLowRegionVhdxBlocks = (ulong)unmappableLowBlocks.Count;
                estimatedLowRegionHostBytesReclaimed = unmappedLowRegionVhdxBlocks * blockSize;
                lowBlocksToUnmapSet = unmappableLowBlocks.ToHashSet();
            }

            var newRelocHostBytesAllocated = (ulong)newlyAllocatedLowBlocks.Count * blockSize;
            estimatedRequiredTargetHostBytes = newRelocHostBytesAllocated;
            if (!vhdxDev.LeaveBlocksAllocated)
            {
                if (highRegionVhdxHostBytes >= newRelocHostBytesAllocated)
                {
                    estimatedHighRegionHostBytesReclaimed = highRegionVhdxHostBytes - newRelocHostBytesAllocated;
                    estimatedHostReclaim = estimatedHighRegionHostBytesReclaimed + estimatedLowRegionHostBytesReclaimed;
                }
                else
                {
                    var deficit = newRelocHostBytesAllocated - highRegionVhdxHostBytes;
                    estimatedHighRegionHostBytesReclaimed = 0;
                    estimatedHostReclaim = estimatedLowRegionHostBytesReclaimed > deficit
                        ? estimatedLowRegionHostBytesReclaimed - deficit
                        : 0UL;
                }

                // Exact Stage 2 host compaction simulation on the projected post-Stage-1 BAT
                var simulatedRetained = new List<(ulong PayloadIdx, int BatIdx, ulong HostOffset)>(lowPresentBlocks.Count + newlyAllocatedLowBlocks.Count);
                foreach (var item in lowPresentBlocks)
                {
                    if (!lowBlocksToUnmapSet.Contains(item.PayloadIdx))
                    {
                        simulatedRetained.Add(item);
                    }
                }

                var simNextHostOff = ((vhdxDev.HostFileSizeBytes + OneMiB - 1) / OneMiB) * OneMiB;
                foreach (var newBlk in newlyAllocatedLowBlocks.OrderBy(x => x))
                {
                    simulatedRetained.Add((newBlk, vhdxDev.PayloadBlockToBatIndex(newBlk), simNextHostOff));
                    simNextHostOff += blockSize;
                }

                var simStage1HostLen = newlyAllocatedLowBlocks.Count > 0 ? simNextHostOff : vhdxDev.HostFileSizeBytes;
                try
                {
                    var stage2Sim = VhdxRawDisk.ComputeHostCompactionPlan(
                        vhdxDev.ReservedSystemRegions,
                        simStage1HostLen,
                        vhdxDev.BlockSizeBytes,
                        simulatedRetained);
                    estimatedStage2HostBlocksToMove = (ulong)stage2Sim.Moves.Count;
                    estimatedStage2HostMoveBytes = stage2Sim.TotalBytesToMove;
                }
                catch (Exception ex)
                {
                    // SR-10: Never swallow VHDX layout intersection errors during offline planning!
                    if (!allowLiveMountedSampling)
                    {
                        blockers.Add($"VHDX host compaction geometry audit failed: {ex.Message}");
                    }
                }
            }

            // SR-11: Exact worst-case Stage 1 WAL budget accounting for:
            //   1) relocation destination pre-image bytes + 16 B frame headers;
            //   2) rebuilt metadata pages (CT7, CT8, MedAlloc, ContAlloc, SmallAlloc, R11, 7 core pages, GPT/PMBR);
            //   3) EXACT high-region BAT 4 KiB sectors cleared to zero + low-region newly-allocated & unmapped BAT sectors;
            //   4) per-checkpoint header + dirty BAT sector + [MS-VHDX] Redo Log pre-images across Stage 1A checkpoints;
            //   5) multi-transaction [MS-VHDX] Redo Log pre-images for Stage 1B CommitLogicalShrinkWithoutCompaction.
            var ctPagesEst = ((targetTotalContainers + 79) / 80 + 8) * 2;
            var metadataEstBytes = (ctPagesEst + 256) * (ulong)PageSize + 64UL * 1024; // includes 7 core pages + GPT/PMBR
            var highDirtyBatSectors = (ulong)vhdxDev.CountNonZeroHighBatSectors(newPayloadBlocks);

            var lowDirtyBatSectorIndices = new HashSet<int>();
            foreach (var newBlk in newlyAllocatedLowBlocks)
            {
                lowDirtyBatSectorIndices.Add((vhdxDev.PayloadBlockToBatIndex(newBlk) * 8) / 4096);
            }
            foreach (var unmapBlk in lowBlocksToUnmapSet)
            {
                lowDirtyBatSectorIndices.Add((vhdxDev.PayloadBlockToBatIndex(unmapBlk) * 8) / 4096);
            }
            var lowDirtyBatSectors = (ulong)lowDirtyBatSectorIndices.Count;

            var relocCount = buildPlan.Relocations.Count;
            var cpInterval = ResolveStage1CheckpointInterval(relocCount, stage1CheckpointIntervalOverride);
            var maxLogDataSectors = (ulong)Math.Max(1, VhdxRawDisk.ComputeMaxDataSectorsForLogLength(vhdxDev.ActiveHeader.LogLength));
            var stage1BTotalSectors = highDirtyBatSectors + lowDirtyBatSectors + 2UL; // + VirtualDiskSize metadata sector + margin
            var stage1BLogTxCount = Math.Max(1UL, (stage1BTotalSectors + maxLogDataSectors - 1UL) / maxLogDataSectors);

            // Exact log pre-image bytes per log transaction: LogLength + 2 * 4096 headers + batchSectors * 4096
            var singleTxOverheadBytes = (ulong)vhdxDev.ActiveHeader.LogLength + (ulong)(VhdxRawDisk.HeaderChecksummedSize * 2);
            var stage1BWalBytes = checked(stage1BLogTxCount * singleTxOverheadBytes + stage1BTotalSectors * 4096UL);

            // SR-11: Exact worst-case per-checkpoint-batch dirty BAT sector accumulation (NO averaging across batches!).
            // Repeated writes touching the same BAT sector across consecutive checkpoint batches each emit a full
            // 4 KiB BAT pre-image + log region + dual headers; simulate each batch's exact worst-case dirty BAT sectors!
            // Note: newlyAllocatedLowBlocks conservatively assumes EVERY NotPresent destination block might be allocated
            // even though Stage 1 skips all-zero 4 MiB chunks into NotPresent blocks, ensuring budget never underestimates.
            var stage1ACheckpointWalBytes = (ulong)(VhdxRawDisk.HeaderChecksummedSize * 2); // initial pre-write GUID barrier
            ulong stage1ATotalDirtyBatSectorWrites = 0;
            ulong stage1ATotalLogTxCount = 0;
            var blockSizeBytes = (ulong)vhdxDev.BlockSizeBytes;
            var bytesPerContainer = vbr.BytesPerContainer;

            for (var batchStart = 0; batchStart < relocCount; batchStart += cpInterval)
            {
                var batchEnd = Math.Min(relocCount, batchStart + cpInterval);
                var batchDirtyBatSectors = new HashSet<int>();
                for (var rIdx = batchStart; rIdx < batchEnd; rIdx++)
                {
                    var reloc = buildPlan.Relocations[rIdx];
                    if (reloc.AllocatedClusters == 0)
                    {
                        continue;
                    }
                    var dstStart = checked(partOffset + reloc.DestinationBand * bytesPerContainer);
                    var dstEnd = checked(dstStart + bytesPerContainer);
                    var firstBlk = dstStart / blockSizeBytes;
                    var lastBlk = (dstEnd - 1) / blockSizeBytes;
                    for (var blk = firstBlk; blk <= lastBlk; blk++)
                    {
                        // Worst-case: any newly-allocated block dirties its 4 KiB BAT sector at this checkpoint flush
                        if (newlyAllocatedLowBlocks.Contains(blk))
                        {
                            batchDirtyBatSectors.Add((vhdxDev.PayloadBlockToBatIndex(blk) * 8) / 4096);
                        }
                    }
                }

                var batchSectorCount = (ulong)batchDirtyBatSectors.Count;
                if (batchSectorCount > 0)
                {
                    var batchLogTxs = Math.Max(1UL, (batchSectorCount + maxLogDataSectors - 1UL) / maxLogDataSectors);
                    var batchLogPreBytes = batchLogTxs == 1
                        ? Math.Min((ulong)vhdxDev.ActiveHeader.LogLength, (batchSectorCount + (batchSectorCount + 127UL) / 128UL + 4UL) * 4096UL)
                        : (ulong)vhdxDev.ActiveHeader.LogLength;
                    stage1ACheckpointWalBytes = checked(
                        stage1ACheckpointWalBytes
                        + batchLogTxs * (batchLogPreBytes + (ulong)(VhdxRawDisk.HeaderChecksummedSize * 2))
                        + batchSectorCount * 4096UL);
                    stage1ATotalDirtyBatSectorWrites = checked(stage1ATotalDirtyBatSectorWrites + batchSectorCount);
                    stage1ATotalLogTxCount = checked(stage1ATotalLogTxCount + batchLogTxs);
                }
                else
                {
                    // Even with 0 dirty BAT sectors, a checkpoint flush still rotates and pre-journals dual headers
                    stage1ACheckpointWalBytes = checked(stage1ACheckpointWalBytes + (ulong)(VhdxRawDisk.HeaderChecksummedSize * 2));
                }
            }
            // Add margin for Stage 1B metadata write barrier flush (2 headers + log region + metadata BAT allocations)
            stage1ACheckpointWalBytes = checked(stage1ACheckpointWalBytes + singleTxOverheadBytes + lowDirtyBatSectors * 4096UL);

            var totalWalFramesEst =
                (relocPreImageBytes / (ulong)ContainerCopyBufferBytes + (ulong)relocCount * 4UL)
                + (ctPagesEst + 256)
                + (stage1ATotalLogTxCount * 4UL + stage1ATotalDirtyBatSectorWrites + (ulong)Math.Max(1, (relocCount + cpInterval - 1) / cpInterval) * 2UL)
                + (stage1BLogTxCount * 4UL + stage1BTotalSectors)
                + 256UL;
            var walFrameOverhead = checked(totalWalFramesEst * 16UL + 4096UL); // 16 B per frame + header + SDDEND seal

            estimatedUndoBytes = checked(
                relocPreImageBytes
                + metadataEstBytes
                + stage1ACheckpointWalBytes
                + stage1BWalBytes
                + walFrameOverhead
                + UndoJournalSafetyHeadroomBytes);
        }
        else
        {
            var ctPagesEst = ((targetTotalContainers + 79) / 80 + 8) * 2;
            var metadataEstBytes = (ctPagesEst + 256) * (ulong)PageSize;
            estimatedUndoBytes = buildPlan.TotalRelocationDataBytes + metadataEstBytes + UndoJournalSafetyHeadroomBytes;
        }

        return new ReFsInPlaceShrinkPlan(
            CanProceed: blockers.Count == 0,
            Blockers: blockers,
            OldVirtualDiskSizeBytes: device.VirtualDiskSizeBytes,
            TargetVirtualDiskSizeBytes: targetVirtualDiskSizeBytes,
            OldVolumeTotalContainers: vbr.TotalContainers,
            TargetVolumeTotalContainers: targetTotalContainers,
            OldVolumeTotalClusters: vbr.TotalClusters,
            TargetVolumeTotalClusters: targetTotalClusters,
            OldPartitionOffsetBytes: partOffset,
            OldPartitionLengthBytes: partLen,
            NewPartitionLengthBytes: newPartBytes,
            TargetPartitionGuid: dataPart.UniquePartitionGuid,
            ContainerRelocations: buildPlan.Relocations,
            ReclaimedEmptyContainerAllocBands: buildPlan.ReclaimedContainerAllocBands.Count,
            ReclaimedEmptySmallAllocBands: buildPlan.ReclaimedSmallAllocBands.Count,
            Checkpoint0Relocated: buildPlan.Chkp0Relocated,
            Checkpoint1Relocated: buildPlan.Chkp1Relocated,
            TotalRelocationDataBytes: buildPlan.TotalRelocationDataBytes,
            TotalRelocationAllocatedDataBytes: totalAllocDataBytes,
            ReclaimedMetadataPoolBytes: reclaimedPoolBytes,
            HighRegionVhdxHostBytes: highRegionVhdxHostBytes,
            EstimatedHostBytesReclaimed: estimatedHostReclaim,
            EstimatedUndoJournalBytes: estimatedUndoBytes,
            IsLiveMountedSampling: isLiveSample,
            UnmappedLowRegionVhdxBlocks: unmappedLowRegionVhdxBlocks,
            EstimatedLowRegionHostBytesReclaimed: estimatedLowRegionHostBytesReclaimed,
            EstimatedHighRegionHostBytesReclaimed: estimatedHighRegionHostBytesReclaimed,
            EstimatedStage2HostBlocksToMove: estimatedStage2HostBlocksToMove,
            EstimatedStage2HostMoveBytes: estimatedStage2HostMoveBytes,
            EstimatedRequiredTargetHostBytes: estimatedRequiredTargetHostBytes);
    }

    /// <summary>
    /// SR-11: Re-verifies full worst-case target host growth + WAL/BAT space budget strictly under the
    /// continuously-held exclusive VHDX handle using handle-based underlying volume identification and strict
    /// directory free-space probing (NEVER falling back to logical drive-letter root!).
    /// </summary>
    internal static void VerifyExclusiveDiskSpaceBudgetOrThrow(
        string targetVhdxPath,
        string undoJournalPath,
        ulong existingUndoJournalBytes,
        ReFsInPlaceShrinkPlan plan)
    {
        var targetDir = Path.GetDirectoryName(Path.GetFullPath(targetVhdxPath))
            ?? throw new IOException($"Cannot resolve parent directory of target VHDX '{targetVhdxPath}' for exclusive space budget verification (SR-11).");
        var journalDir = Path.GetDirectoryName(Path.GetFullPath(undoJournalPath))
            ?? throw new IOException($"Cannot resolve parent directory of Undo Journal '{undoJournalPath}' for exclusive space budget verification (SR-11).");

        var sameVolume = FileIdentityHelper.AreSameVolumeByHandle(targetDir, journalDir);
        var requiredTarget = plan.EstimatedRequiredTargetHostBytes;
        var requiredWal = plan.EstimatedUndoJournalBytes > existingUndoJournalBytes
            ? plan.EstimatedUndoJournalBytes - existingUndoJournalBytes
            : 0UL;

        if (sameVolume)
        {
            var available = FileIdentityHelper.GetAvailableFreeSpaceForDirectoryStrict(targetDir);
            var combinedRequired = checked(requiredTarget + requiredWal);
            if (available < combinedRequired)
            {
                throw new InvalidOperationException(
                    $"Insufficient free space on underlying volume for '{targetDir}' under exclusive pre-write audit: " +
                    $"required {combinedRequired:N0} B (target growth {requiredTarget:N0} B + remaining WAL/BAT budget {requiredWal:N0} B), " +
                    $"available {available:N0} B (SR-11).");
            }
        }
        else
        {
            var targetAvailable = FileIdentityHelper.GetAvailableFreeSpaceForDirectoryStrict(targetDir);
            if (targetAvailable < requiredTarget)
            {
                throw new InvalidOperationException(
                    $"Insufficient free space on target VHDX underlying volume for '{targetDir}' under exclusive pre-write audit: " +
                    $"required {requiredTarget:N0} B, available {targetAvailable:N0} B (SR-11).");
            }

            var walAvailable = FileIdentityHelper.GetAvailableFreeSpaceForDirectoryStrict(journalDir);
            if (walAvailable < requiredWal)
            {
                throw new InvalidOperationException(
                    $"Insufficient free space on Undo Journal underlying volume for '{journalDir}' under exclusive pre-write audit: " +
                    $"required {requiredWal:N0} B, available {walAvailable:N0} B (SR-11).");
            }
        }
    }

    /// <summary>
    /// Orders low free destination bands to maximize contiguous surviving free runs (and thus maximize
    /// 32 MiB boundary VHDX BAT block unmaps under 16 MiB GPT partition offset):
    /// 1) Completely fills maximal short free runs (Length &lt;= remaining, shortest first, tie-broken by lowest Start)
    ///    so isolated holes are eliminated without fragmenting large free runs;
    /// 2) Packs any remaining needed slots contiguously from the front of the earliest remaining free run,
    ///    keeping large contiguous free stretches unbroken.
    /// </summary>
    internal static List<ulong> SelectCompactLowDestinationBands(IReadOnlyList<ulong> sortedFreeLowBands, int neededCount)
    {
        if (sortedFreeLowBands.Count == 0 || neededCount <= 0)
        {
            return sortedFreeLowBands.ToList();
        }

        var runs = new List<(ulong Start, ulong Length)>();
        var runStart = sortedFreeLowBands[0];
        ulong runLen = 1;
        for (var i = 1; i < sortedFreeLowBands.Count; i++)
        {
            if (sortedFreeLowBands[i] == runStart + runLen)
            {
                runLen++;
            }
            else
            {
                runs.Add((runStart, runLen));
                runStart = sortedFreeLowBands[i];
                runLen = 1;
            }
        }
        runs.Add((runStart, runLen));

        var result = new List<ulong>(sortedFreeLowBands.Count);
        var consumed = new ulong[runs.Count];
        var remaining = (ulong)neededCount;

        // Step A: Consume entire short runs (Length <= remaining) ordered by (Length asc, Start asc)
        var shortCandidates = Enumerable.Range(0, runs.Count)
            .OrderBy(i => runs[i].Length)
            .ThenBy(i => runs[i].Start)
            .ToList();

        foreach (var idx in shortCandidates)
        {
            if (remaining == 0) break;
            if (runs[idx].Length <= remaining)
            {
                for (ulong k = 0; k < runs[idx].Length; k++)
                {
                    result.Add(runs[idx].Start + k);
                }
                consumed[idx] = runs[idx].Length;
                remaining -= runs[idx].Length;
            }
        }

        // Step B: Pack remaining needed slots contiguously at the front of the earliest remaining free run(s)
        for (var i = 0; i < runs.Count && remaining > 0; i++)
        {
            var avail = runs[i].Length - consumed[i];
            if (avail == 0) continue;
            var take = Math.Min(remaining, avail);
            var startOff = runs[i].Start + consumed[i];
            for (ulong k = 0; k < take; k++)
            {
                result.Add(startOff + k);
            }
            consumed[i] += take;
            remaining -= take;
        }

        // Step C: Append any unused trailing bands in ascending order as fallback reserve
        for (var i = 0; i < runs.Count; i++)
        {
            for (ulong k = consumed[i]; k < runs[i].Length; k++)
            {
                result.Add(runs[i].Start + k);
            }
        }

        return result;
    }

    internal static HashSet<ulong> ComputeProvablyFreeLowBands(
        MutableBandState[] finalBands,
        ulong targetContainers,
        IReadOnlyList<ReFsContainerRelocationPlan> relocations,
        ulong finalChkp0Band,
        ulong finalChkp1Band,
        IReadOnlySet<ulong> finalContainerAllocBands,
        IReadOnlySet<ulong> finalSmallAllocBands,
        IReadOnlySet<ulong>? visitedSystemTreeBands)
    {
        var relocDestBands = new HashSet<ulong>(relocations.Count);
        foreach (var r in relocations)
        {
            relocDestBands.Add(r.DestinationBand);
        }

        var provablyFree = new HashSet<ulong>();
        // Strictly exclude Band 0 (VBR/SUPB/boot) and targetContainers - 1 (Backup SUPB/VBR tail band)
        for (ulong b = 1; b + 1 < targetContainers; b++)
        {
            var st = finalBands[b];
            if (st is null) continue;
            if (st.Flags14 != FlagFreeContainer) continue;
            if (st.AllocatedClusters != 0 || st.HasBitmap || !st.IsAllFreeShortRun) continue;
            if (relocDestBands.Contains(b)) continue;
            if (b == finalChkp0Band || b == finalChkp1Band) continue;
            if (finalContainerAllocBands.Contains(b) || finalSmallAllocBands.Contains(b)) continue;
            if (visitedSystemTreeBands is not null && visitedSystemTreeBands.Contains(b)) continue;

            provablyFree.Add(b);
        }

        return provablyFree;
    }

    /// <summary>
    /// Geometry-exact low-region VHDX BAT unmap filter (zero hardcoded alignment or block size assumptions).
    /// A FullyPresent VHDX payload block [blockStart, blockEnd) below newPayloadBlocks is eligible for BAT unmap
    /// IF AND ONLY IF it lies completely inside [partitionOffsetBytes, partitionOffsetBytes + targetTotalContainers * bytesPerContainer]
    /// and EVERY ReFS band intersecting [blockStart, blockEnd) belongs to provablyFreeBands (excluding Band 0 and tail band).
    /// </summary>
    internal static List<ulong> FindUnmappableLowRegionVhdxBlocks(
        ulong partitionOffsetBytes,
        ulong targetTotalContainers,
        ulong bytesPerContainer,
        uint vhdxBlockSizeBytes,
        ulong targetVirtualDiskSizeBytes,
        IReadOnlySet<ulong> provablyFreeBands,
        Func<ulong, VhdxBatPayloadState> getBlockState)
    {
        var result = new List<ulong>();
        if (bytesPerContainer == 0 || vhdxBlockSizeBytes == 0 || targetTotalContainers <= 2 || provablyFreeBands.Count == 0)
        {
            return result;
        }

        var blockSize = (ulong)vhdxBlockSizeBytes;
        var newPayloadBlocks = VhdxRawDisk.ComputePayloadBlockCount(targetVirtualDiskSizeBytes, vhdxBlockSizeBytes);
        var volumeEnd = partitionOffsetBytes + targetTotalContainers * bytesPerContainer;

        for (ulong blk = 0; blk < newPayloadBlocks; blk++)
        {
            if (getBlockState(blk) != VhdxBatPayloadState.FullyPresent)
            {
                continue;
            }

            var blockStart = blk * blockSize;
            var blockEnd = blockStart + blockSize;
            if (blockStart < partitionOffsetBytes || blockEnd > volumeEnd)
            {
                continue;
            }

            var firstBand = (blockStart - partitionOffsetBytes) / bytesPerContainer;
            var lastBand = (blockEnd - 1 - partitionOffsetBytes) / bytesPerContainer;

            var allBandsProvablyFree = true;
            for (var band = firstBand; band <= lastBand; band++)
            {
                if (band == 0 || band + 1 >= targetTotalContainers || !provablyFreeBands.Contains(band))
                {
                    allBandsProvablyFree = false;
                    break;
                }
            }

            if (allBandsProvablyFree)
            {
                result.Add(blk);
            }
        }

        return result;
    }

    private static ReFsInPlaceShrinkPlan EmptyBlockedPlan(ulong oldSize, ulong targetSize, IReadOnlyList<string> blockers) =>
        new(false, blockers, oldSize, targetSize, 0, 0, 0, 0, 0, 0, 0, Guid.Empty, [], 0, 0, false, false, 0);
}
