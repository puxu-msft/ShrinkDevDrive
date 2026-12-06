using System.Buffers;
using System.Buffers.Binary;

namespace ShrinkDevDrive.Core.InPlace.ReFs;

public sealed partial class ReFsVolumeReader
{
    private readonly record struct VerifiedObjectSubtreePageInfo(
        ulong[] Plcns,
        byte TreeLevel,
        List<ReFsPageReference>? Children,
        List<(ulong PlcnStart, ulong ClusterLength)>? Extents);

    private static void CollectObjectTableRowHints(
        ReadOnlySpan<byte> keySpan,
        ReadOnlySpan<byte> valSpan,
        ReFsVbr vbr,
        in ContainerAddressLookup containerLookup,
        List<ReFsPageReference>? objectSubtreeCollector,
        ReFsPhysicalClusterOwnerMap? ownerMap,
        List<string>? strictErrors,
        bool isStandby,
        List<ReFsPageReference>? leafSubtreeCapture,
        List<(ulong PlcnStart, ulong Len)>? leafExtentCapture)
    {
        // SR-07: Recognize explicit 24-byte ReFS extent descriptor rows (attribute tag 0x40 in key/header)
        // mapping (Vcn, Lcn, ClusterCount) so non-tree file extents are recorded cluster-by-cluster in the global owner map!
        if (ownerMap is not null && keySpan.Length >= 4 && keySpan[0] == 0x40 && valSpan.Length >= 24)
        {
            TryRecordDecodedExtent24(
                valSpan.Slice(0, 24),
                vbr,
                in containerLookup,
                ownerMap,
                strictErrors,
                isStandby,
                leafExtentCapture);
        }

        // Recognize embedded 48-byte CRC-64 ReFS 3.14 child object-table PageReference at offset 0x00 or 0x10
        if (objectSubtreeCollector is not null && valSpan.Length >= 0x30)
        {
            if (TryExtractStrictChildPageRef(valSpan, 0x00, vbr, in containerLookup, out var pr0))
            {
                objectSubtreeCollector.Add(pr0);
                leafSubtreeCapture?.Add(pr0);
            }
            else if (valSpan.Length >= 0x40 && TryExtractStrictChildPageRef(valSpan, 0x10, vbr, in containerLookup, out var pr10))
            {
                objectSubtreeCollector.Add(pr10);
                leafSubtreeCapture?.Add(pr10);
            }
        }
    }

    private static bool TryExtractStrictChildPageRef(
        ReadOnlySpan<byte> valSpan,
        int offset,
        ReFsVbr vbr,
        in ContainerAddressLookup containerLookup,
        out ReFsPageReference pageRef)
    {
        pageRef = null!;
        if (offset < 0 || valSpan.Length - offset < 0x30)
        {
            return false;
        }
        var slice = valSpan.Slice(offset, 0x30);
        var lcn0 = BinaryPrimitives.ReadUInt64LittleEndian(slice.Slice(0x00, 8));
        var ckType = slice[0x22];
        var ckOff = slice[0x23];
        var ckLen = BinaryPrimitives.ReadUInt16LittleEndian(slice.Slice(0x24, 2));
        var ckAlloc = BinaryPrimitives.ReadUInt16LittleEndian(slice.Slice(0x26, 2));
        if (lcn0 == 0 || ckType != 2 || ckOff != 8 || ckLen != 8 || (ckAlloc != 0 && ckAlloc != 8))
        {
            return false;
        }
        var cid = lcn0 >> vbr.ContainerShift;
        if (cid == 0 || !containerLookup.TryGetPhysicalStartCluster(cid, out var physStart))
        {
            return false;
        }
        var plcn0 = physStart + (lcn0 & vbr.ContainerClusterMask);
        if (plcn0 >= vbr.TotalClusters)
        {
            return false;
        }
        pageRef = ParsePageReference(valSpan, offset, 0x30);
        return !pageRef.IsEmpty;
    }

    private static void TryRecordDecodedExtent24(
        ReadOnlySpan<byte> extent24,
        ReFsVbr vbr,
        in ContainerAddressLookup containerLookup,
        ReFsPhysicalClusterOwnerMap ownerMap,
        List<string>? strictErrors,
        bool isStandby,
        List<(ulong PlcnStart, ulong Len)>? decodedCapture = null)
    {
        var chkpLabel = isStandby ? "Standby" : "Active";
        if (extent24.Length < 24 || vbr.ClustersPerContainer == 0)
        {
            strictErrors?.Add($"{chkpLabel} decoded 24-byte extent descriptor is truncated (len={extent24.Length}) or volume cpc=0 (SR-07).");
            return;
        }

        // Standard 24-byte extent tuple: [0..7]=Vcn/ClusterCount, [8..15]=Vlcn, [16..23]=ClusterLength
        var vlcn = BinaryPrimitives.ReadUInt64LittleEndian(extent24.Slice(8, 8));
        var lenClusters = BinaryPrimitives.ReadUInt64LittleEndian(extent24.Slice(16, 8));
        if (vlcn == 0 || lenClusters == 0)
        {
            strictErrors?.Add($"{chkpLabel} decoded 24-byte extent has zero VLCN (0x{vlcn:X}) or zero length ({lenClusters}) (SR-07).");
            return;
        }
        if (lenClusters > vbr.ClustersPerContainer)
        {
            strictErrors?.Add($"{chkpLabel} decoded 24-byte extent at VLCN 0x{vlcn:X} has length {lenClusters} exceeding ClustersPerContainer ({vbr.ClustersPerContainer}); cross-container extents are rejected in strict audit (SR-07).");
            return;
        }

        var cid = vlcn >> vbr.ContainerShift;
        var inContainerOff = vlcn & vbr.ContainerClusterMask;
        if (cid == 0)
        {
            strictErrors?.Add($"{chkpLabel} decoded 24-byte extent at VLCN 0x{vlcn:X} references invalid ContainerId 0 (SR-07).");
            return;
        }
        if (inContainerOff > vbr.ClustersPerContainer - lenClusters)
        {
            strictErrors?.Add($"{chkpLabel} decoded 24-byte extent at VLCN 0x{vlcn:X} (CID 0x{cid:X}, off={inContainerOff}, len={lenClusters}) crosses container boundary (cpc={vbr.ClustersPerContainer}) (SR-07).");
            return;
        }
        if (!containerLookup.TryGetPhysicalStartCluster(cid, out var physStart))
        {
            strictErrors?.Add($"{chkpLabel} decoded 24-byte extent at VLCN 0x{vlcn:X} references unknown ContainerId 0x{cid:X} not present in Container Table (SR-07).");
            return;
        }
        if (physStart > vbr.TotalClusters || inContainerOff > vbr.TotalClusters - physStart || lenClusters > vbr.TotalClusters - physStart - inContainerOff)
        {
            strictErrors?.Add($"{chkpLabel} decoded 24-byte extent at VLCN 0x{vlcn:X} (PLCN 0x{physStart + inContainerOff:X}, len={lenClusters}) exceeds volume TotalClusters 0x{vbr.TotalClusters:X} (SR-07).");
            return;
        }

        var plcnStart = physStart + inContainerOff;
        ownerMap.RecordNonTreeExtentRange(plcnStart, lenClusters, isStandby);
        decodedCapture?.Add((plcnStart, lenClusters));
    }

    /// <summary>
    /// SR-04 &amp; SR-07: Independently walks verified Object Table (Root #0) sub-trees (directories / file tables)
    /// for EITHER Active or Standby CHKP during strict offline pre-write audit, claiming every sub-tree page's
    /// physical clusters into <paramref name="ownerMap"/> (separately per CHKP) and recording all decoded 24-byte
    /// file data extents cluster-by-cluster without silent skips!
    /// </summary>
    private void AuditObjectTableSubtreesAndExtents(
        List<ReFsPageReference> candidateRoots,
        ReFsVbr vbr,
        in ContainerAddressLookup containerLookup,
        ReFsPhysicalClusterOwnerMap ownerMap,
        BandSink visitedSystemTreeBands,
        BandSink nonRebuiltBandSink,
        List<string> auditErrors,
        ref int verifiedCount,
        List<ReFsChecksumFailure> globalFailures,
        bool isStandby,
        Dictionary<VerifiedLeafKey, VerifiedObjectSubtreePageInfo>? recordVerifiedSubtrees,
        Dictionary<VerifiedLeafKey, VerifiedObjectSubtreePageInfo>? reuseVerifiedSubtrees)
    {
        var chkpLabel = isStandby ? "Standby" : "Active";
        var pageSize = (int)vbr.MetadataPageSizeBytes;
        var clustersPerPage = (int)vbr.ClustersPerMetadataPage;
        var cpc = vbr.ClustersPerContainer;
        var seenSubPages = new SparsePhysicalClusterBitset(MaxAliasTrackingBandsForTest, MaxAliasTrackingEntriesForTest);
        var queue = new Queue<(ReFsPageReference Ref, byte? ParentLevel)>();
        var rawBuf = new byte[pageSize];
        var plcns = new ulong[clustersPerPage];
        var inlineCellRanges = new ulong[256];

        foreach (var r in candidateRoots)
        {
            if (!r.IsEmpty)
            {
                queue.Enqueue((r, null));
            }
        }

        while (queue.Count > 0)
        {
            var (pr, parentLevel) = queue.Dequeue();
            var addRes = seenSubPages.TryAdd(pr.Lcn0);
            if (addRes == SparseBitsetAddResult.AlreadyPresent)
            {
                auditErrors.Add($"{chkpLabel} Object Table sub-tree duplicate/aliased page reference to LCN 0x{pr.Lcn0:X} within the same Checkpoint (SR-04/SR-07).");
                continue;
            }
            if (addRes == SparseBitsetAddResult.BudgetExceeded)
            {
                auditErrors.Add($"{chkpLabel} Object Table sub-tree audit exceeded exact sparse tracking budget (SR-07).");
                return;
            }

            // Standby COW cache hit (ONLY when Standby CT mappings are bit-identical to Active):
            // avoids redundant 16 KiB disk re-read & CRC-64 recomputation while STILL independently enforcing
            // Standby duplicate detection, Standby cluster ownership claims, per-cluster extent recording, and child traversal!
            var leafKey = MakeVerifiedLeafKey(pr);
            if (reuseVerifiedSubtrees is not null && reuseVerifiedSubtrees.TryGetValue(leafKey, out var cached))
            {
                if (parentLevel.HasValue && cached.TreeLevel >= parentLevel.Value)
                {
                    auditErrors.Add($"{chkpLabel} Object Table sub-tree page 0x{pr.Lcn0:X} TreeLevel ({cached.TreeLevel}) >= parent TreeLevel ({parentLevel.Value}) (SR-04/SR-07).");
                    continue;
                }
                verifiedCount++;
                for (var c = 0; c < cached.Plcns.Length; c++)
                {
                    var plcn = cached.Plcns[c];
                    ownerMap.ClaimObjectSubtreeCluster(plcn, isStandby);
                    if (cpc > 0)
                    {
                        var band = plcn / cpc;
                        visitedSystemTreeBands.Add(band);
                        nonRebuiltBandSink.Add(band);
                    }
                }
                if (cached.Extents is { Count: > 0 })
                {
                    foreach (var (plcnStart, lenCl) in cached.Extents)
                    {
                        ownerMap.RecordNonTreeExtentRange(plcnStart, lenCl, isStandby);
                    }
                }
                if (cached.Children is { Count: > 0 })
                {
                    foreach (var child in cached.Children)
                    {
                        queue.Enqueue((child, cached.TreeLevel));
                    }
                }
                continue;
            }

            try
            {
                ResolveAndReadPageBytes(pr, isPhysicalAddressed: false, vbr, containerLookup, rawBuf, plcns, strictZeroComponentReject: true);
            }
            catch (Exception ex)
            {
                auditErrors.Add($"{chkpLabel} Object Table sub-tree page 0x{pr.Lcn0:X} failed to resolve/read: {ex.Message} (SR-07).");
                continue;
            }

            // Verify MSB+ signature and external CRC-64 checksum without silent skips!
            var isMsbPlus = rawBuf.AsSpan(0, 4).SequenceEqual("MSB+"u8);
            if (!isMsbPlus)
            {
                auditErrors.Add($"{chkpLabel} Object Table sub-tree page 0x{pr.Lcn0:X} is missing MSB+ signature (got 0x{BinaryPrimitives.ReadUInt32LittleEndian(rawBuf.AsSpan(0, 4)):X8}) (SR-04/SR-07).");
                continue;
            }
            var verify = VerifyExternalChecksum($"ObjSub@{pr.Lcn0:X}", pr.Lcn0, rawBuf, pr, allowDiagnosticProbeFallback: false);
            if (verify.Failure is not null)
            {
                globalFailures.Add(verify.Failure);
                auditErrors.Add($"{chkpLabel} Object Table sub-tree MSB+ page 0x{pr.Lcn0:X} failed CRC-64 checksum verification (SR-07).");
                continue;
            }

            verifiedCount++;
            for (var c = 0; c < clustersPerPage; c++)
            {
                var plcn = plcns[c];
                ownerMap.ClaimObjectSubtreeCluster(plcn, isStandby);
                if (cpc > 0)
                {
                    var band = plcn / cpc;
                    visitedSystemTreeBands.Add(band);
                    nonRebuiltBandSink.Add(band);
                }
            }

            // Parse rows inside this verified MSB+ object/directory sub-tree page with zero silent skips
            var headerDataOffset = BinaryPrimitives.ReadUInt32LittleEndian(rawBuf.AsSpan(0x50, 4));
            var nodeBaseLong = 0x50L + headerDataOffset;
            if (nodeBaseLong < 0x50 || nodeBaseLong + 0x28 > rawBuf.Length)
            {
                auditErrors.Add($"{chkpLabel} Object Table sub-tree page 0x{pr.Lcn0:X} has invalid B+ nodeBase=0x{nodeBaseLong:X} (SR-04/SR-07).");
                continue;
            }
            var nodeBase = (int)nodeBaseLong;
            var dataAreaStart = BinaryPrimitives.ReadUInt32LittleEndian(rawBuf.AsSpan(nodeBase + 0x00, 4));
            var dataAreaEnd = BinaryPrimitives.ReadUInt32LittleEndian(rawBuf.AsSpan(nodeBase + 0x04, 4));
            var treeLevel = rawBuf[nodeBase + 0x0C];
            var rowOffsetsStart = BinaryPrimitives.ReadUInt32LittleEndian(rawBuf.AsSpan(nodeBase + 0x10, 4));
            var rowCount = BinaryPrimitives.ReadUInt32LittleEndian(rawBuf.AsSpan(nodeBase + 0x14, 4));
            var rowOffsetsEnd = BinaryPrimitives.ReadUInt32LittleEndian(rawBuf.AsSpan(nodeBase + 0x20, 4));
            var nodeSpanLen = (uint)(rawBuf.Length - nodeBase);

            if (parentLevel.HasValue && treeLevel >= parentLevel.Value)
            {
                auditErrors.Add($"{chkpLabel} Object Table sub-tree page 0x{pr.Lcn0:X} TreeLevel ({treeLevel}) >= parent TreeLevel ({parentLevel.Value}) (SR-04/SR-07).");
                continue;
            }

            List<string>? subErrs = null;
            ValidateNodeHeaderBounds(-1, pr.Lcn0, nodeSpanLen, dataAreaStart, dataAreaEnd, rowOffsetsStart, rowCount, rowOffsetsEnd, ref subErrs, out var safeRowCount);
            if (subErrs is { Count: > 0 })
            {
                auditErrors.AddRange(subErrs);
                continue;
            }

            var effectiveDataEnd = Math.Min(dataAreaEnd, nodeSpanLen);
            var effectiveRowOffsetsEnd = Math.Min(rowOffsetsEnd, nodeSpanLen);
            var pageErrorsBefore = auditErrors.Count;
            var pageChildren = treeLevel > 0 ? new List<ReFsPageReference>() : null;
            var pageExtents = treeLevel == 0 && recordVerifiedSubtrees is not null ? new List<(ulong PlcnStart, ulong Len)>() : null;
            ulong[]? rentedRanges = safeRowCount > inlineCellRanges.Length ? ArrayPool<ulong>.Shared.Rent(safeRowCount) : null;
            Span<ulong> cellRanges = rentedRanges is not null ? rentedRanges.AsSpan(0, safeRowCount) : inlineCellRanges.AsSpan(0, safeRowCount);
            var validCellCount = 0;

            try
            {
                for (var i = 0; i < safeRowCount; i++)
                {
                    var entryDelta = (uint)i * 4u;
                    if (rowOffsetsStart > effectiveRowOffsetsEnd || entryDelta > effectiveRowOffsetsEnd - rowOffsetsStart || 4u > effectiveRowOffsetsEnd - rowOffsetsStart - entryDelta)
                    {
                        auditErrors.Add($"{chkpLabel} Object Table sub-tree page 0x{pr.Lcn0:X}: RowOffset entry {i} exceeds RowOffsetsEnd=0x{rowOffsetsEnd:X} (SR-04/SR-07).");
                        break;
                    }
                    var rawEntry = BinaryPrimitives.ReadUInt32LittleEndian(rawBuf.AsSpan(nodeBase + (int)(rowOffsetsStart + entryDelta), 4));
                    var rowRelOffset = (int)(rawEntry & 0xFFFFu);
                    var rowAbs = nodeBase + rowRelOffset;
                    if (rowRelOffset < (int)dataAreaStart || (uint)rowRelOffset > effectiveDataEnd || 0x10u > effectiveDataEnd - (uint)rowRelOffset || rowAbs > rawBuf.Length - 0x10)
                    {
                        auditErrors.Add($"{chkpLabel} Object Table sub-tree page 0x{pr.Lcn0:X}: Row {i} offset 0x{rowRelOffset:X} lies outside DataArea [0x{dataAreaStart:X}..0x{dataAreaEnd:X}) (SR-04/SR-07).");
                        continue;
                    }
                    var rowLen = BinaryPrimitives.ReadUInt32LittleEndian(rawBuf.AsSpan(rowAbs, 4));
                    var keyOff = BinaryPrimitives.ReadUInt16LittleEndian(rawBuf.AsSpan(rowAbs + 4, 2));
                    var keyLen = BinaryPrimitives.ReadUInt16LittleEndian(rawBuf.AsSpan(rowAbs + 6, 2));
                    var rowFlags = BinaryPrimitives.ReadUInt16LittleEndian(rawBuf.AsSpan(rowAbs + 8, 2));
                    var valOff = BinaryPrimitives.ReadUInt16LittleEndian(rawBuf.AsSpan(rowAbs + 10, 2));
                    var valLen = BinaryPrimitives.ReadUInt16LittleEndian(rawBuf.AsSpan(rowAbs + 12, 2));

                    List<string>? rowErrs = null;
                    if (!ValidateRowCellAndKeyValueBounds(-1, pr.Lcn0, i, rowRelOffset, rowAbs, dataAreaStart, effectiveDataEnd, rawBuf.Length, rowLen, keyOff, keyLen, valOff, valLen, ref rowErrs))
                    {
                        if (rowErrs is not null) auditErrors.AddRange(rowErrs);
                        continue;
                    }
                    cellRanges[validCellCount++] = ((ulong)(uint)rowRelOffset << 32) | rowLen;

                    if ((rowFlags & 0x0004u) != 0) continue;

                    if (treeLevel > 0)
                    {
                        if (valLen < 0x28)
                        {
                            auditErrors.Add($"{chkpLabel} Object Table sub-tree internal page 0x{pr.Lcn0:X} row {i} has short child value length ({valLen} < 40) (SR-04/SR-07).");
                            continue;
                        }
                        var childRef = ParsePageReference(rawBuf, rowAbs + valOff, valLen);
                        if (childRef.IsEmpty)
                        {
                            auditErrors.Add($"{chkpLabel} Object Table sub-tree internal page 0x{pr.Lcn0:X} row {i} has empty child page reference (SR-04/SR-07).");
                            continue;
                        }
                        pageChildren!.Add(childRef);
                        queue.Enqueue((childRef, treeLevel));
                    }
                    else if (keyLen >= 1 && rawBuf[rowAbs + keyOff] == 0x40)
                    {
                        if (valLen < 24)
                        {
                            auditErrors.Add($"{chkpLabel} Object Table sub-tree leaf page 0x{pr.Lcn0:X} row {i} has truncated 0x40 extent value length ({valLen} < 24) (SR-07).");
                            continue;
                        }
                        TryRecordDecodedExtent24(
                            rawBuf.AsSpan(rowAbs + valOff, 24),
                            vbr,
                            in containerLookup,
                            ownerMap,
                            auditErrors,
                            isStandby,
                            pageExtents);
                    }
                }

                if (treeLevel > 0 && pageChildren!.Count == 0)
                {
                    auditErrors.Add($"{chkpLabel} Object Table sub-tree internal page 0x{pr.Lcn0:X} (TreeLevel={treeLevel}) contains zero live child references (SR-04/SR-07).");
                }

                List<string>? disjointErrs = null;
                ValidateRowCellsDisjoint(cellRanges, validCellCount, -1, pr.Lcn0, ref disjointErrs);
                if (disjointErrs is { Count: > 0 })
                {
                    auditErrors.AddRange(disjointErrs);
                }
            }
            finally
            {
                if (rentedRanges is not null)
                {
                    ArrayPool<ulong>.Shared.Return(rentedRanges);
                }
            }

            if (recordVerifiedSubtrees is not null && auditErrors.Count == pageErrorsBefore)
            {
                recordVerifiedSubtrees[leafKey] = new VerifiedObjectSubtreePageInfo(
                    plcns.ToArray(),
                    treeLevel,
                    pageChildren is { Count: > 0 } ? pageChildren : null,
                    pageExtents is { Count: > 0 } ? pageExtents : null);
            }
        }
    }

}
