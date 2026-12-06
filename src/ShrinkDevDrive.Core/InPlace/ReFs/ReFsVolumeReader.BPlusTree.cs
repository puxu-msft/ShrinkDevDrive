using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text;

namespace ShrinkDevDrive.Core.InPlace.ReFs;

public sealed partial class ReFsVolumeReader
{
    private static bool AreContainerMappingsIdentical(
        ReadOnlySpan<ReFsCompactContainerEntry> a,
        ReadOnlySpan<ReFsCompactContainerEntry> b)
    {
        if (a.Length != b.Length)
        {
            return false;
        }
        for (var i = 0; i < a.Length; i++)
        {
            if (a[i].ContainerId != b[i].ContainerId
                || a[i].PhysicalStartCluster != b[i].PhysicalStartCluster
                || a[i].PhysicalLengthClusters != b[i].PhysicalLengthClusters)
            {
                return false;
            }
        }
        return true;
    }

    internal readonly struct ContainerAddressLookup
    {
        private readonly IReadOnlyDictionary<ulong, ReFsContainerMapping>? _fullMap;
        private readonly List<ReFsCompactContainerEntry>? _sortedCompact;
        private readonly Dictionary<ulong, ulong>? _fallbackCompactMap;

        public ContainerAddressLookup(IReadOnlyDictionary<ulong, ReFsContainerMapping> fullMap)
        {
            _fullMap = fullMap;
            _sortedCompact = null;
            _fallbackCompactMap = null;
        }

        public ContainerAddressLookup(List<ReFsCompactContainerEntry> entries, bool isSortedByCid)
        {
            _fullMap = null;
            if (isSortedByCid)
            {
                _sortedCompact = entries;
                _fallbackCompactMap = null;
            }
            else
            {
                _sortedCompact = null;
                var span = CollectionsMarshal.AsSpan(entries);
                var dict = new Dictionary<ulong, ulong>(span.Length);
                for (var i = 0; i < span.Length; i++)
                {
                    dict[span[i].ContainerId] = span[i].PhysicalStartCluster;
                }
                _fallbackCompactMap = dict;
            }
        }

        public bool TryGetPhysicalStartCluster(ulong containerId, out ulong physicalStartCluster)
        {
            if (_sortedCompact is not null)
            {
                var span = CollectionsMarshal.AsSpan(_sortedCompact);
                var lo = 0;
                var hi = span.Length - 1;
                while (lo <= hi)
                {
                    var mid = lo + ((hi - lo) >> 1);
                    var midCid = span[mid].ContainerId;
                    if (midCid == containerId)
                    {
                        physicalStartCluster = span[mid].PhysicalStartCluster;
                        return true;
                    }
                    if (midCid < containerId)
                    {
                        lo = mid + 1;
                    }
                    else
                    {
                        hi = mid - 1;
                    }
                }
                physicalStartCluster = 0;
                return false;
            }

            if (_fallbackCompactMap is not null)
            {
                return _fallbackCompactMap.TryGetValue(containerId, out physicalStartCluster);
            }

            if (_fullMap is not null && _fullMap.TryGetValue(containerId, out var mapping))
            {
                physicalStartCluster = mapping.PhysicalStartCluster;
                return true;
            }

            physicalStartCluster = 0;
            return false;
        }
    }

    private readonly struct ChecksumVerifyOutcome
    {
        public readonly bool IsValid;
        public readonly string? Note;
        public readonly ReFsChecksumFailure? Failure;

        public ChecksumVerifyOutcome(bool isValid, string? note, ReFsChecksumFailure? failure)
        {
            IsValid = isValid;
            Note = note;
            Failure = failure;
        }
    }

    public ulong TranslateVlcnToPlcn(ulong vlcn, ReFsVbr vbr, IReadOnlyDictionary<ulong, ReFsContainerMapping> containerMap)
    {
        var containerId = vlcn >> vbr.ContainerShift;
        var offsetInContainer = vlcn & vbr.ContainerClusterMask;
        if (!containerMap.TryGetValue(containerId, out var mapping))
        {
            throw new KeyNotFoundException($"Container ID 0x{containerId:X} (from VLCN 0x{vlcn:X}) not found in Container Table.");
        }
        return mapping.PhysicalStartCluster + offsetInContainer;
    }

    private static ulong TranslateVlcnToPlcn(ulong vlcn, ReFsVbr vbr, in ContainerAddressLookup lookup)
    {
        var containerId = vlcn >> vbr.ContainerShift;
        var offsetInContainer = vlcn & vbr.ContainerClusterMask;
        if (!lookup.TryGetPhysicalStartCluster(containerId, out var physicalStartCluster))
        {
            throw new KeyNotFoundException($"Container ID 0x{containerId:X} (from VLCN 0x{vlcn:X}) not found in Container Table.");
        }
        return physicalStartCluster + offsetInContainer;
    }

    public ReFsBPlusPage ReadBPlusPage(
        ReFsPageReference pageRef,
        bool isPhysicalAddressed,
        ReFsVbr vbr,
        IReadOnlyDictionary<ulong, ReFsContainerMapping> containerMap,
        out ReFsChecksumFailure? failure,
        bool strictChecksumMode = false)
    {
        var lookup = new ContainerAddressLookup(containerMap);
        var clustersPerPage = (int)vbr.ClustersPerMetadataPage;
        var pageSize = (int)vbr.MetadataPageSizeBytes;
        var resolvedPlcns = new ulong[clustersPerPage];
        var rented = ArrayPool<byte>.Shared.Rent(pageSize);
        try
        {
            var raw = rented.AsSpan(0, pageSize);
            ResolveAndReadPageBytes(pageRef, isPhysicalAddressed, vbr, lookup, raw, resolvedPlcns, strictZeroComponentReject: strictChecksumMode);
            var verify = VerifyExternalChecksum(
                $"MSB+@{pageRef.Lcn0:X}",
                pageRef.Lcn0,
                raw,
                pageRef,
                allowDiagnosticProbeFallback: !strictChecksumMode);
            failure = verify.Failure;
            return ParseFullBPlusPage(pageRef, isPhysicalAddressed, raw, resolvedPlcns, verify.IsValid, verify.Note);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private void ResolveAndReadPageBytes(
        ReFsPageReference pageRef,
        bool isPhysicalAddressed,
        ReFsVbr vbr,
        in ContainerAddressLookup lookup,
        Span<byte> raw,
        Span<ulong> resolvedPlcns,
        bool strictZeroComponentReject = false)
    {
        var clustersPerPage = (int)vbr.ClustersPerMetadataPage;
        var clusterSize = (int)vbr.BytesPerCluster;
        var isContiguous = true;

        for (var i = 0; i < clustersPerPage; i++)
        {
            var lcn = i switch
            {
                0 => pageRef.Lcn0,
                1 => pageRef.Lcn1,
                2 => pageRef.Lcn2,
                3 => pageRef.Lcn3,
                _ => 0UL
            };
            if (lcn == 0 && i > 0)
            {
                // SR-06: In strict audit/write mode, NEVER guess missing zero-component LCNs from Lcn0!
                if (strictZeroComponentReject)
                {
                    throw new InvalidDataException(
                        $"Page reference 0x{pageRef.Lcn0:X} has zero component Lcn{i} on a {clustersPerPage}-cluster metadata page; refusing zero-component LCN inference (SR-06).");
                }
                lcn = checked(pageRef.Lcn0 + (ulong)i);
            }

            var plcn = isPhysicalAddressed ? lcn : TranslateVlcnToPlcn(lcn, vbr, lookup);
            if (plcn >= vbr.TotalClusters)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(pageRef),
                    $"Resolved physical LCN 0x{plcn:X} (cluster slot {i} of page 0x{pageRef.Lcn0:X}) exceeds volume TotalClusters 0x{vbr.TotalClusters:X}.");
            }

            resolvedPlcns[i] = plcn;
            if (i > 0 && plcn != resolvedPlcns[i - 1] + 1)
            {
                isContiguous = false;
            }
        }

        if (isContiguous)
        {
            ReadVolumeBytes(checked(resolvedPlcns[0] * vbr.BytesPerCluster), raw);
        }
        else
        {
            for (var i = 0; i < clustersPerPage; i++)
            {
                ReadVolumeBytes(checked(resolvedPlcns[i] * vbr.BytesPerCluster), raw.Slice(i * clusterSize, clusterSize));
            }
        }
    }

    /// <summary>
    /// SR-13: Validates NodeHeader half-open ranges [DataAreaStart..DataAreaEnd) and [RowOffsetsStart..RowOffsetsEnd),
    /// ensuring strict non-overlap with the 40-byte NodeHeader and page end.
    /// </summary>
    private static bool ValidateNodeHeaderBounds(
        int rootIndex,
        ulong pageLcn,
        uint nodeSpanLen,
        uint dataAreaStart,
        uint dataAreaEnd,
        uint rowOffsetsStart,
        uint rowCount,
        uint rowOffsetsEnd,
        ref List<string>? errors,
        out int safeRowCount)
    {
        var ok = true;
        if (dataAreaStart < 0x28 || dataAreaStart > dataAreaEnd || dataAreaEnd > nodeSpanLen)
        {
            (errors ??= []).Add($"Root #{rootIndex}: Invalid DataArea [0x{dataAreaStart:X}..0x{dataAreaEnd:X}) within node size 0x{nodeSpanLen:X} at LCN 0x{pageLcn:X}.");
            ok = false;
        }
        if (rowOffsetsStart < dataAreaEnd || rowOffsetsStart > rowOffsetsEnd || rowOffsetsEnd > nodeSpanLen)
        {
            (errors ??= []).Add($"Root #{rootIndex}: Invalid RowOffsets [0x{rowOffsetsStart:X}..0x{rowOffsetsEnd:X}) vs DataAreaEnd=0x{dataAreaEnd:X} / nodeSpan=0x{nodeSpanLen:X} at LCN 0x{pageLcn:X}.");
            ok = false;
        }

        var offsetTableBytes = rowOffsetsEnd >= rowOffsetsStart && rowOffsetsEnd <= nodeSpanLen
            ? rowOffsetsEnd - rowOffsetsStart
            : (rowOffsetsStart <= nodeSpanLen ? nodeSpanLen - rowOffsetsStart : 0u);
        var maxRowCount = offsetTableBytes / 4;
        if (rowCount > maxRowCount)
        {
            (errors ??= []).Add($"Root #{rootIndex}: RowCount={rowCount} exceeds RowOffsets table capacity ({maxRowCount}, [0x{rowOffsetsStart:X}..0x{rowOffsetsEnd:X})) at LCN 0x{pageLcn:X}.");
            ok = false;
        }

        safeRowCount = (int)Math.Min(rowCount, maxRowCount);
        return ok;
    }

    /// <summary>
    /// SR-13: Verifies that all indexed row cells [start, end) inside the page are pairwise disjoint.
    /// Uses 64-bit packed ranges ((ulong)start &lt;&lt; 32 | length) with overflow-safe arithmetic and
    /// stackalloc for typical pages (&lt;= 256 rows).
    /// </summary>
    private static void ValidateRowCellsDisjoint(
        Span<ulong> packedRanges,
        int count,
        int rootIndex,
        ulong pageLcn,
        ref List<string>? errors)
    {
        if (count <= 1)
        {
            return;
        }

        // Fast O(R) check: 99%+ of ReFS B+ pages lay out row cells monotonically ascending -> zero sort needed!
        var slice = packedRanges.Slice(0, count);
        var prevEnd = (slice[0] >> 32) + (slice[0] & 0xFFFF_FFFFUL);
        var alreadySortedDisjoint = true;
        for (var i = 1; i < count; i++)
        {
            var curStart = slice[i] >> 32;
            if (curStart < prevEnd)
            {
                alreadySortedDisjoint = false;
                break;
            }
            prevEnd = curStart + (slice[i] & 0xFFFF_FFFFUL);
        }
        if (alreadySortedDisjoint)
        {
            return;
        }

        slice.Sort();
        var prevStart = slice[0] >> 32;
        prevEnd = prevStart + (slice[0] & 0xFFFF_FFFFUL);
        for (var i = 1; i < count; i++)
        {
            var curStart = slice[i] >> 32;
            var curEnd = curStart + (slice[i] & 0xFFFF_FFFFUL);
            if (curStart < prevEnd)
            {
                (errors ??= []).Add($"Root #{rootIndex}: Overlapping row cells [0x{prevStart:X}..0x{prevEnd:X}) and [0x{curStart:X}..0x{curEnd:X}) at LCN 0x{pageLcn:X}.");
                return;
            }
            if (curEnd > prevEnd)
            {
                prevEnd = curEnd;
            }
            prevStart = curStart;
        }
    }

    /// <summary>
    /// SR-13: Overflow-safe validation of a single B+ row cell and its inner [keyOff..keyOff+keyLen)
    /// and [valOff..valOff+valLen) half-open intervals, strictly rejecting wraparound and key/value overlap.
    /// </summary>
    private static bool ValidateRowCellAndKeyValueBounds(
        int rootIndex,
        ulong pageLcn,
        int rowIndex,
        int rowRelOffset,
        int rowAbs,
        uint dataAreaStart,
        uint effectiveDataEnd,
        int rawLength,
        uint rowLen,
        ushort keyOff,
        ushort keyLen,
        ushort valOff,
        ushort valLen,
        ref List<string>? errors)
    {
        var prefix = rootIndex >= 0 ? $"Root #{rootIndex}: " : string.Empty;
        if (rowRelOffset < 0
            || (uint)rowRelOffset < dataAreaStart
            || (uint)rowRelOffset > effectiveDataEnd
            || rowAbs < 0
            || rowAbs > rawLength)
        {
            (errors ??= []).Add($"{prefix}Row {rowIndex} offset 0x{rowRelOffset:X} lies outside DataArea [0x{dataAreaStart:X}..0x{effectiveDataEnd:X}) at LCN 0x{pageLcn:X}.");
            return false;
        }

        var maxLenInDataArea = effectiveDataEnd - (uint)rowRelOffset;
        var maxLenInPage = (uint)(rawLength - rowAbs);
        if (rowLen < 0x10u || rowLen > maxLenInDataArea || rowLen > maxLenInPage)
        {
            (errors ??= []).Add($"{prefix}Row {rowIndex} cell [0x{rowRelOffset:X}+0x{rowLen:X}] exceeds DataAreaEnd=0x{effectiveDataEnd:X} or page bounds at LCN 0x{pageLcn:X}.");
            return false;
        }

        if (keyLen > 0)
        {
            if (keyOff < 0x0Eu || (uint)keyOff > rowLen || (uint)keyLen > rowLen - (uint)keyOff)
            {
                (errors ??= []).Add($"{prefix}Row {rowIndex} key [0x{keyOff:X}+0x{keyLen:X}] exceeds RowLength=0x{rowLen:X} at LCN 0x{pageLcn:X}.");
                return false;
            }
        }

        if (valLen > 0)
        {
            if (valOff < 0x0Eu || (uint)valOff > rowLen || (uint)valLen > rowLen - (uint)valOff)
            {
                (errors ??= []).Add($"{prefix}Row {rowIndex} value [0x{valOff:X}+0x{valLen:X}] exceeds RowLength=0x{rowLen:X} at LCN 0x{pageLcn:X}.");
                return false;
            }
        }

        // SR-13: Strictly reject overlapping key and value ranges within the same row cell,
        // permitting ONLY the canonical ReFS 3.14 embedded-key-prefix layout (keyOff == valOff && keyLen <= valLen)
        // used natively by Container Table, Allocator, and IntegrityState leaf rows!
        if (keyLen > 0 && valLen > 0)
        {
            var keyStart = (uint)keyOff;
            var keyEnd = keyStart + keyLen;
            var valStart = (uint)valOff;
            var valEnd = valStart + valLen;
            var isCanonicalEmbeddedKeyPrefix = keyStart == valStart && keyLen <= valLen;
            if (!isCanonicalEmbeddedKeyPrefix && keyStart < valEnd && valStart < keyEnd)
            {
                (errors ??= []).Add(
                    $"{prefix}Row {rowIndex} key [0x{keyStart:X}..0x{keyEnd:X}) overlaps value [0x{valStart:X}..0x{valEnd:X}) inside cell at LCN 0x{pageLcn:X} (SR-13).");
                return false;
            }
        }

        return true;
    }

    private static ReFsBPlusPage ParseFullBPlusPage(
        ReFsPageReference pageRef,
        bool isPhysicalAddressed,
        ReadOnlySpan<byte> raw,
        ulong[] resolvedPlcns,
        bool ckValid,
        string? ckNote)
    {
        var firstPlcn = resolvedPlcns.Length > 0 ? resolvedPlcns[0] : 0UL;
        var header = ParsePageHeader(raw);
        List<string>? structuralErrors = null;

        // Table Descriptor Header starts at 0x50
        var headerDataOffset = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(0x50, 4));
        var nodeBaseLong = 0x50L + headerDataOffset;
        if (nodeBaseLong < 0x50 || nodeBaseLong + 0x28 > raw.Length)
        {
            var errMsg = $"Invalid B+ page nodeBase=0x{nodeBaseLong:X} (headerDataOffset=0x{headerDataOffset:X}, pageSize={raw.Length}).";
            return new ReFsBPlusPage(
                VirtualOrPhysicalLcn: pageRef.Lcn0,
                ResolvedPhysicalLcn: firstPlcn,
                IsPhysicalAddressed: isPhysicalAddressed,
                Header: header,
                TableHeaderDataOffset: headerDataOffset,
                TableDescriptorBytes: [],
                TreeLevel: 0,
                NodeFlags: 0,
                DataAreaStart: 0,
                DataAreaEnd: 0,
                FreeDataBytes: 0,
                RowOffsetsStart: 0,
                RowCount: 0,
                RowOffsetsEnd: 0,
                IsChecksumValid: ckValid,
                ChecksumNote: ckNote ?? errMsg,
                Rows: [],
                ResolvedPhysicalLcns: resolvedPlcns,
                StructuralErrors: [errMsg]);
        }

        var nodeBase = (int)nodeBaseLong;
        var tableDesc = raw.Slice(0x50, (int)headerDataOffset).ToArray();
        var dataAreaStart = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x00, 4));
        var dataAreaEnd = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x04, 4));
        var freeDataBytes = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x08, 4));
        var treeLevel = raw[nodeBase + 0x0C];
        var nodeFlags = raw[nodeBase + 0x0D];
        var rowOffsetsStart = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x10, 4));
        var rowCount = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x14, 4));
        // SR-13: ReFS 3.14 NodeHeader stores RowOffsetsEnd at nodeBase + 0x20 (bytes +0x18..+0x1F are reserved u64).
        var rowOffsetsEnd = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x20, 4));

        var nodeSpanLen = (uint)(raw.Length - nodeBase);
        ValidateNodeHeaderBounds(
            rootIndex: -1,
            pageRef.Lcn0,
            nodeSpanLen,
            dataAreaStart,
            dataAreaEnd,
            rowOffsetsStart,
            rowCount,
            rowOffsetsEnd,
            ref structuralErrors,
            out var safeRowCount);

        var rows = new List<ReFsBPlusRow>(safeRowCount);
        ulong[]? rentedRanges = safeRowCount > 256 ? ArrayPool<ulong>.Shared.Rent(safeRowCount) : null;
        Span<ulong> cellRanges = rentedRanges is not null ? rentedRanges.AsSpan(0, safeRowCount) : stackalloc ulong[256];
        var validCellCount = 0;

        try
        {
            var effectiveDataEnd = Math.Min(dataAreaEnd, nodeSpanLen);
            var effectiveRowOffsetsEnd = Math.Min(rowOffsetsEnd, nodeSpanLen);

            for (var i = 0; i < safeRowCount; i++)
            {
                var entryDelta = (uint)i * 4u;
                if (rowOffsetsStart > effectiveRowOffsetsEnd || entryDelta > effectiveRowOffsetsEnd - rowOffsetsStart || 4u > effectiveRowOffsetsEnd - rowOffsetsStart - entryDelta)
                {
                    (structuralErrors ??= []).Add($"RowOffset entry {i} exceeds RowOffsetsEnd=0x{rowOffsetsEnd:X} at LCN 0x{pageRef.Lcn0:X}.");
                    break;
                }
                var entryRel = rowOffsetsStart + entryDelta;
                var rawEntry = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + (int)entryRel, 4));
                var rowRelOffset = (int)(rawEntry & 0xFFFFu);
                var rowAbs = nodeBase + rowRelOffset;
                if (rowRelOffset < (int)dataAreaStart
                    || (uint)rowRelOffset > effectiveDataEnd
                    || 0x10u > effectiveDataEnd - (uint)rowRelOffset
                    || rowAbs < nodeBase
                    || rowAbs > raw.Length
                    || 0x10 > raw.Length - rowAbs)
                {
                    (structuralErrors ??= []).Add($"Row {i} offset 0x{rowRelOffset:X} lies outside DataArea [0x{dataAreaStart:X}..0x{dataAreaEnd:X}) at LCN 0x{pageRef.Lcn0:X}.");
                    continue;
                }

                var rowLen = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(rowAbs + 0x00, 4));
                var keyOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x04, 2));
                var keyLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x06, 2));
                var rowFlags = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x08, 2));
                var valOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x0A, 2));
                var valLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x0C, 2));

                var isDeleted = (rowFlags & 0x0004u) != 0;

                if (!ValidateRowCellAndKeyValueBounds(
                        rootIndex: -1,
                        pageRef.Lcn0,
                        i,
                        rowRelOffset,
                        rowAbs,
                        dataAreaStart,
                        effectiveDataEnd,
                        raw.Length,
                        rowLen,
                        keyOff,
                        keyLen,
                        valOff,
                        valLen,
                        ref structuralErrors))
                {
                    continue;
                }

                cellRanges[validCellCount++] = ((ulong)(uint)rowRelOffset << 32) | rowLen;

                var keyBytes = keyLen > 0 ? raw.Slice(rowAbs + keyOff, keyLen).ToArray() : [];
                var valBytes = valLen > 0 ? raw.Slice(rowAbs + valOff, valLen).ToArray() : [];

                rows.Add(new ReFsBPlusRow(
                    RowIndex: i,
                    RowOffsetInNode: rowRelOffset,
                    RawOffsetEntry: rawEntry,
                    RowLength: rowLen,
                    RowFlags: rowFlags,
                    IsDeleted: isDeleted,
                    Key: keyBytes,
                    Value: valBytes));
            }

            ValidateRowCellsDisjoint(cellRanges, validCellCount, rootIndex: -1, pageRef.Lcn0, ref structuralErrors);
        }
        finally
        {
            if (rentedRanges is not null)
            {
                ArrayPool<ulong>.Shared.Return(rentedRanges);
            }
        }

        return new ReFsBPlusPage(
            VirtualOrPhysicalLcn: pageRef.Lcn0,
            ResolvedPhysicalLcn: firstPlcn,
            IsPhysicalAddressed: isPhysicalAddressed,
            Header: header,
            TableHeaderDataOffset: headerDataOffset,
            TableDescriptorBytes: tableDesc,
            TreeLevel: treeLevel,
            NodeFlags: nodeFlags,
            DataAreaStart: dataAreaStart,
            DataAreaEnd: dataAreaEnd,
            FreeDataBytes: freeDataBytes,
            RowOffsetsStart: rowOffsetsStart,
            RowCount: rowCount,
            RowOffsetsEnd: rowOffsetsEnd,
            IsChecksumValid: ckValid,
            ChecksumNote: ckNote,
            Rows: rows,
            ResolvedPhysicalLcns: resolvedPlcns,
            StructuralErrors: structuralErrors ?? []);
    }

    private static void ParseStreamingPage(
        int rootIndex,
        ReFsPageReference pageRef,
        int? parentLevel,
        bool isRootSlot,
        ReadOnlySpan<byte> raw,
        uint cpc,
        ContainerExtractionMode containerMode,
        Func<ulong, uint, bool>? retainRawRowFilter,
        Dictionary<ulong, (byte[] RawKey, byte[] RawValue)>? retainedRawRows,
        ref ulong tableIdLow,
        ref ulong tableIdHigh,
        ref byte[] rootDesc,
        ref int internalPages,
        ref int leafPages,
        ref int liveRows,
        ref int deletedRows,
        ref List<string>? pageErrors,
        ref List<(ReFsPageReference Ref, byte ParentLevel)>? childSlot,
        ref List<ReFsContainerMapping>? fullContainerSlot,
        List<ReFsCompactContainerEntry>? compactScratchOutput,
        List<ReFsPageReference>? objectTableLeafCollector,
        ReFsPhysicalClusterOwnerMap? ownerMap,
        ReFsVbr vbr,
        in ContainerAddressLookup containerLookup,
        bool isStandbyCheckpoint,
        bool strictChecksumMode,
        List<ReFsPageReference>? leafSubtreeCapture,
        List<(ulong PlcnStart, ulong Len)>? leafExtentCapture)
    {
        var headerDataOffset = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(0x50, 4));
        var nodeBaseLong = 0x50L + headerDataOffset;
        if (isRootSlot)
        {
            tableIdLow = BinaryPrimitives.ReadUInt64LittleEndian(raw.Slice(0x40, 8));
            tableIdHigh = BinaryPrimitives.ReadUInt64LittleEndian(raw.Slice(0x48, 8));
        }

        if (nodeBaseLong < 0x50 || nodeBaseLong + 0x28 > raw.Length)
        {
            (pageErrors ??= []).Add($"Root #{rootIndex}: Invalid B+ page nodeBase=0x{nodeBaseLong:X} (headerDataOffset=0x{headerDataOffset:X}, pageSize={raw.Length}).");
            if (parentLevel.HasValue && 0 >= parentLevel.Value)
            {
                (pageErrors ??= []).Add($"Root #{rootIndex}: child LCN 0x{pageRef.Lcn0:X} TreeLevel (0) >= parent TreeLevel ({parentLevel.Value}).");
            }
            leafPages++;
            return;
        }

        var nodeBase = (int)nodeBaseLong;
        if (isRootSlot)
        {
            rootDesc = raw.Slice(0x50, (int)headerDataOffset).ToArray();
        }

        var dataAreaStart = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x00, 4));
        var dataAreaEnd = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x04, 4));
        var treeLevel = raw[nodeBase + 0x0C];
        var rowOffsetsStart = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x10, 4));
        var rowCount = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x14, 4));
        var rowOffsetsEnd = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x20, 4));

        var nodeSpanLen = (uint)(raw.Length - nodeBase);
        ValidateNodeHeaderBounds(
            rootIndex,
            pageRef.Lcn0,
            nodeSpanLen,
            dataAreaStart,
            dataAreaEnd,
            rowOffsetsStart,
            rowCount,
            rowOffsetsEnd,
            ref pageErrors,
            out var safeRowCount);

        if (parentLevel.HasValue && treeLevel >= parentLevel.Value)
        {
            (pageErrors ??= []).Add($"Root #{rootIndex}: child LCN 0x{pageRef.Lcn0:X} TreeLevel ({treeLevel}) >= parent TreeLevel ({parentLevel.Value}).");
        }

        var effectiveDataEnd = Math.Min(dataAreaEnd, nodeSpanLen);
        var effectiveRowOffsetsEnd = Math.Min(rowOffsetsEnd, nodeSpanLen);
        ulong[]? rentedRanges = safeRowCount > 256 ? ArrayPool<ulong>.Shared.Rent(safeRowCount) : null;
        Span<ulong> cellRanges = rentedRanges is not null ? rentedRanges.AsSpan(0, safeRowCount) : stackalloc ulong[256];
        var validCellCount = 0;

        try
        {
            if (treeLevel == 0)
            {
                leafPages++;
                List<ReFsContainerMapping>? fullList = containerMode == ContainerExtractionMode.FullMappings
                    ? (fullContainerSlot = new List<ReFsContainerMapping>(safeRowCount))
                    : null;
                List<ReFsCompactContainerEntry>? compactList = containerMode == ContainerExtractionMode.CompactEntries
                    ? compactScratchOutput
                    : null;

                for (var i = 0; i < safeRowCount; i++)
                {
                    var entryDelta = (uint)i * 4u;
                    if (rowOffsetsStart > effectiveRowOffsetsEnd || entryDelta > effectiveRowOffsetsEnd - rowOffsetsStart || 4u > effectiveRowOffsetsEnd - rowOffsetsStart - entryDelta)
                    {
                        (pageErrors ??= []).Add($"Root #{rootIndex}: RowOffset entry {i} exceeds RowOffsetsEnd=0x{rowOffsetsEnd:X} at LCN 0x{pageRef.Lcn0:X}.");
                        break;
                    }
                    var entryRel = rowOffsetsStart + entryDelta;
                    var rawEntry = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + (int)entryRel, 4));
                    var rowRelOffset = (int)(rawEntry & 0xFFFFu);
                    var rowAbs = nodeBase + rowRelOffset;
                    if (rowRelOffset < (int)dataAreaStart
                        || (uint)rowRelOffset > effectiveDataEnd
                        || 0x10u > effectiveDataEnd - (uint)rowRelOffset
                        || rowAbs < nodeBase
                        || rowAbs > raw.Length
                        || 0x10 > raw.Length - rowAbs)
                    {
                        (pageErrors ??= []).Add($"Root #{rootIndex}: Row {i} offset 0x{rowRelOffset:X} lies outside DataArea [0x{dataAreaStart:X}..0x{dataAreaEnd:X}) at LCN 0x{pageRef.Lcn0:X}.");
                        continue;
                    }

                    var rowLen = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(rowAbs + 0x00, 4));
                    var keyOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x04, 2));
                    var keyLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x06, 2));
                    var rowFlags = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x08, 2));
                    var valOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x0A, 2));
                    var valLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x0C, 2));

                    if (!ValidateRowCellAndKeyValueBounds(
                            rootIndex,
                            pageRef.Lcn0,
                            i,
                            rowRelOffset,
                            rowAbs,
                            dataAreaStart,
                            effectiveDataEnd,
                            raw.Length,
                            rowLen,
                            keyOff,
                            keyLen,
                            valOff,
                            valLen,
                            ref pageErrors))
                    {
                        continue;
                    }

                    cellRanges[validCellCount++] = ((ulong)(uint)rowRelOffset << 32) | rowLen;

                    var isDeleted = (rowFlags & 0x0004u) != 0;
                    if (isDeleted)
                    {
                        deletedRows++;
                        continue;
                    }
                    liveRows++;

                    if (compactList is not null && keyLen >= 8 && valLen >= 16)
                    {
                        var keySpan = raw.Slice(rowAbs + keyOff, keyLen);
                        var valSpan = raw.Slice(rowAbs + valOff, valLen);
                        var cid = BinaryPrimitives.ReadUInt64LittleEndian(keySpan);
                        var tailOff = valLen - 16;
                        var physStart = BinaryPrimitives.ReadUInt64LittleEndian(valSpan.Slice(tailOff, 8));
                        var physLen = BinaryPrimitives.ReadUInt64LittleEndian(valSpan.Slice(tailOff + 8, 8));
                        var hasF14 = valLen >= 0x18;
                        var f14 = hasF14 ? BinaryPrimitives.ReadUInt32LittleEndian(valSpan.Slice(0x14, 4)) : 0u;

                        compactList.Add(new ReFsCompactContainerEntry(cid, physStart, physLen, valLen, f14, hasF14));
                        if (retainRawRowFilter is not null && retainedRawRows is not null && cpc > 0)
                        {
                            var band = physStart / cpc;
                            if (retainRawRowFilter(band, f14))
                            {
                                retainedRawRows[cid] = (keySpan.ToArray(), valSpan.ToArray());
                            }
                        }
                    }
                    else if (fullList is not null && keyLen >= 8 && valLen >= 16)
                    {
                        var keySpan = raw.Slice(rowAbs + keyOff, keyLen);
                        var valSpan = raw.Slice(rowAbs + valOff, valLen);
                        var cid = BinaryPrimitives.ReadUInt64LittleEndian(keySpan);
                        var tailOff = valLen - 16;
                        var physStart = BinaryPrimitives.ReadUInt64LittleEndian(valSpan.Slice(tailOff, 8));
                        var physLen = BinaryPrimitives.ReadUInt64LittleEndian(valSpan.Slice(tailOff + 8, 8));
                        var secondary = valLen >= 24 ? BinaryPrimitives.ReadUInt64LittleEndian(valSpan.Slice(tailOff - 8, 8)) : 0UL;

                        fullList.Add(new ReFsContainerMapping(
                            ContainerId: cid,
                            PhysicalStartCluster: physStart,
                            PhysicalLengthClusters: physLen,
                            SecondaryStartOrFlags: secondary,
                            RowValueLength: valLen,
                            RawKey: keySpan.ToArray(),
                            RawValue: valSpan.ToArray()));
                    }
                    else if (rootIndex == 0 && (objectTableLeafCollector is not null || ownerMap is not null) && valLen >= 24)
                    {
                        var keySpan = keyLen > 0 ? raw.Slice(rowAbs + keyOff, keyLen) : ReadOnlySpan<byte>.Empty;
                        var valSpan = raw.Slice(rowAbs + valOff, valLen);
                        CollectObjectTableRowHints(
                            keySpan,
                            valSpan,
                            vbr,
                            in containerLookup,
                            objectTableLeafCollector,
                            ownerMap,
                            strictChecksumMode ? (pageErrors ??= []) : null,
                            isStandbyCheckpoint,
                            leafSubtreeCapture,
                            leafExtentCapture);
                    }
                }
            }
            else
            {
                internalPages++;
                var children = new List<(ReFsPageReference Ref, byte ParentLevel)>(safeRowCount);
                for (var i = 0; i < safeRowCount; i++)
                {
                    var entryDelta = (uint)i * 4u;
                    if (rowOffsetsStart > effectiveRowOffsetsEnd || entryDelta > effectiveRowOffsetsEnd - rowOffsetsStart || 4u > effectiveRowOffsetsEnd - rowOffsetsStart - entryDelta)
                    {
                        (pageErrors ??= []).Add($"Root #{rootIndex}: RowOffset entry {i} exceeds RowOffsetsEnd=0x{rowOffsetsEnd:X} at LCN 0x{pageRef.Lcn0:X}.");
                        break;
                    }
                    var entryRel = rowOffsetsStart + entryDelta;
                    var rawEntry = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + (int)entryRel, 4));
                    var rowRelOffset = (int)(rawEntry & 0xFFFFu);
                    var rowAbs = nodeBase + rowRelOffset;
                    if (rowRelOffset < (int)dataAreaStart
                        || (uint)rowRelOffset > effectiveDataEnd
                        || 0x10u > effectiveDataEnd - (uint)rowRelOffset
                        || rowAbs < nodeBase
                        || rowAbs > raw.Length
                        || 0x10 > raw.Length - rowAbs)
                    {
                        (pageErrors ??= []).Add($"Root #{rootIndex}: Row {i} offset 0x{rowRelOffset:X} lies outside DataArea [0x{dataAreaStart:X}..0x{dataAreaEnd:X}) at LCN 0x{pageRef.Lcn0:X}.");
                        continue;
                    }

                    var rowLen = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(rowAbs + 0x00, 4));
                    var keyOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x04, 2));
                    var keyLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x06, 2));
                    var rowFlags = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x08, 2));
                    var valOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x0A, 2));
                    var valLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x0C, 2));

                    if (!ValidateRowCellAndKeyValueBounds(
                            rootIndex,
                            pageRef.Lcn0,
                            i,
                            rowRelOffset,
                            rowAbs,
                            dataAreaStart,
                            effectiveDataEnd,
                            raw.Length,
                            rowLen,
                            keyOff,
                            keyLen,
                            valOff,
                            valLen,
                            ref pageErrors))
                    {
                        continue;
                    }

                    cellRanges[validCellCount++] = ((ulong)(uint)rowRelOffset << 32) | rowLen;

                    var isDeleted = (rowFlags & 0x0004u) != 0;
                    if (isDeleted)
                    {
                        deletedRows++;
                        continue;
                    }
                    liveRows++;

                    if (valLen < 0x28)
                    {
                        (pageErrors ??= []).Add($"Root #{rootIndex}: internal page LCN 0x{pageRef.Lcn0:X} row {i} has short child value length ({valLen} < 40).");
                        continue;
                    }

                    var childRef = ParsePageReference(raw, rowAbs + valOff, valLen);
                    if (childRef.IsEmpty)
                    {
                        (pageErrors ??= []).Add($"Root #{rootIndex}: internal page LCN 0x{pageRef.Lcn0:X} row {i} has empty child page reference.");
                        continue;
                    }

                    children.Add((childRef, treeLevel));
                }

                // SR-04: Internal page (TreeLevel > 0) with 0 live child references MUST be marked Invalid!
                if (children.Count == 0)
                {
                    (pageErrors ??= []).Add($"Root #{rootIndex}: internal page LCN 0x{pageRef.Lcn0:X} (TreeLevel={treeLevel}) contains zero live child references.");
                }

                childSlot = children;
            }

            ValidateRowCellsDisjoint(cellRanges, validCellCount, rootIndex, pageRef.Lcn0, ref pageErrors);
        }
        finally
        {
            if (rentedRanges is not null)
            {
                ArrayPool<ulong>.Shared.Return(rentedRanges);
            }
        }
    }

    private static void ExtractFullContainerRowsFromSpan(ReadOnlySpan<byte> raw, ulong pageLcn, List<ReFsContainerMapping> output)
    {
        _ = pageLcn;
        var headerDataOffset = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(0x50, 4));
        var nodeBaseLong = 0x50L + headerDataOffset;
        if (nodeBaseLong < 0x50 || nodeBaseLong + 0x28 > raw.Length) return;
        var nodeBase = (int)nodeBaseLong;
        if (raw[nodeBase + 0x0C] != 0) return;

        var rowOffsetsStart = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x10, 4));
        var rowCount = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x14, 4));
        var nodeSpanLen = (uint)(raw.Length - nodeBase);
        if (rowOffsetsStart > nodeSpanLen) return;
        var safeRowCount = (int)Math.Min(rowCount, (nodeSpanLen - rowOffsetsStart) / 4);

        for (var i = 0; i < safeRowCount; i++)
        {
            var entryPos = nodeBase + (int)rowOffsetsStart + i * 4;
            if (entryPos < nodeBase || raw.Length - entryPos < 4) break;
            var rowRel = (int)(BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(entryPos, 4)) & 0xFFFFu);
            var rowAbs = nodeBase + rowRel;
            if (rowRel < 0x20 || rowAbs > raw.Length || raw.Length - rowAbs < 0x10) continue;
            var rowLen = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(rowAbs + 0x00, 4));
            var keyOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x04, 2));
            var keyLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x06, 2));
            var rowFlags = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x08, 2));
            var valOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x0A, 2));
            var valLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x0C, 2));
            if ((rowFlags & 0x0004u) != 0 || rowLen < 0x10u || rowLen > (uint)(raw.Length - rowAbs)) continue;
            if (keyLen < 8 || valLen < 16 || keyOff < 0x0E || valOff < 0x0E
                || (uint)keyOff > rowLen || (uint)keyLen > rowLen - (uint)keyOff
                || (uint)valOff > rowLen || (uint)valLen > rowLen - (uint)valOff) continue;
            if (!(keyOff == valOff && keyLen <= valLen)
                && (uint)keyOff < (uint)valOff + valLen && (uint)valOff < (uint)keyOff + keyLen) continue;

            var keySpan = raw.Slice(rowAbs + keyOff, keyLen);
            var valSpan = raw.Slice(rowAbs + valOff, valLen);
            var cid = BinaryPrimitives.ReadUInt64LittleEndian(keySpan);
            var tailOff = valLen - 16;
            var physStart = BinaryPrimitives.ReadUInt64LittleEndian(valSpan.Slice(tailOff, 8));
            var physLen = BinaryPrimitives.ReadUInt64LittleEndian(valSpan.Slice(tailOff + 8, 8));
            var secondary = valLen >= 24 ? BinaryPrimitives.ReadUInt64LittleEndian(valSpan.Slice(tailOff - 8, 8)) : 0UL;
            output.Add(new ReFsContainerMapping(cid, physStart, physLen, secondary, valLen, keySpan.ToArray(), valSpan.ToArray()));
        }
    }

    private static void ExtractCompactContainerRowsFromSpan(
        ReadOnlySpan<byte> raw,
        uint cpc,
        List<ReFsCompactContainerEntry> output,
        Func<ulong, uint, bool>? retainRawRowFilter,
        Dictionary<ulong, (byte[] RawKey, byte[] RawValue)>? retainedRawRows)
    {
        var headerDataOffset = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(0x50, 4));
        var nodeBaseLong = 0x50L + headerDataOffset;
        if (nodeBaseLong < 0x50 || nodeBaseLong + 0x28 > raw.Length) return;
        var nodeBase = (int)nodeBaseLong;
        if (raw[nodeBase + 0x0C] != 0) return;

        var rowOffsetsStart = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x10, 4));
        var rowCount = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(nodeBase + 0x14, 4));
        var nodeSpanLen = (uint)(raw.Length - nodeBase);
        if (rowOffsetsStart > nodeSpanLen) return;
        var safeRowCount = (int)Math.Min(rowCount, (nodeSpanLen - rowOffsetsStart) / 4);

        for (var i = 0; i < safeRowCount; i++)
        {
            var entryPos = nodeBase + (int)rowOffsetsStart + i * 4;
            if (entryPos < nodeBase || raw.Length - entryPos < 4) break;
            var rowRel = (int)(BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(entryPos, 4)) & 0xFFFFu);
            var rowAbs = nodeBase + rowRel;
            if (rowRel < 0x20 || rowAbs > raw.Length || raw.Length - rowAbs < 0x10) continue;
            var rowLen = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(rowAbs + 0x00, 4));
            var keyOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x04, 2));
            var keyLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x06, 2));
            var rowFlags = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x08, 2));
            var valOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x0A, 2));
            var valLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.Slice(rowAbs + 0x0C, 2));
            if ((rowFlags & 0x0004u) != 0 || rowLen < 0x10u || rowLen > (uint)(raw.Length - rowAbs)) continue;
            if (keyLen < 8 || valLen < 16 || keyOff < 0x0E || valOff < 0x0E
                || (uint)keyOff > rowLen || (uint)keyLen > rowLen - (uint)keyOff
                || (uint)valOff > rowLen || (uint)valLen > rowLen - (uint)valOff) continue;
            if (!(keyOff == valOff && keyLen <= valLen)
                && (uint)keyOff < (uint)valOff + valLen && (uint)valOff < (uint)keyOff + keyLen) continue;

            var keySpan = raw.Slice(rowAbs + keyOff, keyLen);
            var valSpan = raw.Slice(rowAbs + valOff, valLen);
            var cid = BinaryPrimitives.ReadUInt64LittleEndian(keySpan);
            var tailOff = valLen - 16;
            var physStart = BinaryPrimitives.ReadUInt64LittleEndian(valSpan.Slice(tailOff, 8));
            var physLen = BinaryPrimitives.ReadUInt64LittleEndian(valSpan.Slice(tailOff + 8, 8));
            var hasF14 = valLen >= 0x18;
            var f14 = hasF14 ? BinaryPrimitives.ReadUInt32LittleEndian(valSpan.Slice(0x14, 4)) : 0u;
            output.Add(new ReFsCompactContainerEntry(cid, physStart, physLen, valLen, f14, hasF14));

            if (retainRawRowFilter is not null && retainedRawRows is not null && cpc > 0)
            {
                var band = physStart / cpc;
                if (retainRawRowFilter(band, f14))
                {
                    retainedRawRows[cid] = (keySpan.ToArray(), valSpan.ToArray());
                }
            }
        }
    }

    public static ReFsPageHeader ParsePageHeader(ReadOnlySpan<byte> page)
    {
        var sig = Encoding.ASCII.GetString(page.Slice(0, 4));
        var fixedFlags = BinaryPrimitives.ReadUInt32LittleEndian(page.Slice(4, 4));
        var seq = BinaryPrimitives.ReadUInt64LittleEndian(page.Slice(8, 8));
        var volSig = new Guid(page.Slice(0x10, 16));
        var lcn0 = BinaryPrimitives.ReadUInt64LittleEndian(page.Slice(0x20, 8));
        var lcn1 = BinaryPrimitives.ReadUInt64LittleEndian(page.Slice(0x28, 8));
        var lcn2 = BinaryPrimitives.ReadUInt64LittleEndian(page.Slice(0x30, 8));
        var lcn3 = BinaryPrimitives.ReadUInt64LittleEndian(page.Slice(0x38, 8));
        var tidLow = BinaryPrimitives.ReadUInt64LittleEndian(page.Slice(0x40, 8));
        var tidHigh = BinaryPrimitives.ReadUInt64LittleEndian(page.Slice(0x48, 8));

        return new ReFsPageHeader(sig, fixedFlags, seq, volSig, lcn0, lcn1, lcn2, lcn3, tidLow, tidHigh);
    }

    public static ReFsPageReference ParsePageReference(ReadOnlySpan<byte> buffer, int offset, int length)
    {
        if (offset < 0 || offset + 0x28 > buffer.Length)
        {
            return new ReFsPageReference(0, 0, 0, 0, 0, 0, 0, 0, 0, [], []);
        }

        var safeLen = length >= 0x28 && offset + length <= buffer.Length ? length : Math.Min(0x48, buffer.Length - offset);
        var slice = buffer.Slice(offset, safeLen);

        var lcn0 = BinaryPrimitives.ReadUInt64LittleEndian(slice.Slice(0x00, 8));
        var lcn1 = BinaryPrimitives.ReadUInt64LittleEndian(slice.Slice(0x08, 8));
        var lcn2 = BinaryPrimitives.ReadUInt64LittleEndian(slice.Slice(0x10, 8));
        var lcn3 = BinaryPrimitives.ReadUInt64LittleEndian(slice.Slice(0x18, 8));
        var flags = BinaryPrimitives.ReadUInt16LittleEndian(slice.Slice(0x20, 2));
        var ckType = slice[0x22];
        var ckOff = slice[0x23];
        var ckLen = BinaryPrimitives.ReadUInt16LittleEndian(slice.Slice(0x24, 2));
        var ckAlloc = BinaryPrimitives.ReadUInt16LittleEndian(slice.Slice(0x26, 2));

        // Note: in ReFS v3, ChecksumOffsetInRef is often relative to 0x20 or 0x00; commonly checksum data starts at 0x28 (or ckOff).
        var dataStart = ckOff >= 0x28 && ckOff + ckLen <= safeLen ? ckOff : 0x28;
        byte[] ckBytes = [];
        if (ckLen > 0 && dataStart + ckLen <= safeLen)
        {
            ckBytes = slice.Slice(dataStart, ckLen).ToArray();
        }

        return new ReFsPageReference(
            Lcn0: lcn0,
            Lcn1: lcn1,
            Lcn2: lcn2,
            Lcn3: lcn3,
            Flags: flags,
            ChecksumType: ckType,
            ChecksumOffsetInRef: ckOff,
            ChecksumLength: ckLen,
            ChecksumAllocatedLength: ckAlloc,
            StoredChecksum: ckBytes,
            RawBytes: slice.ToArray());
    }

    private static (bool IsValid, ReFsChecksumAlgorithm Algorithm, bool SkipRange) VerifySelfChecksum(
        ReadOnlySpan<byte> page,
        int selfDescriptorOffset,
        int selfDescriptorLength,
        ReFsPageReference selfDesc,
        bool allowDiagnosticProbeFallback = true)
    {
        if (selfDesc.StoredChecksum.Length == 0 || selfDescriptorOffset < 0 || selfDescriptorOffset + selfDescriptorLength > page.Length)
        {
            return (false, ReFsChecksumAlgorithm.Unknown, false);
        }

        // Verified on Windows 11 ReFS 3.14 (Build 26300):
        // Self-checksummed pages (SUPB, CHKP) zero out the entire SelfDescriptor [selfOff .. selfOff + selfLen)
        // and compute standard CRC-32C (init=0xFFFFFFFF, xorout=0xFFFFFFFF) over the full 4 KiB page.
        var defaultAlgo = ReFsChecksums.ResolveDefaultAlgorithm(selfDesc.ChecksumType, selfDesc.StoredChecksum.Length);
        if (defaultAlgo != ReFsChecksumAlgorithm.Unknown)
        {
            Span<byte> computed = stackalloc byte[32];
            var written = ReFsChecksums.ComputePageChecksum(
                defaultAlgo,
                page,
                computed,
                excludeOffset: selfDescriptorOffset,
                excludeLength: selfDescriptorLength,
                skipRangeInsteadOfZeroFill: false);
            if (computed.Slice(0, written).SequenceEqual(selfDesc.StoredChecksum))
            {
                return (true, defaultAlgo, false);
            }
        }

        // Only allow diagnostic probe fallback in non-destructive read-only probe mode (SR-12).
        if (allowDiagnosticProbeFallback)
        {
            var ckAbsOffset = selfDescriptorOffset + 0x28;
            var probe = ReFsChecksums.ProbeMatchingVariant(page, selfDesc.StoredChecksum, ckAbsOffset, selfDesc.StoredChecksum.Length);
            if (probe is not null)
            {
                return (true, probe.Algorithm, probe.SkipRangeInsteadOfZeroFill);
            }
        }

        return (false, defaultAlgo, false);
    }

    private static ChecksumVerifyOutcome VerifyExternalChecksum(
        string context,
        ulong lcn,
        ReadOnlySpan<byte> page,
        ReFsPageReference pageRef,
        bool allowDiagnosticProbeFallback = true)
    {
        var stored = pageRef.StoredChecksum;
        if (stored.Length == 0)
        {
            var f = new ReFsChecksumFailure(context, lcn, pageRef.ChecksumType, "", "", "Empty stored checksum");
            return new ChecksumVerifyOutcome(false, "Empty stored checksum", f);
        }

        var defaultAlgo = ReFsChecksums.ResolveDefaultAlgorithm(pageRef.ChecksumType, stored.Length);
        if (defaultAlgo != ReFsChecksumAlgorithm.Unknown)
        {
            Span<byte> computed = stackalloc byte[32];
            var written = ReFsChecksums.ComputePageChecksum(defaultAlgo, page, computed);
            if (computed.Slice(0, written).SequenceEqual(stored))
            {
                return new ChecksumVerifyOutcome(true, null, null);
            }

            if (allowDiagnosticProbeFallback)
            {
                var probe = ReFsChecksums.ProbeMatchingVariant(page, stored);
                if (probe is not null)
                {
                    return new ChecksumVerifyOutcome(true, $"Matched alternate variant {probe.Algorithm}", null);
                }
            }

            return new ChecksumVerifyOutcome(false, "Checksum mismatch", new ReFsChecksumFailure(
                context,
                lcn,
                pageRef.ChecksumType,
                Convert.ToHexString(stored),
                Convert.ToHexString(computed.Slice(0, written)),
                null));
        }

        if (allowDiagnosticProbeFallback)
        {
            var probeFallback = ReFsChecksums.ProbeMatchingVariant(page, stored);
            if (probeFallback is not null)
            {
                return new ChecksumVerifyOutcome(true, $"Matched variant {probeFallback.Algorithm}", null);
            }
        }

        return new ChecksumVerifyOutcome(false, "Unknown checksum type", new ReFsChecksumFailure(
            context,
            lcn,
            pageRef.ChecksumType,
            Convert.ToHexString(stored),
            "N/A",
            null));
    }

    private static bool IsMonotonicAscendingCid(ReadOnlySpan<ReFsCompactContainerEntry> entries)
    {
        for (var i = 1; i < entries.Length; i++)
        {
            if (entries[i].ContainerId <= entries[i - 1].ContainerId)
            {
                return false;
            }
        }
        return true;
    }

    internal static bool CompareCompactContainerTables(
        ReadOnlySpan<ReFsCompactContainerEntry> t7,
        ReadOnlySpan<ReFsCompactContainerEntry> t8,
        ulong totalContainers,
        uint cpc,
        out bool t7SortedByCid)
    {
        t7SortedByCid = true;
        if (t7.Length != t8.Length)
        {
            t7SortedByCid = IsMonotonicAscendingCid(t7);
            return false;
        }

        HashSet<ulong>? seenCidsFallback = null;
        var useBitset = cpc > 0 && totalContainers > 0 && totalContainers <= 16_777_216UL;
        var seenBandsBitset = useBitset ? new ulong[(totalContainers + 63) / 64] : null;
        HashSet<ulong>? seenStartsFallback = null;

        ulong prevCid = 0;
        for (var i = 0; i < t7.Length; i++)
        {
            ref readonly var a = ref t7[i];
            ref readonly var b = ref t8[i];

            if (a.ContainerId != b.ContainerId
                || a.PhysicalStartCluster != b.PhysicalStartCluster
                || a.PhysicalLengthClusters != b.PhysicalLengthClusters
                || a.RowValueLength != b.RowValueLength
                || (a.HasFlags14 && b.HasFlags14 && a.Flags14 != b.Flags14))
            {
                t7SortedByCid = IsMonotonicAscendingCid(t7);
                return false;
            }

            if (seenCidsFallback is null)
            {
                if (i > 0 && a.ContainerId <= prevCid)
                {
                    t7SortedByCid = false;
                    if (a.ContainerId == prevCid)
                    {
                        return false;
                    }
                    seenCidsFallback = new HashSet<ulong>(t7.Length);
                    for (var j = 0; j < i; j++)
                    {
                        seenCidsFallback.Add(t7[j].ContainerId);
                    }
                    if (!seenCidsFallback.Add(a.ContainerId))
                    {
                        return false;
                    }
                }
                prevCid = a.ContainerId;
            }
            else if (!seenCidsFallback.Add(a.ContainerId))
            {
                return false;
            }

            var physStart = a.PhysicalStartCluster;
            if (seenBandsBitset is not null && physStart % cpc == 0)
            {
                var band = physStart / cpc;
                if (band < totalContainers)
                {
                    var wordIdx = (int)(band >> 6);
                    var mask = 1UL << (int)(band & 63);
                    if ((seenBandsBitset[wordIdx] & mask) != 0)
                    {
                        return false;
                    }
                    seenBandsBitset[wordIdx] |= mask;
                    continue;
                }
            }

            seenStartsFallback ??= new HashSet<ulong>();
            if (!seenStartsFallback.Add(physStart))
            {
                return false;
            }
        }

        return true;
    }

    internal static bool CompareContainerTables(
        IReadOnlyList<ReFsContainerMapping> t7,
        IReadOnlyList<ReFsContainerMapping> t8)
    {
        if (t7.Count != t8.Count)
        {
            return false;
        }
        HashSet<ulong>? seenCids = null;
        var seenStarts = new HashSet<ulong>(t7.Count);
        ulong prevCid = 0;
        for (var i = 0; i < t7.Count; i++)
        {
            var a = t7[i];
            var b = t8[i];
            if (seenCids is null)
            {
                if (i > 0 && a.ContainerId <= prevCid)
                {
                    if (a.ContainerId == prevCid) return false;
                    seenCids = new HashSet<ulong>(t7.Count);
                    for (var j = 0; j < i; j++) seenCids.Add(t7[j].ContainerId);
                    if (!seenCids.Add(a.ContainerId)) return false;
                }
                prevCid = a.ContainerId;
            }
            else if (!seenCids.Add(a.ContainerId))
            {
                return false;
            }

            if (!seenStarts.Add(a.PhysicalStartCluster))
            {
                return false;
            }
            if (a.ContainerId != b.ContainerId
                || a.PhysicalStartCluster != b.PhysicalStartCluster
                || a.PhysicalLengthClusters != b.PhysicalLengthClusters
                || a.RowValueLength != b.RowValueLength)
            {
                return false;
            }
            if (a.RawValue.Length >= 0x18 && b.RawValue.Length >= 0x18)
            {
                var f14a = BinaryPrimitives.ReadUInt32LittleEndian(a.RawValue.AsSpan(0x14, 4));
                var f14b = BinaryPrimitives.ReadUInt32LittleEndian(b.RawValue.AsSpan(0x14, 4));
                if (f14a != f14b)
                {
                    return false;
                }
            }
        }
        return true;
    }

}
