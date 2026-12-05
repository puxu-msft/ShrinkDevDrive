using System.Buffers.Binary;
using System.Text;

namespace ShrinkDevDrive.Core.InPlace.ReFs;

/// <summary>
/// Read-only ReFS 3.14 on-disk metadata parser and full Merkle checksum verifier.
/// </summary>
public sealed class ReFsVolumeReader
{
    public const ulong PrimarySuperblockLcn = 0x1E;

    // Physical-addressed system table IDs (all other system tables use VLCN via Container Table)
    public const ulong ContainerTablePrimaryId = 0x0B;
    public const ulong ContainerTableSecondaryId = 0x0C;
    public const ulong SmallAllocatorTableId = 0x22;
    public const ulong MediumAllocatorTableId = 0x21;
    public const ulong ContainerAllocatorTableId = 0x20;
    public const ulong ContainerIndexTableId = 0x0E;

    private readonly IVirtualBlockDevice _device;
    private readonly ulong _partitionOffsetBytes;
    private readonly ulong _partitionLengthBytes;

    public ReFsVolumeReader(IVirtualBlockDevice device, ulong partitionOffsetBytes, ulong partitionLengthBytes)
    {
        _device = device ?? throw new ArgumentNullException(nameof(device));
        _partitionOffsetBytes = partitionOffsetBytes;
        _partitionLengthBytes = partitionLengthBytes;
    }

    public ReFsVbr ReadPrimaryVbr() => ReadVbrAtVolumeOffset(0);

    public ReFsVbr ReadBackupVbr(ReFsVbr primaryVbr)
    {
        var sectorSize = primaryVbr.BytesPerSector;
        // Backup VBR sits at the last sector of the volume (TotalSectors - 1) or partition end
        var lastSectorOffset = (primaryVbr.TotalSectors - 1) * sectorSize;
        if (lastSectorOffset + sectorSize > _partitionLengthBytes)
        {
            lastSectorOffset = _partitionLengthBytes - sectorSize;
        }
        return ReadVbrAtVolumeOffset(lastSectorOffset);
    }

    private ReFsVbr ReadVbrAtVolumeOffset(ulong volumeOffsetBytes)
    {
        var raw = new byte[512];
        ReadVolumeBytes(volumeOffsetBytes, raw);

        var sig = Encoding.ASCII.GetString(raw, 3, 4);
        var fsrs = Encoding.ASCII.GetString(raw, 0x10, 4);
        var length = BinaryPrimitives.ReadUInt16LittleEndian(raw.AsSpan(0x14, 2));
        var storedChecksum = BinaryPrimitives.ReadUInt16LittleEndian(raw.AsSpan(0x16, 2));
        var computedChecksum = length >= 0x18 && length <= 512
            ? ReFsChecksums.ComputeVbrChecksum(raw, length)
            : (ushort)0;

        var totalSectors = BinaryPrimitives.ReadUInt64LittleEndian(raw.AsSpan(0x18, 8));
        var bytesPerSector = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(0x20, 4));
        var sectorsPerCluster = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(0x24, 4));
        var major = raw[0x28];
        var minor = raw[0x29];
        var serial = BinaryPrimitives.ReadUInt64LittleEndian(raw.AsSpan(0x38, 8));
        var bytesPerContainer = BinaryPrimitives.ReadUInt64LittleEndian(raw.AsSpan(0x40, 8));

        return new ReFsVbr(
            SectorOffsetInVolume: bytesPerSector > 0 ? volumeOffsetBytes / bytesPerSector : volumeOffsetBytes / 512,
            Signature: sig,
            FsrsSignature: fsrs,
            Length: length,
            StoredChecksum: storedChecksum,
            ComputedChecksum: computedChecksum,
            TotalSectors: totalSectors,
            BytesPerSector: bytesPerSector,
            SectorsPerCluster: sectorsPerCluster,
            MajorVersion: major,
            MinorVersion: minor,
            VolumeSerialNumber: serial,
            BytesPerContainer: bytesPerContainer,
            RawBytes: raw);
    }

    public ReFsVolumeSnapshot ReadSnapshot(
        bool traverseAllTrees = true,
        int maxPagesPerTree = 200_000,
        IReadOnlySet<int>? onlyRootIndices = null)
    {
        var diagnostics = new List<string>();
        var failures = new List<ReFsChecksumFailure>();
        var verifiedCount = 0;

        var primaryVbr = ReadPrimaryVbr();
        if (!primaryVbr.IsValidSignature)
        {
            throw new InvalidDataException($"Partition at 0x{_partitionOffsetBytes:X} is not a valid ReFS volume (sig='{primaryVbr.Signature}', fsrs='{primaryVbr.FsrsSignature}').");
        }
        TrackVbrChecksum("PrimaryVBR", primaryVbr, ref verifiedCount, failures);

        var backupVbr = ReadBackupVbr(primaryVbr);
        TrackVbrChecksum("BackupVBR", backupVbr, ref verifiedCount, failures);

        var totalClusters = primaryVbr.TotalClusters;
        var primarySupb = ReadSuperblock("PrimarySUPB", PrimarySuperblockLcn, primaryVbr);
        var backupSupb1 = ReadSuperblock("BackupSUPB1", totalClusters - 2, primaryVbr);
        var backupSupb2 = ReadSuperblock("BackupSUPB2", totalClusters - 3, primaryVbr);

        TrackSuperblockChecksum(primarySupb, ref verifiedCount, failures);
        TrackSuperblockChecksum(backupSupb1, ref verifiedCount, failures);
        TrackSuperblockChecksum(backupSupb2, ref verifiedCount, failures);

        var visitedSystemTreeBands = new HashSet<ulong>();
        var cpc = primaryVbr.ClustersPerContainer;
        if (cpc > 0)
        {
            visitedSystemTreeBands.Add(primarySupb.PhysicalLcn / cpc);
            visitedSystemTreeBands.Add(backupSupb1.PhysicalLcn / cpc);
            visitedSystemTreeBands.Add(backupSupb2.PhysicalLcn / cpc);
        }

        var checkpoints = new List<ReFsCheckpoint>();
        for (var i = 0; i < primarySupb.CheckpointLcns.Count; i++)
        {
            var lcn = primarySupb.CheckpointLcns[i];
            if (lcn == 0)
            {
                continue;
            }
            var chkp = ReadCheckpoint(i, lcn, primaryVbr);
            TrackCheckpointChecksum(chkp, ref verifiedCount, failures);
            checkpoints.Add(chkp);
            if (cpc > 0)
            {
                visitedSystemTreeBands.Add(chkp.PhysicalLcn / cpc);
            }
        }

        if (checkpoints.Count == 0)
        {
            throw new InvalidDataException("Primary SUPB does not reference any valid Checkpoint LCNs.");
        }

        var activeChkp = checkpoints
            .OrderByDescending(c => c.IsSelfChecksumValid)
            .ThenByDescending(c => c.VirtualClock)
            .First();

        // First parse Container Tables (Root #7 & Root #8, physical-addressed) so we can translate VLCN -> PLCN
        var containerMap = new Dictionary<ulong, ReFsContainerMapping>();
        var containerTable7 = new List<ReFsContainerMapping>();
        var containerTable8 = new List<ReFsContainerMapping>();
        var treeAudits = new List<ReFsTreeAudit>();

        // Identify roots that are physically addressed vs virtually addressed
        var containerRootIndices = new List<int>();
        for (var i = 0; i < activeChkp.Roots.Count; i++)
        {
            if (i == 7 || i == 8)
            {
                containerRootIndices.Add(i);
            }
        }

        // Parse Container Tables #7 and #8 first
        foreach (var rootIdx in containerRootIndices)
        {
            var root = activeChkp.Roots[rootIdx];
            if (root.PageRef.IsEmpty)
            {
                continue;
            }

            var pages = new List<ReFsBPlusPage>();
            var audit = TraverseTree(
                root.RootIndex,
                root.PageRef,
                isPhysicalAddressed: true,
                primaryVbr,
                containerMap,
                pages,
                visitedSystemTreeBands,
                ref verifiedCount,
                failures,
                maxPagesPerTree);
            treeAudits.Add(audit);

            var parsed = ParseContainerMappingsFromPages(pages, primaryVbr);
            if (rootIdx == 7)
            {
                containerTable7 = parsed;
            }
            else if (rootIdx == 8)
            {
                containerTable8 = parsed;
            }
        }

        // Build active VLCN translation map from Table 7 (fallback Table 8)
        var primaryContainerList = containerTable7.Count > 0 ? containerTable7 : containerTable8;
        foreach (var entry in primaryContainerList)
        {
            containerMap[entry.ContainerId] = entry;
        }

        var tablesMatch = CompareContainerTables(containerTable7, containerTable8);
        if (!tablesMatch)
        {
            diagnostics.Add($"Container Table #7 ({containerTable7.Count} rows) and #8 ({containerTable8.Count} rows) differ.");
        }

        if (traverseAllTrees)
        {
            foreach (var root in activeChkp.Roots)
            {
                if (root.RootIndex == 7 || root.RootIndex == 8 || root.PageRef.IsEmpty)
                {
                    continue;
                }
                if (onlyRootIndices is not null && !onlyRootIndices.Contains(root.RootIndex))
                {
                    continue;
                }

                var isPhysical = root.RootIndex == 12; // Small Allocator is physically addressed; check header tableId too
                var pages = new List<ReFsBPlusPage>();
                var audit = TraverseTree(
                    root.RootIndex,
                    root.PageRef,
                    isPhysical,
                    primaryVbr,
                    containerMap,
                    pages,
                    visitedSystemTreeBands,
                    ref verifiedCount,
                    failures,
                    maxPagesPerTree);
                treeAudits.Add(audit);
            }
        }

        treeAudits.Sort((a, b) => a.RootIndex.CompareTo(b.RootIndex));

        return new ReFsVolumeSnapshot(
            PartitionOffsetBytes: _partitionOffsetBytes,
            PartitionLengthBytes: _partitionLengthBytes,
            PrimaryVbr: primaryVbr,
            BackupVbr: backupVbr,
            PrimarySuperblock: primarySupb,
            BackupSuperblock1: backupSupb1,
            BackupSuperblock2: backupSupb2,
            Checkpoints: checkpoints,
            ActiveCheckpoint: activeChkp,
            Trees: treeAudits,
            ContainerTable7: containerTable7,
            ContainerTable8: containerTable8,
            ContainerTablesMatch: tablesMatch,
            TotalChecksumsVerified: verifiedCount,
            TotalChecksumsFailed: failures.Count,
            ChecksumFailures: failures,
            DiagnosticNotes: diagnostics,
            VisitedSystemTreeBands: visitedSystemTreeBands);
    }

    public ReFsSuperblock ReadSuperblock(string role, ulong physicalLcn, ReFsVbr vbr)
    {
        // Superblock occupies 1 cluster (4 KiB on 4K-cluster volumes, 64 KiB on 64K-cluster volumes).
        var supbSize = (int)vbr.BytesPerCluster;
        var raw = new byte[supbSize];
        ReadVolumeBytes(physicalLcn * vbr.BytesPerCluster, raw);

        var header = ParsePageHeader(raw);
        var guid = new Guid(raw.AsSpan(0x50, 16));
        var unk60 = BinaryPrimitives.ReadUInt64LittleEndian(raw.AsSpan(0x60, 8));
        var virtualClock = BinaryPrimitives.ReadUInt64LittleEndian(raw.AsSpan(0x68, 8));
        var chkpOff = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(0x70, 4));
        var chkpCount = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(0x74, 4));
        var selfOff = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(0x78, 4));
        var selfLen = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(0x7C, 4));

        var chkpLcns = new List<ulong>();
        if (chkpOff >= 0x80 && chkpCount <= 16 && chkpOff + chkpCount * 8 <= (uint)raw.Length)
        {
            for (var i = 0; i < (int)chkpCount; i++)
            {
                chkpLcns.Add(BinaryPrimitives.ReadUInt64LittleEndian(raw.AsSpan((int)chkpOff + i * 8, 8)));
            }
        }

        var selfDesc = ParsePageReference(raw, (int)selfOff, (int)selfLen);
        var (ok, algo, skip) = VerifySelfChecksum(raw, (int)selfOff, (int)selfLen, selfDesc);

        return new ReFsSuperblock(
            Role: role,
            PhysicalLcn: physicalLcn,
            PageSizeBytes: supbSize,
            Header: header,
            SuperblockGuid: guid,
            Unknown60: unk60,
            VirtualClock: virtualClock,
            CheckpointsOffset: chkpOff,
            CheckpointsCount: chkpCount,
            SelfDescriptorOffset: selfOff,
            SelfDescriptorLength: selfLen,
            CheckpointLcns: chkpLcns,
            SelfDescriptor: selfDesc,
            IsSelfChecksumValid: ok,
            MatchedAlgorithm: algo,
            MatchedSkipRange: skip,
            RawBytes: raw);
    }

    public ReFsCheckpoint ReadCheckpoint(int slotIndex, ulong physicalLcn, ReFsVbr vbr)
    {
        // In ReFS 3.14 (4K clusters), CHKP occupies 1 cluster (4 KiB; Lcn1..Lcn3 are 0).
        var chkpSize = (int)vbr.BytesPerCluster;
        var raw = new byte[chkpSize];
        ReadVolumeBytes(physicalLcn * vbr.BytesPerCluster, raw);

        var header = ParsePageHeader(raw);
        // ReFS 3.14 CHKP layout:
        // 0x50: MinMajor (u16), 0x52: MinMinor (u16), 0x54: Major (u16), 0x56: Minor (u16)
        // 0x58: SelfDescriptorOffset (u32), 0x5C: SelfDescriptorLength (u32)
        // 0x60: VirtualClock (u64), 0x68: AllocatorClock (u64)
        var major = BinaryPrimitives.ReadUInt16LittleEndian(raw.AsSpan(0x54, 2));
        var minor = BinaryPrimitives.ReadUInt16LittleEndian(raw.AsSpan(0x56, 2));
        var selfOff = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(0x58, 4));
        var selfLen = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(0x5C, 4));
        var virtualClock = BinaryPrimitives.ReadUInt64LittleEndian(raw.AsSpan(0x60, 8));
        var allocClock = BinaryPrimitives.ReadUInt64LittleEndian(raw.AsSpan(0x68, 8));

        var absSelfOff = ResolveChkpSelfDescriptorOffset(raw, selfOff, physicalLcn);
        var selfDesc = ParsePageReference(raw, absSelfOff, (int)selfLen);
        var (ok, algo, skip) = VerifySelfChecksum(raw, absSelfOff, (int)selfLen, selfDesc);

        var roots = ParseCheckpointRoots(raw);

        return new ReFsCheckpoint(
            SlotIndex: slotIndex,
            PhysicalLcn: physicalLcn,
            PageSizeBytes: chkpSize,
            Header: header,
            MajorVersion: major,
            MinorVersion: minor,
            SelfDescriptorOffset: (uint)absSelfOff,
            SelfDescriptorLength: selfLen,
            VirtualClock: virtualClock,
            AllocatorClock: allocClock,
            SelfDescriptor: selfDesc,
            IsSelfChecksumValid: ok,
            MatchedAlgorithm: algo,
            MatchedSkipRange: skip,
            Roots: roots,
            RawBytes: raw);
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

    public ReFsBPlusPage ReadBPlusPage(
        ReFsPageReference pageRef,
        bool isPhysicalAddressed,
        ReFsVbr vbr,
        IReadOnlyDictionary<ulong, ReFsContainerMapping> containerMap,
        out ReFsChecksumFailure? failure)
    {
        failure = null;
        var clustersPerPage = (int)vbr.ClustersPerMetadataPage;
        var clusterSize = (int)vbr.BytesPerCluster;
        var pageSize = (int)vbr.MetadataPageSizeBytes;
        var raw = new byte[pageSize];

        var refLcns = new[] { pageRef.Lcn0, pageRef.Lcn1, pageRef.Lcn2, pageRef.Lcn3 };
        ulong firstPlcn = 0;

        for (var i = 0; i < clustersPerPage; i++)
        {
            var lcn = refLcns[i];
            if (lcn == 0 && i > 0)
            {
                lcn = refLcns[0] + (ulong)i;
            }
            var plcn = isPhysicalAddressed ? lcn : TranslateVlcnToPlcn(lcn, vbr, containerMap);
            if (i == 0)
            {
                firstPlcn = plcn;
            }
            ReadVolumeBytes(plcn * vbr.BytesPerCluster, raw.AsSpan(i * clusterSize, clusterSize));
        }

        var header = ParsePageHeader(raw);
        var (ckValid, ckNote, ckFailure) = VerifyExternalChecksum($"MSB+@{pageRef.Lcn0:X}", pageRef.Lcn0, raw, pageRef);
        failure = ckFailure;

        // Table Descriptor Header starts at 0x50
        var headerDataOffset = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(0x50, 4));
        var nodeBase = 0x50 + (int)headerDataOffset;
        if (nodeBase < 0x50 || nodeBase + 0x20 > raw.Length)
        {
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
                ChecksumNote: ckNote ?? $"Invalid nodeBase=0x{nodeBase:X}",
                Rows: []);
        }

        var tableDesc = raw.AsSpan(0x50, (int)headerDataOffset).ToArray();
        var dataAreaStart = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(nodeBase + 0x00, 4));
        var dataAreaEnd = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(nodeBase + 0x04, 4));
        var freeDataBytes = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(nodeBase + 0x08, 4));
        var treeLevel = raw[nodeBase + 0x0C];
        var nodeFlags = raw[nodeBase + 0x0D];
        var rowOffsetsStart = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(nodeBase + 0x10, 4));
        var rowCount = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(nodeBase + 0x14, 4));
        var rowOffsetsEnd = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(nodeBase + 0x18, 4));

        var rows = new List<ReFsBPlusRow>();
        var maxRowCount = (uint)Math.Max(0, (raw.Length - (nodeBase + (int)rowOffsetsStart)) / 4);
        var safeRowCount = Math.Min(rowCount, maxRowCount);

        for (var i = 0; i < (int)safeRowCount; i++)
        {
            var entryPos = nodeBase + (int)rowOffsetsStart + i * 4;
            if (entryPos + 4 > raw.Length)
            {
                break;
            }
            var rawEntry = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(entryPos, 4));
            var rowRelOffset = (int)(rawEntry & 0xFFFFu);
            var entryFlags = (rawEntry >> 16) & 0xFFFFu;
            var rowAbs = nodeBase + rowRelOffset;
            if (rowAbs + 0x0E > raw.Length)
            {
                continue;
            }

            var rowLen = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(rowAbs + 0x00, 4));
            var keyOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.AsSpan(rowAbs + 0x04, 2));
            var keyLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.AsSpan(rowAbs + 0x06, 2));
            var rowFlags = BinaryPrimitives.ReadUInt16LittleEndian(raw.AsSpan(rowAbs + 0x08, 2));
            var valOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.AsSpan(rowAbs + 0x0A, 2));
            var valLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.AsSpan(rowAbs + 0x0C, 2));

            var isDeleted = (rowFlags & 0x0004u) != 0;

            byte[] keyBytes = [];
            if (keyLen > 0 && rowAbs + keyOff + keyLen <= raw.Length)
            {
                keyBytes = raw.AsSpan(rowAbs + keyOff, keyLen).ToArray();
            }

            byte[] valBytes = [];
            if (valLen > 0 && rowAbs + valOff + valLen <= raw.Length)
            {
                valBytes = raw.AsSpan(rowAbs + valOff, valLen).ToArray();
            }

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
            Rows: rows);
    }

    private ReFsTreeAudit TraverseTree(
        int rootIndex,
        ReFsPageReference rootRef,
        bool isPhysicalAddressed,
        ReFsVbr vbr,
        IReadOnlyDictionary<ulong, ReFsContainerMapping> containerMap,
        List<ReFsBPlusPage> collectedPages,
        HashSet<ulong> visitedSystemTreeBands,
        ref int verifiedCount,
        List<ReFsChecksumFailure> globalFailures,
        int maxPages)
    {
        var errors = new List<string>();
        var queue = new Queue<ReFsPageReference>();
        var visited = new HashSet<ulong>();
        queue.Enqueue(rootRef);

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
        var clustersPerPage = (int)vbr.ClustersPerMetadataPage;

        while (queue.Count > 0 && totalPages < maxPages)
        {
            var currentRef = queue.Dequeue();
            if (currentRef.IsEmpty || !visited.Add(currentRef.Lcn0))
            {
                continue;
            }

            ReFsBPlusPage page;
            try
            {
                page = ReadBPlusPage(currentRef, isPhysicalAddressed, vbr, containerMap, out var failure);
                if (cpc > 0)
                {
                    var refLcns = new[] { currentRef.Lcn0, currentRef.Lcn1, currentRef.Lcn2, currentRef.Lcn3 };
                    for (var ci = 0; ci < clustersPerPage; ci++)
                    {
                        var lcn = refLcns[ci];
                        if (lcn == 0 && ci > 0) lcn = refLcns[0] + (ulong)ci;
                        var plcn = isPhysicalAddressed ? lcn : TranslateVlcnToPlcn(lcn, vbr, containerMap);
                        visitedSystemTreeBands.Add(plcn / cpc);
                    }
                }
                if (failure is not null)
                {
                    ckFailed++;
                    globalFailures.Add(failure);
                }
                else
                {
                    ckPassed++;
                    verifiedCount++;
                }
            }
            catch (Exception ex)
            {
                errors.Add($"Failed reading LCN 0x{currentRef.Lcn0:X}: {ex.Message}");
                continue;
            }

            if (totalPages == 0)
            {
                tableIdLow = page.Header.TableIdLow;
                tableIdHigh = page.Header.TableIdHigh;
                rootDesc = page.TableDescriptorBytes;
            }

            totalPages++;
            collectedPages.Add(page);

            if (page.TreeLevel == 0)
            {
                leafPages++;
                foreach (var row in page.Rows)
                {
                    if (row.IsDeleted) deletedRows++;
                    else liveRows++;
                }
            }
            else
            {
                internalPages++;
                foreach (var row in page.Rows)
                {
                    if (row.IsDeleted)
                    {
                        deletedRows++;
                        continue;
                    }
                    liveRows++;
                    if (row.Value.Length >= 0x28)
                    {
                        var childRef = ParsePageReference(row.Value, 0, row.Value.Length);
                        if (!childRef.IsEmpty)
                        {
                            queue.Enqueue(childRef);
                        }
                    }
                }
            }
        }

        if (queue.Count > 0)
        {
            errors.Add($"Tree traversal capped at {maxPages} pages ({queue.Count} remaining).");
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
            Errors: errors);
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

    private static int ResolveChkpSelfDescriptorOffset(ReadOnlySpan<byte> raw, uint selfOffField, ulong expectedLcn0)
    {
        // Try absolute offset first, then offset relative to 0x50 (CHKP body start)
        if (selfOffField >= 0x50 && selfOffField + 0x28 <= (uint)raw.Length)
        {
            var lcnAtAbs = BinaryPrimitives.ReadUInt64LittleEndian(raw.Slice((int)selfOffField, 8));
            if (lcnAtAbs == expectedLcn0)
            {
                return (int)selfOffField;
            }
        }
        var relTo50 = 0x50 + (int)selfOffField;
        if (relTo50 + 0x28 <= raw.Length)
        {
            var lcnAtRel = BinaryPrimitives.ReadUInt64LittleEndian(raw.Slice(relTo50, 8));
            if (lcnAtRel == expectedLcn0)
            {
                return relTo50;
            }
        }
        return (int)selfOffField;
    }

    private static List<ReFsCheckpointRootEntry> ParseCheckpointRoots(ReadOnlySpan<byte> raw)
    {
        // Verified ReFS 3.14 CHKP layout:
        // 0x90: PointerListCount (u32, typically 13 = 0x0D)
        // 0x94: PointerListOffset (u32, absolute offset e.g. 0xA8)
        // 0x98: PointerListLength (u32, e.g. 0x38)
        // At PointerListOffset: PointerListCount x u32 absolute offsets pointing to 0x30-byte PageReferences.
        var roots = new List<ReFsCheckpointRootEntry>();
        if (raw.Length >= 0xA0)
        {
            var count = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(0x90, 4));
            var listOff = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice(0x94, 4));
            if (count >= 10 && count <= 32 && listOff >= 0x9C && listOff + count * 4 <= (uint)raw.Length)
            {
                var offsets = new uint[count];
                var valid = true;
                for (var i = 0; i < (int)count; i++)
                {
                    offsets[i] = BinaryPrimitives.ReadUInt32LittleEndian(raw.Slice((int)listOff + i * 4, 4));
                    if (offsets[i] < listOff + count * 4 || offsets[i] + 0x28 > (uint)raw.Length)
                    {
                        valid = false;
                        break;
                    }
                    if (i > 0 && offsets[i] <= offsets[i - 1])
                    {
                        valid = false;
                        break;
                    }
                }

                if (valid)
                {
                    for (var i = 0; i < (int)count; i++)
                    {
                        var abs = (int)offsets[i];
                        var len = i + 1 < (int)count ? (int)(offsets[i + 1] - offsets[i]) : 0x30;
                        var pr = ParsePageReference(raw, abs, len);
                        roots.Add(new ReFsCheckpointRootEntry(i, (uint)abs, (uint)len, pr));
                    }
                    return roots;
                }
            }
        }

        return roots;
    }

    private static (bool IsValid, ReFsChecksumAlgorithm Algorithm, bool SkipRange) VerifySelfChecksum(
        ReadOnlySpan<byte> page,
        int selfDescriptorOffset,
        int selfDescriptorLength,
        ReFsPageReference selfDesc)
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
            var computed = ReFsChecksums.ComputePageChecksum(
                defaultAlgo,
                page,
                excludeOffset: selfDescriptorOffset,
                excludeLength: selfDescriptorLength,
                skipRangeInsteadOfZeroFill: false);
            if (computed.AsSpan().SequenceEqual(selfDesc.StoredChecksum))
            {
                return (true, defaultAlgo, false);
            }
        }

        // Fallback diagnostic probe over checksum bytes only if a different ReFS revision is encountered
        var ckAbsOffset = selfDescriptorOffset + 0x28;
        var probe = ReFsChecksums.ProbeMatchingVariant(page, selfDesc.StoredChecksum, ckAbsOffset, selfDesc.StoredChecksum.Length);
        if (probe is not null)
        {
            return (true, probe.Algorithm, probe.SkipRangeInsteadOfZeroFill);
        }

        return (false, defaultAlgo, false);
    }

    private static (bool IsValid, string? Note, ReFsChecksumFailure? Failure) VerifyExternalChecksum(
        string context,
        ulong lcn,
        ReadOnlySpan<byte> page,
        ReFsPageReference pageRef)
    {
        if (pageRef.StoredChecksum.Length == 0)
        {
            var f = new ReFsChecksumFailure(context, lcn, pageRef.ChecksumType, "", "", "Empty stored checksum");
            return (false, "Empty stored checksum", f);
        }

        var defaultAlgo = ReFsChecksums.ResolveDefaultAlgorithm(pageRef.ChecksumType, pageRef.StoredChecksum.Length);
        if (defaultAlgo != ReFsChecksumAlgorithm.Unknown)
        {
            var computed = ReFsChecksums.ComputePageChecksum(defaultAlgo, page);
            if (computed.AsSpan().SequenceEqual(pageRef.StoredChecksum))
            {
                return (true, null, null);
            }

            var probe = ReFsChecksums.ProbeMatchingVariant(page, pageRef.StoredChecksum);
            if (probe is not null)
            {
                return (true, $"Matched alternate variant {probe.Algorithm}", null);
            }

            return (false, "Checksum mismatch", new ReFsChecksumFailure(
                context,
                lcn,
                pageRef.ChecksumType,
                Convert.ToHexString(pageRef.StoredChecksum),
                Convert.ToHexString(computed),
                null));
        }

        var probeFallback = ReFsChecksums.ProbeMatchingVariant(page, pageRef.StoredChecksum);
        if (probeFallback is not null)
        {
            return (true, $"Matched variant {probeFallback.Algorithm}", null);
        }

        return (false, "Unknown checksum type", new ReFsChecksumFailure(
            context,
            lcn,
            pageRef.ChecksumType,
            Convert.ToHexString(pageRef.StoredChecksum),
            "N/A",
            null));
    }

    private static List<ReFsContainerMapping> ParseContainerMappingsFromPages(IReadOnlyList<ReFsBPlusPage> pages, ReFsVbr vbr)
    {
        var results = new List<ReFsContainerMapping>();
        foreach (var page in pages)
        {
            if (page.TreeLevel != 0)
            {
                continue;
            }
            foreach (var row in page.Rows)
            {
                if (row.IsDeleted || row.Key.Length < 8 || row.Value.Length < 16)
                {
                    continue;
                }

                var containerId = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(0, 8));
                // Known ReFS 3.x Container Table leaf row: last 16 bytes of value hold physical start cluster (u64) & length (u64)
                var tailOff = row.Value.Length - 16;
                var physStart = BinaryPrimitives.ReadUInt64LittleEndian(row.Value.AsSpan(tailOff, 8));
                var physLen = BinaryPrimitives.ReadUInt64LittleEndian(row.Value.AsSpan(tailOff + 8, 8));
                var secondary = row.Value.Length >= 24
                    ? BinaryPrimitives.ReadUInt64LittleEndian(row.Value.AsSpan(tailOff - 8, 8))
                    : 0UL;

                results.Add(new ReFsContainerMapping(
                    ContainerId: containerId,
                    PhysicalStartCluster: physStart,
                    PhysicalLengthClusters: physLen,
                    SecondaryStartOrFlags: secondary,
                    RowValueLength: (uint)row.Value.Length,
                    RawKey: row.Key,
                    RawValue: row.Value));
            }
        }
        return results;
    }

    private static bool CompareContainerTables(
        IReadOnlyList<ReFsContainerMapping> t7,
        IReadOnlyList<ReFsContainerMapping> t8)
    {
        if (t7.Count != t8.Count)
        {
            return false;
        }
        for (var i = 0; i < t7.Count; i++)
        {
            if (t7[i].ContainerId != t8[i].ContainerId
                || t7[i].PhysicalStartCluster != t8[i].PhysicalStartCluster
                || t7[i].PhysicalLengthClusters != t8[i].PhysicalLengthClusters)
            {
                return false;
            }
        }
        return true;
    }

    private static void TrackVbrChecksum(string role, ReFsVbr vbr, ref int verified, List<ReFsChecksumFailure> failures)
    {
        if (vbr.IsChecksumValid)
        {
            verified++;
        }
        else
        {
            failures.Add(new ReFsChecksumFailure(
                role,
                vbr.SectorOffsetInVolume,
                0,
                $"0x{vbr.StoredChecksum:X4}",
                $"0x{vbr.ComputedChecksum:X4}",
                null));
        }
    }

    private static void TrackSuperblockChecksum(ReFsSuperblock supb, ref int verified, List<ReFsChecksumFailure> failures)
    {
        if (supb.IsSelfChecksumValid)
        {
            verified++;
        }
        else
        {
            failures.Add(new ReFsChecksumFailure(
                supb.Role,
                supb.PhysicalLcn,
                supb.SelfDescriptor.ChecksumType,
                Convert.ToHexString(supb.SelfDescriptor.StoredChecksum),
                "MISMATCH",
                null));
        }
    }

    private static void TrackCheckpointChecksum(ReFsCheckpoint chkp, ref int verified, List<ReFsChecksumFailure> failures)
    {
        if (chkp.IsSelfChecksumValid)
        {
            verified++;
        }
        else
        {
            failures.Add(new ReFsChecksumFailure(
                $"CHKP#{chkp.SlotIndex}",
                chkp.PhysicalLcn,
                chkp.SelfDescriptor.ChecksumType,
                Convert.ToHexString(chkp.SelfDescriptor.StoredChecksum),
                "MISMATCH",
                null));
        }
    }

    private void ReadVolumeBytes(ulong volumeOffsetBytes, Span<byte> destination)
    {
        if (volumeOffsetBytes > _partitionLengthBytes || (ulong)destination.Length > _partitionLengthBytes - volumeOffsetBytes)
        {
            throw new ArgumentOutOfRangeException(
                nameof(volumeOffsetBytes),
                $"Volume read [0x{volumeOffsetBytes:X}, 0x{volumeOffsetBytes + (ulong)destination.Length:X}) exceeds partition length 0x{_partitionLengthBytes:X}.");
        }
        _device.Read(_partitionOffsetBytes + volumeOffsetBytes, destination);
    }
}
