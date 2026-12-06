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
        int maxPagesPerTree = int.MaxValue,
        IReadOnlySet<int>? onlyRootIndices = null,
        bool strictChecksumMode = false)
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
        var primarySupb = ReadSuperblock("PrimarySUPB", PrimarySuperblockLcn, primaryVbr, strictChecksumMode);
        var backupSupb1 = ReadSuperblock("BackupSUPB1", totalClusters - 2, primaryVbr, strictChecksumMode);
        var backupSupb2 = ReadSuperblock("BackupSUPB2", totalClusters - 3, primaryVbr, strictChecksumMode);

        TrackSuperblockChecksum(primarySupb, ref verifiedCount, failures);
        TrackSuperblockChecksum(backupSupb1, ref verifiedCount, failures);
        TrackSuperblockChecksum(backupSupb2, ref verifiedCount, failures);

        // SR-05: Independently cross-verify all three Superblocks agree on their Checkpoint LCN pointers
        var allSupbsConsistent = primarySupb.IsSelfChecksumValid
            && backupSupb1.IsSelfChecksumValid
            && backupSupb2.IsSelfChecksumValid
            && primarySupb.CheckpointLcns.Count >= 2
            && primarySupb.CheckpointLcns.SequenceEqual(backupSupb1.CheckpointLcns)
            && primarySupb.CheckpointLcns.SequenceEqual(backupSupb2.CheckpointLcns);

        if (!allSupbsConsistent)
        {
            diagnostics.Add(
                $"Superblock checkpoint pointer mismatch or invalid SUPB checksum: " +
                $"Primary=[{string.Join(",", primarySupb.CheckpointLcns.Select(x => $"0x{x:X}"))}], " +
                $"Backup1=[{string.Join(",", backupSupb1.CheckpointLcns.Select(x => $"0x{x:X}"))}], " +
                $"Backup2=[{string.Join(",", backupSupb2.CheckpointLcns.Select(x => $"0x{x:X}"))}].");
        }

        // Verify distinct non-zero CHKP#0 and CHKP#1 LCNs within volume bounds
        if (primarySupb.CheckpointLcns.Count >= 2)
        {
            var c0 = primarySupb.CheckpointLcns[0];
            var c1 = primarySupb.CheckpointLcns[1];
            if (c0 == 0 || c1 == 0 || c0 == c1 || c0 >= totalClusters || c1 >= totalClusters)
            {
                allSupbsConsistent = false;
                diagnostics.Add($"Invalid or aliased Checkpoint LCNs in SUPB: CHKP#0=0x{c0:X}, CHKP#1=0x{c1:X} (TotalClusters=0x{totalClusters:X}).");
            }
        }

        var visitedSystemTreeBands = new HashSet<ulong>();
        var visitedNonRebuiltBands = new HashSet<ulong>();
        var cpc = primaryVbr.ClustersPerContainer;
        if (cpc > 0)
        {
            visitedSystemTreeBands.Add(0); // Primary VBR / Band 0
            visitedNonRebuiltBands.Add(0);
            visitedSystemTreeBands.Add(primarySupb.PhysicalLcn / cpc);
            visitedSystemTreeBands.Add(backupSupb1.PhysicalLcn / cpc);
            visitedSystemTreeBands.Add(backupSupb2.PhysicalLcn / cpc);
            visitedNonRebuiltBands.Add(primarySupb.PhysicalLcn / cpc);
            visitedNonRebuiltBands.Add(backupSupb1.PhysicalLcn / cpc);
            visitedNonRebuiltBands.Add(backupSupb2.PhysicalLcn / cpc);
        }

        // Read & independently verify all Checkpoints referenced across all 3 SUPBs
        var checkpoints = new List<ReFsCheckpoint>();
        var seenChkpLcns = new HashSet<ulong>();
        var allSupbChkpRefs = primarySupb.CheckpointLcns
            .Concat(backupSupb1.CheckpointLcns)
            .Concat(backupSupb2.CheckpointLcns);

        var slotCounter = 0;
        foreach (var lcn in allSupbChkpRefs)
        {
            if (lcn == 0 || lcn >= totalClusters || !seenChkpLcns.Add(lcn))
            {
                continue;
            }
            var chkp = ReadCheckpoint(slotCounter++, lcn, primaryVbr, strictChecksumMode);
            TrackCheckpointChecksum(chkp, ref verifiedCount, failures);
            checkpoints.Add(chkp);
            if (cpc > 0)
            {
                visitedSystemTreeBands.Add(chkp.PhysicalLcn / cpc);
                visitedNonRebuiltBands.Add(chkp.PhysicalLcn / cpc);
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

        var containerRootIndices = new List<int>();
        for (var i = 0; i < activeChkp.Roots.Count; i++)
        {
            if (i == 7 || i == 8)
            {
                containerRootIndices.Add(i);
            }
        }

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
                collectPages: true,
                visitedSystemTreeBands,
                visitedNonRebuiltBands: null,
                ref verifiedCount,
                failures,
                maxPagesPerTree,
                strictChecksumMode);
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

        var primaryContainerList = containerTable7.Count > 0 ? containerTable7 : containerTable8;
        foreach (var entry in primaryContainerList)
        {
            containerMap[entry.ContainerId] = entry;
        }

        var tablesMatch = CompareContainerTables(containerTable7, containerTable8);
        if (!tablesMatch)
        {
            diagnostics.Add($"Container Table #7 ({containerTable7.Count} rows) and #8 ({containerTable8.Count} rows) differ in entries or critical flags.");
        }

        // Rebuilt roots are #1, #2, #7, #8, #11, #12; all other roots (#0, #3, #4, #5, #6, #9, #10, ...) are non-rebuilt live trees!
        static bool IsRebuiltSystemRoot(int rootIndex) => rootIndex is 1 or 2 or 7 or 8 or 11 or 12;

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

                var isPhysical = root.RootIndex == 12;
                // Stream non-rebuilt trees without keeping every 16 KiB page in RAM (SR-04 bounded memory traversal!)
                var audit = TraverseTree(
                    root.RootIndex,
                    root.PageRef,
                    isPhysical,
                    primaryVbr,
                    containerMap,
                    collectedPages: null,
                    collectPages: false,
                    visitedSystemTreeBands,
                    visitedNonRebuiltBands: IsRebuiltSystemRoot(root.RootIndex) ? null : visitedNonRebuiltBands,
                    ref verifiedCount,
                    failures,
                    maxPagesPerTree,
                    strictChecksumMode);
                treeAudits.Add(audit);
            }
        }

        treeAudits.Sort((a, b) => a.RootIndex.CompareTo(b.RootIndex));

        var completeness = ReFsAuditCompleteness.ValidComplete;
        if (failures.Count > 0
            || !tablesMatch
            || !allSupbsConsistent
            || treeAudits.Any(t => t.Completeness == ReFsAuditCompleteness.Invalid))
        {
            completeness = ReFsAuditCompleteness.Invalid;
        }
        else if (!traverseAllTrees
            || onlyRootIndices is not null
            || treeAudits.Any(t => t.Completeness == ReFsAuditCompleteness.Incomplete))
        {
            completeness = ReFsAuditCompleteness.Incomplete;
        }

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
            VisitedSystemTreeBands: visitedSystemTreeBands,
            Completeness: completeness,
            VisitedNonRebuiltSystemBands: visitedNonRebuiltBands,
            AllSuperblocksConsistent: allSupbsConsistent);
    }

    public ReFsSuperblock ReadSuperblock(string role, ulong physicalLcn, ReFsVbr vbr, bool strictChecksumMode = false)
    {
        // Superblock occupies 1 cluster (4 KiB on 4K-cluster volumes, 64 KiB on 64K-cluster volumes).
        var supbSize = (int)vbr.BytesPerCluster;
        var raw = new byte[supbSize];
        ReadVolumeBytes(checked(physicalLcn * vbr.BytesPerCluster), raw);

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
        var (ok, algo, skip) = VerifySelfChecksum(raw, (int)selfOff, (int)selfLen, selfDesc, allowDiagnosticProbeFallback: !strictChecksumMode);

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

    public ReFsCheckpoint ReadCheckpoint(int slotIndex, ulong physicalLcn, ReFsVbr vbr, bool strictChecksumMode = false)
    {
        // In ReFS 3.14 (4K clusters), CHKP occupies 1 cluster (4 KiB; Lcn1..Lcn3 are 0).
        var chkpSize = (int)vbr.BytesPerCluster;
        var raw = new byte[chkpSize];
        ReadVolumeBytes(checked(physicalLcn * vbr.BytesPerCluster), raw);

        var header = ParsePageHeader(raw);
        var major = BinaryPrimitives.ReadUInt16LittleEndian(raw.AsSpan(0x54, 2));
        var minor = BinaryPrimitives.ReadUInt16LittleEndian(raw.AsSpan(0x56, 2));
        var selfOff = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(0x58, 4));
        var selfLen = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(0x5C, 4));
        var virtualClock = BinaryPrimitives.ReadUInt64LittleEndian(raw.AsSpan(0x60, 8));
        var allocClock = BinaryPrimitives.ReadUInt64LittleEndian(raw.AsSpan(0x68, 8));

        var absSelfOff = ResolveChkpSelfDescriptorOffset(raw, selfOff, physicalLcn);
        var selfDesc = ParsePageReference(raw, absSelfOff, (int)selfLen);
        var (ok, algo, skip) = VerifySelfChecksum(raw, absSelfOff, (int)selfLen, selfDesc, allowDiagnosticProbeFallback: !strictChecksumMode);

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
        out ReFsChecksumFailure? failure,
        bool strictChecksumMode = false)
    {
        failure = null;
        var clustersPerPage = (int)vbr.ClustersPerMetadataPage;
        var clusterSize = (int)vbr.BytesPerCluster;
        var pageSize = (int)vbr.MetadataPageSizeBytes;
        var raw = new byte[pageSize];

        var refLcns = new[] { pageRef.Lcn0, pageRef.Lcn1, pageRef.Lcn2, pageRef.Lcn3 };
        var resolvedPlcns = new ulong[clustersPerPage];
        ulong firstPlcn = 0;

        for (var i = 0; i < clustersPerPage; i++)
        {
            var lcn = refLcns[i];
            if (lcn == 0 && i > 0)
            {
                lcn = checked(refLcns[0] + (ulong)i);
            }
            var plcn = isPhysicalAddressed ? lcn : TranslateVlcnToPlcn(lcn, vbr, containerMap);
            if (plcn >= vbr.TotalClusters)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(pageRef),
                    $"Resolved physical LCN 0x{plcn:X} (cluster slot {i} of page 0x{pageRef.Lcn0:X}) exceeds volume TotalClusters 0x{vbr.TotalClusters:X}.");
            }
            resolvedPlcns[i] = plcn;
            if (i == 0)
            {
                firstPlcn = plcn;
            }
            ReadVolumeBytes(checked(plcn * vbr.BytesPerCluster), raw.AsSpan(i * clusterSize, clusterSize));
        }

        var header = ParsePageHeader(raw);
        var (ckValid, ckNote, ckFailure) = VerifyExternalChecksum(
            $"MSB+@{pageRef.Lcn0:X}",
            pageRef.Lcn0,
            raw,
            pageRef,
            allowDiagnosticProbeFallback: !strictChecksumMode);
        failure = ckFailure;

        var structuralErrors = new List<string>();

        // Table Descriptor Header starts at 0x50
        var headerDataOffset = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(0x50, 4));
        var nodeBaseLong = 0x50L + headerDataOffset;
        if (nodeBaseLong < 0x50 || nodeBaseLong + 0x28 > raw.Length)
        {
            structuralErrors.Add($"Invalid B+ page nodeBase=0x{nodeBaseLong:X} (headerDataOffset=0x{headerDataOffset:X}, pageSize={raw.Length}).");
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
                ChecksumNote: ckNote ?? structuralErrors[0],
                Rows: [],
                ResolvedPhysicalLcns: resolvedPlcns,
                StructuralErrors: structuralErrors);
        }

        var nodeBase = (int)nodeBaseLong;
        var tableDesc = raw.AsSpan(0x50, (int)headerDataOffset).ToArray();
        var dataAreaStart = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(nodeBase + 0x00, 4));
        var dataAreaEnd = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(nodeBase + 0x04, 4));
        var freeDataBytes = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(nodeBase + 0x08, 4));
        var treeLevel = raw[nodeBase + 0x0C];
        var nodeFlags = raw[nodeBase + 0x0D];
        var rowOffsetsStart = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(nodeBase + 0x10, 4));
        var rowCount = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(nodeBase + 0x14, 4));
        // SR-13 fix: ReFS 3.14 NodeHeader stores RowOffsetsEnd at nodeBase + 0x20 (bytes +0x18..+0x1F are reserved u64).
        var rowOffsetsEnd = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(nodeBase + 0x20, 4));

        var nodeSpanLen = (uint)(raw.Length - nodeBase);
        if (rowOffsetsStart > nodeSpanLen)
        {
            structuralErrors.Add($"Invalid RowOffsetsStart=0x{rowOffsetsStart:X} exceeding node size 0x{nodeSpanLen:X} at LCN 0x{pageRef.Lcn0:X}.");
        }
        var maxRowCount = rowOffsetsStart <= nodeSpanLen ? (nodeSpanLen - rowOffsetsStart) / 4 : 0u;
        if (rowCount > maxRowCount)
        {
            structuralErrors.Add($"RowCount={rowCount} exceeds maxRowCount={maxRowCount} at LCN 0x{pageRef.Lcn0:X}.");
        }
        var safeRowCount = Math.Min(rowCount, maxRowCount);
        var rows = new List<ReFsBPlusRow>((int)safeRowCount);

        for (var i = 0; i < (int)safeRowCount; i++)
        {
            var entryPos = nodeBase + (int)rowOffsetsStart + i * 4;
            if (entryPos + 4 > raw.Length)
            {
                structuralErrors.Add($"RowOffset entry {i} out of page bounds at LCN 0x{pageRef.Lcn0:X}.");
                break;
            }
            var rawEntry = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(entryPos, 4));
            var rowRelOffset = (int)(rawEntry & 0xFFFFu);
            var rowAbs = nodeBase + rowRelOffset;
            if (rowAbs < nodeBase + 0x20 || rowAbs + 0x0E > raw.Length)
            {
                structuralErrors.Add($"Row {i} offset 0x{rowRelOffset:X} out of bounds at LCN 0x{pageRef.Lcn0:X}.");
                continue;
            }

            var rowLen = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(rowAbs + 0x00, 4));
            var keyOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.AsSpan(rowAbs + 0x04, 2));
            var keyLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.AsSpan(rowAbs + 0x06, 2));
            var rowFlags = BinaryPrimitives.ReadUInt16LittleEndian(raw.AsSpan(rowAbs + 0x08, 2));
            var valOff = BinaryPrimitives.ReadUInt16LittleEndian(raw.AsSpan(rowAbs + 0x0A, 2));
            var valLen = BinaryPrimitives.ReadUInt16LittleEndian(raw.AsSpan(rowAbs + 0x0C, 2));

            var isDeleted = (rowFlags & 0x0004u) != 0;

            if (rowLen == 0 || rowAbs + rowLen > (uint)raw.Length)
            {
                structuralErrors.Add($"Row {i} length 0x{rowLen:X} exceeds page bounds at LCN 0x{pageRef.Lcn0:X}.");
                continue;
            }

            byte[] keyBytes = [];
            if (keyLen > 0)
            {
                if (rowAbs + keyOff + keyLen > raw.Length)
                {
                    structuralErrors.Add($"Row {i} key [0x{keyOff:X}+0x{keyLen:X}] exceeds page bounds at LCN 0x{pageRef.Lcn0:X}.");
                    continue;
                }
                keyBytes = raw.AsSpan(rowAbs + keyOff, keyLen).ToArray();
            }

            byte[] valBytes = [];
            if (valLen > 0)
            {
                if (rowAbs + valOff + valLen > raw.Length)
                {
                    structuralErrors.Add($"Row {i} value [0x{valOff:X}+0x{valLen:X}] exceeds page bounds at LCN 0x{pageRef.Lcn0:X}.");
                    continue;
                }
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
            Rows: rows,
            ResolvedPhysicalLcns: resolvedPlcns,
            StructuralErrors: structuralErrors);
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
        var errors = new List<string>();
        var queue = new Queue<(ReFsPageReference Ref, int? ParentLevel)>();
        var visited = new HashSet<ulong>();
        var enqueued = new HashSet<ulong>();
        if (!rootRef.IsEmpty)
        {
            queue.Enqueue((rootRef, null));
            enqueued.Add(rootRef.Lcn0);
        }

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
        var hitCap = false;

        while (queue.Count > 0)
        {
            if (maxPages > 0 && totalPages >= maxPages)
            {
                hitCap = true;
                break;
            }

            var (currentRef, parentLevel) = queue.Dequeue();
            if (currentRef.IsEmpty)
            {
                errors.Add($"Root #{rootIndex}: encountered empty child page reference.");
                continue;
            }
            if (!visited.Add(currentRef.Lcn0))
            {
                errors.Add($"Root #{rootIndex}: cycle or duplicate page reference to LCN 0x{currentRef.Lcn0:X}.");
                continue;
            }

            ReFsBPlusPage page;
            try
            {
                page = ReadBPlusPage(currentRef, isPhysicalAddressed, vbr, containerMap, out var failure, strictChecksumMode);
                if (cpc > 0)
                {
                    foreach (var plcn in page.AllResolvedPhysicalLcns)
                    {
                        var band = plcn / cpc;
                        visitedSystemTreeBands.Add(band);
                        visitedNonRebuiltBands?.Add(band);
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
                errors.Add($"Root #{rootIndex}: failed reading LCN 0x{currentRef.Lcn0:X}: {ex.Message}");
                continue;
            }

            if (page.StructuralErrors is { Count: > 0 })
            {
                foreach (var se in page.StructuralErrors)
                {
                    errors.Add($"Root #{rootIndex}: {se}");
                }
            }

            if (parentLevel.HasValue && page.TreeLevel >= parentLevel.Value)
            {
                errors.Add($"Root #{rootIndex}: child LCN 0x{currentRef.Lcn0:X} TreeLevel ({page.TreeLevel}) >= parent TreeLevel ({parentLevel.Value}).");
            }

            if (totalPages == 0)
            {
                tableIdLow = page.Header.TableIdLow;
                tableIdHigh = page.Header.TableIdHigh;
                rootDesc = page.TableDescriptorBytes;
            }

            totalPages++;
            if (collectPages && collectedPages is not null)
            {
                collectedPages.Add(page);
            }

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
                    if (row.Value.Length < 0x28)
                    {
                        errors.Add($"Root #{rootIndex}: internal page LCN 0x{currentRef.Lcn0:X} row {row.RowIndex} has short child value length ({row.Value.Length} < 40).");
                        continue;
                    }

                    var childRef = ParsePageReference(row.Value, 0, row.Value.Length);
                    if (childRef.IsEmpty)
                    {
                        errors.Add($"Root #{rootIndex}: internal page LCN 0x{currentRef.Lcn0:X} row {row.RowIndex} has empty child page reference.");
                        continue;
                    }

                    if (!enqueued.Add(childRef.Lcn0))
                    {
                        errors.Add($"Root #{rootIndex}: duplicate/aliased child reference to LCN 0x{childRef.Lcn0:X} from parent 0x{currentRef.Lcn0:X}.");
                        continue;
                    }

                    queue.Enqueue((childRef, page.TreeLevel));
                }
            }
        }

        ReFsAuditCompleteness treeCompleteness;
        if (ckFailed > 0 || errors.Count > 0)
        {
            treeCompleteness = ReFsAuditCompleteness.Invalid;
        }
        else if (hitCap && queue.Count > 0)
        {
            errors.Add($"Root #{rootIndex}: tree traversal incomplete (capped at {maxPages} pages with {queue.Count} queued).");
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

    private static (bool IsValid, string? Note, ReFsChecksumFailure? Failure) VerifyExternalChecksum(
        string context,
        ulong lcn,
        ReadOnlySpan<byte> page,
        ReFsPageReference pageRef,
        bool allowDiagnosticProbeFallback = true)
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

            if (allowDiagnosticProbeFallback)
            {
                var probe = ReFsChecksums.ProbeMatchingVariant(page, pageRef.StoredChecksum);
                if (probe is not null)
                {
                    return (true, $"Matched alternate variant {probe.Algorithm}", null);
                }
            }

            return (false, "Checksum mismatch", new ReFsChecksumFailure(
                context,
                lcn,
                pageRef.ChecksumType,
                Convert.ToHexString(pageRef.StoredChecksum),
                Convert.ToHexString(computed),
                null));
        }

        if (allowDiagnosticProbeFallback)
        {
            var probeFallback = ReFsChecksums.ProbeMatchingVariant(page, pageRef.StoredChecksum);
            if (probeFallback is not null)
            {
                return (true, $"Matched variant {probeFallback.Algorithm}", null);
            }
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

    internal static bool CompareContainerTables(
        IReadOnlyList<ReFsContainerMapping> t7,
        IReadOnlyList<ReFsContainerMapping> t8)
    {
        if (t7.Count != t8.Count)
        {
            return false;
        }
        var seenCids = new HashSet<ulong>(t7.Count);
        var seenStarts = new HashSet<ulong>(t7.Count);
        for (var i = 0; i < t7.Count; i++)
        {
            var a = t7[i];
            var b = t8[i];
            if (!seenCids.Add(a.ContainerId) || !seenStarts.Add(a.PhysicalStartCluster))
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
