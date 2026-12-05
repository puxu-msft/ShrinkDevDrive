using System.Buffers.Binary;
using System.Text;

namespace ShrinkDevDrive.Core.InPlace.Vhdx;

/// <summary>
/// Pure C# [MS-VHDX] parser and offline in-place block device / truncator.
/// Supports strict read-only open with FileShare.ReadWrite | FileShare.Delete so live mounted VHDX files
/// can be inspected safely without writing a single byte or disturbing mount state.
/// </summary>
public sealed class VhdxRawDisk : IVirtualBlockDevice
{
    public const ulong OneMiB = 1024UL * 1024UL;
    public const ulong Header1Offset = 0x10000;
    public const ulong Header2Offset = 0x20000;
    public const ulong RegionTable1Offset = 0x30000;
    public const ulong RegionTable2Offset = 0x40000;
    public const int HeaderChecksummedSize = 4096;
    public const int RegionTableSize = 65536;

    public static readonly Guid BatRegionGuid = new("2DC27766-F623-4200-9D64-115E9BFD4A08");
    public static readonly Guid MetadataRegionGuid = new("8B7CA206-4790-4B9A-B8FE-575F050F886E");

    public static readonly Guid FileParametersGuid = new("CAA16737-FA36-4D43-B3B6-33F0AA44E76B");
    public static readonly Guid VirtualDiskSizeGuid = new("2FA54224-CD1B-4876-B211-5DBED83BF4B8");
    public static readonly Guid Page83DataGuid = new("BECA12AB-B2E6-4523-93EF-C309E000C746");
    public static readonly Guid LogicalSectorSizeGuid = new("8141BF1D-A96F-4709-BA47-F233A8FAAB5F");
    public static readonly Guid PhysicalSectorSizeGuid = new("CDA348C7-445D-4471-9CC9-E9885251C556");

    private static ReadOnlySpan<byte> FileTypeSignature => "vhdxfile"u8;
    private static ReadOnlySpan<byte> HeaderSignature => "head"u8;
    private static ReadOnlySpan<byte> RegionSignature => "regi"u8;
    private static ReadOnlySpan<byte> MetadataSignature => "metadata"u8;

    private readonly FileStream _stream;
    private readonly ulong[] _bat;
    private readonly List<VhdxMetadataEntry> _metadataEntries;

    private ulong _virtualDiskSizeBytes;
    private ulong _batRegionOffset;
    private uint _batRegionLength;
    private ulong _metadataRegionOffset;
    private uint _metadataRegionLength;
    private ulong _virtualDiskSizeMetadataFileOffset;
    private VhdxHeaderInfo _header1;
    private VhdxHeaderInfo _header2;
    private VhdxHeaderInfo _activeHeader;
    private VhdxRegionTableInfo _regionTable1;
    private VhdxRegionTableInfo _regionTable2;
    private bool _batDirty;
    private bool _disposed;

    public string FilePath { get; }
    public string Creator { get; }
    public bool IsReadOnly { get; }
    public uint BlockSizeBytes { get; }
    public bool LeaveBlocksAllocated { get; }
    public bool HasParent { get; }
    public ulong VirtualDiskSizeBytes => _virtualDiskSizeBytes;
    public uint LogicalSectorSizeBytes { get; }
    public uint PhysicalSectorSizeBytes { get; }
    public Guid Page83Data { get; }
    public ulong ChunkRatio { get; }
    public ulong BatRegionOffset => _batRegionOffset;
    public uint BatRegionLength => _batRegionLength;
    public ulong MetadataRegionOffset => _metadataRegionOffset;
    public uint MetadataRegionLength => _metadataRegionLength;
    public VhdxHeaderInfo ActiveHeader => _activeHeader;
    public bool HasPendingLog => _activeHeader.LogGuid != Guid.Empty;
    public ulong HostFileSizeBytes => (ulong)_stream.Length;

    /// <summary>
    /// Returns all [Start, End) host-file intervals occupied by [MS-VHDX] system regions
    /// (Header/RegionTables, Log, BAT, Metadata, and any other active Region Table entries).
    /// Note: Windows vhdmp.sys may relocate the BAT region into the middle of payload blocks when
    /// a VHDX is expanded (e.g., to 64 TiB), so compaction MUST treat every system region as a
    /// protected obstacle interval rather than assuming all system regions precede all payload blocks.
    /// </summary>
    public IReadOnlyList<(ulong Start, ulong End)> ReservedSystemRegions
    {
        get
        {
            var regions = new List<(ulong Start, ulong End)>
            {
                (0UL, OneMiB)
            };

            if (_activeHeader.LogLength > 0)
            {
                regions.Add((_activeHeader.LogOffset, AlignUp(_activeHeader.LogOffset + _activeHeader.LogLength, OneMiB)));
            }

            var activeRegion = _regionTable1.IsChecksumValid && _regionTable1.IsValidSignature
                ? _regionTable1
                : _regionTable2;

            foreach (var entry in activeRegion.Entries)
            {
                if (entry.Length > 0)
                {
                    regions.Add((entry.FileOffset, AlignUp(entry.FileOffset + entry.Length, OneMiB)));
                }
            }

            // Ensure BAT and Metadata are always included even if already listed in activeRegion.Entries
            if (_batRegionLength > 0)
            {
                regions.Add((_batRegionOffset, AlignUp(_batRegionOffset + _batRegionLength, OneMiB)));
            }
            if (_metadataRegionLength > 0)
            {
                regions.Add((_metadataRegionOffset, AlignUp(_metadataRegionOffset + _metadataRegionLength, OneMiB)));
            }

            return NormalizeIntervals(regions);
        }
    }

    public ulong MinRequiredHostEndOffset
    {
        get
        {
            ulong maxEnd = OneMiB;
            foreach (var (_, end) in ReservedSystemRegions)
            {
                if (end > maxEnd) maxEnd = end;
            }
            return AlignUp(maxEnd, OneMiB);
        }
    }

    private VhdxRawDisk(
        string filePath,
        FileStream stream,
        bool isReadOnly)
    {
        FilePath = filePath;
        _stream = stream;
        IsReadOnly = isReadOnly;

        Span<byte> idBlock = stackalloc byte[520];
        ReadExactFile(0, idBlock);
        if (!idBlock.Slice(0, 8).SequenceEqual(FileTypeSignature))
        {
            throw new InvalidDataException($"File '{filePath}' does not start with [MS-VHDX] 'vhdxfile' signature.");
        }
        Creator = Encoding.Unicode.GetString(idBlock.Slice(8, 512)).TrimEnd('\0');

        _header1 = ParseHeader(1, Header1Offset);
        _header2 = ParseHeader(2, Header2Offset);
        _activeHeader = SelectActiveHeader(_header1, _header2);

        _regionTable1 = ParseRegionTable(1, RegionTable1Offset);
        _regionTable2 = ParseRegionTable(2, RegionTable2Offset);
        var activeRegion = _regionTable1.IsChecksumValid && _regionTable1.IsValidSignature
            ? _regionTable1
            : _regionTable2.IsChecksumValid && _regionTable2.IsValidSignature
                ? _regionTable2
                : throw new InvalidDataException("Neither VHDX Region Table 1 nor Region Table 2 has a valid checksum.");

        var batEntry = activeRegion.Entries.FirstOrDefault(e => e.Guid == BatRegionGuid)
            ?? throw new InvalidDataException("VHDX Region Table is missing BAT region.");
        var metaEntry = activeRegion.Entries.FirstOrDefault(e => e.Guid == MetadataRegionGuid)
            ?? throw new InvalidDataException("VHDX Region Table is missing Metadata region.");

        _batRegionOffset = batEntry.FileOffset;
        _batRegionLength = batEntry.Length;
        _metadataRegionOffset = metaEntry.FileOffset;
        _metadataRegionLength = metaEntry.Length;

        _metadataEntries = ParseMetadataTable(_metadataRegionOffset);

        var fileParamsEntry = FindRequiredMetadata(FileParametersGuid);
        Span<byte> fileParams = stackalloc byte[8];
        ReadExactFile(_metadataRegionOffset + fileParamsEntry.RelativeOffset, fileParams);
        BlockSizeBytes = BinaryPrimitives.ReadUInt32LittleEndian(fileParams.Slice(0, 4));
        var fileParamFlags = BinaryPrimitives.ReadUInt32LittleEndian(fileParams.Slice(4, 4));
        LeaveBlocksAllocated = (fileParamFlags & 0x1u) != 0;
        HasParent = (fileParamFlags & 0x2u) != 0;

        if (BlockSizeBytes < OneMiB || (BlockSizeBytes & (BlockSizeBytes - 1)) != 0)
        {
            throw new InvalidDataException($"Invalid VHDX BlockSize: {BlockSizeBytes}.");
        }

        var vdsEntry = FindRequiredMetadata(VirtualDiskSizeGuid);
        _virtualDiskSizeMetadataFileOffset = _metadataRegionOffset + vdsEntry.RelativeOffset;
        Span<byte> vdsBuf = stackalloc byte[8];
        ReadExactFile(_virtualDiskSizeMetadataFileOffset, vdsBuf);
        _virtualDiskSizeBytes = BinaryPrimitives.ReadUInt64LittleEndian(vdsBuf);

        var logicalSectorEntry = FindRequiredMetadata(LogicalSectorSizeGuid);
        Span<byte> secBuf = stackalloc byte[4];
        ReadExactFile(_metadataRegionOffset + logicalSectorEntry.RelativeOffset, secBuf);
        LogicalSectorSizeBytes = BinaryPrimitives.ReadUInt32LittleEndian(secBuf);

        var physSectorEntry = _metadataEntries.FirstOrDefault(e => e.ItemId == PhysicalSectorSizeGuid);
        if (physSectorEntry is not null)
        {
            ReadExactFile(_metadataRegionOffset + physSectorEntry.RelativeOffset, secBuf);
            PhysicalSectorSizeBytes = BinaryPrimitives.ReadUInt32LittleEndian(secBuf);
        }
        else
        {
            PhysicalSectorSizeBytes = LogicalSectorSizeBytes;
        }

        var page83Entry = _metadataEntries.FirstOrDefault(e => e.ItemId == Page83DataGuid);
        if (page83Entry is not null && page83Entry.Length >= 16)
        {
            Span<byte> guidBuf = stackalloc byte[16];
            ReadExactFile(_metadataRegionOffset + page83Entry.RelativeOffset, guidBuf);
            Page83Data = new Guid(guidBuf);
        }
        else
        {
            Page83Data = Guid.Empty;
        }

        ChunkRatio = ((1UL << 23) * LogicalSectorSizeBytes) / BlockSizeBytes;
        if (ChunkRatio == 0)
        {
            throw new InvalidDataException("Computed VHDX ChunkRatio is zero.");
        }

        if (_batRegionLength % 8 != 0)
        {
            throw new InvalidDataException($"Invalid VHDX BAT region length: {_batRegionLength}.");
        }

        var batBytes = new byte[_batRegionLength];
        ReadExactFile(_batRegionOffset, batBytes);
        var batCount = batBytes.Length / 8;
        _bat = new ulong[batCount];
        for (var i = 0; i < batCount; i++)
        {
            _bat[i] = BinaryPrimitives.ReadUInt64LittleEndian(batBytes.AsSpan(i * 8, 8));
        }
    }

    public static VhdxRawDisk OpenReadOnly(string vhdxPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(vhdxPath);
        var fullPath = Path.GetFullPath(vhdxPath);
        var stream = new FileStream(
            fullPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete,
            bufferSize: 1024 * 1024,
            FileOptions.RandomAccess);
        try
        {
            return new VhdxRawDisk(fullPath, stream, isReadOnly: true);
        }
        catch
        {
            stream.Dispose();
            throw;
        }
    }

    public static VhdxRawDisk OpenReadWrite(string vhdxPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(vhdxPath);
        var fullPath = Path.GetFullPath(vhdxPath);
        var stream = new FileStream(
            fullPath,
            FileMode.Open,
            FileAccess.ReadWrite,
            FileShare.None,
            bufferSize: 1024 * 1024,
            FileOptions.RandomAccess);
        try
        {
            var disk = new VhdxRawDisk(fullPath, stream, isReadOnly: false);
            if (disk.HasParent)
            {
                disk.Dispose();
                throw new NotSupportedException("Differencing VHDX files (HasParent=true) are not supported for in-place editing.");
            }
            if (disk.HasPendingLog)
            {
                disk.Dispose();
                throw new InvalidOperationException(
                    $"VHDX '{fullPath}' has an un-replayed internal log (LogGuid={disk.ActiveHeader.LogGuid}). " +
                    "Attach and cleanly detach the VHDX before offline editing.");
            }
            return disk;
        }
        catch
        {
            stream.Dispose();
            throw;
        }
    }

    public ulong TotalPayloadBlocks => ComputePayloadBlockCount(_virtualDiskSizeBytes, BlockSizeBytes);

    public ulong TotalBatEntries => ComputeBatEntryCount(TotalPayloadBlocks, ChunkRatio, HasParent);

    public static ulong ComputePayloadBlockCount(ulong virtualDiskSizeBytes, uint blockSizeBytes)
        => virtualDiskSizeBytes == 0 ? 0 : (virtualDiskSizeBytes + blockSizeBytes - 1) / blockSizeBytes;

    public static ulong ComputeBatEntryCount(ulong payloadBlocks, ulong chunkRatio, bool hasParent)
    {
        if (payloadBlocks == 0)
        {
            return 0;
        }
        if (hasParent)
        {
            var sbBlocks = (payloadBlocks + chunkRatio - 1) / chunkRatio;
            return sbBlocks * (chunkRatio + 1);
        }
        return payloadBlocks + ((payloadBlocks - 1) / chunkRatio);
    }

    public int PayloadBlockToBatIndex(ulong payloadBlockIndex)
    {
        var idx = payloadBlockIndex + (payloadBlockIndex / ChunkRatio);
        if (idx >= (ulong)_bat.Length)
        {
            throw new ArgumentOutOfRangeException(
                nameof(payloadBlockIndex),
                $"Payload block {payloadBlockIndex} maps to BAT index {idx}, exceeding BAT length {_bat.Length}.");
        }
        return (int)idx;
    }

    public VhdxBatBlockMapping GetPayloadBlockMapping(ulong payloadBlockIndex)
    {
        var batIndex = PayloadBlockToBatIndex(payloadBlockIndex);
        var raw = _bat[batIndex];
        var state = (VhdxBatPayloadState)(raw & 0x7UL);
        var hostOffset = raw & 0xFFFF_FFFF_FFF0_0000UL;
        return new VhdxBatBlockMapping(payloadBlockIndex, batIndex, state, hostOffset);
    }

    public IEnumerable<VhdxBatBlockMapping> EnumeratePresentBlocks()
    {
        var total = TotalPayloadBlocks;
        for (ulong blockIndex = 0; blockIndex < total; blockIndex++)
        {
            var mapping = GetPayloadBlockMapping(blockIndex);
            if (mapping.State == VhdxBatPayloadState.FullyPresent)
            {
                yield return mapping;
            }
        }
    }

    public VhdxRawSummary GetSummary()
    {
        ulong presentCount = 0;
        ulong maxEnd = 0;
        foreach (var mapping in EnumeratePresentBlocks())
        {
            presentCount++;
            var end = mapping.HostFileOffsetBytes + BlockSizeBytes;
            if (end > maxEnd)
            {
                maxEnd = end;
            }
        }

        return new VhdxRawSummary(
            FilePath: FilePath,
            HostFileSizeBytes: HostFileSizeBytes,
            Creator: Creator,
            ActiveHeader: _activeHeader,
            Header1: _header1,
            Header2: _header2,
            RegionTable1: _regionTable1,
            RegionTable2: _regionTable2,
            BatRegionOffset: _batRegionOffset,
            BatRegionLength: _batRegionLength,
            MetadataRegionOffset: _metadataRegionOffset,
            MetadataRegionLength: _metadataRegionLength,
            BlockSizeBytes: BlockSizeBytes,
            LeaveBlocksAllocated: LeaveBlocksAllocated,
            HasParent: HasParent,
            VirtualDiskSizeBytes: _virtualDiskSizeBytes,
            LogicalSectorSizeBytes: LogicalSectorSizeBytes,
            PhysicalSectorSizeBytes: PhysicalSectorSizeBytes,
            Page83Data: Page83Data,
            ChunkRatio: ChunkRatio,
            TotalPayloadBlocks: TotalPayloadBlocks,
            TotalBatEntries: TotalBatEntries,
            PresentPayloadBlocks: presentCount,
            MaxPresentHostBlockEndOffset: maxEnd,
            HasPendingLog: HasPendingLog);
    }

    public void Read(ulong virtualOffset, Span<byte> destination)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (destination.IsEmpty)
        {
            return;
        }
        if (virtualOffset > _virtualDiskSizeBytes || (ulong)destination.Length > _virtualDiskSizeBytes - virtualOffset)
        {
            throw new ArgumentOutOfRangeException(
                nameof(virtualOffset),
                $"Read [{virtualOffset}, {virtualOffset + (ulong)destination.Length}) exceeds virtual disk size {_virtualDiskSizeBytes}.");
        }

        var remaining = destination.Length;
        var dstPos = 0;
        var curVirtual = virtualOffset;

        while (remaining > 0)
        {
            var blockIndex = curVirtual / BlockSizeBytes;
            var offsetInBlock = (int)(curVirtual % BlockSizeBytes);
            var chunk = Math.Min(remaining, (int)BlockSizeBytes - offsetInBlock);

            var mapping = GetPayloadBlockMapping(blockIndex);
            var slice = destination.Slice(dstPos, chunk);

            if (mapping.State == VhdxBatPayloadState.FullyPresent)
            {
                ReadExactFile(mapping.HostFileOffsetBytes + (ulong)offsetInBlock, slice);
            }
            else if (mapping.State is VhdxBatPayloadState.NotPresent
                     or VhdxBatPayloadState.Undefined
                     or VhdxBatPayloadState.Zero
                     or VhdxBatPayloadState.Unmapped)
            {
                slice.Clear();
            }
            else
            {
                throw new NotSupportedException($"Unsupported VHDX BAT payload state {mapping.State} at block {blockIndex}.");
            }

            curVirtual += (ulong)chunk;
            dstPos += chunk;
            remaining -= chunk;
        }
    }

    public void Write(ulong virtualOffset, ReadOnlySpan<byte> source)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        EnsureWritable();

        if (source.IsEmpty)
        {
            return;
        }
        if (virtualOffset > _virtualDiskSizeBytes || (ulong)source.Length > _virtualDiskSizeBytes - virtualOffset)
        {
            throw new ArgumentOutOfRangeException(
                nameof(virtualOffset),
                $"Write [{virtualOffset}, {virtualOffset + (ulong)source.Length}) exceeds virtual disk size {_virtualDiskSizeBytes}.");
        }

        var remaining = source.Length;
        var srcPos = 0;
        var curVirtual = virtualOffset;

        while (remaining > 0)
        {
            var blockIndex = curVirtual / BlockSizeBytes;
            var offsetInBlock = (int)(curVirtual % BlockSizeBytes);
            var chunk = Math.Min(remaining, (int)BlockSizeBytes - offsetInBlock);
            var slice = source.Slice(srcPos, chunk);

            var mapping = GetPayloadBlockMapping(blockIndex);
            if (mapping.State == VhdxBatPayloadState.FullyPresent)
            {
                WriteExactFile(mapping.HostFileOffsetBytes + (ulong)offsetInBlock, slice);
            }
            else
            {
                if (!IsAllZero(slice))
                {
                    var newHostOffset = AllocateNewHostBlock();
                    WriteExactFile(newHostOffset + (ulong)offsetInBlock, slice);
                    _bat[mapping.BatEntryIndex] = newHostOffset | (ulong)VhdxBatPayloadState.FullyPresent;
                    _batDirty = true;
                }
            }

            curVirtual += (ulong)chunk;
            srcPos += chunk;
            remaining -= chunk;
        }
    }

    /// <summary>
    /// Stage 1 logical VHDX shrink: updates VirtualDiskSize metadata, clears high BAT entries (&gt;= newPayloadBlocks),
    /// and optionally clears provably-free low-region BAT entries (&lt; newPayloadBlocks) without moving host blocks
    /// or truncating the host file tail. Enforces strict WAL barrier ordering before mutating any on-disk byte.
    /// </summary>
    public VhdxLogicalShrinkResult CommitLogicalShrinkWithoutCompaction(
        ulong newVirtualDiskSizeBytes,
        IReadOnlyCollection<ulong>? lowPayloadBlocksToUnmap = null,
        Action<ulong, byte[]>? onBeforeRawFileOverwrite = null,
        Action? onWalBarrier = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        EnsureWritable();

        if (newVirtualDiskSizeBytes == 0 || newVirtualDiskSizeBytes % LogicalSectorSizeBytes != 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(newVirtualDiskSizeBytes),
                $"New virtual disk size {newVirtualDiskSizeBytes} must be a non-zero multiple of logical sector size {LogicalSectorSizeBytes}.");
        }
        if (newVirtualDiskSizeBytes > _virtualDiskSizeBytes)
        {
            throw new ArgumentOutOfRangeException(
                nameof(newVirtualDiskSizeBytes),
                $"CommitLogicalShrinkWithoutCompaction cannot grow disk from {_virtualDiskSizeBytes} to {newVirtualDiskSizeBytes}.");
        }

        var oldVirtualSize = _virtualDiskSizeBytes;
        var oldPayloadBlocks = ComputePayloadBlockCount(oldVirtualSize, BlockSizeBytes);
        var newPayloadBlocks = ComputePayloadBlockCount(newVirtualDiskSizeBytes, BlockSizeBytes);

        ulong freedHighCount = 0;
        for (ulong blk = newPayloadBlocks; blk < oldPayloadBlocks; blk++)
        {
            var batIdx = PayloadBlockToBatIndex(blk);
            var raw = _bat[batIdx];
            var state = (VhdxBatPayloadState)(raw & 0x7UL);
            if (state == VhdxBatPayloadState.FullyPresent)
            {
                freedHighCount++;
            }
            if (raw != 0)
            {
                _bat[batIdx] = 0;
                _batDirty = true;
            }
        }

        var newBatEntries = ComputeBatEntryCount(newPayloadBlocks, ChunkRatio, HasParent);
        for (var i = (int)newBatEntries; i < _bat.Length; i++)
        {
            if (_bat[i] != 0)
            {
                _bat[i] = 0;
                _batDirty = true;
            }
        }

        ulong unmappedLowCount = 0;
        if (!LeaveBlocksAllocated && lowPayloadBlocksToUnmap is not null)
        {
            foreach (var blk in lowPayloadBlocksToUnmap)
            {
                if (blk >= newPayloadBlocks)
                {
                    throw new ArgumentOutOfRangeException(
                        nameof(lowPayloadBlocksToUnmap),
                        $"Low payload block index {blk} must be strictly less than newPayloadBlocks {newPayloadBlocks}.");
                }
                var batIdx = PayloadBlockToBatIndex(blk);
                var raw = _bat[batIdx];
                var state = (VhdxBatPayloadState)(raw & 0x7UL);
                if (state == VhdxBatPayloadState.FullyPresent)
                {
                    _bat[batIdx] = 0;
                    _batDirty = true;
                    unmappedLowCount++;
                }
            }
        }

        CommitMetadataBatAndHeaders(
            newVirtualDiskSizeBytes,
            onBeforeRawFileOverwrite,
            onWalBarrier);

        return new VhdxLogicalShrinkResult(
            OldVirtualDiskSizeBytes: oldVirtualSize,
            NewVirtualDiskSizeBytes: _virtualDiskSizeBytes,
            HostFileSizeBytes: HostFileSizeBytes,
            FreedHighBatBlocks: freedHighCount,
            UnmappedLowBatBlocks: unmappedLowCount);
    }

    /// <summary>
    /// Computes the exact Stage 2 crash-safe host block compaction plan by scanning all unreferenced
    /// BlockSize holes across the entire host file (respecting every [MS-VHDX] system region obstacle,
    /// including mid-file relocated BAT regions on expanded VHDXs) and greedily pairing the highest
    /// retained host blocks into the lowest unreferenced holes.
    /// </summary>
    public VhdxHostCompactionPlan PlanHostCompaction()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var systemRegions = ReservedSystemRegions;
        if (LeaveBlocksAllocated)
        {
            return new VhdxHostCompactionPlan(MinRequiredHostEndOffset, HostFileSizeBytes, HostFileSizeBytes, [], 0);
        }

        var totalBlocks = TotalPayloadBlocks;
        var retained = new List<(ulong PayloadBlockIndex, int BatEntryIndex, ulong HostOffset)>();
        for (ulong blk = 0; blk < totalBlocks; blk++)
        {
            var mapping = GetPayloadBlockMapping(blk);
            if (mapping.State == VhdxBatPayloadState.FullyPresent)
            {
                retained.Add((blk, mapping.BatEntryIndex, mapping.HostFileOffsetBytes));
            }
        }

        return ComputeHostCompactionPlan(systemRegions, HostFileSizeBytes, BlockSizeBytes, retained);
    }

    /// <summary>
    /// Pure deterministic interval-gap planner shared by read-only Dry-Run estimation and Stage 2 execution.
    /// Treats every reserved system region (Header, Log, BAT, Metadata — even when located mid-file) and every
    /// currently retained payload block as immutable obstacles, guaranteeing every move destination is 1 MiB-aligned,
    /// strictly below its source, disjoint from every system region, disjoint from every retained block, and
    /// disjoint from every other move destination.
    /// </summary>
    public static VhdxHostCompactionPlan ComputeHostCompactionPlan(
        IReadOnlyList<(ulong Start, ulong End)> reservedSystemRegions,
        ulong currentHostFileSizeBytes,
        uint blockSizeBytes,
        IReadOnlyList<(ulong PayloadBlockIndex, int BatEntryIndex, ulong HostOffset)> retainedBlocks)
    {
        var normalizedSys = NormalizeIntervals(reservedSystemRegions);
        ulong minRequiredEnd = OneMiB;
        foreach (var (_, end) in normalizedSys)
        {
            if (end > minRequiredEnd) minRequiredEnd = end;
        }
        minRequiredEnd = AlignUp(minRequiredEnd, OneMiB);

        if (retainedBlocks.Count == 0)
        {
            return new VhdxHostCompactionPlan(
                minRequiredEnd,
                currentHostFileSizeBytes,
                Math.Min(minRequiredEnd, currentHostFileSizeBytes),
                [],
                0);
        }

        var sortedRetained = retainedBlocks.OrderBy(r => r.HostOffset).ToList();
        for (var i = 0; i < sortedRetained.Count; i++)
        {
            var rStart = sortedRetained[i].HostOffset;
            var rEnd = rStart + blockSizeBytes;
            if (rStart < OneMiB)
            {
                throw new InvalidDataException(
                    $"VHDX payload block {sortedRetained[i].PayloadBlockIndex} host offset 0x{rStart:X} overlaps VHDX header (< 1 MiB).");
            }
            if (i > 0 && sortedRetained[i - 1].HostOffset + blockSizeBytes > rStart)
            {
                throw new InvalidDataException(
                    $"VHDX payload blocks {sortedRetained[i - 1].PayloadBlockIndex} and {sortedRetained[i].PayloadBlockIndex} have overlapping host extents.");
            }
            foreach (var (sStart, sEnd) in normalizedSys)
            {
                if (rStart < sEnd && sStart < rEnd)
                {
                    throw new InvalidDataException(
                        $"VHDX payload block {sortedRetained[i].PayloadBlockIndex} [0x{rStart:X}..0x{rEnd:X}) overlaps reserved VHDX system region [0x{sStart:X}..0x{sEnd:X}).");
                }
            }
        }

        // Build unified sorted obstacle list: all reserved system regions + all currently retained payload blocks
        var allObstacles = new List<(ulong Start, ulong End)>(normalizedSys.Count + sortedRetained.Count);
        allObstacles.AddRange(normalizedSys);
        foreach (var item in sortedRetained)
        {
            allObstacles.Add((item.HostOffset, AlignUp(item.HostOffset + blockSizeBytes, OneMiB)));
        }
        var mergedObstacles = NormalizeIntervals(allObstacles);

        var freeSlots = new List<ulong>();
        var cursor = OneMiB;
        foreach (var (obsStart, obsEnd) in mergedObstacles)
        {
            while (cursor + blockSizeBytes <= obsStart)
            {
                freeSlots.Add(cursor);
                cursor += blockSizeBytes;
            }
            var alignedEnd = AlignUp(obsEnd, OneMiB);
            if (alignedEnd > cursor)
            {
                cursor = alignedEnd;
            }
        }

        var moves = new List<VhdxHostBlockMove>();
        var finalHostOffsets = new Dictionary<ulong, ulong>(sortedRetained.Count);
        foreach (var item in sortedRetained)
        {
            finalHostOffsets[item.PayloadBlockIndex] = item.HostOffset;
        }

        var freeCursor = 0;
        for (var i = sortedRetained.Count - 1; i >= 0 && freeCursor < freeSlots.Count; i--)
        {
            var item = sortedRetained[i];
            var targetSlot = freeSlots[freeCursor];
            if (targetSlot >= item.HostOffset)
            {
                break;
            }

            moves.Add(new VhdxHostBlockMove(item.PayloadBlockIndex, item.BatEntryIndex, item.HostOffset, targetSlot));
            finalHostOffsets[item.PayloadBlockIndex] = targetSlot;
            freeCursor++;
        }

        ulong maxRequiredEnd = minRequiredEnd;
        foreach (var hostOff in finalHostOffsets.Values)
        {
            var end = hostOff + blockSizeBytes;
            if (end > maxRequiredEnd)
            {
                maxRequiredEnd = end;
            }
        }
        maxRequiredEnd = AlignUp(maxRequiredEnd, OneMiB);

        return new VhdxHostCompactionPlan(
            MinPayloadHostOffset: minRequiredEnd,
            CurrentHostFileSizeBytes: currentHostFileSizeBytes,
            ProjectedHostFileSizeBytes: Math.Min(currentHostFileSizeBytes, maxRequiredEnd),
            Moves: moves,
            TotalBytesToMove: (ulong)moves.Count * blockSizeBytes);
    }

    private static List<(ulong Start, ulong End)> NormalizeIntervals(IReadOnlyList<(ulong Start, ulong End)> intervals)
    {
        if (intervals.Count == 0)
        {
            return [];
        }

        var sorted = intervals
            .Where(x => x.End > x.Start)
            .OrderBy(x => x.Start)
            .ThenBy(x => x.End)
            .ToList();

        var merged = new List<(ulong Start, ulong End)>(sorted.Count);
        foreach (var interval in sorted)
        {
            if (merged.Count == 0 || interval.Start > merged[^1].End)
            {
                merged.Add(interval);
            }
            else if (interval.End > merged[^1].End)
            {
                merged[^1] = (merged[^1].Start, interval.End);
            }
        }
        return merged;
    }

    /// <summary>
    /// Stage 2 Phase A: Copies retained host blocks into unreferenced free holes without touching the on-disk BAT.
    /// Safe to cancel or crash at any byte because every destination hole is unreferenced by the committed BAT.
    /// </summary>
    public (ulong BlocksMoved, ulong BytesMoved, bool Cancelled) CopyHostBlocksForCompaction(
        IReadOnlyList<VhdxHostBlockMove> moves,
        Action<ulong, ulong, ulong, ulong>? onBlockMovedProgress = null,
        Action<string>? faultInjectionHook = null,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        EnsureWritable();

        if (moves.Count == 0)
        {
            return (0, 0, false);
        }

        var copyBuf = new byte[Math.Min(BlockSizeBytes, 16 * 1024 * 1024)];
        var totalBlocks = (ulong)moves.Count;
        var totalBytes = totalBlocks * BlockSizeBytes;

        for (var i = 0; i < moves.Count; i++)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                return (0, 0, true);
            }

            var move = moves[i];
            CopyHostBlock(move.SourceHostOffset, move.DestinationHostOffset, copyBuf);
            faultInjectionHook?.Invoke("Stage2DuringBlockCopy");

            var movedBlocks = (ulong)(i + 1);
            onBlockMovedProgress?.Invoke(movedBlocks, totalBlocks, movedBlocks * BlockSizeBytes, totalBytes);
        }

        return (totalBlocks, totalBytes, false);
    }

    public void FlushStreamToDisk()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        EnsureWritable();
        _stream.Flush(flushToDisk: true);
    }

    /// <summary>
    /// Stage 2 Phase B: Atomically commits the compacted BAT entries and dual VHDX Headers under a tiny
    /// WAL-protected mini-journal covering only BAT + Header 1 + Header 2.
    /// </summary>
    public void ApplyCompactionBatAndHeaders(
        IReadOnlyList<VhdxHostBlockMove> moves,
        Action<ulong, byte[]>? onBeforeRawFileOverwrite = null,
        Action? onWalBarrier = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        EnsureWritable();

        foreach (var move in moves)
        {
            _bat[move.BatEntryIndex] = move.DestinationHostOffset | (ulong)VhdxBatPayloadState.FullyPresent;
            _batDirty = true;
        }

        FlushBatAndHeaders(onBeforeRawFileOverwrite, onWalBarrier);
    }

    /// <summary>
    /// Stage 2 Phase C: Truncates the unreferenced host tail AFTER the updated BAT and Headers are durably persisted.
    /// Verifies that no FullyPresent BAT entry references any byte at or beyond newHostFileLengthBytes.
    /// </summary>
    public void TruncateHostFileTail(ulong newHostFileLengthBytes)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        EnsureWritable();

        var alignedEnd = AlignUp(Math.Max(newHostFileLengthBytes, MinRequiredHostEndOffset), OneMiB);
        var totalBlocks = TotalPayloadBlocks;
        for (ulong blk = 0; blk < totalBlocks; blk++)
        {
            var mapping = GetPayloadBlockMapping(blk);
            if (mapping.State == VhdxBatPayloadState.FullyPresent
                && mapping.HostFileOffsetBytes + BlockSizeBytes > alignedEnd)
            {
                throw new InvalidOperationException(
                    $"Refusing to truncate host VHDX to 0x{alignedEnd:X}: retained block {blk} extends to 0x{mapping.HostFileOffsetBytes + BlockSizeBytes:X}.");
            }
        }

        if (alignedEnd < (ulong)_stream.Length)
        {
            _stream.SetLength((long)alignedEnd);
            _stream.Flush(flushToDisk: true);
        }
    }

    /// <summary>
    /// Stage 2 crash-safe, resumable batched host file compaction.
    /// Moves retained high-offset payload blocks into lower unreferenced holes (avoiding all reserved
    /// [MS-VHDX] system regions including mid-file BATs) in durable atomic batches of up to <paramref name="batchSizeBlocks"/>:
    ///   1) Copy batch blocks into unreferenced holes;
    ///   2) Flush(true) new block data to disk;
    ///   3) Update batch BAT entries + dual Headers under a tiny mini BAT UndoJournal (.shrink-compact-undo) and Flush(true), then delete mini journal;
    ///   4) Invoke <paramref name="onBatchCommitted"/> so caller atomically persists .shrink-resume.json with the new VHDX header fingerprint;
    ///   5) Check pause/cancel at batch boundary (already-committed batches stay permanently valid on disk).
    /// Once zero high-offset moves remain, verifies zero tail references and truncates the host file tail.
    /// </summary>
    public VhdxHostCompactionResult CompactHostFileCrashSafe(
        string miniBatJournalPath,
        int batchSizeBlocks = 32,
        ulong priorCompletedBlocks = 0,
        ulong? overallTotalBlocks = null,
        Action<ulong, ulong, ulong, ulong>? onBlockMovedProgress = null,
        Action<VhdxHostCompactionBatchCommitted>? onBatchCommitted = null,
        Action<string>? faultInjectionHook = null,
        CancellationToken cancellationToken = default,
        CancellationToken pauseToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        EnsureWritable();
        ArgumentException.ThrowIfNullOrWhiteSpace(miniBatJournalPath);
        if (batchSizeBlocks < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(batchSizeBlocks), "batchSizeBlocks must be >= 1.");
        }

        var hostBefore = HostFileSizeBytes;
        if (LeaveBlocksAllocated)
        {
            return new VhdxHostCompactionResult(
                TotalBlocksMovedThisRun: 0,
                TotalBytesMovedThisRun: 0,
                CumulativeBlocksMoved: priorCompletedBlocks,
                TotalPlannedBlocks: priorCompletedBlocks,
                BatchesCommitted: 0,
                HostFileSizeBeforeBytes: hostBefore,
                HostFileSizeAfterBytes: HostFileSizeBytes,
                TruncatedHostTail: false,
                PausedOrCancelled: false);
        }

        var initialPlan = PlanHostCompaction();
        var effectiveTotalBlocks = overallTotalBlocks.HasValue
            ? Math.Max(overallTotalBlocks.Value, priorCompletedBlocks + (ulong)initialPlan.Moves.Count)
            : priorCompletedBlocks + (ulong)initialPlan.Moves.Count;
        var totalBytesAll = effectiveTotalBlocks * BlockSizeBytes;

        var copyBuf = new byte[Math.Min(BlockSizeBytes, 16 * 1024 * 1024)];
        ulong movedThisRun = 0;
        ulong bytesMovedThisRun = 0;
        var batchesCommitted = 0;

        for (var batchNum = 1; ; batchNum++)
        {
            var plan = batchNum == 1 ? initialPlan : PlanHostCompaction();
            if (plan.Moves.Count == 0)
            {
                break;
            }

            if (cancellationToken.IsCancellationRequested || pauseToken.IsCancellationRequested)
            {
                return new VhdxHostCompactionResult(
                    TotalBlocksMovedThisRun: movedThisRun,
                    TotalBytesMovedThisRun: bytesMovedThisRun,
                    CumulativeBlocksMoved: priorCompletedBlocks + movedThisRun,
                    TotalPlannedBlocks: effectiveTotalBlocks,
                    BatchesCommitted: batchesCommitted,
                    HostFileSizeBeforeBytes: hostBefore,
                    HostFileSizeAfterBytes: HostFileSizeBytes,
                    TruncatedHostTail: false,
                    PausedOrCancelled: true);
            }

            var batchMoves = plan.Moves.Count <= batchSizeBlocks
                ? plan.Moves
                : plan.Moves.Take(batchSizeBlocks).ToList();

            // 1. Copy this batch's retained blocks into unreferenced low holes (zero BAT changes yet)
            for (var i = 0; i < batchMoves.Count; i++)
            {
                if (cancellationToken.IsCancellationRequested || pauseToken.IsCancellationRequested)
                {
                    return new VhdxHostCompactionResult(
                        TotalBlocksMovedThisRun: movedThisRun,
                        TotalBytesMovedThisRun: bytesMovedThisRun,
                        CumulativeBlocksMoved: priorCompletedBlocks + movedThisRun,
                        TotalPlannedBlocks: effectiveTotalBlocks,
                        BatchesCommitted: batchesCommitted,
                        HostFileSizeBeforeBytes: hostBefore,
                        HostFileSizeAfterBytes: HostFileSizeBytes,
                        TruncatedHostTail: false,
                        PausedOrCancelled: true);
                }

                var move = batchMoves[i];
                CopyHostBlock(move.SourceHostOffset, move.DestinationHostOffset, copyBuf);
                faultInjectionHook?.Invoke("Stage2DuringBlockCopy");

                var doneNow = priorCompletedBlocks + movedThisRun + (ulong)(i + 1);
                onBlockMovedProgress?.Invoke(doneNow, effectiveTotalBlocks, doneNow * BlockSizeBytes, totalBytesAll);
            }

            // 2. Durably flush all newly copied block payloads before touching BAT/Headers
            _stream.Flush(flushToDisk: true);

            if (cancellationToken.IsCancellationRequested)
            {
                return new VhdxHostCompactionResult(
                    TotalBlocksMovedThisRun: movedThisRun,
                    TotalBytesMovedThisRun: bytesMovedThisRun,
                    CumulativeBlocksMoved: priorCompletedBlocks + movedThisRun,
                    TotalPlannedBlocks: effectiveTotalBlocks,
                    BatchesCommitted: batchesCommitted,
                    HostFileSizeBeforeBytes: hostBefore,
                    HostFileSizeAfterBytes: HostFileSizeBytes,
                    TruncatedHostTail: false,
                    PausedOrCancelled: true);
            }

            faultInjectionHook?.Invoke("Stage2BeforeBatCommit");

            // 3. Atomically commit this batch's BAT entries + dual Headers under a tiny mini-journal
            UndoJournal? miniBatJournal = null;
            var batCommitCompleted = false;
            try
            {
                miniBatJournal = UndoJournal.Create(miniBatJournalPath, HostFileSizeBytes, targetVhdxPath: FilePath);
                ApplyCompactionBatAndHeaders(
                    batchMoves,
                    onBeforeRawFileOverwrite: (off, pre) => miniBatJournal.RecordPreImage(off, pre),
                    onWalBarrier: () => miniBatJournal.Flush());

                faultInjectionHook?.Invoke("Stage2BeforeMiniJournalCommit");

                miniBatJournal.CommitAndDelete();
                miniBatJournal = null;
                batCommitCompleted = true;
            }
            catch (SimulatedProcessCrashException)
            {
                // Preserve mini-journal on disk to simulate abrupt crash without in-process rollback
                if (miniBatJournal is not null)
                {
                    try { miniBatJournal.Flush(); } catch { /* ignore */ }
                    miniBatJournal.Dispose();
                    miniBatJournal = null;
                }
                throw;
            }
            catch (Exception ex) when (miniBatJournal is not null && !batCommitCompleted)
            {
                try { miniBatJournal.Flush(); } catch { /* ignore */ }
                miniBatJournal.Dispose();
                miniBatJournal = null;

                var miniReplayed = 0;
                if (File.Exists(miniBatJournalPath))
                {
                    miniReplayed = UndoJournal.RollbackIntoOpenStream(miniBatJournalPath, _stream);
                    ReloadBatAndHeadersFromStream();
                    try { File.Delete(miniBatJournalPath); } catch { /* best effort */ }
                }

                throw new InvalidOperationException(
                    $"Stage 2 batch {batchNum} BAT commit failed and rolled back {miniReplayed} mini-journal frame(s) to previous consistent VHDX state: {ex.Message}",
                    ex);
            }
            finally
            {
                miniBatJournal?.Dispose();
            }

            // 4. Advance progress & let caller atomically checkpoint latest VHDX header fingerprint
            movedThisRun += (ulong)batchMoves.Count;
            bytesMovedThisRun += (ulong)batchMoves.Count * BlockSizeBytes;
            batchesCommitted++;

            onBatchCommitted?.Invoke(new VhdxHostCompactionBatchCommitted(
                BatchNumber: batchesCommitted,
                BatchBlocksMoved: batchMoves.Count,
                CumulativeBlocksMoved: priorCompletedBlocks + movedThisRun,
                TotalBlocksToMove: effectiveTotalBlocks,
                CumulativeBytesMoved: (priorCompletedBlocks + movedThisRun) * BlockSizeBytes,
                ActiveHeader: _activeHeader,
                HostFileSizeBytes: HostFileSizeBytes));

            faultInjectionHook?.Invoke("Stage2AfterBatchCommitted");

            // 5. Check pause/cancel cleanly at committed batch boundary
            if (pauseToken.IsCancellationRequested || cancellationToken.IsCancellationRequested)
            {
                return new VhdxHostCompactionResult(
                    TotalBlocksMovedThisRun: movedThisRun,
                    TotalBytesMovedThisRun: bytesMovedThisRun,
                    CumulativeBlocksMoved: priorCompletedBlocks + movedThisRun,
                    TotalPlannedBlocks: effectiveTotalBlocks,
                    BatchesCommitted: batchesCommitted,
                    HostFileSizeBeforeBytes: hostBefore,
                    HostFileSizeAfterBytes: HostFileSizeBytes,
                    TruncatedHostTail: false,
                    PausedOrCancelled: true);
            }
        }

        if (pauseToken.IsCancellationRequested || cancellationToken.IsCancellationRequested)
        {
            return new VhdxHostCompactionResult(
                TotalBlocksMovedThisRun: movedThisRun,
                TotalBytesMovedThisRun: bytesMovedThisRun,
                CumulativeBlocksMoved: priorCompletedBlocks + movedThisRun,
                TotalPlannedBlocks: effectiveTotalBlocks,
                BatchesCommitted: batchesCommitted,
                HostFileSizeBeforeBytes: hostBefore,
                HostFileSizeAfterBytes: HostFileSizeBytes,
                TruncatedHostTail: false,
                PausedOrCancelled: true);
        }

        var finalPlan = PlanHostCompaction();
        if (finalPlan.Moves.Count != 0)
        {
            throw new InvalidOperationException(
                $"Stage 2 compaction loop terminated with {finalPlan.Moves.Count} unmoved high-offset block(s) remaining.");
        }

        faultInjectionHook?.Invoke("Stage2BeforeTruncate");

        var truncatedTail = false;
        if (finalPlan.ProjectedHostFileSizeBytes < HostFileSizeBytes)
        {
            TruncateHostFileTail(finalPlan.ProjectedHostFileSizeBytes);
            truncatedTail = true;
        }

        return new VhdxHostCompactionResult(
            TotalBlocksMovedThisRun: movedThisRun,
            TotalBytesMovedThisRun: bytesMovedThisRun,
            CumulativeBlocksMoved: priorCompletedBlocks + movedThisRun,
            TotalPlannedBlocks: effectiveTotalBlocks,
            BatchesCommitted: batchesCommitted,
            HostFileSizeBeforeBytes: hostBefore,
            HostFileSizeAfterBytes: HostFileSizeBytes,
            TruncatedHostTail: truncatedTail,
            PausedOrCancelled: false);
    }

    private void ReloadBatAndHeadersFromStream()
    {
        _header1 = ParseHeader(1, Header1Offset);
        _header2 = ParseHeader(2, Header2Offset);
        _activeHeader = SelectActiveHeader(_header1, _header2);

        var batBytes = new byte[_batRegionLength];
        ReadExactFile(_batRegionOffset, batBytes);
        var batCount = batBytes.Length / 8;
        for (var i = 0; i < batCount; i++)
        {
            _bat[i] = BinaryPrimitives.ReadUInt64LittleEndian(batBytes.AsSpan(i * 8, 8));
        }
        _batDirty = false;
    }

    public VhdxTruncateResult TruncateVirtualDisk(
        ulong newVirtualDiskSizeBytes,
        bool compactHostFile = true,
        Action<ulong, byte[]>? onBeforeRawFileOverwrite = null,
        Action? onWalBarrier = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        EnsureWritable();

        if (newVirtualDiskSizeBytes == 0 || newVirtualDiskSizeBytes % LogicalSectorSizeBytes != 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(newVirtualDiskSizeBytes),
                $"New virtual disk size {newVirtualDiskSizeBytes} must be a non-zero multiple of logical sector size {LogicalSectorSizeBytes}.");
        }
        if (newVirtualDiskSizeBytes > _virtualDiskSizeBytes)
        {
            throw new ArgumentOutOfRangeException(
                nameof(newVirtualDiskSizeBytes),
                $"TruncateVirtualDisk cannot grow disk from {_virtualDiskSizeBytes} to {newVirtualDiskSizeBytes}.");
        }

        var oldVirtualSize = _virtualDiskSizeBytes;
        var oldHostSize = HostFileSizeBytes;

        FlushBatAndHeaders(onBeforeRawFileOverwrite, onWalBarrier);

        var oldPayloadBlocks = ComputePayloadBlockCount(oldVirtualSize, BlockSizeBytes);
        var newPayloadBlocks = ComputePayloadBlockCount(newVirtualDiskSizeBytes, BlockSizeBytes);

        ulong freedCount = 0;
        for (ulong blk = newPayloadBlocks; blk < oldPayloadBlocks; blk++)
        {
            var batIdx = PayloadBlockToBatIndex(blk);
            var raw = _bat[batIdx];
            var state = (VhdxBatPayloadState)(raw & 0x7UL);
            if (state == VhdxBatPayloadState.FullyPresent)
            {
                freedCount++;
            }
            if (raw != 0)
            {
                _bat[batIdx] = 0;
                _batDirty = true;
            }
        }

        var newBatEntries = ComputeBatEntryCount(newPayloadBlocks, ChunkRatio, HasParent);
        for (var i = (int)newBatEntries; i < _bat.Length; i++)
        {
            if (_bat[i] != 0)
            {
                _bat[i] = 0;
                _batDirty = true;
            }
        }

        ulong relocatedCount = 0;
        if (compactHostFile && !LeaveBlocksAllocated)
        {
            var retained = new List<(ulong PayloadIdx, int BatIdx, ulong HostOffset)>();
            for (ulong blk = 0; blk < newPayloadBlocks; blk++)
            {
                var mapping = GetPayloadBlockMapping(blk);
                if (mapping.State == VhdxBatPayloadState.FullyPresent)
                {
                    retained.Add((blk, mapping.BatEntryIndex, mapping.HostFileOffsetBytes));
                }
            }

            var compPlan = ComputeHostCompactionPlan(ReservedSystemRegions, HostFileSizeBytes, BlockSizeBytes, retained);
            var copyBuf = new byte[Math.Min(BlockSizeBytes, 16 * 1024 * 1024)];
            foreach (var move in compPlan.Moves)
            {
                if (onBeforeRawFileOverwrite is not null)
                {
                    var backup = new byte[BlockSizeBytes];
                    ReadExactFile(move.DestinationHostOffset, backup);
                    onBeforeRawFileOverwrite(move.DestinationHostOffset, backup);
                    onWalBarrier?.Invoke();
                }

                CopyHostBlock(move.SourceHostOffset, move.DestinationHostOffset, copyBuf);
                _bat[move.BatEntryIndex] = move.DestinationHostOffset | (ulong)VhdxBatPayloadState.FullyPresent;
                _batDirty = true;
                relocatedCount++;
            }

            CommitMetadataBatAndHeaders(newVirtualDiskSizeBytes, onBeforeRawFileOverwrite, onWalBarrier);

            if (compPlan.ProjectedHostFileSizeBytes < (ulong)_stream.Length)
            {
                // Back up the soon-to-be-truncated host tail bytes before SetLength so single-stage rollback stays byte-identical.
                if (onBeforeRawFileOverwrite is not null)
                {
                    var curLen = (ulong)_stream.Length;
                    const ulong chunkCap = 16UL * 1024 * 1024;
                    var tailOff = compPlan.ProjectedHostFileSizeBytes;
                    while (tailOff < curLen)
                    {
                        var len = (int)Math.Min(chunkCap, curLen - tailOff);
                        var tailPre = new byte[len];
                        ReadExactFile(tailOff, tailPre);
                        onBeforeRawFileOverwrite(tailOff, tailPre);
                        tailOff += (ulong)len;
                    }
                    onWalBarrier?.Invoke();
                }
                _stream.SetLength((long)compPlan.ProjectedHostFileSizeBytes);
                _stream.Flush(flushToDisk: true);
            }
        }
        else
        {
            CommitMetadataBatAndHeaders(newVirtualDiskSizeBytes, onBeforeRawFileOverwrite, onWalBarrier);
        }

        return new VhdxTruncateResult(
            OldVirtualDiskSizeBytes: oldVirtualSize,
            NewVirtualDiskSizeBytes: _virtualDiskSizeBytes,
            OldHostFileSizeBytes: oldHostSize,
            NewHostFileSizeBytes: HostFileSizeBytes,
            FreedHighBatBlocks: freedCount,
            RelocatedHostBlocks: relocatedCount);
    }

    public void Flush()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (IsReadOnly)
        {
            return;
        }
        FlushBatAndHeaders(onBeforeRawFileOverwrite: null, onWalBarrier: null);
    }

    public void FlushWithJournal(Action<ulong, byte[]>? onBeforeRawFileOverwrite, Action? onWalBarrier = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        EnsureWritable();
        FlushBatAndHeaders(onBeforeRawFileOverwrite, onWalBarrier);
    }

    public void ReadRawHostFile(ulong hostOffset, Span<byte> destination)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ReadExactFile(hostOffset, destination);
    }

    private void CommitMetadataBatAndHeaders(
        ulong newVirtualDiskSizeBytes,
        Action<ulong, byte[]>? onBeforeRawFileOverwrite,
        Action? onWalBarrier)
    {
        // Step 1: Record ALL pre-images (VirtualDiskSize, BAT, Header 1, Header 2) BEFORE any on-disk mutation
        if (onBeforeRawFileOverwrite is not null)
        {
            var oldVds = new byte[8];
            ReadExactFile(_virtualDiskSizeMetadataFileOffset, oldVds);
            onBeforeRawFileOverwrite(_virtualDiskSizeMetadataFileOffset, oldVds);

            if (_batDirty)
            {
                var oldBat = new byte[_batRegionLength];
                ReadExactFile(_batRegionOffset, oldBat);
                onBeforeRawFileOverwrite(_batRegionOffset, oldBat);
            }

            var oldH1 = new byte[HeaderChecksummedSize];
            ReadExactFile(Header1Offset, oldH1);
            onBeforeRawFileOverwrite(Header1Offset, oldH1);

            var oldH2 = new byte[HeaderChecksummedSize];
            ReadExactFile(Header2Offset, oldH2);
            onBeforeRawFileOverwrite(Header2Offset, oldH2);

            // Step 2: Single WAL flush barrier before mutating any on-disk byte
            onWalBarrier?.Invoke();
        }

        // Step 3: Write VirtualDiskSize, BAT, and both Headers, then flush to disk
        Span<byte> newVds = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(newVds, newVirtualDiskSizeBytes);
        WriteExactFile(_virtualDiskSizeMetadataFileOffset, newVds);
        _virtualDiskSizeBytes = newVirtualDiskSizeBytes;

        WriteDirtyBatAndDualHeadersCore();
    }

    private void FlushBatAndHeaders(Action<ulong, byte[]>? onBeforeRawFileOverwrite, Action? onWalBarrier)
    {
        if (onBeforeRawFileOverwrite is not null)
        {
            if (_batDirty)
            {
                var oldBat = new byte[_batRegionLength];
                ReadExactFile(_batRegionOffset, oldBat);
                onBeforeRawFileOverwrite(_batRegionOffset, oldBat);
            }

            var oldH1 = new byte[HeaderChecksummedSize];
            ReadExactFile(Header1Offset, oldH1);
            onBeforeRawFileOverwrite(Header1Offset, oldH1);

            var oldH2 = new byte[HeaderChecksummedSize];
            ReadExactFile(Header2Offset, oldH2);
            onBeforeRawFileOverwrite(Header2Offset, oldH2);

            onWalBarrier?.Invoke();
        }

        WriteDirtyBatAndDualHeadersCore();
    }

    private void WriteDirtyBatAndDualHeadersCore()
    {
        if (_batDirty)
        {
            var batBytes = new byte[_bat.Length * 8];
            for (var i = 0; i < _bat.Length; i++)
            {
                BinaryPrimitives.WriteUInt64LittleEndian(batBytes.AsSpan(i * 8, 8), _bat[i]);
            }

            WriteExactFile(_batRegionOffset, batBytes);
            _batDirty = false;
        }

        var newFileWriteGuid = Guid.NewGuid();
        var newDataWriteGuid = Guid.NewGuid();
        var firstSlot = _activeHeader.SlotIndex == 1 ? 2 : 1;
        var secondSlot = _activeHeader.SlotIndex;

        WriteUpdatedHeaderSlot(firstSlot, _activeHeader.SequenceNumber + 1, newFileWriteGuid, newDataWriteGuid);
        WriteUpdatedHeaderSlot(secondSlot, _activeHeader.SequenceNumber + 2, newFileWriteGuid, newDataWriteGuid);

        _header1 = ParseHeader(1, Header1Offset);
        _header2 = ParseHeader(2, Header2Offset);
        _activeHeader = SelectActiveHeader(_header1, _header2);

        _stream.Flush(flushToDisk: true);
    }

    private void WriteUpdatedHeaderSlot(
        int slotIndex,
        ulong sequenceNumber,
        Guid fileWriteGuid,
        Guid dataWriteGuid)
    {
        var offset = slotIndex == 1 ? Header1Offset : Header2Offset;
        var buf = new byte[HeaderChecksummedSize];

        ReadExactFile(_activeHeader.FileOffset, buf);
        HeaderSignature.CopyTo(buf.AsSpan(0, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(4, 4), 0);
        BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(8, 8), sequenceNumber);
        fileWriteGuid.TryWriteBytes(buf.AsSpan(16, 16));
        dataWriteGuid.TryWriteBytes(buf.AsSpan(32, 16));
        Guid.Empty.TryWriteBytes(buf.AsSpan(48, 16));

        var checksum = VhdxChecksums.ComputeStructureChecksum(buf);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(4, 4), checksum);
        WriteExactFile(offset, buf);
    }

    private ulong AllocateNewHostBlock()
    {
        var currentEnd = (ulong)_stream.Length;
        var alignedStart = AlignUp(currentEnd, OneMiB);
        var newEnd = alignedStart + BlockSizeBytes;

        _stream.SetLength((long)newEnd);
        var zeros = new byte[Math.Min(BlockSizeBytes, 4 * 1024 * 1024)];
        ulong written = 0;
        while (written < BlockSizeBytes)
        {
            var chunk = (int)Math.Min((ulong)zeros.Length, BlockSizeBytes - written);
            WriteExactFile(alignedStart + written, zeros.AsSpan(0, chunk));
            written += (ulong)chunk;
        }
        return alignedStart;
    }

    private void CopyHostBlock(ulong srcHostOffset, ulong dstHostOffset, byte[] buffer)
    {
        ulong copied = 0;
        while (copied < BlockSizeBytes)
        {
            var chunk = (int)Math.Min((ulong)buffer.Length, BlockSizeBytes - copied);
            var span = buffer.AsSpan(0, chunk);
            ReadExactFile(srcHostOffset + copied, span);
            WriteExactFile(dstHostOffset + copied, span);
            copied += (ulong)chunk;
        }
    }

    private VhdxHeaderInfo ParseHeader(int slotIndex, ulong offset)
    {
        Span<byte> buf = stackalloc byte[HeaderChecksummedSize];
        ReadExactFile(offset, buf);

        var sigOk = buf.Slice(0, 4).SequenceEqual(HeaderSignature);
        var storedCrc = BinaryPrimitives.ReadUInt32LittleEndian(buf.Slice(4, 4));
        var computedCrc = VhdxChecksums.ComputeStructureChecksum(buf);
        var seq = BinaryPrimitives.ReadUInt64LittleEndian(buf.Slice(8, 8));
        var fileWriteGuid = new Guid(buf.Slice(16, 16));
        var dataWriteGuid = new Guid(buf.Slice(32, 16));
        var logGuid = new Guid(buf.Slice(48, 16));
        var logVersion = BinaryPrimitives.ReadUInt16LittleEndian(buf.Slice(64, 2));
        var version = BinaryPrimitives.ReadUInt16LittleEndian(buf.Slice(66, 2));
        var logLength = BinaryPrimitives.ReadUInt32LittleEndian(buf.Slice(68, 4));
        var logOffset = BinaryPrimitives.ReadUInt64LittleEndian(buf.Slice(72, 8));

        return new VhdxHeaderInfo(
            SlotIndex: slotIndex,
            FileOffset: offset,
            IsValidSignature: sigOk,
            IsChecksumValid: sigOk && storedCrc == computedCrc && version == 1,
            StoredChecksum: storedCrc,
            ComputedChecksum: computedCrc,
            SequenceNumber: seq,
            FileWriteGuid: fileWriteGuid,
            DataWriteGuid: dataWriteGuid,
            LogGuid: logGuid,
            LogVersion: logVersion,
            Version: version,
            LogLength: logLength,
            LogOffset: logOffset);
    }

    private static VhdxHeaderInfo SelectActiveHeader(VhdxHeaderInfo h1, VhdxHeaderInfo h2)
    {
        if (h1.IsChecksumValid && h2.IsChecksumValid)
        {
            return h2.SequenceNumber > h1.SequenceNumber ? h2 : h1;
        }
        if (h1.IsChecksumValid)
        {
            return h1;
        }
        if (h2.IsChecksumValid)
        {
            return h2;
        }
        throw new InvalidDataException(
            $"Neither VHDX header is valid (H1 crc=0x{h1.StoredChecksum:X8}/0x{h1.ComputedChecksum:X8}, H2 crc=0x{h2.StoredChecksum:X8}/0x{h2.ComputedChecksum:X8}).");
    }

    private VhdxRegionTableInfo ParseRegionTable(int slotIndex, ulong offset)
    {
        var buf = new byte[RegionTableSize];
        ReadExactFile(offset, buf);

        var sigOk = buf.AsSpan(0, 4).SequenceEqual(RegionSignature);
        var storedCrc = BinaryPrimitives.ReadUInt32LittleEndian(buf.AsSpan(4, 4));
        var computedCrc = VhdxChecksums.ComputeStructureChecksum(buf);
        var entryCount = BinaryPrimitives.ReadUInt32LittleEndian(buf.AsSpan(8, 4));

        var entries = new List<VhdxRegionEntry>();
        if (sigOk && entryCount <= 2047)
        {
            for (var i = 0; i < (int)entryCount; i++)
            {
                var off = 16 + i * 32;
                var guid = new Guid(buf.AsSpan(off, 16));
                var fileOffset = BinaryPrimitives.ReadUInt64LittleEndian(buf.AsSpan(off + 16, 8));
                var length = BinaryPrimitives.ReadUInt32LittleEndian(buf.AsSpan(off + 24, 4));
                var required = (BinaryPrimitives.ReadUInt32LittleEndian(buf.AsSpan(off + 28, 4)) & 1u) != 0;
                entries.Add(new VhdxRegionEntry(guid, fileOffset, length, required));
            }
        }

        return new VhdxRegionTableInfo(
            SlotIndex: slotIndex,
            FileOffset: offset,
            IsValidSignature: sigOk,
            IsChecksumValid: sigOk && storedCrc == computedCrc,
            StoredChecksum: storedCrc,
            ComputedChecksum: computedCrc,
            Entries: entries);
    }

    private List<VhdxMetadataEntry> ParseMetadataTable(ulong metadataRegionOffset)
    {
        var tableBuf = new byte[65536];
        ReadExactFile(metadataRegionOffset, tableBuf);

        if (!tableBuf.AsSpan(0, 8).SequenceEqual(MetadataSignature))
        {
            throw new InvalidDataException("Invalid VHDX metadata table signature.");
        }

        var entryCount = BinaryPrimitives.ReadUInt16LittleEndian(tableBuf.AsSpan(10, 2));
        if (entryCount > 2047)
        {
            throw new InvalidDataException($"Invalid VHDX metadata entry count: {entryCount}.");
        }

        var list = new List<VhdxMetadataEntry>(entryCount);
        for (var i = 0; i < entryCount; i++)
        {
            var off = 32 + i * 32;
            var itemId = new Guid(tableBuf.AsSpan(off, 16));
            var relOff = BinaryPrimitives.ReadUInt32LittleEndian(tableBuf.AsSpan(off + 16, 4));
            var length = BinaryPrimitives.ReadUInt32LittleEndian(tableBuf.AsSpan(off + 20, 4));
            var flags = BinaryPrimitives.ReadUInt32LittleEndian(tableBuf.AsSpan(off + 24, 4));
            list.Add(new VhdxMetadataEntry(
                ItemId: itemId,
                RelativeOffset: relOff,
                Length: length,
                IsUser: (flags & 0x1u) != 0,
                IsVirtualDisk: (flags & 0x2u) != 0,
                IsRequired: (flags & 0x4u) != 0));
        }
        return list;
    }

    private VhdxMetadataEntry FindRequiredMetadata(Guid itemId)
        => _metadataEntries.FirstOrDefault(e => e.ItemId == itemId)
           ?? throw new InvalidDataException($"Required VHDX metadata item {itemId} is missing.");

    private void EnsureWritable()
    {
        if (IsReadOnly)
        {
            throw new InvalidOperationException("VhdxRawDisk was opened in strict read-only mode; write operations are forbidden.");
        }
    }

    private void ReadExactFile(ulong fileOffset, Span<byte> buffer)
    {
        _stream.Seek((long)fileOffset, SeekOrigin.Begin);
        var total = 0;
        while (total < buffer.Length)
        {
            var n = _stream.Read(buffer.Slice(total));
            if (n == 0)
            {
                throw new EndOfStreamException(
                    $"Unexpected EOF reading VHDX '{FilePath}' at offset 0x{fileOffset + (ulong)total:X} (needed {buffer.Length - total} more bytes).");
            }
            total += n;
        }
    }

    private void WriteExactFile(ulong fileOffset, ReadOnlySpan<byte> buffer)
    {
        EnsureWritable();
        _stream.Seek((long)fileOffset, SeekOrigin.Begin);
        _stream.Write(buffer);
    }

    private static bool IsAllZero(ReadOnlySpan<byte> span)
        => span.IndexOfAnyExcept((byte)0) < 0;

    private static ulong AlignUp(ulong value, ulong alignment)
        => (value + alignment - 1) / alignment * alignment;

    public void Dispose()
    {
        if (!_disposed)
        {
            _disposed = true;
            _stream.Dispose();
        }
    }
}
