using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text;

namespace ShrinkDevDrive.Core.InPlace.Vhdx;

/// <summary>
/// Pure C# [MS-VHDX] parser and offline in-place block device / truncator.
/// Supports strict read-only open with FileShare.ReadWrite | FileShare.Delete so live mounted VHDX files
/// can be inspected safely without writing a single byte or disturbing mount state.
/// </summary>
public sealed class VhdxRawDisk : IVirtualBlockDevice, IHostOffsetResolvableDevice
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
    public static readonly Guid ParentLocatorGuid = new("A8D35F2D-B30B-454D-ABF7-D3D84834AB0C");

    private static readonly HashSet<Guid> KnownMetadataGuids =
    [
        FileParametersGuid,
        VirtualDiskSizeGuid,
        Page83DataGuid,
        LogicalSectorSizeGuid,
        PhysicalSectorSizeGuid,
        ParentLocatorGuid
    ];

    private const int LogSectorSize = 4096;
    private const ulong MaxVhdxVirtualDiskSizeBytes = 64UL * 1024 * 1024 * 1024 * 1024; // 64 TiB [MS-VHDX] limit
    private const int ReadCacheBlockSize = 2 * 1024 * 1024; // 2 MiB sequential read-ahead cache window
    private const ulong ReadCacheBlockMask = ~((ulong)ReadCacheBlockSize - 1UL);
    private const int ReadCacheSlotCount = 16; // Up to 32 MiB pooled LRU cache

    private static readonly ArrayPool<byte> ReadCachePool = ArrayPool<byte>.Create(
        maxArrayLength: ReadCacheBlockSize,
        maxArraysPerBucket: 64);

    private struct ReadCacheSlot
    {
        public ulong SlotOffset;
        public int ValidLength;
        public ulong LastUsedTick;
        public byte[]? Buffer;
    }

    private static ReadOnlySpan<byte> FileTypeSignature => "vhdxfile"u8;
    private static ReadOnlySpan<byte> HeaderSignature => "head"u8;
    private static ReadOnlySpan<byte> RegionSignature => "regi"u8;
    private static ReadOnlySpan<byte> MetadataSignature => "metadata"u8;
    private static ReadOnlySpan<byte> LogEntrySignature => "loge"u8;
    private static ReadOnlySpan<byte> LogDescSignature => "desc"u8;
    private static ReadOnlySpan<byte> LogZeroSignature => "zero"u8;
    private static ReadOnlySpan<byte> LogDataSignature => "data"u8;

    private readonly FileStream _stream;
    private readonly ulong[] _bat;
    private readonly HashSet<int> _dirtyBatSectors = [];
    private readonly List<VhdxMetadataEntry> _metadataEntries;
    private readonly uint _rawFileParameterFlags;
    private readonly ReadCacheSlot[] _cacheSlots = new ReadCacheSlot[ReadCacheSlotCount];
    private ulong _cacheTick;
    private long _hostFileReadCount;
    private long _readCacheHitCount;
    private long _readCacheMissCount;
    private long _planHostCompactionCallCount;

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
    private bool _preWriteGuidBarrierApplied;
    private ulong _nextVhdxLogSequenceNumber = 1;
    private uint _logWriteCursor;
    private Guid _activeSessionLogGuid;
    private uint _lastActiveLogEntryOffset;
    private uint _lastActiveLogEntryLength;
    private bool _metadataTableHeaderReservedNonZero;
    private bool _disposed;

    internal Action<int, ulong, Guid, Guid, Guid>? OnHeaderSlotFlushedForTest { get; set; }
    internal Action<uint, uint, ulong, Guid>? OnLogEntryWrittenForTest { get; set; }
    internal long PlanHostCompactionCallCount => _planHostCompactionCallCount;
    public bool HasActiveSessionLog => _activeSessionLogGuid != Guid.Empty;
    internal Guid ActiveSessionLogGuid => _activeSessionLogGuid;
    internal uint LogWriteCursor => _logWriteCursor;
    internal uint LastActiveLogEntryOffset => _lastActiveLogEntryOffset;
    internal uint LastActiveLogEntryLength => _lastActiveLogEntryLength;

    public string FilePath { get; private set; }
    public FileIdentityInfo FileIdentity { get; }

    internal void UpdateFilePathAfterInHandleRename(string newFullPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(newFullPath);
        FilePath = Path.GetFullPath(newFullPath);
    }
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
    internal long HostFileReadCount => _hostFileReadCount;
    internal long ReadCacheHitCount => _readCacheHitCount;
    internal long ReadCacheMissCount => _readCacheMissCount;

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
        for (var i = 0; i < _cacheSlots.Length; i++)
        {
            _cacheSlots[i].SlotOffset = ulong.MaxValue;
            _cacheSlots[i].ValidLength = 0;
        }
        FileIdentity = FileIdentityHelper.GetFromHandle(stream.SafeFileHandle);

        try
        {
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
            if (fileParamsEntry.Length < 8 || fileParamsEntry.RelativeOffset < 65536 || (ulong)fileParamsEntry.RelativeOffset + 8 > _metadataRegionLength)
            {
                throw new InvalidDataException($"Invalid VHDX FileParameters metadata item bounds (Off=0x{fileParamsEntry.RelativeOffset:X}, Len={fileParamsEntry.Length}).");
            }
            Span<byte> fileParams = stackalloc byte[8];
            ReadExactFile(_metadataRegionOffset + fileParamsEntry.RelativeOffset, fileParams);
            BlockSizeBytes = BinaryPrimitives.ReadUInt32LittleEndian(fileParams.Slice(0, 4));
            var fileParamFlags = BinaryPrimitives.ReadUInt32LittleEndian(fileParams.Slice(4, 4));
            _rawFileParameterFlags = fileParamFlags;
            LeaveBlocksAllocated = (fileParamFlags & 0x1u) != 0;
            HasParent = (fileParamFlags & 0x2u) != 0;

            if (BlockSizeBytes < OneMiB || (BlockSizeBytes & (BlockSizeBytes - 1)) != 0)
            {
                throw new InvalidDataException($"Invalid VHDX BlockSize: {BlockSizeBytes}.");
            }

            var vdsEntry = FindRequiredMetadata(VirtualDiskSizeGuid);
            if (vdsEntry.Length < 8 || vdsEntry.RelativeOffset < 65536 || (ulong)vdsEntry.RelativeOffset + 8 > _metadataRegionLength)
            {
                throw new InvalidDataException($"Invalid VHDX VirtualDiskSize metadata item bounds (Off=0x{vdsEntry.RelativeOffset:X}, Len={vdsEntry.Length}).");
            }
            _virtualDiskSizeMetadataFileOffset = _metadataRegionOffset + vdsEntry.RelativeOffset;
            Span<byte> vdsBuf = stackalloc byte[8];
            ReadExactFile(_virtualDiskSizeMetadataFileOffset, vdsBuf);
            _virtualDiskSizeBytes = BinaryPrimitives.ReadUInt64LittleEndian(vdsBuf);

            var logicalSectorEntry = FindRequiredMetadata(LogicalSectorSizeGuid);
            if (logicalSectorEntry.Length < 4 || logicalSectorEntry.RelativeOffset < 65536 || (ulong)logicalSectorEntry.RelativeOffset + 4 > _metadataRegionLength)
            {
                throw new InvalidDataException($"Invalid VHDX LogicalSectorSize metadata item bounds (Off=0x{logicalSectorEntry.RelativeOffset:X}, Len={logicalSectorEntry.Length}).");
            }
            Span<byte> secBuf = stackalloc byte[4];
            ReadExactFile(_metadataRegionOffset + logicalSectorEntry.RelativeOffset, secBuf);
            LogicalSectorSizeBytes = BinaryPrimitives.ReadUInt32LittleEndian(secBuf);

            var physSectorEntry = _metadataEntries.FirstOrDefault(e => e.ItemId == PhysicalSectorSizeGuid);
            if (physSectorEntry is not null && physSectorEntry.Length >= 4 && physSectorEntry.RelativeOffset >= 65536 && (ulong)physSectorEntry.RelativeOffset + 4 <= _metadataRegionLength)
            {
                ReadExactFile(_metadataRegionOffset + physSectorEntry.RelativeOffset, secBuf);
                PhysicalSectorSizeBytes = BinaryPrimitives.ReadUInt32LittleEndian(secBuf);
            }
            else
            {
                PhysicalSectorSizeBytes = LogicalSectorSizeBytes;
            }

            var page83Entry = _metadataEntries.FirstOrDefault(e => e.ItemId == Page83DataGuid);
            if (page83Entry is not null && page83Entry.Length >= 16 && page83Entry.RelativeOffset >= 65536 && (ulong)page83Entry.RelativeOffset + 16 <= _metadataRegionLength)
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

            var batCount = (int)(_batRegionLength / 8);
            _bat = new ulong[batCount];
            ReadBatFromDisk(_bat);
        }
        catch
        {
            ReleaseReadCacheBuffers();
            throw;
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
            bufferSize: 4096,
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
            bufferSize: 4096,
            FileOptions.RandomAccess);
        return OpenReadWriteFromExistingExclusiveStream(fullPath, stream);
    }

    internal static VhdxRawDisk OpenReadWriteFromExistingExclusiveStream(string fullPath, FileStream exclusiveStream)
    {
        try
        {
            var disk = new VhdxRawDisk(fullPath, exclusiveStream, isReadOnly: false);
            if (!disk.FileIdentity.IsValid)
            {
                disk.Dispose();
                throw new InvalidOperationException(
                    $"Could not obtain stable OS file identity for VHDX '{fullPath}'; refusing to open for write (SR-01).");
            }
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
            var geoErrors = disk.ValidateGeometryForWrite();
            if (geoErrors.Count > 0)
            {
                disk.Dispose();
                throw new InvalidDataException(
                    $"VHDX '{fullPath}' failed strict pre-write geometry audit: {string.Join(" | ", geoErrors)}");
            }
            return disk;
        }
        catch
        {
            exclusiveStream.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Full [MS-VHDX] geometry &amp; layout audit required before the very first write (SR-08 &amp; SR-10):
    /// validates 1 MiB host alignment, dual Region Table parity, rejects unknown required regions/metadata items,
    /// validates metadata GUID uniqueness, zero-length semantics, pairwise disjoint byte intervals, and exact
    /// required item lengths, validates log/sector/block/virtual size constraints, and proves that EVERY
    /// FullyPresent BAT payload block (both retained and high-region) is 1 MiB-aligned, in-bounds, disjoint
    /// from all system regions, and mutually non-overlapping using checked arithmetic.
    /// </summary>
    public IReadOnlyList<string> ValidateGeometryForWrite()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var errors = new List<string>();
        var hostSize = HostFileSizeBytes;

        // SR-08: [MS-VHDX] FlushedFileOffset and LastFileOffset MUST be multiples of 1 MiB and >= file length at log write time.
        if (hostSize < OneMiB || hostSize % OneMiB != 0)
        {
            errors.Add($"VHDX host file length 0x{hostSize:X} ({hostSize:N0} B) is not a positive multiple of 1 MiB.");
        }

        if ((_rawFileParameterFlags & ~0x3u) != 0)
        {
            errors.Add($"VHDX FileParameters contains non-zero reserved flag bits (0x{_rawFileParameterFlags:X8}).");
        }

        if (!_regionTable1.IsValidSignature || !_regionTable1.IsChecksumValid)
        {
            errors.Add("VHDX Region Table 1 signature or CRC-32C checksum is invalid.");
        }
        if (!_regionTable2.IsValidSignature || !_regionTable2.IsChecksumValid)
        {
            errors.Add("VHDX Region Table 2 signature or CRC-32C checksum is invalid.");
        }
        if (_regionTable1.IsChecksumValid && _regionTable2.IsChecksumValid && !RegionTablesMatch(_regionTable1, _regionTable2))
        {
            errors.Add("VHDX Region Table 1 and Region Table 2 have conflicting entries.");
        }

        var activeRegion = _regionTable1.IsChecksumValid && _regionTable1.IsValidSignature
            ? _regionTable1
            : _regionTable2;

        if (_activeHeader.Version != 1)
        {
            errors.Add($"Unsupported VHDX header Version {_activeHeader.Version} (expected 1).");
        }
        if (_activeHeader.LogVersion != 0)
        {
            errors.Add($"Unsupported VHDX LogVersion {_activeHeader.LogVersion} (expected 0).");
        }
        if (LogicalSectorSizeBytes is not (512 or 4096))
        {
            errors.Add($"Unsupported VHDX LogicalSectorSizeBytes {LogicalSectorSizeBytes} (expected 512 or 4096).");
        }
        if (PhysicalSectorSizeBytes is not (512 or 4096) || PhysicalSectorSizeBytes < LogicalSectorSizeBytes)
        {
            errors.Add($"Unsupported VHDX PhysicalSectorSizeBytes {PhysicalSectorSizeBytes} (logical={LogicalSectorSizeBytes}).");
        }
        if (BlockSizeBytes < OneMiB || BlockSizeBytes > 256 * OneMiB || (BlockSizeBytes & (BlockSizeBytes - 1)) != 0)
        {
            errors.Add($"Unsupported VHDX BlockSizeBytes {BlockSizeBytes}.");
        }
        if (_virtualDiskSizeBytes == 0 || _virtualDiskSizeBytes > MaxVhdxVirtualDiskSizeBytes || _virtualDiskSizeBytes % LogicalSectorSizeBytes != 0)
        {
            errors.Add($"Invalid VHDX VirtualDiskSizeBytes {_virtualDiskSizeBytes:N0}.");
        }

        // Validate all system region bounds & mutual disjointness
        var rawSysRegions = new List<(string Name, ulong Start, ulong End)>
        {
            ("HeaderSection", 0UL, OneMiB)
        };

        if (_activeHeader.LogLength < OneMiB || _activeHeader.LogLength % OneMiB != 0 || _activeHeader.LogOffset < OneMiB || _activeHeader.LogOffset % OneMiB != 0)
        {
            errors.Add($"Invalid VHDX Log Region geometry (Offset=0x{_activeHeader.LogOffset:X}, Length=0x{_activeHeader.LogLength:X}).");
        }
        else
        {
            try
            {
                var logEnd = checked(_activeHeader.LogOffset + _activeHeader.LogLength);
                if (logEnd > hostSize)
                {
                    errors.Add($"VHDX Log Region [0x{_activeHeader.LogOffset:X}..0x{logEnd:X}) exceeds host file size 0x{hostSize:X}.");
                }
                rawSysRegions.Add(("LogRegion", _activeHeader.LogOffset, logEnd));
            }
            catch (OverflowException)
            {
                errors.Add("VHDX Log Region offset+length overflowed.");
            }
        }

        foreach (var entry in activeRegion.Entries)
        {
            if (entry.IsRequired && entry.Guid != BatRegionGuid && entry.Guid != MetadataRegionGuid)
            {
                errors.Add($"Unknown required VHDX region GUID {entry.Guid}.");
            }
            if (entry.Length == 0 || entry.Length % OneMiB != 0 || entry.FileOffset < OneMiB || entry.FileOffset % OneMiB != 0)
            {
                errors.Add($"Invalid VHDX region {entry.Guid} alignment/bounds (Offset=0x{entry.FileOffset:X}, Length=0x{entry.Length:X}).");
                continue;
            }
            try
            {
                var end = checked(entry.FileOffset + entry.Length);
                if (end > hostSize)
                {
                    errors.Add($"VHDX region {entry.Guid} [0x{entry.FileOffset:X}..0x{end:X}) exceeds host file size 0x{hostSize:X}.");
                }
                rawSysRegions.Add((entry.Guid.ToString(), entry.FileOffset, end));
            }
            catch (OverflowException)
            {
                errors.Add($"VHDX region {entry.Guid} offset+length overflowed.");
            }
        }

        var sortedSys = rawSysRegions.OrderBy(r => r.Start).ThenBy(r => r.End).ToList();
        for (var i = 1; i < sortedSys.Count; i++)
        {
            if (sortedSys[i - 1].End > sortedSys[i].Start)
            {
                errors.Add($"VHDX system regions '{sortedSys[i - 1].Name}' [0x{sortedSys[i - 1].Start:X}..0x{sortedSys[i - 1].End:X}) and '{sortedSys[i].Name}' [0x{sortedSys[i].Start:X}..0x{sortedSys[i].End:X}) overlap.");
            }
        }

        // SR-10: Strict [MS-VHDX] 2.6 Metadata Table audit:
        //   0) Metadata Table Header Reserved/Reserved2 bytes MUST all be 0;
        //   1) Non-empty unique ItemId GUIDs;
        //   2) Metadata Table Entry RawFlags reserved bits (3..31) and Reserved2 (u32) MUST be 0;
        //   3) Zero-length entries must have RelativeOffset == 0;
        //   4) Non-zero entries must have RelativeOffset >= 65536, Length <= 1 MiB, and fit inside Metadata Region;
        //   5) Non-zero entries must be strictly pairwise disjoint (no overlap with VirtualDiskSize or any other item);
        //   6) No unknown required metadata items;
        //   7) All 5 [MS-VHDX] required metadata items must exist with exact canonical byte lengths.
        if (_metadataTableHeaderReservedNonZero)
        {
            errors.Add("VHDX metadata table header contains non-zero reserved bytes (must be 0 per [MS-VHDX] 2.6.1, SR-10).");
        }

        var seenMetaIds = new HashSet<Guid>();
        var metaRanges = new List<(Guid ItemId, ulong Start, ulong End)>(_metadataEntries.Count);
        var metaByGuid = new Dictionary<Guid, VhdxMetadataEntry>(_metadataEntries.Count);

        foreach (var item in _metadataEntries)
        {
            if (item.ItemId == Guid.Empty)
            {
                errors.Add("VHDX metadata table contains an empty ItemId GUID.");
                continue;
            }
            if ((item.RawFlags & ~0x7u) != 0 || item.Reserved2 != 0)
            {
                errors.Add(
                    $"VHDX metadata table entry {item.ItemId} has non-zero reserved fields " +
                    $"(RawFlags=0x{item.RawFlags:X8}, Reserved2=0x{item.Reserved2:X8}; bits 3..31 and Reserved2 must be 0 per [MS-VHDX] 2.6.2, SR-10).");
            }
            if (!seenMetaIds.Add(item.ItemId))
            {
                errors.Add($"VHDX metadata table contains duplicate ItemId GUID {item.ItemId}.");
            }
            else
            {
                metaByGuid[item.ItemId] = item;
            }

            if (item.IsRequired && !KnownMetadataGuids.Contains(item.ItemId))
            {
                errors.Add($"Unknown required VHDX metadata item {item.ItemId}.");
            }

            if (item.Length == 0)
            {
                if (item.RelativeOffset != 0)
                {
                    errors.Add($"VHDX zero-length metadata item {item.ItemId} has non-zero RelativeOffset 0x{item.RelativeOffset:X} (must be 0 per [MS-VHDX]).");
                }
            }
            else
            {
                if (item.Length > OneMiB)
                {
                    errors.Add($"VHDX metadata item {item.ItemId} length {item.Length:N0} B exceeds 1 MiB [MS-VHDX] limit.");
                }
                try
                {
                    var itemEnd = checked((ulong)item.RelativeOffset + item.Length);
                    if (item.RelativeOffset < 65536 || itemEnd > _metadataRegionLength)
                    {
                        errors.Add($"VHDX metadata item {item.ItemId} [0x{item.RelativeOffset:X}..0x{itemEnd:X}) lies outside Metadata Region (Length=0x{_metadataRegionLength:X}).");
                    }
                    else
                    {
                        metaRanges.Add((item.ItemId, item.RelativeOffset, itemEnd));
                    }
                }
                catch (OverflowException)
                {
                    errors.Add($"VHDX metadata item {item.ItemId} offset+length overflowed.");
                }
            }
        }

        metaRanges.Sort((a, b) =>
        {
            var cmp = a.Start.CompareTo(b.Start);
            return cmp != 0 ? cmp : a.End.CompareTo(b.End);
        });
        for (var i = 1; i < metaRanges.Count; i++)
        {
            if (metaRanges[i - 1].End > metaRanges[i].Start)
            {
                errors.Add(
                    $"VHDX metadata items {metaRanges[i - 1].ItemId} [0x{metaRanges[i - 1].Start:X}..0x{metaRanges[i - 1].End:X}) and " +
                    $"{metaRanges[i].ItemId} [0x{metaRanges[i].Start:X}..0x{metaRanges[i].End:X}) overlap.");
            }
        }

        ValidateRequiredMetadataItem(metaByGuid, FileParametersGuid, "FileParameters", expectedLength: 8, errors);
        ValidateRequiredMetadataItem(metaByGuid, VirtualDiskSizeGuid, "VirtualDiskSize", expectedLength: 8, errors);
        ValidateRequiredMetadataItem(metaByGuid, Page83DataGuid, "Page83Data", expectedLength: 16, errors);
        ValidateRequiredMetadataItem(metaByGuid, LogicalSectorSizeGuid, "LogicalSectorSize", expectedLength: 4, errors);
        ValidateRequiredMetadataItem(metaByGuid, PhysicalSectorSizeGuid, "PhysicalSectorSize", expectedLength: 4, errors);

        // Validate BAT region size covers all payload entries
        try
        {
            var requiredBatBytes = checked(TotalBatEntries * 8UL);
            if (_batRegionLength < requiredBatBytes)
            {
                errors.Add($"VHDX BAT region length ({_batRegionLength:N0} B) is smaller than required {requiredBatBytes:N0} B.");
            }
        }
        catch (OverflowException)
        {
            errors.Add("VHDX BAT entry count overflowed.");
        }

        if (errors.Count > 0)
        {
            return errors;
        }

        // Full BAT audit across ALL payload blocks (both retained and high-region)
        var presentBlocks = new List<(ulong PayloadIdx, ulong HostOffset)>();
        var totalPayload = TotalPayloadBlocks;
        for (ulong blk = 0; blk < totalPayload; blk++)
        {
            var batIdx = PayloadBlockToBatIndex(blk);
            var raw = _bat[batIdx];
            var state = (VhdxBatPayloadState)(raw & 0x7UL);
            var reservedBits = raw & 0x000F_FFF8UL;
            if (reservedBits != 0)
            {
                errors.Add($"VHDX BAT entry {batIdx} (block {blk}) has non-zero reserved bits (0x{raw:X16}).");
                if (errors.Count >= 16) return errors;
                continue;
            }

            if (state is not (VhdxBatPayloadState.NotPresent
                or VhdxBatPayloadState.Undefined
                or VhdxBatPayloadState.Zero
                or VhdxBatPayloadState.Unmapped
                or VhdxBatPayloadState.FullyPresent))
            {
                errors.Add($"Unsupported VHDX BAT payload state {state} at block {blk}.");
                if (errors.Count >= 16) return errors;
                continue;
            }

            if (state == VhdxBatPayloadState.FullyPresent)
            {
                var hostOff = raw & 0xFFFF_FFFF_FFF0_0000UL;
                if (hostOff < OneMiB || hostOff % OneMiB != 0)
                {
                    errors.Add($"VHDX payload block {blk} has invalid host offset 0x{hostOff:X}.");
                    if (errors.Count >= 16) return errors;
                    continue;
                }
                try
                {
                    var blockEnd = checked(hostOff + BlockSizeBytes);
                    if (blockEnd > hostSize)
                    {
                        errors.Add($"VHDX payload block {blk} [0x{hostOff:X}..0x{blockEnd:X}) extends beyond host file size 0x{hostSize:X}.");
                        if (errors.Count >= 16) return errors;
                        continue;
                    }
                    foreach (var (sName, sStart, sEnd) in sortedSys)
                    {
                        if (hostOff < sEnd && sStart < blockEnd)
                        {
                            errors.Add($"VHDX payload block {blk} [0x{hostOff:X}..0x{blockEnd:X}) overlaps system region '{sName}' [0x{sStart:X}..0x{sEnd:X}).");
                            if (errors.Count >= 16) return errors;
                            break;
                        }
                    }
                    presentBlocks.Add((blk, hostOff));
                }
                catch (OverflowException)
                {
                    errors.Add($"VHDX payload block {blk} host extent overflowed.");
                    if (errors.Count >= 16) return errors;
                }
            }
        }

        presentBlocks.Sort((a, b) => a.HostOffset.CompareTo(b.HostOffset));
        for (var i = 1; i < presentBlocks.Count; i++)
        {
            if (checked(presentBlocks[i - 1].HostOffset + BlockSizeBytes) > presentBlocks[i].HostOffset)
            {
                errors.Add($"VHDX payload blocks {presentBlocks[i - 1].PayloadIdx} (0x{presentBlocks[i - 1].HostOffset:X}) and {presentBlocks[i].PayloadIdx} (0x{presentBlocks[i].HostOffset:X}) overlap.");
                if (errors.Count >= 16) break;
            }
        }

        return errors;
    }

    private static void ValidateRequiredMetadataItem(
        Dictionary<Guid, VhdxMetadataEntry> metaByGuid,
        Guid itemId,
        string name,
        uint expectedLength,
        List<string> errors)
    {
        if (!metaByGuid.TryGetValue(itemId, out var entry))
        {
            errors.Add($"Required VHDX metadata item '{name}' ({itemId}) is missing.");
            return;
        }
        if (entry.Length != expectedLength)
        {
            errors.Add($"Required VHDX metadata item '{name}' ({itemId}) has invalid length {entry.Length} (expected exact {expectedLength} B per [MS-VHDX]).");
        }
        if (entry.RelativeOffset < 65536)
        {
            errors.Add($"Required VHDX metadata item '{name}' ({itemId}) has invalid RelativeOffset 0x{entry.RelativeOffset:X} (< 0x10000).");
        }
    }

    internal int CountNonZeroHighBatSectors(ulong newPayloadBlocks)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var dirtySectors = new HashSet<int>();
        var oldPayloadBlocks = TotalPayloadBlocks;
        for (ulong blk = newPayloadBlocks; blk < oldPayloadBlocks; blk++)
        {
            var batIdx = PayloadBlockToBatIndex(blk);
            if (_bat[batIdx] != 0)
            {
                dirtySectors.Add((batIdx * 8) / LogSectorSize);
            }
        }
        var newBatEntries = ComputeBatEntryCount(newPayloadBlocks, ChunkRatio, HasParent);
        for (var i = (int)newBatEntries; i < _bat.Length; i++)
        {
            if (_bat[i] != 0)
            {
                dirtySectors.Add((i * 8) / LogSectorSize);
            }
        }
        return dirtySectors.Count;
    }

    private static bool RegionTablesMatch(VhdxRegionTableInfo t1, VhdxRegionTableInfo t2)
    {
        if (t1.Entries.Count != t2.Entries.Count)
        {
            return false;
        }
        var s1 = t1.Entries.OrderBy(e => e.Guid).ThenBy(e => e.FileOffset).ToList();
        var s2 = t2.Entries.OrderBy(e => e.Guid).ThenBy(e => e.FileOffset).ToList();
        for (var i = 0; i < s1.Count; i++)
        {
            if (s1[i] != s2[i]) return false;
        }
        return true;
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

    bool IHostOffsetResolvableDevice.TryGetHostFileOffset(ulong virtualOffset, out ulong hostFileOffset)
        => TryGetHostFileOffset(virtualOffset, out hostFileOffset);

    /// <summary>
    /// Resolves a virtual disk byte offset to its physical host VHDX file offset when the backing
    /// payload block is FullyPresent. Used by B+ tree readers to sort sibling page I/O by host offset.
    /// </summary>
    internal bool TryGetHostFileOffset(ulong virtualOffset, out ulong hostFileOffset)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (virtualOffset >= _virtualDiskSizeBytes)
        {
            hostFileOffset = 0;
            return false;
        }

        var blockIndex = virtualOffset / BlockSizeBytes;
        var offsetInBlock = virtualOffset % BlockSizeBytes;
        var batIndex = PayloadBlockToBatIndex(blockIndex);
        var raw = _bat[batIndex];
        var state = (VhdxBatPayloadState)(raw & 0x7UL);
        if (state != VhdxBatPayloadState.FullyPresent)
        {
            hostFileOffset = 0;
            return false;
        }

        hostFileOffset = (raw & 0xFFFF_FFFF_FFF0_0000UL) + offsetInBlock;
        return true;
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
                EnsurePreWriteGuidBarrier(dataContentChanging: true);
                WriteExactFile(mapping.HostFileOffsetBytes + (ulong)offsetInBlock, slice);
            }
            else
            {
                if (!IsAllZero(slice))
                {
                    EnsurePreWriteGuidBarrier(dataContentChanging: true);
                    var newHostOffset = AllocateNewHostBlock();
                    WriteExactFile(newHostOffset + (ulong)offsetInBlock, slice);
                    SetBatEntry(mapping.BatEntryIndex, newHostOffset | (ulong)VhdxBatPayloadState.FullyPresent);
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
        Action? onWalBarrier = null,
        Action<string>? faultInjectionHook = null,
        Guid? explicitFileWriteGuid = null,
        Guid? explicitDataWriteGuid = null,
        Func<ulong, Guid>? logGuidProvider = null)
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
                SetBatEntry(batIdx, 0);
            }
        }

        var newBatEntries = ComputeBatEntryCount(newPayloadBlocks, ChunkRatio, HasParent);
        for (var i = (int)newBatEntries; i < _bat.Length; i++)
        {
            if (_bat[i] != 0)
            {
                SetBatEntry(i, 0);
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
                    SetBatEntry(batIdx, 0);
                    unmappedLowCount++;
                }
            }
        }

        CommitMetadataBatAndHeaders(
            newVirtualDiskSizeBytes,
            onBeforeRawFileOverwrite,
            onWalBarrier,
            faultInjectionHook,
            explicitFileWriteGuid,
            explicitDataWriteGuid,
            logGuidProvider);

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
        Interlocked.Increment(ref _planHostCompactionCallCount);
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
        InvalidateAllReadCache();
    }

    /// <summary>
    /// Stage 2 Phase B: Atomically commits the compacted BAT entries and dual VHDX Headers under a tiny
    /// WAL-protected mini-journal covering only BAT + Header 1 + Header 2.
    /// </summary>
    public void ApplyCompactionBatAndHeaders(
        IReadOnlyList<VhdxHostBlockMove> moves,
        Action<ulong, byte[]>? onBeforeRawFileOverwrite = null,
        Action? onWalBarrier = null,
        Action<string>? faultInjectionHook = null,
        Guid? explicitFileWriteGuid = null,
        Guid? explicitLogGuid = null,
        bool requireSingleLogTransaction = false)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        EnsureWritable();

        foreach (var move in moves)
        {
            SetBatEntry(move.BatEntryIndex, move.DestinationHostOffset | (ulong)VhdxBatPayloadState.FullyPresent);
        }

        // Pure physical host block relocation does NOT modify guest-visible disk bytes:
        // per [MS-VHDX] 2.2.2, rotate FileWriteGuid while preserving DataWriteGuid, and commit via internal Redo Log.
        FlushBatAndHeaders(
            onBeforeRawFileOverwrite,
            onWalBarrier,
            rotateDataWriteGuid: false,
            faultInjectionHook: faultInjectionHook,
            explicitFileWriteGuid: explicitFileWriteGuid,
            explicitLogGuid: explicitLogGuid,
            requireSingleLogTransaction: requireSingleLogTransaction);
    }

    /// <summary>
    /// Stage 2 Phase C: Truncates the unreferenced host tail AFTER the updated BAT and Headers are durably persisted.
    /// Verifies that no FullyPresent BAT entry references any byte at or beyond newHostFileLengthBytes, and enforces
    /// the [MS-VHDX] pre-write header update barrier if this writable open has not rotated FileWriteGuid yet (SR-08).
    /// </summary>
    public void TruncateHostFileTail(
        ulong newHostFileLengthBytes,
        Action<Guid, ulong>? onBeforePreWriteHeaderRotate = null,
        Action<VhdxHeaderInfo>? onAfterPreWriteHeaderRotate = null,
        Action<string>? faultInjectionHook = null)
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

        if (_activeSessionLogGuid != Guid.Empty)
        {
            RetireActiveLogSession(faultInjectionHook: faultInjectionHook);
        }

        if (alignedEnd < (ulong)_stream.Length)
        {
            // SR-08: Per [MS-VHDX] Updating the Headers, any standalone/resumed writable open must update
            // FileWriteGuid via independent single-slot header flushes BEFORE modifying the file (SetLength).
            if (!_preWriteGuidBarrierApplied)
            {
                var nextFileWriteGuid = Guid.NewGuid();
                onBeforePreWriteHeaderRotate?.Invoke(nextFileWriteGuid, checked(_activeHeader.SequenceNumber + 2));
                EnsurePreWriteGuidBarrier(
                    dataContentChanging: false,
                    explicitFileWriteGuid: nextFileWriteGuid,
                    faultInjectionHook: faultInjectionHook);
                onAfterPreWriteHeaderRotate?.Invoke(_activeHeader);
            }

            InvalidateAllReadCache();
            _stream.SetLength((long)alignedEnd);
            _stream.Flush(flushToDisk: true);
        }
    }

    /// <summary>
    /// Stage 2 crash-safe, resumable batched host file compaction.
    /// Moves retained high-offset payload blocks into lower unreferenced holes (avoiding all reserved
    /// [MS-VHDX] system regions including mid-file BATs) in durable atomic batches of up to <paramref name="batchSizeBlocks"/>:
    ///   0) Anchors initial [MS-VHDX] pre-write FileWriteGuid rotation in checkpoint before first copy (R2-01);
    ///   1) Copy batch blocks into unreferenced holes using O(1) incremental plan cursor (SR-11);
    ///   2) Flush(true) new block data to disk;
    ///   3) Update batch BAT entries + dual Headers under a tiny sealed mini BAT UndoJournal (.shrink-compact-undo) bound to exact batch GUIDs;
    ///   4) Invoke <paramref name="onBatchCommitted"/> so caller atomically persists .shrink-resume.json with the new VHDX header fingerprint BEFORE deleting mini-WAL;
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
        CancellationToken pauseToken = default,
        Guid transactionId = default,
        int priorCommittedBatches = 0,
        Action<ulong>? onBeforeTailTruncate = null,
        Func<string, ulong, int, UndoJournal>? createMiniJournalFactory = null,
        Action<Guid, ulong>? onBeforePreWriteHeaderRotate = null,
        Action<VhdxHeaderInfo>? onAfterPreWriteHeaderRotate = null,
        Func<string, ulong, int, Guid, Guid, UndoJournal>? createBoundMiniJournalFactory = null)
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

        // SR-11: Compute the complete deterministic move schedule ONCE; because moves always relocate the highest
        // remaining retained block strictly downward into the lowest disjoint hole, slicing the schedule incrementally
        // across batches is mathematically identical to rescanning the full BAT on every batch without O(N*B) scans.
        var initialPlan = PlanHostCompaction();
        var allMoves = initialPlan.Moves;
        var effectiveTotalBlocks = overallTotalBlocks.HasValue
            ? Math.Max(overallTotalBlocks.Value, priorCompletedBlocks + (ulong)allMoves.Count)
            : priorCompletedBlocks + (ulong)allMoves.Count;
        var totalBytesAll = effectiveTotalBlocks * BlockSizeBytes;

        var copyBuf = new byte[Math.Min(BlockSizeBytes, 16 * 1024 * 1024)];
        // R3-02: Bound every Stage 2 batch by the exact number of DISTINCT 4 KiB BAT sectors that fit in a
        // SINGLE [MS-VHDX] redo log transaction (<= min(ComputeMaxDataSectorsForLogLength, 250)) so a sealed
        // mini-WAL NEVER collides with a second log sub-transaction!
        var maxDataSectorsForLog = ComputeMaxDataSectorsForLogLength(_activeHeader.LogLength);
        if (maxDataSectorsForLog < 1)
        {
            throw new InvalidDataException($"VHDX Log Region length ({_activeHeader.LogLength:N0} B) is too small for Stage 2 compaction redo logging.");
        }
        var maxDistinctBatSectorsPerBatch = Math.Max(1, Math.Min(maxDataSectorsForLog, 250));

        ulong movedThisRun = 0;
        ulong bytesMovedThisRun = 0;
        var batchesCommitted = 0;
        var moveCursor = 0;

        for (var batchNum = 1; moveCursor < allMoves.Count; batchNum++)
        {
            var globalBatchNum = priorCommittedBatches + batchNum;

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

            var remainingMoves = allMoves.Count - moveCursor;
            var maxTake = Math.Min(batchSizeBlocks, remainingMoves);
            var batchMoves = new List<VhdxHostBlockMove>(Math.Min(maxTake, 256));
            var distinctBatSectors = new HashSet<int>();
            for (var m = 0; m < maxTake; m++)
            {
                var candidate = allMoves[moveCursor + m];
                var batSectorIdx = (candidate.BatEntryIndex * 8) / LogSectorSize;
                if (!distinctBatSectors.Contains(batSectorIdx)
                    && distinctBatSectors.Count >= maxDistinctBatSectorsPerBatch
                    && batchMoves.Count > 0)
                {
                    break;
                }
                distinctBatSectors.Add(batSectorIdx);
                batchMoves.Add(candidate);
            }

            // R2-01 & [MS-VHDX] 2.2.2: Anchor FileWriteGuid rotation in checkpoint BEFORE rotating headers
            // on the first physical block copy of a writable open, so a crash or pause during batch 1
            // never invalidates the checkpoint fingerprint!
            if (!_preWriteGuidBarrierApplied)
            {
                var nextFileWriteGuid = Guid.NewGuid();
                onBeforePreWriteHeaderRotate?.Invoke(nextFileWriteGuid, checked(_activeHeader.SequenceNumber + 2));
                faultInjectionHook?.Invoke("Stage2BeforeInitialHeaderRotate");
                EnsurePreWriteGuidBarrier(
                    dataContentChanging: false,
                    explicitFileWriteGuid: nextFileWriteGuid,
                    faultInjectionHook: faultInjectionHook);
                faultInjectionHook?.Invoke("Stage2AfterInitialHeaderRotateBeforeCheckpoint");
                onAfterPreWriteHeaderRotate?.Invoke(_activeHeader);
            }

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

            // 3. Atomically commit this batch's BAT entries + dual Headers via [MS-VHDX] Redo Log
            //    under a tiny sealed mini-journal bound to exact batch GUIDs (SR-02 & SR-22).
            //    CRITICAL (SR-03): persist the updated checkpoint FIRST and delete mini-WAL ONLY AFTER!
            var batchFileWriteGuid = Guid.NewGuid();
            var batchLogGuid = Guid.NewGuid();
            UndoJournal? miniBatJournal = null;
            var batCommitCompleted = false;
            try
            {
                if (createBoundMiniJournalFactory is not null)
                {
                    miniBatJournal = createBoundMiniJournalFactory(miniBatJournalPath, HostFileSizeBytes, globalBatchNum, batchFileWriteGuid, batchLogGuid);
                }
                else if (createMiniJournalFactory is not null)
                {
                    miniBatJournal = createMiniJournalFactory(miniBatJournalPath, HostFileSizeBytes, globalBatchNum);
                }
                else
                {
                    miniBatJournal = UndoJournal.Create(
                        journalPath: miniBatJournalPath,
                        originalTargetFileLength: HostFileSizeBytes,
                        targetVhdxPath: FilePath,
                        transactionId: transactionId,
                        journalKind: UndoJournalKind.Stage2MiniBatUndo,
                        batchNumber: globalBatchNum,
                        targetFileIdentity: FileIdentity,
                        preSequenceNumber: _activeHeader.SequenceNumber,
                        preFileWriteGuid: _activeHeader.FileWriteGuid,
                        preDataWriteGuid: _activeHeader.DataWriteGuid,
                        overwriteExisting: false,
                        preLogGuid: _activeHeader.LogGuid,
                        expectedPostFileWriteGuid: batchFileWriteGuid,
                        expectedBatchLogGuid: batchLogGuid,
                        requireCompletionSeal: true,
                        expectedPostDataWriteGuid: _activeHeader.DataWriteGuid,
                        allowedMaxSequenceNumber: checked(_activeHeader.SequenceNumber + 4));
                }

                ApplyCompactionBatAndHeaders(
                    batchMoves,
                    onBeforeRawFileOverwrite: (off, pre) => miniBatJournal.RecordPreImage(off, pre),
                    onWalBarrier: () => miniBatJournal.SealAndFlush(),
                    faultInjectionHook: faultInjectionHook,
                    explicitFileWriteGuid: batchFileWriteGuid,
                    explicitLogGuid: batchLogGuid,
                    requireSingleLogTransaction: true);

                // Ensure sealed mini-journal is flushed & closed (kept on disk until checkpoint is durably persisted!)
                if (!miniBatJournal.IsSealed)
                {
                    miniBatJournal.SealAndFlush();
                }
                else
                {
                    miniBatJournal.Flush();
                }
                miniBatJournal.Dispose();
                miniBatJournal = null;
                batCommitCompleted = true;

                faultInjectionHook?.Invoke("Stage2BeforeCheckpointPersist");
            }
            catch (SimulatedProcessCrashException)
            {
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
                    $"Stage 2 batch {globalBatchNum} BAT commit failed and rolled back {miniReplayed} mini-journal frame(s) to previous consistent VHDX state: {ex.Message}",
                    ex);
            }
            finally
            {
                miniBatJournal?.Dispose();
            }

            // 4. Advance incremental move cursor & atomically checkpoint latest VHDX header fingerprint BEFORE deleting mini-journal!
            moveCursor += batchMoves.Count;
            movedThisRun += (ulong)batchMoves.Count;
            bytesMovedThisRun += (ulong)batchMoves.Count * BlockSizeBytes;
            batchesCommitted++;

            onBatchCommitted?.Invoke(new VhdxHostCompactionBatchCommitted(
                BatchNumber: globalBatchNum,
                BatchBlocksMoved: batchMoves.Count,
                CumulativeBlocksMoved: priorCompletedBlocks + movedThisRun,
                TotalBlocksToMove: effectiveTotalBlocks,
                CumulativeBytesMoved: (priorCompletedBlocks + movedThisRun) * BlockSizeBytes,
                ActiveHeader: _activeHeader,
                HostFileSizeBytes: HostFileSizeBytes));

            faultInjectionHook?.Invoke("Stage2BeforeMiniJournalDelete");
            faultInjectionHook?.Invoke("Stage2BeforeMiniJournalCommit");

            // 5. Now that the new checkpoint is durable, delete the superseded mini-journal idempotently
            if (File.Exists(miniBatJournalPath))
            {
                File.Delete(miniBatJournalPath);
            }

            faultInjectionHook?.Invoke("Stage2AfterBatchCommitted");

            // 6. Check pause/cancel cleanly at committed batch boundary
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

        var truncatedTail = false;
        if (initialPlan.ProjectedHostFileSizeBytes < HostFileSizeBytes)
        {
            var alignedTargetLen = AlignUp(Math.Max(initialPlan.ProjectedHostFileSizeBytes, MinRequiredHostEndOffset), OneMiB);
            if (alignedTargetLen < HostFileSizeBytes)
            {
                // Persist Stage2TruncatingTail checkpoint BEFORE header rotate / SetLength so crash before or after is idempotent (SR-03 & SR-08)!
                onBeforeTailTruncate?.Invoke(alignedTargetLen);
                faultInjectionHook?.Invoke("Stage2BeforeTruncate");

                TruncateHostFileTail(
                    alignedTargetLen,
                    onBeforePreWriteHeaderRotate: onBeforePreWriteHeaderRotate,
                    onAfterPreWriteHeaderRotate: onAfterPreWriteHeaderRotate,
                    faultInjectionHook: faultInjectionHook);
                truncatedTail = true;

                faultInjectionHook?.Invoke("Stage2AfterTruncate");
            }
        }

        _ = transactionId;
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
        InvalidateAllReadCache();
        _header1 = ParseHeader(1, Header1Offset);
        _header2 = ParseHeader(2, Header2Offset);
        _activeHeader = SelectActiveHeader(_header1, _header2);

        ReadBatFromDisk(_bat);
        _batDirty = false;
        _dirtyBatSectors.Clear();
        _preWriteGuidBarrierApplied = false;
        _activeSessionLogGuid = Guid.Empty;
        _lastActiveLogEntryOffset = 0;
        _lastActiveLogEntryLength = 0;
    }

    private void SetBatEntry(int batIndex, ulong newValue)
    {
        if (_bat[batIndex] == newValue)
        {
            return;
        }
        _bat[batIndex] = newValue;
        _batDirty = true;
        _dirtyBatSectors.Add((batIndex * 8) / LogSectorSize);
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
                SetBatEntry(batIdx, 0);
            }
        }

        var newBatEntries = ComputeBatEntryCount(newPayloadBlocks, ChunkRatio, HasParent);
        for (var i = (int)newBatEntries; i < _bat.Length; i++)
        {
            if (_bat[i] != 0)
            {
                SetBatEntry(i, 0);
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
                SetBatEntry(move.BatEntryIndex, move.DestinationHostOffset | (ulong)VhdxBatPayloadState.FullyPresent);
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
                InvalidateAllReadCache();
                _stream.SetLength((long)compPlan.ProjectedHostFileSizeBytes);
                _stream.Flush(flushToDisk: true);
            }
        }
        else
        {
            CommitMetadataBatAndHeaders(newVirtualDiskSizeBytes, onBeforeRawFileOverwrite, onWalBarrier);
        }

        InvalidateAllReadCache();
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
        InvalidateAllReadCache();
    }

    public void FlushWithJournal(
        Action<ulong, byte[]>? onBeforeRawFileOverwrite,
        Action? onWalBarrier = null,
        Guid? explicitFileWriteGuid = null,
        Guid? explicitDataWriteGuid = null,
        Func<ulong, Guid>? logGuidProvider = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        EnsureWritable();
        FlushBatAndHeaders(
            onBeforeRawFileOverwrite,
            onWalBarrier,
            rotateDataWriteGuid: true,
            faultInjectionHook: null,
            explicitFileWriteGuid: explicitFileWriteGuid,
            explicitDataWriteGuid: explicitDataWriteGuid,
            logGuidProvider: logGuidProvider);
        InvalidateAllReadCache();
    }

    public void ReadRawHostFile(ulong hostOffset, Span<byte> destination)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ReadExactFile(hostOffset, destination);
    }

    /// <summary>
    /// Enforces [MS-VHDX] 2.2.2 pre-write GUID rotation barrier: rotates FileWriteGuid (and DataWriteGuid
    /// when guest-visible virtual contents change) and flushes dual Headers with independent single-slot
    /// disk barriers BEFORE the first payload mutation (SR-08).
    /// </summary>
    public void EnsurePreWriteGuidBarrier(
        bool dataContentChanging,
        Action<ulong, byte[]>? onBeforeRawFileOverwrite = null,
        Action? onWalBarrier = null,
        Guid? explicitFileWriteGuid = null,
        Action<string>? faultInjectionHook = null,
        Guid? explicitDataWriteGuid = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        EnsureWritable();
        if (_preWriteGuidBarrierApplied)
        {
            return;
        }

        if (onBeforeRawFileOverwrite is not null)
        {
            var oldH1 = new byte[HeaderChecksummedSize];
            ReadExactFile(Header1Offset, oldH1);
            onBeforeRawFileOverwrite(Header1Offset, oldH1);

            var oldH2 = new byte[HeaderChecksummedSize];
            ReadExactFile(Header2Offset, oldH2);
            onBeforeRawFileOverwrite(Header2Offset, oldH2);

            onWalBarrier?.Invoke();
        }

        var newFileWriteGuid = explicitFileWriteGuid is { } g && g != Guid.Empty ? g : Guid.NewGuid();
        var newDataWriteGuid = dataContentChanging
            ? (explicitDataWriteGuid is { } dg && dg != Guid.Empty ? dg : Guid.NewGuid())
            : _activeHeader.DataWriteGuid;
        WriteDualHeaders(newFileWriteGuid, newDataWriteGuid, Guid.Empty, faultInjectionHook);
        _preWriteGuidBarrierApplied = true;
    }

    private void CommitMetadataBatAndHeaders(
        ulong newVirtualDiskSizeBytes,
        Action<ulong, byte[]>? onBeforeRawFileOverwrite,
        Action? onWalBarrier,
        Action<string>? faultInjectionHook = null,
        Guid? explicitFileWriteGuid = null,
        Guid? explicitDataWriteGuid = null,
        Func<ulong, Guid>? logGuidProvider = null)
    {
        var dirtySectors = CollectDirtyBatSectors();

        // Build modified 4 KiB metadata sector for VirtualDiskSize
        var vdsSectorOffset = _virtualDiskSizeMetadataFileOffset & ~((ulong)LogSectorSize - 1);
        var vdsInSector = (int)(_virtualDiskSizeMetadataFileOffset - vdsSectorOffset);
        var vdsSector = new byte[LogSectorSize];
        ReadExactFile(vdsSectorOffset, vdsSector);
        BinaryPrimitives.WriteUInt64LittleEndian(vdsSector.AsSpan(vdsInSector, 8), newVirtualDiskSizeBytes);

        // Append VirtualDiskSize sector last so if multiple log transactions are required,
        // BAT updates land before or atomically alongside the new VirtualDiskSize.
        dirtySectors.Add(new VhdxLogSectorUpdate(vdsSectorOffset, vdsSector));

        CommitSectorsThroughVhdxLog(
            dirtySectors,
            rotateDataWriteGuid: true,
            onBeforeRawFileOverwrite,
            onWalBarrier,
            faultInjectionHook,
            explicitFileWriteGuid: explicitFileWriteGuid,
            explicitDataWriteGuid: explicitDataWriteGuid,
            logGuidProvider: logGuidProvider);

        _virtualDiskSizeBytes = newVirtualDiskSizeBytes;
        _batDirty = false;
        _dirtyBatSectors.Clear();
    }

    internal void FlushBatAndHeaders(
        Action<ulong, byte[]>? onBeforeRawFileOverwrite,
        Action? onWalBarrier,
        bool rotateDataWriteGuid = true,
        Action<string>? faultInjectionHook = null,
        Guid? explicitFileWriteGuid = null,
        Guid? explicitLogGuid = null,
        Guid? explicitDataWriteGuid = null,
        Func<ulong, Guid>? logGuidProvider = null,
        bool requireSingleLogTransaction = false,
        bool keepLogSessionActive = false)
    {
        var dirtySectors = CollectDirtyBatSectors();
        if (dirtySectors.Count > 0)
        {
            CommitSectorsThroughVhdxLog(
                dirtySectors,
                rotateDataWriteGuid,
                onBeforeRawFileOverwrite,
                onWalBarrier,
                faultInjectionHook,
                explicitFileWriteGuid,
                explicitLogGuid,
                explicitDataWriteGuid,
                logGuidProvider,
                requireSingleLogTransaction,
                keepLogSessionActive);
            _batDirty = false;
            _dirtyBatSectors.Clear();
            InvalidateAllReadCache();
            return;
        }

        if (_activeSessionLogGuid != Guid.Empty && !keepLogSessionActive)
        {
            RetireActiveLogSession(onBeforeRawFileOverwrite, onWalBarrier, faultInjectionHook);
            InvalidateAllReadCache();
            return;
        }

        // No dirty BAT sectors; flush any pending stream writes and rotate headers if needed.
        if (onBeforeRawFileOverwrite is not null)
        {
            var oldH1 = new byte[HeaderChecksummedSize];
            ReadExactFile(Header1Offset, oldH1);
            onBeforeRawFileOverwrite(Header1Offset, oldH1);

            var oldH2 = new byte[HeaderChecksummedSize];
            ReadExactFile(Header2Offset, oldH2);
            onBeforeRawFileOverwrite(Header2Offset, oldH2);

            onWalBarrier?.Invoke();
        }

        var newFileWriteGuid = explicitFileWriteGuid is { } g && g != Guid.Empty ? g : Guid.NewGuid();
        var newDataWriteGuid = rotateDataWriteGuid
            ? (explicitDataWriteGuid is { } dg && dg != Guid.Empty ? dg : Guid.NewGuid())
            : _activeHeader.DataWriteGuid;
        var preservedLogGuid = _activeSessionLogGuid != Guid.Empty ? _activeSessionLogGuid : Guid.Empty;
        WriteDualHeaders(newFileWriteGuid, newDataWriteGuid, preservedLogGuid, faultInjectionHook);
        InvalidateAllReadCache();
    }

    internal void CommitSectorUpdatesForTest(
        IReadOnlyList<VhdxLogSectorUpdate> updates,
        bool keepLogSessionActive = false,
        Action<string>? faultInjectionHook = null,
        Guid? explicitLogGuid = null,
        Guid? explicitFileWriteGuid = null,
        bool rotateDataWriteGuid = false)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        EnsureWritable();
        CommitSectorsThroughVhdxLog(
            updates,
            rotateDataWriteGuid: rotateDataWriteGuid,
            onBeforeRawFileOverwrite: null,
            onWalBarrier: null,
            faultInjectionHook: faultInjectionHook,
            explicitFileWriteGuid: explicitFileWriteGuid,
            explicitLogGuid: explicitLogGuid,
            keepLogSessionActive: keepLogSessionActive);
        InvalidateAllReadCache();
    }

    /// <summary>
    /// Unified retirement for an open persistent [MS-VHDX] redo log session: flushes dual headers
    /// with independent single-slot barriers setting LogGuid = Guid.Empty and advances
    /// <see cref="_logWriteCursor"/> past the retired terminator sector so subsequent sessions
    /// never overwrite the immediately preceding terminator slot (SR-08).
    /// </summary>
    public void RetireActiveLogSession(
        Action<ulong, byte[]>? onBeforeRawFileOverwrite = null,
        Action? onWalBarrier = null,
        Action<string>? faultInjectionHook = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        EnsureWritable();
        if (_activeSessionLogGuid == Guid.Empty)
        {
            return;
        }

        if (onBeforeRawFileOverwrite is not null)
        {
            var oldH1 = new byte[HeaderChecksummedSize];
            ReadExactFile(Header1Offset, oldH1);
            onBeforeRawFileOverwrite(Header1Offset, oldH1);

            var oldH2 = new byte[HeaderChecksummedSize];
            ReadExactFile(Header2Offset, oldH2);
            onBeforeRawFileOverwrite(Header2Offset, oldH2);

            onWalBarrier?.Invoke();
        }

        var logLength = _activeHeader.LogLength;
        WriteDualHeaders(
            _activeHeader.FileWriteGuid,
            _activeHeader.DataWriteGuid,
            Guid.Empty,
            faultInjectionHook,
            firstSlotFaultName: "VhdxLogAfterFirstHeaderSlotRetired");

        _activeSessionLogGuid = Guid.Empty;
        _lastActiveLogEntryOffset = 0;
        _lastActiveLogEntryLength = 0;
        if (logLength >= LogSectorSize)
        {
            // Advance past the retired terminator sector so a future session starts in an untouched ring slot.
            _logWriteCursor = (uint)(((ulong)_logWriteCursor + LogSectorSize) % logLength);
        }
    }

    /// <summary>
    /// Controlled probe helper (NEVER called by production write paths) to test on real Windows 11 vhdmp.sys
    /// whether activating a non-zero Header.LogGuid with no matching entry in the Log Region causes ERROR_FILE_CORRUPT.
    /// </summary>
    internal void WriteNonZeroLogGuidWithEmptyLogRegionForVhdmpProbeOnly(Guid logGuid)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        EnsureWritable();
        if (logGuid == Guid.Empty)
        {
            throw new ArgumentException("LogGuid must be non-zero.", nameof(logGuid));
        }
        var zeros = new byte[Math.Min(_activeHeader.LogLength, 64u * 1024u)];
        ulong remaining = _activeHeader.LogLength;
        ulong offset = _activeHeader.LogOffset;
        while (remaining > 0)
        {
            var chunk = (int)Math.Min((ulong)zeros.Length, remaining);
            WriteExactFile(offset, zeros.AsSpan(0, chunk));
            offset += (ulong)chunk;
            remaining -= (ulong)chunk;
        }
        _stream.Flush(flushToDisk: true);
        WriteDualHeaders(_activeHeader.FileWriteGuid, _activeHeader.DataWriteGuid, logGuid);
    }

    internal IReadOnlyList<int> GetDirtyBatSectorIndicesForTest() => _dirtyBatSectors.OrderBy(i => i).ToList();

    private List<VhdxLogSectorUpdate> CollectDirtyBatSectors()
    {
        var updates = new List<VhdxLogSectorUpdate>();
        if (!_batDirty && _dirtyBatSectors.Count == 0)
        {
            return updates;
        }

        // If _batDirty was set without explicit sector tracking, fall back to all sectors;
        // otherwise ONLY emit the exact modified 4 KiB BAT sectors (SR-11)!
        var sectorIndices = _dirtyBatSectors.Count > 0
            ? _dirtyBatSectors.OrderBy(s => s).ToList()
            : Enumerable.Range(0, (int)(_batRegionLength / LogSectorSize)).ToList();

        foreach (var secIdx in sectorIndices)
        {
            var fileOffset = checked(_batRegionOffset + (ulong)secIdx * LogSectorSize);
            var sectorBuf = new byte[LogSectorSize];
            var firstEntry = secIdx * (LogSectorSize / 8);
            var entriesInSector = Math.Min(LogSectorSize / 8, _bat.Length - firstEntry);
            for (var e = 0; e < entriesInSector; e++)
            {
                BinaryPrimitives.WriteUInt64LittleEndian(sectorBuf.AsSpan(e * 8, 8), _bat[firstEntry + e]);
            }
            updates.Add(new VhdxLogSectorUpdate(fileOffset, sectorBuf));
        }

        return updates;
    }

    /// <summary>
    /// Single-session persistent [MS-VHDX] circular ring-buffer Redo Log state machine (SR-08 &amp; R3-02):
    ///   - On a clean disk (ActiveHeader.LogGuid == Empty), writes the first complete CRC-32C entry + trailing
    ///     zero terminator and flushes BEFORE publishing the non-zero sessionLogGuid into dual headers via two
    ///     independent single-slot flushes (preventing any vhdmp.sys ERROR_FILE_CORRUPT window where Header.LogGuid
    ///     is non-zero while no matching entry exists).
    ///   - Across consecutive sub-batches or repeated commits in the same open write session (when keepLogSessionActive
    ///     is true or while iterating multi-batch updates), KEEPS the same active sessionLogGuid and advances
    ///     sequentially around the ring (_logWriteCursor, SequenceNumber++, Tail = entryRingOff): writes the NEW
    ///     trailing zero terminator + Flush(true) FIRST, then writes the new entry + Flush(true), then writes target
    ///     sectors + Flush(true) — eliminating repeated retire/overwrite/re-activate cycles while keeping the prior
    ///     valid entry 100% intact across every cut point!
    ///   - If a subsequent entry is too large to fit alongside the last active entry + terminator without overlap,
    ///     cleanly retires the active session first (two-step single-slot flushed LogGuid = Empty) before starting a
    ///     new session.
    ///   - Only retires LogGuid = Empty once at the end (or when caller calls <see cref="RetireActiveLogSession"/>).
    /// </summary>
    private void CommitSectorsThroughVhdxLog(
        IReadOnlyList<VhdxLogSectorUpdate> allUpdates,
        bool rotateDataWriteGuid,
        Action<ulong, byte[]>? onBeforeRawFileOverwrite,
        Action? onWalBarrier,
        Action<string>? faultInjectionHook = null,
        Guid? explicitFileWriteGuid = null,
        Guid? explicitLogGuid = null,
        Guid? explicitDataWriteGuid = null,
        Func<ulong, Guid>? logGuidProvider = null,
        bool requireSingleLogTransaction = false,
        bool keepLogSessionActive = false)
    {
        if (allUpdates.Count == 0)
        {
            return;
        }

        // SR-08 precondition 1: Refuse to write into the Log Region if an EXTERNAL unretired active log is present!
        if (_activeHeader.LogGuid != Guid.Empty && _activeHeader.LogGuid != _activeSessionLogGuid)
        {
            throw new InvalidOperationException(
                $"Cannot start a new [MS-VHDX] redo log transaction while ActiveHeader.LogGuid ({_activeHeader.LogGuid}) is non-zero; " +
                "replay and retire the pending log first (SR-08).");
        }

        // SR-08 precondition 2: host file length MUST already be 1 MiB aligned so FlushedFileOffset == HostFileSizeBytes.
        var currentHostLen = HostFileSizeBytes;
        if (currentHostLen < OneMiB || currentHostLen % OneMiB != 0)
        {
            throw new InvalidDataException(
                $"Cannot commit [MS-VHDX] redo log: host file length 0x{currentHostLen:X} is not 1 MiB aligned.");
        }

        var logLength = _activeHeader.LogLength;
        var maxDataSectorsPerTx = ComputeMaxDataSectorsForLogLength(logLength);
        if (maxDataSectorsPerTx < 1)
        {
            throw new InvalidDataException($"VHDX Log Region length ({logLength:N0} B) is too small for redo logging.");
        }

        if (requireSingleLogTransaction && allUpdates.Count > maxDataSectorsPerTx)
        {
            throw new InvalidOperationException(
                $"Single-transaction [MS-VHDX] redo log batch contains {allUpdates.Count} distinct 4 KiB sectors, " +
                $"exceeding log capacity {maxDataSectorsPerTx} for LogLength={logLength:N0} B (R3-02).");
        }

        var zeroTerm = new byte[LogSectorSize];
        var subBatchIdx = 0;
        var offset = 0;
        while (offset < allUpdates.Count)
        {
            var count = Math.Min(maxDataSectorsPerTx, allUpdates.Count - offset);
            var batch = new List<VhdxLogSectorUpdate>(count);
            for (var i = 0; i < count; i++)
            {
                batch.Add(allUpdates[offset + i]);
            }
            offset += count;

            var descSectors = (64 + 32 * batch.Count + LogSectorSize - 1) / LogSectorSize;
            var projectedEntryLen = checked((uint)((descSectors + batch.Count) * LogSectorSize));

            // If we have an active session log, ensure the new entry + terminator can advance along the ring
            // WITHOUT overwriting the immediately preceding active entry (so power loss mid-write always falls back
            // cleanly to the intact prior entry). If the new entry is too large (> logLength - prevEntryLen - 4K),
            // cleanly retire the active session first!
            if (_activeSessionLogGuid != Guid.Empty
                && (ulong)projectedEntryLen + LogSectorSize > (ulong)logLength - _lastActiveLogEntryLength)
            {
                // Dual headers were already pre-journaled when the active log session opened; do not write to a sealed mini-WAL!
                RetireActiveLogSession(onBeforeRawFileOverwrite: null, onWalBarrier: null, faultInjectionHook: faultInjectionHook);
            }

            var continuingActiveSession = _activeSessionLogGuid != Guid.Empty && _activeHeader.LogGuid == _activeSessionLogGuid;
            var preHeaderSeq = _activeHeader.SequenceNumber;
            Guid txLogGuid;
            if (continuingActiveSession)
            {
                txLogGuid = _activeSessionLogGuid;
            }
            else if (subBatchIdx == 0 && explicitLogGuid is { } eg && eg != Guid.Empty)
            {
                txLogGuid = eg;
            }
            else if (logGuidProvider is not null)
            {
                txLogGuid = logGuidProvider(preHeaderSeq);
                if (txLogGuid == Guid.Empty)
                {
                    throw new InvalidOperationException("logGuidProvider returned Guid.Empty for [MS-VHDX] redo log activation.");
                }
            }
            else
            {
                txLogGuid = Guid.NewGuid();
            }

            var logSeq = _nextVhdxLogSequenceNumber++;
            var flushedOff = HostFileSizeBytes;
            var lastOff = HostFileSizeBytes;
            var entryRingOff = _logWriteCursor % logLength;
            var logEntryBytes = BuildVhdxLogEntry(
                txLogGuid,
                logSeq,
                flushedOff,
                lastOff,
                batch,
                zeroRanges: null,
                tailOffsetInLogRegion: entryRingOff);
            var entryLen = (uint)logEntryBytes.Length;
            var terminatorRingOff = (uint)(((ulong)entryRingOff + entryLen) % logLength);

            var newFileWriteGuid = explicitFileWriteGuid is { } efg && efg != Guid.Empty
                ? efg
                : (continuingActiveSession ? _activeHeader.FileWriteGuid : Guid.NewGuid());
            var newDataWriteGuid = rotateDataWriteGuid
                ? (explicitDataWriteGuid is { } edg && edg != Guid.Empty ? edg : Guid.NewGuid())
                : _activeHeader.DataWriteGuid;
            var needHeaderUpdateWhileActive = continuingActiveSession
                && (newFileWriteGuid != _activeHeader.FileWriteGuid || newDataWriteGuid != _activeHeader.DataWriteGuid);

            // 1. Pre-journal all affected host bytes into external UndoJournal (if active) BEFORE mutating disk
            if (onBeforeRawFileOverwrite is not null)
            {
                var ringPreLen = (uint)Math.Min((ulong)entryLen + LogSectorSize, logLength);
                PreJournalRingSpan(entryRingOff, ringPreLen, logLength, onBeforeRawFileOverwrite);

                if (!continuingActiveSession || needHeaderUpdateWhileActive)
                {
                    var oldH1 = new byte[HeaderChecksummedSize];
                    ReadExactFile(Header1Offset, oldH1);
                    onBeforeRawFileOverwrite(Header1Offset, oldH1);

                    var oldH2 = new byte[HeaderChecksummedSize];
                    ReadExactFile(Header2Offset, oldH2);
                    onBeforeRawFileOverwrite(Header2Offset, oldH2);
                }

                foreach (var upd in batch)
                {
                    var oldTarget = new byte[LogSectorSize];
                    ReadExactFile(upd.FileOffset, oldTarget);
                    onBeforeRawFileOverwrite(upd.FileOffset, oldTarget);
                }

                onWalBarrier?.Invoke();
            }

            if (!continuingActiveSession)
            {
                // 2A. First entry of session: write valid Log Entry + trailing zero terminator and Flush(true)
                //     while Header.LogGuid == Empty (guarantees vhdmp.sys NEVER sees non-zero LogGuid with empty log!).
                WriteRingBytes(entryRingOff, logEntryBytes, logLength);
                WriteExactFile(checked(_activeHeader.LogOffset + terminatorRingOff), zeroTerm);
                _stream.Flush(flushToDisk: true);
                OnLogEntryWrittenForTest?.Invoke(entryRingOff, entryLen, logSeq, txLogGuid);
                faultInjectionHook?.Invoke("VhdxLogAfterEntryWrittenBeforeActivate");

                // 3A. Activate sessionLogGuid via two independent single-slot header flushes
                WriteDualHeaders(
                    newFileWriteGuid,
                    newDataWriteGuid,
                    txLogGuid,
                    faultInjectionHook,
                    firstSlotFaultName: "VhdxLogAfterFirstHeaderSlotActivated");
                _activeSessionLogGuid = txLogGuid;

                faultInjectionHook?.Invoke("AfterVhdxLogHeaderActivated");
            }
            else
            {
                // 2B. Subsequent entry in SAME active sessionLogGuid:
                //     Write NEW trailing zero terminator + Flush(true) FIRST (leaving prior entry & old terminator intact),
                //     THEN write the new sequential entry (SequenceNumber++, Tail = entryRingOff) + Flush(true)!
                WriteExactFile(checked(_activeHeader.LogOffset + terminatorRingOff), zeroTerm);
                _stream.Flush(flushToDisk: true);

                WriteRingBytes(entryRingOff, logEntryBytes, logLength);
                _stream.Flush(flushToDisk: true);
                OnLogEntryWrittenForTest?.Invoke(entryRingOff, entryLen, logSeq, txLogGuid);
                faultInjectionHook?.Invoke("VhdxLogAfterSubsequentRingAdvance");

                if (needHeaderUpdateWhileActive)
                {
                    WriteDualHeaders(newFileWriteGuid, newDataWriteGuid, txLogGuid, faultInjectionHook);
                }
            }

            // 4. Apply every target 4 KiB sector to its destination offset in the VHDX and Flush(true)
            foreach (var upd in batch)
            {
                WriteExactFile(upd.FileOffset, upd.Sector4K);
            }
            _stream.Flush(flushToDisk: true);

            // 5. Advance circular ring state without retiring until all batches / session complete!
            _lastActiveLogEntryOffset = entryRingOff;
            _lastActiveLogEntryLength = entryLen;
            _logWriteCursor = terminatorRingOff;
            subBatchIdx++;
        }

        // 6. Unified single retirement once all sub-batches are durable (unless caller holds session open).
        //    Dual headers were already pre-journaled in step 1 before activation (and sealed for mini-WALs).
        if (!keepLogSessionActive && _activeSessionLogGuid != Guid.Empty)
        {
            RetireActiveLogSession(onBeforeRawFileOverwrite: null, onWalBarrier: null, faultInjectionHook: faultInjectionHook);
        }
    }

    private void PreJournalRingSpan(uint ringStart, uint totalBytes, uint logLength, Action<ulong, byte[]> onBeforeRawFileOverwrite)
    {
        var firstPart = (uint)Math.Min((ulong)totalBytes, logLength - ringStart);
        if (firstPart > 0)
        {
            var buf1 = new byte[firstPart];
            ReadExactFile(checked(_activeHeader.LogOffset + ringStart), buf1);
            onBeforeRawFileOverwrite(checked(_activeHeader.LogOffset + ringStart), buf1);
        }
        var secondPart = totalBytes - firstPart;
        if (secondPart > 0)
        {
            var buf2 = new byte[secondPart];
            ReadExactFile(_activeHeader.LogOffset, buf2);
            onBeforeRawFileOverwrite(_activeHeader.LogOffset, buf2);
        }
    }

    private void WriteRingBytes(uint ringStart, ReadOnlySpan<byte> data, uint logLength)
    {
        var firstPart = (int)Math.Min((ulong)data.Length, logLength - ringStart);
        if (firstPart > 0)
        {
            WriteExactFile(checked(_activeHeader.LogOffset + ringStart), data.Slice(0, firstPart));
        }
        if (firstPart < data.Length)
        {
            WriteExactFile(_activeHeader.LogOffset, data.Slice(firstPart));
        }
    }

    internal static int ComputeMaxDataSectorsForLogLength(uint logLengthBytes)
    {
        if (logLengthBytes < 3 * LogSectorSize)
        {
            return 0;
        }

        // Reserve 1 sector for clean zero terminator so log replay terminates deterministically.
        var usableSectors = (int)(logLengthBytes / LogSectorSize) - 1;
        var maxData = 0;
        for (var n = usableSectors - 1; n >= 1; n--)
        {
            var descSectors = (64 + 32 * n + LogSectorSize - 1) / LogSectorSize;
            if (descSectors + n <= usableSectors)
            {
                maxData = n;
                break;
            }
        }
        return maxData;
    }

    /// <summary>
    /// Encodes a single [MS-VHDX] 2.3 compliant Log Entry ("loge" header + "desc" descriptors + "data" sectors + CRC-32C).
    /// </summary>
    public static byte[] BuildVhdxLogEntry(
        Guid logGuid,
        ulong logSequenceNumber,
        ulong flushedFileOffset,
        ulong lastFileOffset,
        IReadOnlyList<VhdxLogSectorUpdate> sectors)
        => BuildVhdxLogEntry(
            logGuid,
            logSequenceNumber,
            flushedFileOffset,
            lastFileOffset,
            sectors,
            zeroRanges: null,
            tailOffsetInLogRegion: 0u);

    /// <summary>
    /// Encodes a [MS-VHDX] 2.3 compliant Log Entry supporting both Data Descriptors ("desc"),
    /// Zero Descriptors ("zero"), and an arbitrary circular-ring Tail offset.
    /// </summary>
    public static byte[] BuildVhdxLogEntry(
        Guid logGuid,
        ulong logSequenceNumber,
        ulong flushedFileOffset,
        ulong lastFileOffset,
        IReadOnlyList<VhdxLogSectorUpdate>? sectors,
        IReadOnlyList<VhdxLogZeroRange>? zeroRanges,
        uint tailOffsetInLogRegion = 0u)
    {
        var dataList = sectors ?? Array.Empty<VhdxLogSectorUpdate>();
        var zeroList = zeroRanges ?? Array.Empty<VhdxLogZeroRange>();
        var ordered = new List<VhdxLogDescriptor>(dataList.Count + zeroList.Count);
        foreach (var s in dataList)
        {
            ordered.Add(new VhdxLogDescriptor(VhdxLogDescriptorKind.Data, s.FileOffset, LogSectorSize, s.Sector4K));
        }
        foreach (var z in zeroList)
        {
            ordered.Add(new VhdxLogDescriptor(VhdxLogDescriptorKind.Zero, z.FileOffset, z.ZeroLength, null));
        }
        return BuildVhdxLogEntry(logGuid, logSequenceNumber, flushedFileOffset, lastFileOffset, ordered, tailOffsetInLogRegion);
    }

    /// <summary>
    /// Encodes a [MS-VHDX] 2.3 compliant Log Entry preserving the exact caller-supplied descriptor ordering
    /// for interleaved Data ("desc") and Zero ("zero") descriptors (R3-01).
    /// </summary>
    public static byte[] BuildVhdxLogEntry(
        Guid logGuid,
        ulong logSequenceNumber,
        ulong flushedFileOffset,
        ulong lastFileOffset,
        IReadOnlyList<VhdxLogDescriptor> orderedDescriptors,
        uint tailOffsetInLogRegion = 0u)
    {
        ArgumentNullException.ThrowIfNull(orderedDescriptors);
        if (logGuid == Guid.Empty) throw new ArgumentException("LogGuid must be non-zero.", nameof(logGuid));
        if (logSequenceNumber == 0) throw new ArgumentOutOfRangeException(nameof(logSequenceNumber), "Log sequence number must be >= 1.");
        if ((tailOffsetInLogRegion & (LogSectorSize - 1)) != 0)
        {
            throw new ArgumentOutOfRangeException(nameof(tailOffsetInLogRegion), "Log tail offset must be 4096-byte aligned.");
        }
        if (flushedFileOffset % OneMiB != 0 || lastFileOffset % OneMiB != 0 || flushedFileOffset > lastFileOffset)
        {
            throw new ArgumentOutOfRangeException(nameof(flushedFileOffset), "FlushedFileOffset and LastFileOffset must be 1 MiB aligned with FlushedFileOffset <= LastFileOffset.");
        }

        var totalDescCount = orderedDescriptors.Count;
        var dataCount = 0;
        for (var i = 0; i < totalDescCount; i++)
        {
            if (orderedDescriptors[i].Kind == VhdxLogDescriptorKind.Data)
            {
                dataCount++;
            }
        }

        var descSectors = (64 + 32 * totalDescCount + LogSectorSize - 1) / LogSectorSize;
        var totalEntryBytes = checked((descSectors + dataCount) * LogSectorSize);
        var buf = new byte[totalEntryBytes];

        // 1. VHDX_LOG_ENTRY_HEADER (64 bytes)
        LogEntrySignature.CopyTo(buf.AsSpan(0, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(8, 4), (uint)totalEntryBytes);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(12, 4), tailOffsetInLogRegion);
        BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(16, 8), logSequenceNumber);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(24, 4), (uint)totalDescCount);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(28, 4), 0u); // Reserved
        logGuid.TryWriteBytes(buf.AsSpan(32, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(48, 8), flushedFileOffset);
        BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(56, 8), lastFileOffset);

        var seqHigh = (uint)(logSequenceNumber >> 32);
        var seqLow = (uint)(logSequenceNumber & 0xFFFF_FFFFu);

        // 2. Emit descriptors in EXACT caller order while appending Data Sectors sequentially
        var dataIdx = 0;
        for (var i = 0; i < totalDescCount; i++)
        {
            var desc = orderedDescriptors[i];
            var descOff = 64 + i * 32;
            if (desc.Kind == VhdxLogDescriptorKind.Data)
            {
                if (desc.Sector4K is null || desc.Sector4K.Length != LogSectorSize || desc.ByteLength != LogSectorSize || (desc.FileOffset & (LogSectorSize - 1)) != 0)
                {
                    throw new ArgumentException($"Log data descriptor {i} must be 4096 bytes at a 4096-byte aligned FileOffset (got len={desc.Sector4K?.Length ?? 0}, off=0x{desc.FileOffset:X}).");
                }

                LogDescSignature.CopyTo(buf.AsSpan(descOff + 0, 4));
                desc.Sector4K.AsSpan(4092, 4).CopyTo(buf.AsSpan(descOff + 4, 4)); // TrailingBytes
                desc.Sector4K.AsSpan(0, 8).CopyTo(buf.AsSpan(descOff + 8, 8));    // LeadingBytes
                BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(descOff + 16, 8), desc.FileOffset);
                BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(descOff + 24, 8), logSequenceNumber);

                var dataOff = (descSectors + dataIdx) * LogSectorSize;
                LogDataSignature.CopyTo(buf.AsSpan(dataOff + 0, 4));
                BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(dataOff + 4, 4), seqHigh);
                desc.Sector4K.AsSpan(8, 4084).CopyTo(buf.AsSpan(dataOff + 8, 4084));
                BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(dataOff + 4092, 4), seqLow);
                dataIdx++;
            }
            else if (desc.Kind == VhdxLogDescriptorKind.Zero)
            {
                if (desc.ByteLength == 0 || (desc.ByteLength & (LogSectorSize - 1)) != 0 || (desc.FileOffset & (LogSectorSize - 1)) != 0)
                {
                    throw new ArgumentException($"Log zero descriptor {i} must have positive 4096-byte aligned offset and length.");
                }

                LogZeroSignature.CopyTo(buf.AsSpan(descOff + 0, 4));
                BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(descOff + 4, 4), 0u); // Reserved
                BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(descOff + 8, 8), desc.ByteLength);
                BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(descOff + 16, 8), desc.FileOffset);
                BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(descOff + 24, 8), logSequenceNumber);
            }
            else
            {
                throw new ArgumentOutOfRangeException(nameof(orderedDescriptors), $"Unsupported log descriptor kind {desc.Kind}.");
            }
        }

        // 3. Full-entry CRC-32C checksum over totalEntryBytes (with checksum field at [4..7] zeroed)
        var crc = VhdxChecksums.ComputeStructureChecksum(buf);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(4, 4), crc);
        return buf;
    }

    /// <summary>
    /// Parses and validates the active [MS-VHDX] 2.3.4 circular ring-buffer Redo Log sequence
    /// matching ActiveHeader.LogGuid, supporting wrapped entries, candidate Tail selection,
    /// Data Descriptors ("desc"), Zero Descriptors ("zero"), and file-length invariants (SR-08).
    /// </summary>
    public IReadOnlyList<VhdxParsedLogEntry> ParsePendingLogEntries()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!HasPendingLog || _activeHeader.LogLength < OneMiB || (_activeHeader.LogLength % OneMiB) != 0)
        {
            return [];
        }

        var logRegion = new byte[_activeHeader.LogLength];
        ReadExactFile(_activeHeader.LogOffset, logRegion);

        var logLen = logRegion.Length;
        var activeGuid = _activeHeader.LogGuid;

        // Pre-parse every valid log entry header/body starting at any 4 KiB-aligned ring offset.
        var entryByOffset = new Dictionary<int, VhdxParsedLogEntry>();
        for (var pos = 0; pos < logLen; pos += LogSectorSize)
        {
            if (TryParseRingLogEntry(logRegion, pos, activeGuid, out var parsed))
            {
                entryByOffset[pos] = parsed;
            }
        }

        if (entryByOffset.Count == 0)
        {
            return [];
        }

        // [MS-VHDX] 2.3.4: Find all valid candidate active sequences [candidateTail .. head] where:
        // - entries are contiguous modulo LogLength without wrapping over candidateTail;
        // - SequenceNumber increments strictly by +1 across consecutive entries;
        // - head.Tail == candidateTail.
        // Select the valid active sequence whose head has the highest SequenceNumber.
        List<VhdxParsedLogEntry>? bestSequence = null;
        ulong bestHeadSeq = 0;

        foreach (var candidateTail in entryByOffset.Keys)
        {
            var chain = new List<VhdxParsedLogEntry>();
            var curOff = candidateTail;
            ulong consumedBytes = 0;
            ulong expectedSeq = 0;

            while (entryByOffset.TryGetValue(curOff, out var entry))
            {
                if (consumedBytes + entry.EntryLength > (ulong)logLen)
                {
                    break;
                }
                if (chain.Count > 0 && entry.SequenceNumber != expectedSeq)
                {
                    break;
                }

                chain.Add(entry);
                consumedBytes += entry.EntryLength;
                expectedSeq = entry.SequenceNumber + 1;

                if (entry.Tail == (uint)candidateTail && entry.SequenceNumber >= bestHeadSeq)
                {
                    bestHeadSeq = entry.SequenceNumber;
                    bestSequence = new List<VhdxParsedLogEntry>(chain);
                }

                curOff = (int)(((ulong)curOff + entry.EntryLength) % (ulong)logLen);
                if (curOff == candidateTail)
                {
                    break;
                }
            }
        }

        return bestSequence ?? (IReadOnlyList<VhdxParsedLogEntry>)[];
    }

    private static bool TryParseRingLogEntry(
        ReadOnlySpan<byte> logRegion,
        int ringOffset,
        Guid expectedLogGuid,
        out VhdxParsedLogEntry parsed)
    {
        parsed = null!;
        var logLen = logRegion.Length;
        if (ringOffset < 0 || (ringOffset & (LogSectorSize - 1)) != 0 || ringOffset + 64 > logLen)
        {
            return false;
        }

        var hdr = logRegion.Slice(ringOffset, 64);
        if (!hdr.Slice(0, 4).SequenceEqual(LogEntrySignature))
        {
            return false;
        }

        var storedCrc = BinaryPrimitives.ReadUInt32LittleEndian(hdr.Slice(4, 4));
        var entryLen = BinaryPrimitives.ReadUInt32LittleEndian(hdr.Slice(8, 4));
        var tail = BinaryPrimitives.ReadUInt32LittleEndian(hdr.Slice(12, 4));
        var seq = BinaryPrimitives.ReadUInt64LittleEndian(hdr.Slice(16, 8));
        var descCount = BinaryPrimitives.ReadUInt32LittleEndian(hdr.Slice(24, 4));
        var reserved = BinaryPrimitives.ReadUInt32LittleEndian(hdr.Slice(28, 4));
        var entryGuid = new Guid(hdr.Slice(32, 16));
        var flushedOff = BinaryPrimitives.ReadUInt64LittleEndian(hdr.Slice(48, 8));
        var lastOff = BinaryPrimitives.ReadUInt64LittleEndian(hdr.Slice(56, 8));

        if (entryGuid != expectedLogGuid
            || seq == 0
            || reserved != 0
            || entryLen < LogSectorSize
            || (entryLen & (LogSectorSize - 1)) != 0
            || entryLen > (uint)logLen
            || tail >= (uint)logLen
            || (tail & (LogSectorSize - 1)) != 0
            || flushedOff % OneMiB != 0
            || lastOff % OneMiB != 0
            || flushedOff > lastOff)
        {
            return false;
        }

        // Linearize entry bytes across circular ring wrap boundary
        var entryBuf = new byte[entryLen];
        var firstPart = Math.Min((int)entryLen, logLen - ringOffset);
        logRegion.Slice(ringOffset, firstPart).CopyTo(entryBuf.AsSpan(0, firstPart));
        if (firstPart < (int)entryLen)
        {
            logRegion.Slice(0, (int)entryLen - firstPart).CopyTo(entryBuf.AsSpan(firstPart));
        }

        var computedCrc = VhdxChecksums.ComputeStructureChecksum(entryBuf);
        if (storedCrc != computedCrc)
        {
            return false;
        }

        long descHeaderBytes;
        try
        {
            descHeaderBytes = checked(64L + 32L * descCount);
        }
        catch (OverflowException)
        {
            return false;
        }
        var descSectorsLong = (descHeaderBytes + LogSectorSize - 1) / LogSectorSize;
        if (descSectorsLong * LogSectorSize > entryLen)
        {
            return false;
        }

        var descSectors = (int)descSectorsLong;
        var seqHigh = (uint)(seq >> 32);
        var seqLow = (uint)(seq & 0xFFFF_FFFFu);
        var sectors = new List<VhdxLogSectorUpdate>();
        var zeroRanges = new List<VhdxLogZeroRange>();
        var descriptors = new List<VhdxLogDescriptor>((int)descCount);
        var dataSectorIndex = 0;

        for (var i = 0; i < (int)descCount; i++)
        {
            var dOff = 64 + i * 32;
            var dSig = entryBuf.AsSpan(dOff, 4);
            var dSeq = BinaryPrimitives.ReadUInt64LittleEndian(entryBuf.AsSpan(dOff + 24, 8));
            if (dSeq != seq)
            {
                return false;
            }

            if (dSig.SequenceEqual(LogDescSignature))
            {
                var dataOff = checked((descSectors + dataSectorIndex) * LogSectorSize);
                if (dataOff + LogSectorSize > (int)entryLen)
                {
                    return false;
                }
                var dataSpan = entryBuf.AsSpan(dataOff, LogSectorSize);
                if (!dataSpan.Slice(0, 4).SequenceEqual(LogDataSignature)
                    || BinaryPrimitives.ReadUInt32LittleEndian(dataSpan.Slice(4, 4)) != seqHigh
                    || BinaryPrimitives.ReadUInt32LittleEndian(dataSpan.Slice(4092, 4)) != seqLow)
                {
                    return false;
                }

                var targetOff = BinaryPrimitives.ReadUInt64LittleEndian(entryBuf.AsSpan(dOff + 16, 8));
                if ((targetOff & (LogSectorSize - 1)) != 0 || targetOff > ulong.MaxValue - LogSectorSize)
                {
                    return false;
                }

                var reconstructed = new byte[LogSectorSize];
                entryBuf.AsSpan(dOff + 8, 8).CopyTo(reconstructed.AsSpan(0, 8));
                dataSpan.Slice(8, 4084).CopyTo(reconstructed.AsSpan(8, 4084));
                entryBuf.AsSpan(dOff + 4, 4).CopyTo(reconstructed.AsSpan(4092, 4));
                sectors.Add(new VhdxLogSectorUpdate(targetOff, reconstructed));
                descriptors.Add(new VhdxLogDescriptor(VhdxLogDescriptorKind.Data, targetOff, LogSectorSize, reconstructed));
                dataSectorIndex++;
            }
            else if (dSig.SequenceEqual(LogZeroSignature))
            {
                var reservedZero = BinaryPrimitives.ReadUInt32LittleEndian(entryBuf.AsSpan(dOff + 4, 4));
                var zeroLen = BinaryPrimitives.ReadUInt64LittleEndian(entryBuf.AsSpan(dOff + 8, 8));
                var targetOff = BinaryPrimitives.ReadUInt64LittleEndian(entryBuf.AsSpan(dOff + 16, 8));
                if (reservedZero != 0 || zeroLen == 0 || (zeroLen & (LogSectorSize - 1)) != 0 || (targetOff & (LogSectorSize - 1)) != 0 || zeroLen > ulong.MaxValue - targetOff)
                {
                    return false;
                }
                zeroRanges.Add(new VhdxLogZeroRange(targetOff, zeroLen));
                descriptors.Add(new VhdxLogDescriptor(VhdxLogDescriptorKind.Zero, targetOff, zeroLen, null));
            }
            else
            {
                return false;
            }
        }

        if (checked((descSectors + dataSectorIndex) * LogSectorSize) != (int)entryLen)
        {
            return false;
        }

        parsed = new VhdxParsedLogEntry(
            LogRegionOffset: (ulong)ringOffset,
            EntryLength: entryLen,
            Tail: tail,
            SequenceNumber: seq,
            LogGuid: entryGuid,
            FlushedFileOffset: flushedOff,
            LastFileOffset: lastOff,
            IsChecksumValid: true,
            Sectors: sectors,
            ZeroRanges: zeroRanges,
            Descriptors: descriptors);
        return true;
    }

    /// <summary>
    /// Independently parses and replays an active [MS-VHDX] Redo Log (when ActiveHeader.LogGuid != 0),
    /// enforcing ring-buffer Tail selection, strict descriptor-order replay for interleaved Data/Zero descriptors,
    /// rejection of overlapping target ranges within an entry (R3-01), FlushedFileOffset/LastFileOffset
    /// file-length invariants, and two-step single-slot flushed LogGuid retirement (SR-08).
    /// </summary>
    public static int ReplayPendingVhdxLog(string vhdxPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(vhdxPath);
        var fullPath = Path.GetFullPath(vhdxPath);
        using var stream = new FileStream(fullPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None, 1024 * 1024, FileOptions.RandomAccess);
        using var disk = new VhdxRawDisk(fullPath, stream, isReadOnly: false);
        if (!disk.HasPendingLog)
        {
            return 0;
        }

        var entries = disk.ParsePendingLogEntries();
        if (entries.Count == 0 || entries.Any(e => !e.IsChecksumValid))
        {
            throw new InvalidDataException($"VHDX '{fullPath}' has an active LogGuid={disk.ActiveHeader.LogGuid} with no valid active redo log sequence.");
        }

        var ordered = entries.OrderBy(e => e.SequenceNumber).ToList();
        var headEntry = ordered[^1];

        // [MS-VHDX] 2.3.4 file length constraints:
        // Current file size MUST be >= head.FlushedFileOffset; replay may extend up to head.LastFileOffset.
        if (disk.HostFileSizeBytes < headEntry.FlushedFileOffset)
        {
            throw new InvalidDataException(
                $"VHDX '{fullPath}' host length ({disk.HostFileSizeBytes:N0} B) is smaller than active redo log FlushedFileOffset ({headEntry.FlushedFileOffset:N0} B); refusing unsafe replay.");
        }

        var replayFileCeiling = Math.Max(disk.HostFileSizeBytes, headEntry.LastFileOffset);
        foreach (var entry in ordered)
        {
            if (entry.FlushedFileOffset > headEntry.LastFileOffset || entry.LastFileOffset > replayFileCeiling)
            {
                throw new InvalidDataException(
                    $"VHDX '{fullPath}' redo log entry seq={entry.SequenceNumber} has file offsets exceeding replay ceiling 0x{replayFileCeiling:X}.");
            }

            var entryDescs = GetOrderedDescriptors(entry);
            var ranges = new List<(ulong Start, ulong End)>(entryDescs.Count);
            foreach (var desc in entryDescs)
            {
                if (desc.ByteLength == 0
                    || (desc.ByteLength & (LogSectorSize - 1)) != 0
                    || (desc.FileOffset & (LogSectorSize - 1)) != 0
                    || desc.FileOffset < OneMiB
                    || desc.FileOffset > replayFileCeiling
                    || desc.ByteLength > replayFileCeiling - desc.FileOffset)
                {
                    throw new InvalidDataException(
                        $"VHDX '{fullPath}' redo log {desc.Kind} descriptor [0x{desc.FileOffset:X}+0x{desc.ByteLength:X}] lies outside valid replay bounds [0x{OneMiB:X}..0x{replayFileCeiling:X}].");
                }
                ranges.Add((desc.FileOffset, checked(desc.FileOffset + desc.ByteLength)));
            }

            // R3-01: Reject overlapping target ranges within a single log entry BEFORE mutating any byte on disk!
            ranges.Sort((a, b) =>
            {
                var cmp = a.Start.CompareTo(b.Start);
                return cmp != 0 ? cmp : a.End.CompareTo(b.End);
            });
            for (var i = 1; i < ranges.Count; i++)
            {
                if (ranges[i - 1].End > ranges[i].Start)
                {
                    throw new InvalidDataException(
                        $"VHDX '{fullPath}' redo log entry seq={entry.SequenceNumber} contains overlapping descriptor target ranges " +
                        $"[0x{ranges[i - 1].Start:X}..0x{ranges[i - 1].End:X}) and [0x{ranges[i].Start:X}..0x{ranges[i].End:X}); refusing unsafe replay (R3-01).");
                }
            }
        }

        if (replayFileCeiling > disk.HostFileSizeBytes)
        {
            disk.InvalidateAllReadCache();
            stream.SetLength(checked((long)replayFileCeiling));
        }

        // R3-01: Replay descriptors in EXACT original entry order (never regroup Data before Zero!).
        var replayedOps = 0;
        byte[]? zeroBuf = null;
        foreach (var entry in ordered)
        {
            foreach (var desc in GetOrderedDescriptors(entry))
            {
                if (desc.Kind == VhdxLogDescriptorKind.Data)
                {
                    disk.WriteExactFile(desc.FileOffset, desc.Sector4K!);
                    replayedOps++;
                }
                else
                {
                    zeroBuf ??= new byte[64 * 1024];
                    ulong written = 0;
                    while (written < desc.ByteLength)
                    {
                        var chunk = (int)Math.Min((ulong)zeroBuf.Length, desc.ByteLength - written);
                        disk.WriteExactFile(desc.FileOffset + written, zeroBuf.AsSpan(0, chunk));
                        written += (ulong)chunk;
                    }
                    replayedOps++;
                }
            }
        }
        stream.Flush(flushToDisk: true);

        // Two-step single-slot flushed retirement of LogGuid -> Guid.Empty
        disk.WriteDualHeaders(disk.ActiveHeader.FileWriteGuid, disk.ActiveHeader.DataWriteGuid, Guid.Empty);
        return replayedOps;
    }

    private static IReadOnlyList<VhdxLogDescriptor> GetOrderedDescriptors(VhdxParsedLogEntry entry)
    {
        if (entry.Descriptors is not null)
        {
            return entry.Descriptors;
        }

        var fallback = new List<VhdxLogDescriptor>(entry.Sectors.Count + (entry.ZeroRanges?.Count ?? 0));
        foreach (var s in entry.Sectors)
        {
            fallback.Add(new VhdxLogDescriptor(VhdxLogDescriptorKind.Data, s.FileOffset, LogSectorSize, s.Sector4K));
        }
        if (entry.ZeroRanges is not null)
        {
            foreach (var z in entry.ZeroRanges)
            {
                fallback.Add(new VhdxLogDescriptor(VhdxLogDescriptorKind.Zero, z.FileOffset, z.ZeroLength, null));
            }
        }
        return fallback;
    }

    /// <summary>
    /// Strict [MS-VHDX] Updating the Headers two-step single-slot flush protocol (SR-08):
    ///   Step 1: Write ONLY the currently inactive Header slot with seq = active.Seq + 1, then Flush(true)!
    ///   Step 2: Only AFTER the inactive slot is durably persisted on disk, write the former active slot
    ///           with seq = active.Seq + 2, then Flush(true)!
    /// Guarantees that at EVERY possible power-loss instant at least one intact, CRC-valid Header exists.
    /// </summary>
    private void WriteDualHeaders(
        Guid fileWriteGuid,
        Guid dataWriteGuid,
        Guid logGuid,
        Action<string>? faultInjectionHook = null,
        string? firstSlotFaultName = null)
    {
        var firstSlot = _activeHeader.SlotIndex == 1 ? 2 : 1;
        var secondSlot = _activeHeader.SlotIndex;

        var baseTemplate = new byte[HeaderChecksummedSize];
        ReadExactFile(_activeHeader.FileOffset, baseTemplate);

        var seq1 = checked(_activeHeader.SequenceNumber + 1);
        var seq2 = checked(_activeHeader.SequenceNumber + 2);

        // Step 1: Persist inactive slot independently FIRST
        WriteUpdatedHeaderSlotFromTemplate(baseTemplate, firstSlot, seq1, fileWriteGuid, dataWriteGuid, logGuid);
        _stream.Flush(flushToDisk: true);
        OnHeaderSlotFlushedForTest?.Invoke(firstSlot, seq1, fileWriteGuid, dataWriteGuid, logGuid);
        faultInjectionHook?.Invoke("AfterFirstHeaderSlotFlushed");
        if (!string.IsNullOrEmpty(firstSlotFaultName))
        {
            faultInjectionHook?.Invoke(firstSlotFaultName);
        }

        // Step 2: Persist former active slot ONLY AFTER Step 1 is durable
        WriteUpdatedHeaderSlotFromTemplate(baseTemplate, secondSlot, seq2, fileWriteGuid, dataWriteGuid, logGuid);
        _stream.Flush(flushToDisk: true);
        OnHeaderSlotFlushedForTest?.Invoke(secondSlot, seq2, fileWriteGuid, dataWriteGuid, logGuid);

        _header1 = ParseHeader(1, Header1Offset);
        _header2 = ParseHeader(2, Header2Offset);
        _activeHeader = SelectActiveHeader(_header1, _header2);
    }

    private void WriteUpdatedHeaderSlotFromTemplate(
        ReadOnlySpan<byte> baseTemplate,
        int slotIndex,
        ulong sequenceNumber,
        Guid fileWriteGuid,
        Guid dataWriteGuid,
        Guid logGuid)
    {
        var offset = slotIndex == 1 ? Header1Offset : Header2Offset;
        var buf = new byte[HeaderChecksummedSize];
        baseTemplate.CopyTo(buf);

        HeaderSignature.CopyTo(buf.AsSpan(0, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(4, 4), 0);
        BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(8, 8), sequenceNumber);
        fileWriteGuid.TryWriteBytes(buf.AsSpan(16, 16));
        dataWriteGuid.TryWriteBytes(buf.AsSpan(32, 16));
        logGuid.TryWriteBytes(buf.AsSpan(48, 16));

        var checksum = VhdxChecksums.ComputeStructureChecksum(buf);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(4, 4), checksum);
        WriteExactFile(offset, buf);
    }

    private ulong AllocateNewHostBlock()
    {
        var currentEnd = (ulong)_stream.Length;
        var alignedStart = AlignUp(currentEnd, OneMiB);
        var newEnd = alignedStart + BlockSizeBytes;

        InvalidateReadCacheRange(currentEnd & ReadCacheBlockMask, newEnd - (currentEnd & ReadCacheBlockMask));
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

        // SR-10: [MS-VHDX] 2.6.1 Metadata Table Header reserved bytes [8..9] and [12..31] MUST be 0.
        var headerReservedNonZero = tableBuf[8] != 0 || tableBuf[9] != 0;
        for (var r = 12; !headerReservedNonZero && r < 32; r++)
        {
            if (tableBuf[r] != 0)
            {
                headerReservedNonZero = true;
            }
        }
        _metadataTableHeaderReservedNonZero = headerReservedNonZero;

        var list = new List<VhdxMetadataEntry>(entryCount);
        for (var i = 0; i < entryCount; i++)
        {
            var off = 32 + i * 32;
            var itemId = new Guid(tableBuf.AsSpan(off, 16));
            var relOff = BinaryPrimitives.ReadUInt32LittleEndian(tableBuf.AsSpan(off + 16, 4));
            var length = BinaryPrimitives.ReadUInt32LittleEndian(tableBuf.AsSpan(off + 20, 4));
            var flags = BinaryPrimitives.ReadUInt32LittleEndian(tableBuf.AsSpan(off + 24, 4));
            var reserved2 = BinaryPrimitives.ReadUInt32LittleEndian(tableBuf.AsSpan(off + 28, 4));
            list.Add(new VhdxMetadataEntry(
                ItemId: itemId,
                RelativeOffset: relOff,
                Length: length,
                IsUser: (flags & 0x1u) != 0,
                IsVirtualDisk: (flags & 0x2u) != 0,
                IsRequired: (flags & 0x4u) != 0,
                RawFlags: flags,
                Reserved2: reserved2));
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

    private void ReadBatFromDisk(ulong[] target)
    {
        if (BitConverter.IsLittleEndian)
        {
            ReadExactFileUncached(_batRegionOffset, MemoryMarshal.AsBytes(target.AsSpan()));
            return;
        }

        var batBytes = new byte[_batRegionLength];
        ReadExactFileUncached(_batRegionOffset, batBytes);
        for (var i = 0; i < target.Length; i++)
        {
            target[i] = BinaryPrimitives.ReadUInt64LittleEndian(batBytes.AsSpan(i * 8, 8));
        }
    }

    private void ReadExactFile(ulong fileOffset, Span<byte> buffer)
    {
        if (buffer.IsEmpty)
        {
            return;
        }

        // Large sequential reads (e.g. 16 MiB container relocation / BAT / log scans) bypass the 2 MiB metadata read cache
        // so they do not evict hot B+ tree slots; writes always invalidate cache slots immediately so direct reads are coherent.
        if (buffer.Length >= ReadCacheBlockSize / 2)
        {
            ReadExactFileUncached(fileOffset, buffer);
            return;
        }

        var remaining = buffer.Length;
        var dstPos = 0;
        var curOffset = fileOffset;

        while (remaining > 0)
        {
            var slotOffset = curOffset & ReadCacheBlockMask;
            var inSlot = (int)(curOffset - slotOffset);
            var chunk = Math.Min(remaining, ReadCacheBlockSize - inSlot);

            var hitIdx = -1;
            for (var i = 0; i < _cacheSlots.Length; i++)
            {
                if (_cacheSlots[i].ValidLength > 0 && _cacheSlots[i].SlotOffset == slotOffset)
                {
                    hitIdx = i;
                    break;
                }
            }

            if (hitIdx >= 0 && inSlot + chunk <= _cacheSlots[hitIdx].ValidLength)
            {
                ref var hit = ref _cacheSlots[hitIdx];
                hit.LastUsedTick = ++_cacheTick;
                _readCacheHitCount++;
                hit.Buffer.AsSpan(inSlot, chunk).CopyTo(buffer.Slice(dstPos, chunk));
            }
            else
            {
                var victimIdx = hitIdx >= 0 ? hitIdx : SelectLruCacheVictim();
                ref var slot = ref _cacheSlots[victimIdx];
                slot.Buffer ??= ReadCachePool.Rent(ReadCacheBlockSize);

                var hostLen = (ulong)_stream.Length;
                if (curOffset > hostLen || (ulong)chunk > hostLen - curOffset)
                {
                    throw new EndOfStreamException(
                        $"Unexpected EOF reading VHDX '{FilePath}' at offset 0x{curOffset:X} (needed {chunk} bytes, host length 0x{hostLen:X}).");
                }

                var toRead = (int)Math.Min((ulong)ReadCacheBlockSize, hostLen - slotOffset);
                slot.SlotOffset = ulong.MaxValue;
                slot.ValidLength = 0;
                ReadExactFileUncached(slotOffset, slot.Buffer.AsSpan(0, toRead));
                slot.SlotOffset = slotOffset;
                slot.ValidLength = toRead;
                slot.LastUsedTick = ++_cacheTick;
                _readCacheMissCount++;

                slot.Buffer.AsSpan(inSlot, chunk).CopyTo(buffer.Slice(dstPos, chunk));
            }

            curOffset += (ulong)chunk;
            dstPos += chunk;
            remaining -= chunk;
        }
    }

    private void ReadExactFileUncached(ulong fileOffset, Span<byte> buffer)
    {
        _stream.Seek((long)fileOffset, SeekOrigin.Begin);
        var total = 0;
        while (total < buffer.Length)
        {
            var n = _stream.Read(buffer.Slice(total));
            _hostFileReadCount++;
            if (n == 0)
            {
                throw new EndOfStreamException(
                    $"Unexpected EOF reading VHDX '{FilePath}' at offset 0x{fileOffset + (ulong)total:X} (needed {buffer.Length - total} more bytes).");
            }
            total += n;
        }
    }

    private int SelectLruCacheVictim()
    {
        var victimIdx = 0;
        var minTick = ulong.MaxValue;
        for (var i = 0; i < _cacheSlots.Length; i++)
        {
            if (_cacheSlots[i].ValidLength == 0)
            {
                return i;
            }
            if (_cacheSlots[i].LastUsedTick < minTick)
            {
                minTick = _cacheSlots[i].LastUsedTick;
                victimIdx = i;
            }
        }
        return victimIdx;
    }

    private void InvalidateReadCacheRange(ulong offset, ulong length)
    {
        if (length == 0)
        {
            return;
        }

        var end = offset <= ulong.MaxValue - length ? offset + length : ulong.MaxValue;
        for (var i = 0; i < _cacheSlots.Length; i++)
        {
            ref var slot = ref _cacheSlots[i];
            if (slot.ValidLength > 0)
            {
                var slotStart = slot.SlotOffset;
                var slotCapEnd = slotStart <= ulong.MaxValue - (ulong)ReadCacheBlockSize
                    ? slotStart + (ulong)ReadCacheBlockSize
                    : ulong.MaxValue;
                if (slotStart < end && offset < slotCapEnd)
                {
                    slot.SlotOffset = ulong.MaxValue;
                    slot.ValidLength = 0;
                }
            }
        }
    }

    internal void InvalidateAllReadCache()
    {
        for (var i = 0; i < _cacheSlots.Length; i++)
        {
            _cacheSlots[i].SlotOffset = ulong.MaxValue;
            _cacheSlots[i].ValidLength = 0;
        }
    }

    private void ReleaseReadCacheBuffers()
    {
        for (var i = 0; i < _cacheSlots.Length; i++)
        {
            ref var slot = ref _cacheSlots[i];
            slot.SlotOffset = ulong.MaxValue;
            slot.ValidLength = 0;
            if (slot.Buffer is not null)
            {
                ReadCachePool.Return(slot.Buffer);
                slot.Buffer = null;
            }
        }
    }

    private void WriteExactFile(ulong fileOffset, ReadOnlySpan<byte> buffer)
    {
        EnsureWritable();
        InvalidateReadCacheRange(fileOffset, (ulong)buffer.Length);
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
            ReleaseReadCacheBuffers();
            _stream.Dispose();
        }
    }
}
