using System.Buffers.Binary;
using System.Text;
using ShrinkDevDrive.Core.InPlace.Vhdx;

namespace ShrinkDevDrive.Core.InPlace;

public enum UndoJournalKind : uint
{
    Stage1Undo = 1,
    Stage2MiniBatUndo = 2
}

public enum UndoJournalIntegrityStatus
{
    Valid,
    TruncatedTail,
    CorruptedHeader,
    CorruptedFrame,
    InvalidFrameBounds
}

public sealed record UndoJournalHeaderInfo(
    string JournalPath,
    string? TargetVhdxPath,
    ulong OriginalFileLength,
    DateTimeOffset CreatedUtc,
    int ValidEntryCount,
    ulong JournalFileSizeBytes,
    bool IsHeaderValid,
    long LastValidOffset = 0,
    long? FirstErrorOffset = null,
    bool IsComplete = true,
    UndoJournalIntegrityStatus IntegrityStatus = UndoJournalIntegrityStatus.Valid,
    Guid TransactionId = default,
    UndoJournalKind JournalKind = UndoJournalKind.Stage1Undo,
    int BatchNumber = 0,
    FileIdentityInfo TargetFileIdentity = default,
    ulong PreSequenceNumber = 0,
    Guid PreFileWriteGuid = default,
    Guid PreDataWriteGuid = default,
    string? FirstErrorMessage = null);

/// <summary>
/// Crash-safe host-file Undo Journal (.shrink-undo / .shrink-compact-undo) for offline in-place VHDX shrink operations.
/// Header v3 (SDDUNDO3) binds the journal to an explicit TransactionId, OS-level FileIdentityInfo
/// (VolumeSerialNumber + 128-bit FileId), and pre-transaction VHDX header generation under CRC-32C protection,
/// enforces FileMode.CreateNew by default (preventing accidental truncation of an active WAL), and performs
/// single-handle full-integrity verification before replaying any frame.
/// </summary>
public sealed class UndoJournal : IDisposable
{
    public const string DefaultFileExtension = ".shrink-undo";
    public const string CompactUndoExtension = ".shrink-compact-undo";

    private static ReadOnlySpan<byte> MagicV1 => "SDDUNDO1"u8;
    private static ReadOnlySpan<byte> MagicV2 => "SDDUNDO2"u8;
    private static ReadOnlySpan<byte> MagicV3 => "SDDUNDO3"u8;

    private const int JournalBufferSizeBytes = 1024 * 1024; // 1 MiB sequential buffer with explicit WAL Flush() barriers
    private const int RollbackCopyBufferSizeBytes = 8 * 1024 * 1024; // 8 MiB rollback replay buffer
    private const uint MaxSingleFrameBytes = 256u * 1024u * 1024u; // 256 MiB hard per-frame sanity cap (prevents int truncation/OOM)

    private readonly string _journalPath;
    private readonly FileStream _stream;
    private bool _disposed;

    public string JournalPath => _journalPath;
    public string? TargetVhdxPath { get; }
    public ulong OriginalFileLength { get; }
    public DateTimeOffset CreatedUtc { get; }
    public Guid TransactionId { get; }
    public UndoJournalKind JournalKind { get; }
    public int BatchNumber { get; }
    public FileIdentityInfo TargetFileIdentity { get; }
    public ulong PreSequenceNumber { get; }
    public Guid PreFileWriteGuid { get; }
    public Guid PreDataWriteGuid { get; }
    public int EntryCount { get; private set; }
    public ulong CurrentJournalSizeBytes => _disposed ? 0UL : (ulong)_stream.Length;
    public long CurrentValidLengthBytes => _disposed ? 0L : _stream.Position;
    public bool TruncatedIncompleteTailOnOpen { get; }

    private UndoJournal(
        string journalPath,
        FileStream stream,
        ulong originalFileLength,
        string? targetVhdxPath,
        DateTimeOffset createdUtc,
        Guid transactionId,
        UndoJournalKind journalKind,
        int batchNumber,
        FileIdentityInfo targetFileIdentity,
        ulong preSequenceNumber,
        Guid preFileWriteGuid,
        Guid preDataWriteGuid,
        int existingEntryCount = 0,
        bool truncatedIncompleteTailOnOpen = false)
    {
        _journalPath = journalPath;
        _stream = stream;
        OriginalFileLength = originalFileLength;
        TargetVhdxPath = targetVhdxPath;
        CreatedUtc = createdUtc;
        TransactionId = transactionId;
        JournalKind = journalKind;
        BatchNumber = batchNumber;
        TargetFileIdentity = targetFileIdentity;
        PreSequenceNumber = preSequenceNumber;
        PreFileWriteGuid = preFileWriteGuid;
        PreDataWriteGuid = preDataWriteGuid;
        EntryCount = existingEntryCount;
        TruncatedIncompleteTailOnOpen = truncatedIncompleteTailOnOpen;
    }

    public static UndoJournal Create(
        string journalPath,
        ulong originalTargetFileLength,
        string? targetVhdxPath = null,
        Guid? transactionId = null,
        UndoJournalKind journalKind = UndoJournalKind.Stage1Undo,
        int batchNumber = 0,
        FileIdentityInfo targetFileIdentity = default,
        ulong preSequenceNumber = 0,
        Guid preFileWriteGuid = default,
        Guid preDataWriteGuid = default,
        bool overwriteExisting = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(journalPath);
        var fullPath = Path.GetFullPath(journalPath);
        var dir = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        if (!overwriteExisting && File.Exists(fullPath))
        {
            throw new InvalidOperationException(
                $"Refusing to overwrite existing undo journal '{fullPath}'. An unfinished transaction already exists; run '--resume' or 'recover' first.");
        }

        var normalizedTarget = string.IsNullOrWhiteSpace(targetVhdxPath)
            ? null
            : Path.GetFullPath(targetVhdxPath);

        if (!targetFileIdentity.IsValid && !string.IsNullOrWhiteSpace(normalizedTarget) && File.Exists(normalizedTarget))
        {
            targetFileIdentity = FileIdentityHelper.TryGetFromPath(normalizedTarget);
        }

        var txId = transactionId is { } tid && tid != Guid.Empty ? tid : Guid.NewGuid();
        var createdUtc = DateTimeOffset.UtcNow;
        var pathBytes = normalizedTarget is not null ? Encoding.UTF8.GetBytes(normalizedTarget) : [];

        var fileMode = overwriteExisting ? FileMode.Create : FileMode.CreateNew;
        var stream = new FileStream(fullPath, fileMode, FileAccess.ReadWrite, FileShare.None, JournalBufferSizeBytes, FileOptions.SequentialScan);
        try
        {
            var headerLen = 116 + pathBytes.Length + 4;
            var header = new byte[headerLen];
            MagicV3.CopyTo(header.AsSpan(0, 8));
            BinaryPrimitives.WriteUInt64LittleEndian(header.AsSpan(8, 8), originalTargetFileLength);
            BinaryPrimitives.WriteInt64LittleEndian(header.AsSpan(16, 8), createdUtc.UtcTicks);
            txId.TryWriteBytes(header.AsSpan(24, 16));
            BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(40, 4), (uint)journalKind);
            BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(44, 4), (uint)Math.Max(0, batchNumber));
            BinaryPrimitives.WriteUInt64LittleEndian(header.AsSpan(48, 8), targetFileIdentity.VolumeSerialNumber);
            BinaryPrimitives.WriteUInt64LittleEndian(header.AsSpan(56, 8), targetFileIdentity.FileIdLow);
            BinaryPrimitives.WriteUInt64LittleEndian(header.AsSpan(64, 8), targetFileIdentity.FileIdHigh);
            BinaryPrimitives.WriteUInt64LittleEndian(header.AsSpan(72, 8), preSequenceNumber);
            preFileWriteGuid.TryWriteBytes(header.AsSpan(80, 16));
            preDataWriteGuid.TryWriteBytes(header.AsSpan(96, 16));
            BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(112, 4), (uint)pathBytes.Length);
            if (pathBytes.Length > 0)
            {
                pathBytes.CopyTo(header.AsSpan(116));
            }

            var hdrCrc = VhdxChecksums.ComputeCrc32C(header.AsSpan(0, headerLen - 4));
            BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(headerLen - 4, 4), hdrCrc);
            stream.Write(header);
            stream.Flush(flushToDisk: true);
            return new UndoJournal(
                fullPath,
                stream,
                originalTargetFileLength,
                normalizedTarget,
                createdUtc,
                txId,
                journalKind,
                batchNumber,
                targetFileIdentity,
                preSequenceNumber,
                preFileWriteGuid,
                preDataWriteGuid);
        }
        catch
        {
            stream.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Opens an existing Undo Journal (.shrink-undo) for resumable append across checkpointed Stage 1 sessions.
    /// Validates the header CRC, target VHDX path, file identity, transaction ID, and every complete frame CRC-32C;
    /// if a crash/power-loss left an incomplete or corrupted trailing partial frame past expectedValidLength,
    /// truncates safely to the exact end of the last valid complete frame and seeks to EOF for appending.
    /// </summary>
    public static UndoJournal OpenForAppend(
        string journalPath,
        string expectedTargetVhdxPath,
        long? expectedValidLength = null,
        FileIdentityInfo expectedTargetFileIdentity = default,
        Guid expectedTransactionId = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(journalPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedTargetVhdxPath);

        var fullPath = Path.GetFullPath(journalPath);
        var normalizedExpectedTarget = Path.GetFullPath(expectedTargetVhdxPath);
        if (!File.Exists(fullPath))
        {
            throw new FileNotFoundException($"Undo journal not found for resume: '{fullPath}'.", fullPath);
        }

        var stream = new FileStream(fullPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None, JournalBufferSizeBytes, FileOptions.SequentialScan);
        try
        {
            var hdr = ReadHeader(stream);
            if (!hdr.IsValid)
            {
                throw new InvalidDataException($"Invalid or corrupted Undo Journal header in '{fullPath}'.");
            }

            if (expectedTransactionId != Guid.Empty && hdr.TransactionId != Guid.Empty && hdr.TransactionId != expectedTransactionId)
            {
                throw new InvalidDataException(
                    $"Undo journal '{fullPath}' TransactionId ({hdr.TransactionId}) does not match checkpoint TransactionId ({expectedTransactionId}).");
            }

            if (expectedTargetFileIdentity.IsValid && hdr.TargetFileIdentity.IsValid && !hdr.TargetFileIdentity.Matches(expectedTargetFileIdentity))
            {
                throw new InvalidDataException(
                    $"Undo journal '{fullPath}' target file identity ({hdr.TargetFileIdentity}) does not match expected target VHDX ({expectedTargetFileIdentity}).");
            }

            if (!expectedTargetFileIdentity.IsValid && !string.IsNullOrWhiteSpace(hdr.TargetPath))
            {
                var normalizedRecorded = Path.GetFullPath(hdr.TargetPath);
                if (!string.Equals(normalizedRecorded, normalizedExpectedTarget, StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidDataException(
                        $"Undo journal '{fullPath}' targets '{normalizedRecorded}', which does not match expected VHDX '{normalizedExpectedTarget}'.");
                }
            }

            var scan = ScanFramesOnOpenStream(stream, hdr.OriginalLength, collectEntryTable: false);

            // If corruption/truncation occurred BEFORE the checkpoint-confirmed valid length, refuse to silently truncate!
            if (expectedValidLength.HasValue && scan.LastValidOffset < expectedValidLength.Value)
            {
                throw new InvalidDataException(
                    $"Undo journal '{fullPath}' failed integrity verification ({scan.IntegrityStatus}: {scan.FirstErrorMessage}) at offset {scan.FirstErrorOffset ?? scan.LastValidOffset:N0} before checkpoint valid length {expectedValidLength.Value:N0}.");
            }

            if (scan.IntegrityStatus == UndoJournalIntegrityStatus.InvalidFrameBounds)
            {
                throw new InvalidDataException(
                    $"Undo journal '{fullPath}' contains out-of-bounds frame at offset {scan.FirstErrorOffset:N0}: {scan.FirstErrorMessage}");
            }

            var hadIncompleteTail = false;
            if (scan.LastValidOffset < stream.Length)
            {
                stream.SetLength(scan.LastValidOffset);
                stream.Flush(flushToDisk: true);
                hadIncompleteTail = true;
            }

            stream.Seek(scan.LastValidOffset, SeekOrigin.Begin);
            return new UndoJournal(
                fullPath,
                stream,
                hdr.OriginalLength,
                hdr.TargetPath ?? normalizedExpectedTarget,
                hdr.CreatedUtc,
                hdr.TransactionId,
                hdr.JournalKind,
                hdr.BatchNumber,
                hdr.TargetFileIdentity,
                hdr.PreSequenceNumber,
                hdr.PreFileWriteGuid,
                hdr.PreDataWriteGuid,
                existingEntryCount: scan.ValidEntryCount,
                truncatedIncompleteTailOnOpen: hadIncompleteTail);
        }
        catch
        {
            stream.Dispose();
            throw;
        }
    }

    public void RecordPreImage(ulong hostFileOffset, ReadOnlySpan<byte> originalBytes)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (originalBytes.IsEmpty)
        {
            return;
        }

        if ((uint)originalBytes.Length > MaxSingleFrameBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(originalBytes), $"Single WAL frame size {originalBytes.Length} exceeds cap {MaxSingleFrameBytes}.");
        }

        Span<byte> prefix = stackalloc byte[16];
        BinaryPrimitives.WriteUInt64LittleEndian(prefix.Slice(0, 8), hostFileOffset);
        BinaryPrimitives.WriteUInt32LittleEndian(prefix.Slice(8, 4), (uint)originalBytes.Length);

        var crc = 0xFFFF_FFFFu;
        crc = VhdxChecksums.UpdateCrc32C(crc, prefix.Slice(0, 12));
        crc = VhdxChecksums.UpdateCrc32C(crc, originalBytes);
        crc = ~crc;
        BinaryPrimitives.WriteUInt32LittleEndian(prefix.Slice(12, 4), crc);

        _stream.Write(prefix);
        _stream.Write(originalBytes);
        EntryCount++;
    }

    public void Flush()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        _stream.Flush(flushToDisk: true);
    }

    /// <summary>
    /// Reads and validates an Undo Journal file strictly read-only in a single open handle,
    /// returning exact LastValidOffset, FirstErrorOffset, IsComplete, and IntegrityStatus (SR-22).
    /// </summary>
    public static UndoJournalHeaderInfo Inspect(string journalPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(journalPath);
        var fullJournalPath = Path.GetFullPath(journalPath);
        var fi = new FileInfo(fullJournalPath);
        if (!fi.Exists)
        {
            throw new FileNotFoundException($"Undo journal not found: {fullJournalPath}", fullJournalPath);
        }

        try
        {
            using var jfs = new FileStream(fullJournalPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, JournalBufferSizeBytes, FileOptions.SequentialScan);
            var actualLen = (ulong)jfs.Length;
            var hdr = ReadHeader(jfs);
            if (!hdr.IsValid)
            {
                return new UndoJournalHeaderInfo(
                    JournalPath: fullJournalPath,
                    TargetVhdxPath: InferTargetPathFromJournalName(fullJournalPath),
                    OriginalFileLength: 0,
                    CreatedUtc: fi.LastWriteTimeUtc,
                    ValidEntryCount: 0,
                    JournalFileSizeBytes: actualLen,
                    IsHeaderValid: false,
                    LastValidOffset: 0,
                    FirstErrorOffset: 0,
                    IsComplete: false,
                    IntegrityStatus: UndoJournalIntegrityStatus.CorruptedHeader,
                    FirstErrorMessage: "Invalid or corrupted Undo Journal header.");
            }

            var scan = ScanFramesOnOpenStream(jfs, hdr.OriginalLength, collectEntryTable: false);
            var resolvedTarget = !string.IsNullOrWhiteSpace(hdr.TargetPath)
                ? hdr.TargetPath
                : InferTargetPathFromJournalName(fullJournalPath);

            var isComplete = scan.IntegrityStatus == UndoJournalIntegrityStatus.Valid && scan.LastValidOffset == jfs.Length;

            return new UndoJournalHeaderInfo(
                JournalPath: fullJournalPath,
                TargetVhdxPath: resolvedTarget,
                OriginalFileLength: hdr.OriginalLength,
                CreatedUtc: hdr.CreatedUtc == DateTimeOffset.MinValue ? fi.LastWriteTimeUtc : hdr.CreatedUtc,
                ValidEntryCount: scan.ValidEntryCount,
                JournalFileSizeBytes: actualLen,
                IsHeaderValid: true,
                LastValidOffset: scan.LastValidOffset,
                FirstErrorOffset: scan.FirstErrorOffset,
                IsComplete: isComplete,
                IntegrityStatus: scan.IntegrityStatus,
                TransactionId: hdr.TransactionId,
                JournalKind: hdr.JournalKind,
                BatchNumber: hdr.BatchNumber,
                TargetFileIdentity: hdr.TargetFileIdentity,
                PreSequenceNumber: hdr.PreSequenceNumber,
                PreFileWriteGuid: hdr.PreFileWriteGuid,
                PreDataWriteGuid: hdr.PreDataWriteGuid,
                FirstErrorMessage: scan.FirstErrorMessage);
        }
        catch (Exception ex)
        {
            return new UndoJournalHeaderInfo(
                JournalPath: fullJournalPath,
                TargetVhdxPath: InferTargetPathFromJournalName(fullJournalPath),
                OriginalFileLength: 0,
                CreatedUtc: fi.LastWriteTimeUtc,
                ValidEntryCount: 0,
                JournalFileSizeBytes: (ulong)fi.Length,
                IsHeaderValid: false,
                LastValidOffset: 0,
                FirstErrorOffset: 0,
                IsComplete: false,
                IntegrityStatus: UndoJournalIntegrityStatus.CorruptedHeader,
                FirstErrorMessage: ex.Message);
        }
    }

    /// <summary>
    /// Verifies ALL frames in a SINGLE open journal handle and validates target file identity &amp; VHDX generation
    /// on a SINGLE exclusive target handle BEFORE replaying pre-images in strictly reverse order (SR-02 &amp; SR-22).
    /// </summary>
    public static int Rollback(
        string journalPath,
        string? targetVhdxPath = null,
        bool allowManualIdentityOverride = false,
        long? expectedMinValidLength = null,
        bool allowTruncatedTailAfterExpectedLength = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(journalPath);
        var fullJournalPath = Path.GetFullPath(journalPath);

        // Single stable handle for BOTH full validation AND reverse replay (eliminates check-vs-replay TOCTOU, SR-22).
        using var jfs = new FileStream(fullJournalPath, FileMode.Open, FileAccess.Read, FileShare.Read, JournalBufferSizeBytes, FileOptions.RandomAccess);
        var hdr = ReadHeader(jfs);
        if (!hdr.IsValid)
        {
            throw new InvalidDataException($"Invalid or corrupted Undo Journal header in '{fullJournalPath}'.");
        }

        var scan = ScanFramesOnOpenStream(jfs, hdr.OriginalLength, collectEntryTable: true);
        EnsureRollbackIntegrity(fullJournalPath, scan, expectedMinValidLength, allowTruncatedTailAfterExpectedLength);

        var resolvedTarget = !string.IsNullOrWhiteSpace(targetVhdxPath)
            ? Path.GetFullPath(targetVhdxPath)
            : !string.IsNullOrWhiteSpace(hdr.TargetPath)
                ? Path.GetFullPath(hdr.TargetPath)
                : InferTargetPathFromJournalName(fullJournalPath)
                    ?? throw new InvalidOperationException($"Cannot determine target VHDX path for undo journal '{fullJournalPath}'.");

        using var tfs = new FileStream(resolvedTarget, FileMode.Open, FileAccess.ReadWrite, FileShare.None, JournalBufferSizeBytes, FileOptions.RandomAccess);
        VerifyTargetStreamBeforeReplay(fullJournalPath, resolvedTarget, hdr, tfs, allowManualIdentityOverride);
        ReplayEntriesToStream(jfs, tfs, scan.Entries!, hdr.OriginalLength);

        return scan.Entries!.Count;
    }

    /// <summary>
    /// Replays a closed Undo Journal directly into an already-open writable target stream (e.g., Stage 2
    /// mini BAT protection journal rollback while VhdxRawDisk holds an exclusive FileShare.None stream),
    /// using a SINGLE open journal handle for both verification and replay and checking target file identity.
    /// </summary>
    internal static int RollbackIntoOpenStream(
        string journalPath,
        FileStream targetStream,
        bool allowManualIdentityOverride = false,
        long? expectedMinValidLength = null,
        bool allowTruncatedTailAfterExpectedLength = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(journalPath);
        ArgumentNullException.ThrowIfNull(targetStream);
        var fullJournalPath = Path.GetFullPath(journalPath);

        using var jfs = new FileStream(fullJournalPath, FileMode.Open, FileAccess.Read, FileShare.Read, JournalBufferSizeBytes, FileOptions.RandomAccess);
        var hdr = ReadHeader(jfs);
        if (!hdr.IsValid)
        {
            throw new InvalidDataException($"Invalid or corrupted Undo Journal header in '{fullJournalPath}'.");
        }

        var scan = ScanFramesOnOpenStream(jfs, hdr.OriginalLength, collectEntryTable: true);
        EnsureRollbackIntegrity(fullJournalPath, scan, expectedMinValidLength, allowTruncatedTailAfterExpectedLength);
        VerifyTargetStreamBeforeReplay(fullJournalPath, targetStream.Name, hdr, targetStream, allowManualIdentityOverride);

        ReplayEntriesToStream(jfs, targetStream, scan.Entries!, hdr.OriginalLength);
        return scan.Entries!.Count;
    }

    private static void EnsureRollbackIntegrity(
        string journalPath,
        FrameScanResult scan,
        long? expectedMinValidLength,
        bool allowTruncatedTailAfterExpectedLength)
    {
        if (expectedMinValidLength.HasValue && scan.LastValidOffset < expectedMinValidLength.Value)
        {
            throw new InvalidDataException(
                $"Undo journal '{journalPath}' valid length ({scan.LastValidOffset:N0} B) is shorter than expected ({expectedMinValidLength.Value:N0} B); refusing partial rollback ({scan.IntegrityStatus}: {scan.FirstErrorMessage}).");
        }

        if (scan.IntegrityStatus == UndoJournalIntegrityStatus.Valid)
        {
            return;
        }

        if (scan.IntegrityStatus == UndoJournalIntegrityStatus.TruncatedTail
            && allowTruncatedTailAfterExpectedLength
            && expectedMinValidLength.HasValue
            && scan.LastValidOffset >= expectedMinValidLength.Value)
        {
            return;
        }

        throw new InvalidDataException(
            $"Undo journal '{journalPath}' failed integrity verification ({scan.IntegrityStatus} at offset {scan.FirstErrorOffset:N0}: {scan.FirstErrorMessage}); refusing rollback to protect target VHDX.");
    }

    private static void VerifyTargetStreamBeforeReplay(
        string journalPath,
        string targetPath,
        ParsedHeader hdr,
        FileStream targetStream,
        bool allowManualIdentityOverride)
    {
        if (allowManualIdentityOverride)
        {
            return;
        }

        var liveIdentity = FileIdentityHelper.GetFromHandle(targetStream.SafeFileHandle);
        if (hdr.TargetFileIdentity.IsValid && liveIdentity.IsValid && !hdr.TargetFileIdentity.Matches(liveIdentity))
        {
            throw new InvalidOperationException(
                $"Refusing to replay undo journal '{journalPath}' onto '{targetPath}': target file identity ({liveIdentity}) does not match journal-recorded identity ({hdr.TargetFileIdentity}). " +
                "The file at this path appears to have been replaced. Inspect manually before overriding.");
        }

        // For Stage 2 mini-WALs, additionally verify the live VHDX header generation BEFORE mutating any byte (SR-02)!
        if (hdr.JournalKind == UndoJournalKind.Stage2MiniBatUndo && hdr.PreDataWriteGuid != Guid.Empty)
        {
            var (ok, liveSeq, liveDataGuid, liveLogGuid) = TryReadActiveVhdxHeaderFromStream(targetStream);
            if (!ok)
            {
                throw new InvalidOperationException(
                    $"Refusing to replay Stage 2 mini-WAL '{journalPath}': target VHDX '{targetPath}' headers could not be parsed cleanly.");
            }

            if (liveDataGuid != hdr.PreDataWriteGuid)
            {
                throw new InvalidOperationException(
                    $"Refusing to replay Stage 2 mini-WAL '{journalPath}' onto '{targetPath}': VHDX DataWriteGuid ({liveDataGuid}) does not match batch pre-image DataWriteGuid ({hdr.PreDataWriteGuid}). " +
                    "The disk was externally mounted or modified after the interrupted batch.");
            }

            // A single [MS-VHDX] redo-log batch advances SequenceNumber by at most 4 (2 for LogGuid activation + 2 for clear) plus optional pre-write barrier (+2)
            if (liveSeq < hdr.PreSequenceNumber || liveSeq > hdr.PreSequenceNumber + 8)
            {
                throw new InvalidOperationException(
                    $"Refusing to replay Stage 2 mini-WAL '{journalPath}' onto '{targetPath}': VHDX SequenceNumber ({liveSeq}) is outside allowable batch window [{hdr.PreSequenceNumber}..{hdr.PreSequenceNumber + 8}] (LogGuid={liveLogGuid}).");
            }
        }
    }

    private static (bool Ok, ulong SequenceNumber, Guid DataWriteGuid, Guid LogGuid) TryReadActiveVhdxHeaderFromStream(FileStream fs)
    {
        if (fs.Length < (long)(VhdxRawDisk.Header2Offset + VhdxRawDisk.HeaderChecksummedSize))
        {
            return (false, 0, Guid.Empty, Guid.Empty);
        }

        var h1 = TryParseHeaderSlot(fs, VhdxRawDisk.Header1Offset);
        var h2 = TryParseHeaderSlot(fs, VhdxRawDisk.Header2Offset);
        if (h1.Ok && h2.Ok)
        {
            return h2.Seq > h1.Seq ? (true, h2.Seq, h2.DataGuid, h2.LogGuid) : (true, h1.Seq, h1.DataGuid, h1.LogGuid);
        }
        if (h1.Ok) return (true, h1.Seq, h1.DataGuid, h1.LogGuid);
        if (h2.Ok) return (true, h2.Seq, h2.DataGuid, h2.LogGuid);
        return (false, 0, Guid.Empty, Guid.Empty);
    }

    private static (bool Ok, ulong Seq, Guid DataGuid, Guid LogGuid) TryParseHeaderSlot(FileStream fs, ulong offset)
    {
        var buf = new byte[VhdxRawDisk.HeaderChecksummedSize];
        fs.Seek((long)offset, SeekOrigin.Begin);
        var total = 0;
        while (total < buf.Length)
        {
            var n = fs.Read(buf, total, buf.Length - total);
            if (n == 0) return (false, 0, Guid.Empty, Guid.Empty);
            total += n;
        }
        if (!buf.AsSpan(0, 4).SequenceEqual("head"u8)) return (false, 0, Guid.Empty, Guid.Empty);
        var stored = BinaryPrimitives.ReadUInt32LittleEndian(buf.AsSpan(4, 4));
        var computed = VhdxChecksums.ComputeStructureChecksum(buf);
        if (stored != computed) return (false, 0, Guid.Empty, Guid.Empty);
        var seq = BinaryPrimitives.ReadUInt64LittleEndian(buf.AsSpan(8, 8));
        var dataGuid = new Guid(buf.AsSpan(32, 16));
        var logGuid = new Guid(buf.AsSpan(48, 16));
        return (true, seq, dataGuid, logGuid);
    }

    private readonly record struct FrameScanResult(
        int ValidEntryCount,
        long LastValidOffset,
        long? FirstErrorOffset,
        UndoJournalIntegrityStatus IntegrityStatus,
        string? FirstErrorMessage,
        List<(long DataFilePosition, ulong TargetOffset, int Length)>? Entries);

    private static FrameScanResult ScanFramesOnOpenStream(Stream jfs, ulong originalTargetLength, bool collectEntryTable)
    {
        var entries = collectEntryTable ? new List<(long DataFilePosition, ulong TargetOffset, int Length)>() : null;
        var lastValidOffset = jfs.Position;
        var validCount = 0;
        Span<byte> prefix = stackalloc byte[16];
        var crcBuf = new byte[1024 * 1024];

        while (jfs.Position < jfs.Length)
        {
            var frameStart = jfs.Position;
            if (jfs.Length - frameStart < 16)
            {
                return new FrameScanResult(
                    validCount,
                    lastValidOffset,
                    frameStart,
                    UndoJournalIntegrityStatus.TruncatedTail,
                    $"Truncated frame header ({jfs.Length - frameStart} trailing byte(s)).",
                    entries);
            }

            ReadExact(jfs, prefix);
            var targetOff = BinaryPrimitives.ReadUInt64LittleEndian(prefix.Slice(0, 8));
            var length = BinaryPrimitives.ReadUInt32LittleEndian(prefix.Slice(8, 4));
            var storedCrc = BinaryPrimitives.ReadUInt32LittleEndian(prefix.Slice(12, 4));

            if (length == 0 || length > MaxSingleFrameBytes)
            {
                return new FrameScanResult(
                    validCount,
                    lastValidOffset,
                    frameStart,
                    UndoJournalIntegrityStatus.InvalidFrameBounds,
                    $"Frame {validCount} has invalid length {length:N0} (cap {MaxSingleFrameBytes:N0}).",
                    entries);
            }

            if (targetOff > (ulong)long.MaxValue || targetOff > originalTargetLength || length > originalTargetLength - targetOff)
            {
                return new FrameScanResult(
                    validCount,
                    lastValidOffset,
                    frameStart,
                    UndoJournalIntegrityStatus.InvalidFrameBounds,
                    $"Frame {validCount} range [0x{targetOff:X}..+0x{length:X}) exceeds original file length 0x{originalTargetLength:X}.",
                    entries);
            }

            if ((ulong)(jfs.Length - jfs.Position) < length)
            {
                return new FrameScanResult(
                    validCount,
                    lastValidOffset,
                    frameStart,
                    UndoJournalIntegrityStatus.TruncatedTail,
                    $"Frame {validCount} payload truncated (need {length:N0} B, only {jfs.Length - jfs.Position:N0} B available).",
                    entries);
            }

            var dataPos = jfs.Position;
            var crc = 0xFFFF_FFFFu;
            crc = VhdxChecksums.UpdateCrc32C(crc, prefix.Slice(0, 12));
            var remaining = (long)length;
            while (remaining > 0)
            {
                var chunk = (int)Math.Min(crcBuf.Length, remaining);
                ReadExact(jfs, crcBuf.AsSpan(0, chunk));
                crc = VhdxChecksums.UpdateCrc32C(crc, crcBuf.AsSpan(0, chunk));
                remaining -= chunk;
            }
            crc = ~crc;
            if (crc != storedCrc)
            {
                return new FrameScanResult(
                    validCount,
                    lastValidOffset,
                    frameStart,
                    UndoJournalIntegrityStatus.CorruptedFrame,
                    $"Frame {validCount} CRC-32C mismatch (stored=0x{storedCrc:X8}, computed=0x{crc:X8}).",
                    entries);
            }

            entries?.Add((dataPos, targetOff, (int)length));
            validCount++;
            lastValidOffset = jfs.Position;
        }

        return new FrameScanResult(validCount, lastValidOffset, null, UndoJournalIntegrityStatus.Valid, null, entries);
    }

    private static void ReplayEntriesToStream(
        FileStream jfs,
        FileStream tfs,
        List<(long DataFilePosition, ulong TargetOffset, int Length)> entryOffsetsInJournal,
        ulong originalLength)
    {
        var copyBuf = new byte[RollbackCopyBufferSizeBytes];
        for (var i = entryOffsetsInJournal.Count - 1; i >= 0; i--)
        {
            var (dataPos, targetOff, length) = entryOffsetsInJournal[i];
            jfs.Seek(dataPos, SeekOrigin.Begin);
            tfs.Seek(checked((long)targetOff), SeekOrigin.Begin);
            var remaining = length;
            while (remaining > 0)
            {
                var chunk = Math.Min(copyBuf.Length, remaining);
                ReadExact(jfs, copyBuf.AsSpan(0, chunk));
                tfs.Write(copyBuf, 0, chunk);
                remaining -= chunk;
            }
        }

        tfs.SetLength(checked((long)originalLength));
        tfs.Flush(flushToDisk: true);
    }

    public void CommitAndDelete()
    {
        Dispose();
        if (File.Exists(_journalPath))
        {
            File.Delete(_journalPath);
        }
    }

    private readonly record struct ParsedHeader(
        bool IsValid,
        ulong OriginalLength,
        string? TargetPath,
        DateTimeOffset CreatedUtc,
        Guid TransactionId,
        UndoJournalKind JournalKind,
        int BatchNumber,
        FileIdentityInfo TargetFileIdentity,
        ulong PreSequenceNumber,
        Guid PreFileWriteGuid,
        Guid PreDataWriteGuid);

    private static ParsedHeader ReadHeader(Stream jfs)
    {
        if (jfs.Length < 20)
        {
            return default;
        }

        Span<byte> magic = stackalloc byte[8];
        ReadExact(jfs, magic);

        if (magic.SequenceEqual(MagicV1))
        {
            Span<byte> rest = stackalloc byte[12];
            ReadExact(jfs, rest);
            Span<byte> fullV1 = stackalloc byte[20];
            magic.CopyTo(fullV1.Slice(0, 8));
            rest.CopyTo(fullV1.Slice(8, 12));
            var stored = BinaryPrimitives.ReadUInt32LittleEndian(fullV1.Slice(16, 4));
            var computed = VhdxChecksums.ComputeCrc32C(fullV1.Slice(0, 16));
            if (stored != computed)
            {
                return default;
            }
            var origLen = BinaryPrimitives.ReadUInt64LittleEndian(fullV1.Slice(8, 8));
            return new ParsedHeader(true, origLen, null, DateTimeOffset.MinValue, Guid.Empty, UndoJournalKind.Stage1Undo, 0, default, 0, Guid.Empty, Guid.Empty);
        }

        if (magic.SequenceEqual(MagicV2))
        {
            if (jfs.Length < 32)
            {
                return default;
            }
            Span<byte> fixedRest = stackalloc byte[20];
            ReadExact(jfs, fixedRest);
            var origLen = BinaryPrimitives.ReadUInt64LittleEndian(fixedRest.Slice(0, 8));
            var ticks = BinaryPrimitives.ReadInt64LittleEndian(fixedRest.Slice(8, 8));
            var pathLen = BinaryPrimitives.ReadUInt32LittleEndian(fixedRest.Slice(16, 4));
            if (pathLen > 65536 || jfs.Length < 32L + pathLen)
            {
                return default;
            }

            var headerBuf = new byte[28 + pathLen + 4];
            magic.CopyTo(headerBuf.AsSpan(0, 8));
            fixedRest.CopyTo(headerBuf.AsSpan(8, 20));
            ReadExact(jfs, headerBuf.AsSpan(28, (int)pathLen + 4));

            var stored = BinaryPrimitives.ReadUInt32LittleEndian(headerBuf.AsSpan(28 + (int)pathLen, 4));
            var computed = VhdxChecksums.ComputeCrc32C(headerBuf.AsSpan(0, 28 + (int)pathLen));
            if (stored != computed)
            {
                return default;
            }

            var targetPath = pathLen > 0 ? Encoding.UTF8.GetString(headerBuf, 28, (int)pathLen) : null;
            var created = ticks >= DateTimeOffset.MinValue.UtcTicks && ticks <= DateTimeOffset.MaxValue.UtcTicks
                ? new DateTimeOffset(ticks, TimeSpan.Zero)
                : DateTimeOffset.MinValue;
            return new ParsedHeader(true, origLen, targetPath, created, Guid.Empty, UndoJournalKind.Stage1Undo, 0, default, 0, Guid.Empty, Guid.Empty);
        }

        if (magic.SequenceEqual(MagicV3))
        {
            if (jfs.Length < 120)
            {
                return default;
            }
            Span<byte> fixedRest = stackalloc byte[108]; // offsets [8..115]
            ReadExact(jfs, fixedRest);
            var origLen = BinaryPrimitives.ReadUInt64LittleEndian(fixedRest.Slice(0, 8));
            var ticks = BinaryPrimitives.ReadInt64LittleEndian(fixedRest.Slice(8, 8));
            var txId = new Guid(fixedRest.Slice(16, 16));
            var kind = (UndoJournalKind)BinaryPrimitives.ReadUInt32LittleEndian(fixedRest.Slice(32, 4));
            var batchNum = (int)BinaryPrimitives.ReadUInt32LittleEndian(fixedRest.Slice(36, 4));
            var volSerial = BinaryPrimitives.ReadUInt64LittleEndian(fixedRest.Slice(40, 8));
            var fidLow = BinaryPrimitives.ReadUInt64LittleEndian(fixedRest.Slice(48, 8));
            var fidHigh = BinaryPrimitives.ReadUInt64LittleEndian(fixedRest.Slice(56, 8));
            var preSeq = BinaryPrimitives.ReadUInt64LittleEndian(fixedRest.Slice(64, 8));
            var preFileGuid = new Guid(fixedRest.Slice(72, 16));
            var preDataGuid = new Guid(fixedRest.Slice(88, 16));
            var pathLen = BinaryPrimitives.ReadUInt32LittleEndian(fixedRest.Slice(104, 4));

            if (pathLen > 65536 || jfs.Length < 120L + pathLen)
            {
                return default;
            }

            var headerBuf = new byte[116 + pathLen + 4];
            magic.CopyTo(headerBuf.AsSpan(0, 8));
            fixedRest.CopyTo(headerBuf.AsSpan(8, 108));
            ReadExact(jfs, headerBuf.AsSpan(116, (int)pathLen + 4));

            var stored = BinaryPrimitives.ReadUInt32LittleEndian(headerBuf.AsSpan(116 + (int)pathLen, 4));
            var computed = VhdxChecksums.ComputeCrc32C(headerBuf.AsSpan(0, 116 + (int)pathLen));
            if (stored != computed)
            {
                return default;
            }

            var targetPath = pathLen > 0 ? Encoding.UTF8.GetString(headerBuf, 116, (int)pathLen) : null;
            var created = ticks >= DateTimeOffset.MinValue.UtcTicks && ticks <= DateTimeOffset.MaxValue.UtcTicks
                ? new DateTimeOffset(ticks, TimeSpan.Zero)
                : DateTimeOffset.MinValue;
            return new ParsedHeader(
                true,
                origLen,
                targetPath,
                created,
                txId,
                kind,
                batchNum,
                new FileIdentityInfo(volSerial, fidLow, fidHigh),
                preSeq,
                preFileGuid,
                preDataGuid);
        }

        return default;
    }

    private static string? InferTargetPathFromJournalName(string journalPath)
    {
        if (journalPath.EndsWith(".shrink-undo.journal", StringComparison.OrdinalIgnoreCase))
        {
            return journalPath[..^".shrink-undo.journal".Length];
        }
        if (journalPath.EndsWith(DefaultFileExtension, StringComparison.OrdinalIgnoreCase))
        {
            return journalPath[..^DefaultFileExtension.Length];
        }
        if (journalPath.EndsWith(CompactUndoExtension, StringComparison.OrdinalIgnoreCase))
        {
            return journalPath[..^CompactUndoExtension.Length];
        }
        return null;
    }

    private static void ReadExact(Stream stream, Span<byte> buffer)
    {
        var total = 0;
        while (total < buffer.Length)
        {
            var n = stream.Read(buffer.Slice(total));
            if (n == 0)
            {
                throw new EndOfStreamException("Unexpected EOF reading Undo Journal.");
            }
            total += n;
        }
    }

    public void Dispose()
    {
        if (!_disposed)
        {
            _disposed = true;
            _stream.Dispose();
        }
    }
}
