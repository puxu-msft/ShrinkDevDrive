using System.Buffers.Binary;
using System.Security.Cryptography;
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
    string? FirstErrorMessage = null,
    string? OriginalVhdxPath = null,
    Guid PreLogGuid = default,
    Guid ExpectedPostFileWriteGuid = default,
    Guid ExpectedBatchLogGuid = default,
    bool IsSealed = false,
    bool RequiresCompletionSeal = false,
    Guid ExpectedPostDataWriteGuid = default,
    ulong AllowedMaxSequenceNumber = 0);

/// <summary>
/// Crash-safe host-file Undo Journal (.shrink-undo / .shrink-compact-undo) for offline in-place VHDX shrink operations.
/// Header v5 (SDDUNDO5) binds the journal to an explicit TransactionId, OS-level FileIdentityInfo
/// (VolumeSerialNumber + 128-bit FileId), both working and original VHDX paths (R2-02), and the complete
/// pre/post VHDX header generation whitelist (PreSequenceNumber, PreFileWriteGuid, PreDataWriteGuid, PreLogGuid,
/// ExpectedPostFileWriteGuid, ExpectedPostDataWriteGuid, ExpectedBatchLogGuid, AllowedMaxSequenceNumber) under
/// CRC-32C protection, enforces FileMode.CreateNew by default, supports CRC-protected SDDEND completion seals to
/// catch whole-frame truncation (SR-22), and performs single-handle full-integrity + fail-closed identity &amp; strict
/// generation-whitelist verification before replay (SR-02).
/// </summary>
public sealed class UndoJournal : IDisposable
{
    public const string DefaultFileExtension = ".shrink-undo";
    public const string CompactUndoExtension = ".shrink-compact-undo";

    private static ReadOnlySpan<byte> MagicV1 => "SDDUNDO1"u8;
    private static ReadOnlySpan<byte> MagicV2 => "SDDUNDO2"u8;
    private static ReadOnlySpan<byte> MagicV3 => "SDDUNDO3"u8;
    private static ReadOnlySpan<byte> MagicV4 => "SDDUNDO4"u8;
    private static ReadOnlySpan<byte> MagicV5 => "SDDUNDO5"u8;
    private static ReadOnlySpan<byte> TailSealMagic => "SDDEND\0\0"u8;
    private const uint HeaderFlagRequireCompletionSeal = 0x1u;
    private const int TailSealSizeBytes = 28;

    private const int JournalBufferSizeBytes = 1024 * 1024; // 1 MiB sequential buffer with explicit WAL Flush() barriers
    private const int RollbackCopyBufferSizeBytes = 8 * 1024 * 1024; // 8 MiB rollback replay buffer
    private const uint MaxSingleFrameBytes = 256u * 1024u * 1024u; // 256 MiB hard per-frame sanity cap (prevents int truncation/OOM)

    private readonly string _journalPath;
    private readonly FileStream _stream;
    private bool _disposed;

    public string JournalPath => _journalPath;
    public string? TargetVhdxPath { get; }
    public string? OriginalVhdxPath { get; }
    public ulong OriginalFileLength { get; }
    public DateTimeOffset CreatedUtc { get; }
    public Guid TransactionId { get; }
    public UndoJournalKind JournalKind { get; }
    public int BatchNumber { get; }
    public FileIdentityInfo TargetFileIdentity { get; }
    public ulong PreSequenceNumber { get; }
    public Guid PreFileWriteGuid { get; }
    public Guid PreDataWriteGuid { get; }
    public Guid PreLogGuid { get; }
    public Guid ExpectedPostFileWriteGuid { get; }
    public Guid ExpectedPostDataWriteGuid { get; }
    public Guid ExpectedBatchLogGuid { get; }
    public ulong AllowedMaxSequenceNumber { get; }
    public bool RequiresCompletionSeal { get; }
    public bool IsSealed { get; private set; }
    public int EntryCount { get; private set; }
    public ulong CurrentJournalSizeBytes => _disposed ? 0UL : (ulong)_stream.Length;
    public long CurrentValidLengthBytes => _disposed ? 0L : _stream.Position;
    public bool TruncatedIncompleteTailOnOpen { get; }

    /// <summary>
    /// Deterministically derives a unique, non-zero [MS-VHDX] LogGuid bound to (transactionId, preHeaderSequenceNumber)
    /// so every Stage 1 redo log activation uses a fresh LogGuid (per [MS-VHDX]) while remaining O(1)-verifiable
    /// against external generations during strict SR-02 rollback gating.
    /// </summary>
    public static Guid DeriveTransactionLogGuid(Guid transactionId, ulong preHeaderSequenceNumber)
    {
        if (transactionId == Guid.Empty)
        {
            throw new ArgumentException("TransactionId must be non-empty.", nameof(transactionId));
        }

        Span<byte> input = stackalloc byte[32];
        "SDDLOGV1"u8.CopyTo(input.Slice(0, 8));
        transactionId.TryWriteBytes(input.Slice(8, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(input.Slice(24, 8), preHeaderSequenceNumber);

        Span<byte> hash = stackalloc byte[32];
        SHA256.HashData(input, hash);
        var derived = new Guid(hash.Slice(0, 16));
        if (derived == Guid.Empty)
        {
            hash[0] = 0x5A;
            derived = new Guid(hash.Slice(0, 16));
        }
        return derived;
    }

    private UndoJournal(
        string journalPath,
        FileStream stream,
        ulong originalFileLength,
        string? targetVhdxPath,
        string? originalVhdxPath,
        DateTimeOffset createdUtc,
        Guid transactionId,
        UndoJournalKind journalKind,
        int batchNumber,
        FileIdentityInfo targetFileIdentity,
        ulong preSequenceNumber,
        Guid preFileWriteGuid,
        Guid preDataWriteGuid,
        Guid preLogGuid,
        Guid expectedPostFileWriteGuid,
        Guid expectedPostDataWriteGuid,
        Guid expectedBatchLogGuid,
        ulong allowedMaxSequenceNumber,
        bool requiresCompletionSeal,
        bool isSealed = false,
        int existingEntryCount = 0,
        bool truncatedIncompleteTailOnOpen = false)
    {
        _journalPath = journalPath;
        _stream = stream;
        OriginalFileLength = originalFileLength;
        TargetVhdxPath = targetVhdxPath;
        OriginalVhdxPath = originalVhdxPath;
        CreatedUtc = createdUtc;
        TransactionId = transactionId;
        JournalKind = journalKind;
        BatchNumber = batchNumber;
        TargetFileIdentity = targetFileIdentity;
        PreSequenceNumber = preSequenceNumber;
        PreFileWriteGuid = preFileWriteGuid;
        PreDataWriteGuid = preDataWriteGuid;
        PreLogGuid = preLogGuid;
        ExpectedPostFileWriteGuid = expectedPostFileWriteGuid;
        ExpectedPostDataWriteGuid = expectedPostDataWriteGuid;
        ExpectedBatchLogGuid = expectedBatchLogGuid;
        AllowedMaxSequenceNumber = allowedMaxSequenceNumber;
        RequiresCompletionSeal = requiresCompletionSeal;
        IsSealed = isSealed;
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
        bool overwriteExisting = false,
        string? originalVhdxPath = null,
        Guid preLogGuid = default,
        Guid expectedPostFileWriteGuid = default,
        Guid expectedBatchLogGuid = default,
        bool requireCompletionSeal = false,
        Guid expectedPostDataWriteGuid = default,
        ulong allowedMaxSequenceNumber = 0,
        bool autoCapturePreGeneration = true)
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
        var normalizedOriginal = string.IsNullOrWhiteSpace(originalVhdxPath)
            ? normalizedTarget
            : Path.GetFullPath(originalVhdxPath);

        if (!targetFileIdentity.IsValid && !string.IsNullOrWhiteSpace(normalizedTarget) && File.Exists(normalizedTarget))
        {
            targetFileIdentity = FileIdentityHelper.TryGetFromPath(normalizedTarget);
        }

        // SR-02: Automatically capture live VHDX pre-transaction generation tuple when caller didn't pass explicit
        // pre GUIDs and normalizedTarget points to an existing valid VHDX file (unless autoCapturePreGeneration=false).
        if (autoCapturePreGeneration
            && preFileWriteGuid == Guid.Empty
            && preDataWriteGuid == Guid.Empty
            && !string.IsNullOrWhiteSpace(normalizedTarget)
            && File.Exists(normalizedTarget))
        {
            try
            {
                using var probeFs = new FileStream(
                    normalizedTarget,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete,
                    4096,
                    FileOptions.RandomAccess);
                if (IsVhdxStream(probeFs))
                {
                    var (ok, seq, fGuid, dGuid, lGuid) = TryReadActiveVhdxHeaderFromStream(probeFs);
                    if (ok && fGuid != Guid.Empty && dGuid != Guid.Empty)
                    {
                        preSequenceNumber = seq;
                        preFileWriteGuid = fGuid;
                        preDataWriteGuid = dGuid;
                        preLogGuid = lGuid;
                    }
                }
            }
            catch
            {
                // Keep caller-supplied defaults if target cannot be probed; Rollback will still fail closed on missing pre GUIDs.
            }
        }

        var txId = transactionId is { } tid && tid != Guid.Empty ? tid : Guid.NewGuid();
        var createdUtc = DateTimeOffset.UtcNow;
        var pathBytes = normalizedTarget is not null ? Encoding.UTF8.GetBytes(normalizedTarget) : [];
        var origPathBytes = normalizedOriginal is not null ? Encoding.UTF8.GetBytes(normalizedOriginal) : [];
        var headerFlags = requireCompletionSeal ? HeaderFlagRequireCompletionSeal : 0u;

        var fileMode = overwriteExisting ? FileMode.Create : FileMode.CreateNew;
        var stream = new FileStream(fullPath, fileMode, FileAccess.ReadWrite, FileShare.None, JournalBufferSizeBytes, FileOptions.SequentialScan);
        try
        {
            var headerLen = 196 + pathBytes.Length + origPathBytes.Length + 4;
            var header = new byte[headerLen];
            MagicV5.CopyTo(header.AsSpan(0, 8));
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
            preLogGuid.TryWriteBytes(header.AsSpan(112, 16));
            expectedPostFileWriteGuid.TryWriteBytes(header.AsSpan(128, 16));
            expectedBatchLogGuid.TryWriteBytes(header.AsSpan(144, 16));
            expectedPostDataWriteGuid.TryWriteBytes(header.AsSpan(160, 16));
            BinaryPrimitives.WriteUInt64LittleEndian(header.AsSpan(176, 8), allowedMaxSequenceNumber);
            BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(184, 4), headerFlags);
            BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(188, 4), (uint)pathBytes.Length);
            BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(192, 4), (uint)origPathBytes.Length);
            if (pathBytes.Length > 0)
            {
                pathBytes.CopyTo(header.AsSpan(196));
            }
            if (origPathBytes.Length > 0)
            {
                origPathBytes.CopyTo(header.AsSpan(196 + pathBytes.Length));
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
                normalizedOriginal,
                createdUtc,
                txId,
                journalKind,
                batchNumber,
                targetFileIdentity,
                preSequenceNumber,
                preFileWriteGuid,
                preDataWriteGuid,
                preLogGuid,
                expectedPostFileWriteGuid,
                expectedPostDataWriteGuid,
                expectedBatchLogGuid,
                allowedMaxSequenceNumber,
                requireCompletionSeal);
        }
        catch
        {
            stream.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Opens an existing Undo Journal (.shrink-undo) for resumable append across checkpointed Stage 1 sessions.
    /// Validates the header CRC, target VHDX path, fail-closed file identity, transaction ID, and every complete
    /// frame CRC-32C; if a crash/power-loss left an incomplete or corrupted trailing partial frame past
    /// expectedValidLength, truncates safely to the exact end of the last valid complete frame and seeks to EOF.
    /// </summary>
    public static UndoJournal OpenForAppend(
        string journalPath,
        string expectedTargetVhdxPath,
        long? expectedValidLength = null,
        FileIdentityInfo expectedTargetFileIdentity = default,
        Guid expectedTransactionId = default,
        Action<long>? onBeforeUnsealPauseSeal = null)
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

            if (expectedTransactionId != Guid.Empty && (hdr.TransactionId == Guid.Empty || hdr.TransactionId != expectedTransactionId))
            {
                throw new InvalidDataException(
                    $"Undo journal '{fullPath}' TransactionId ({hdr.TransactionId}) does not match checkpoint TransactionId ({expectedTransactionId}).");
            }

            if (expectedTargetFileIdentity.IsValid)
            {
                if (!hdr.TargetFileIdentity.IsValid || !hdr.TargetFileIdentity.Matches(expectedTargetFileIdentity))
                {
                    throw new InvalidDataException(
                        $"Undo journal '{fullPath}' target file identity ({hdr.TargetFileIdentity}) does not match expected target VHDX ({expectedTargetFileIdentity}).");
                }
            }
            else if (!string.IsNullOrWhiteSpace(hdr.TargetPath))
            {
                var normalizedRecorded = Path.GetFullPath(hdr.TargetPath);
                if (!string.Equals(normalizedRecorded, normalizedExpectedTarget, StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidDataException(
                        $"Undo journal '{fullPath}' targets '{normalizedRecorded}', which does not match expected VHDX '{normalizedExpectedTarget}'.");
                }
            }

            var scan = ScanFramesOnOpenStream(stream, hdr.OriginalLength, hdr.RequiresCompletionSeal, collectEntryTable: false);
            if (scan.IsSealed && (hdr.RequiresCompletionSeal || hdr.JournalKind != UndoJournalKind.Stage1Undo || !scan.SealStartOffset.HasValue))
            {
                throw new InvalidDataException($"Refusing to append to already-sealed undo journal '{fullPath}'.");
            }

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

            var resumeAppendOffset = scan.IsSealed && scan.SealStartOffset.HasValue
                ? scan.SealStartOffset.Value
                : scan.LastValidOffset;
            var hadIncompleteTail = !scan.IsSealed && scan.LastValidOffset < stream.Length;
            if (scan.IsSealed && scan.SealStartOffset.HasValue)
            {
                // Persist lowered unsealed payload watermark BEFORE stripping the 28-byte pause SDDEND seal
                // so a crash or pre-write rollback between unseal and next WAL append remains consistent (SR-22).
                onBeforeUnsealPauseSeal?.Invoke(resumeAppendOffset);
            }
            if (resumeAppendOffset < stream.Length)
            {
                // Safely remove either an incomplete trailing frame OR a Stage 1 pause SDDEND seal before appending
                stream.SetLength(resumeAppendOffset);
                stream.Flush(flushToDisk: true);
            }

            stream.Seek(resumeAppendOffset, SeekOrigin.Begin);
            return new UndoJournal(
                fullPath,
                stream,
                hdr.OriginalLength,
                hdr.TargetPath ?? normalizedExpectedTarget,
                hdr.OriginalPath ?? hdr.TargetPath ?? normalizedExpectedTarget,
                hdr.CreatedUtc,
                hdr.TransactionId,
                hdr.JournalKind,
                hdr.BatchNumber,
                hdr.TargetFileIdentity,
                hdr.PreSequenceNumber,
                hdr.PreFileWriteGuid,
                hdr.PreDataWriteGuid,
                hdr.PreLogGuid,
                hdr.ExpectedPostFileWriteGuid,
                hdr.ExpectedPostDataWriteGuid,
                hdr.ExpectedBatchLogGuid,
                hdr.AllowedMaxSequenceNumber,
                hdr.RequiresCompletionSeal,
                isSealed: false,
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
        if (IsSealed)
        {
            throw new InvalidOperationException("Cannot record additional pre-images into an already-sealed UndoJournal.");
        }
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
    /// Appends a CRC-32C protected SDDEND completion seal recording the exact entry count and payload end offset,
    /// and flushes the journal to disk so whole-frame tail truncation is deterministically detected (SR-22).
    /// </summary>
    public void SealAndFlush()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (IsSealed)
        {
            _stream.Flush(flushToDisk: true);
            return;
        }

        var sealedEndOffset = _stream.Position;
        Span<byte> seal = stackalloc byte[TailSealSizeBytes];
        TailSealMagic.CopyTo(seal.Slice(0, 8));
        BinaryPrimitives.WriteUInt32LittleEndian(seal.Slice(8, 4), 0u);
        BinaryPrimitives.WriteUInt32LittleEndian(seal.Slice(12, 4), (uint)EntryCount);
        BinaryPrimitives.WriteInt64LittleEndian(seal.Slice(16, 8), sealedEndOffset);
        var crc = VhdxChecksums.ComputeCrc32C(seal.Slice(0, 24));
        BinaryPrimitives.WriteUInt32LittleEndian(seal.Slice(24, 4), crc);

        _stream.Write(seal);
        _stream.Flush(flushToDisk: true);
        IsSealed = true;
    }

    /// <summary>
    /// Reads and validates an Undo Journal file strictly read-only in a single open handle,
    /// returning exact LastValidOffset, FirstErrorOffset, IsComplete, IsSealed, and IntegrityStatus (SR-22).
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

            var scan = ScanFramesOnOpenStream(jfs, hdr.OriginalLength, hdr.RequiresCompletionSeal, collectEntryTable: false);
            var resolvedTarget = !string.IsNullOrWhiteSpace(hdr.TargetPath)
                ? hdr.TargetPath
                : InferTargetPathFromJournalName(fullJournalPath);

            var isComplete = scan.IntegrityStatus == UndoJournalIntegrityStatus.Valid
                && scan.LastValidOffset == jfs.Length
                && (!hdr.RequiresCompletionSeal || scan.IsSealed);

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
                FirstErrorMessage: scan.FirstErrorMessage,
                OriginalVhdxPath: hdr.OriginalPath ?? resolvedTarget,
                PreLogGuid: hdr.PreLogGuid,
                ExpectedPostFileWriteGuid: hdr.ExpectedPostFileWriteGuid,
                ExpectedBatchLogGuid: hdr.ExpectedBatchLogGuid,
                IsSealed: scan.IsSealed,
                RequiresCompletionSeal: hdr.RequiresCompletionSeal,
                ExpectedPostDataWriteGuid: hdr.ExpectedPostDataWriteGuid,
                AllowedMaxSequenceNumber: hdr.AllowedMaxSequenceNumber);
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
    /// Verifies ALL frames in a SINGLE open journal handle and validates fail-closed target file identity &amp;
    /// VHDX generation on a SINGLE exclusive target handle BEFORE replaying pre-images in strictly reverse order (SR-02 &amp; SR-22).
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

        var scan = ScanFramesOnOpenStream(jfs, hdr.OriginalLength, hdr.RequiresCompletionSeal, collectEntryTable: true);
        EnsureRollbackIntegrity(fullJournalPath, hdr, scan, expectedMinValidLength, allowTruncatedTailAfterExpectedLength);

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

        var scan = ScanFramesOnOpenStream(jfs, hdr.OriginalLength, hdr.RequiresCompletionSeal, collectEntryTable: true);
        EnsureRollbackIntegrity(fullJournalPath, hdr, scan, expectedMinValidLength, allowTruncatedTailAfterExpectedLength);
        VerifyTargetStreamBeforeReplay(fullJournalPath, targetStream.Name, hdr, targetStream, allowManualIdentityOverride);

        ReplayEntriesToStream(jfs, targetStream, scan.Entries!, hdr.OriginalLength);
        return scan.Entries!.Count;
    }

    private static void EnsureRollbackIntegrity(
        string journalPath,
        ParsedHeader hdr,
        FrameScanResult scan,
        long? expectedMinValidLength,
        bool allowTruncatedTailAfterExpectedLength)
    {
        if (hdr.RequiresCompletionSeal && !scan.IsSealed)
        {
            throw new InvalidDataException(
                $"Undo journal '{journalPath}' is missing its required SDDEND completion seal (validOffset={scan.LastValidOffset:N0}); refusing rollback against potentially truncated WAL.");
        }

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

    /// <summary>
    /// Performs the same Stage 1 / Stage 2 VHDX file-length and header generation compatibility checks as
    /// <see cref="VerifyTargetStreamBeforeReplay"/> strictly read-only (<c>FileShare.ReadWrite | FileShare.Delete</c>),
    /// allowing RecoveryService to validate generation compatibility during Scan and BEFORE detaching a mounted VHDX (SR-02).
    /// </summary>
    public static bool TryVerifyTargetGenerationReadOnly(
        UndoJournalHeaderInfo info,
        string targetVhdxPath,
        out string? mismatchReason)
    {
        ArgumentNullException.ThrowIfNull(info);
        ArgumentException.ThrowIfNullOrWhiteSpace(targetVhdxPath);

        try
        {
            using var tfs = new FileStream(
                Path.GetFullPath(targetVhdxPath),
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete,
                4096,
                FileOptions.RandomAccess);

            return CheckTargetStreamGeneration(
                info.JournalPath,
                targetVhdxPath,
                info.TransactionId,
                info.JournalKind,
                info.OriginalFileLength,
                info.PreSequenceNumber,
                info.PreFileWriteGuid,
                info.PreDataWriteGuid,
                info.PreLogGuid,
                info.ExpectedPostFileWriteGuid,
                info.ExpectedPostDataWriteGuid,
                info.ExpectedBatchLogGuid,
                info.AllowedMaxSequenceNumber,
                tfs,
                out mismatchReason);
        }
        catch (Exception ex)
        {
            mismatchReason = $"Unable to read target VHDX '{targetVhdxPath}' for generation verification: {ex.Message}";
            return false;
        }
    }

    private static bool IsVhdxStream(FileStream fs)
    {
        if (fs.Length < (long)(VhdxRawDisk.Header2Offset + VhdxRawDisk.HeaderChecksummedSize))
        {
            return false;
        }
        Span<byte> sig = stackalloc byte[8];
        fs.Seek(0, SeekOrigin.Begin);
        var read = 0;
        while (read < sig.Length)
        {
            var n = fs.Read(sig.Slice(read));
            if (n == 0) return false;
            read += n;
        }
        return sig.SequenceEqual("vhdxfile"u8);
    }

    private static bool CheckTargetStreamGeneration(
        string journalPath,
        string targetPath,
        Guid transactionId,
        UndoJournalKind journalKind,
        ulong originalLength,
        ulong preSequenceNumber,
        Guid preFileWriteGuid,
        Guid preDataWriteGuid,
        Guid preLogGuid,
        Guid expectedPostFileWriteGuid,
        Guid expectedPostDataWriteGuid,
        Guid expectedBatchLogGuid,
        ulong allowedMaxSequenceNumber,
        FileStream targetStream,
        out string? errorMessage)
    {
        var hasCompletePreGuids = preFileWriteGuid != Guid.Empty && preDataWriteGuid != Guid.Empty;
        var hasAnyPreGuid = preFileWriteGuid != Guid.Empty || preDataWriteGuid != Guid.Empty;
        var targetIsVhdx = IsVhdxStream(targetStream);

        if (journalKind == UndoJournalKind.Stage2MiniBatUndo)
        {
            if (targetStream.Length != checked((long)originalLength))
            {
                errorMessage =
                    $"Refusing to replay Stage 2 mini-WAL '{journalPath}' onto '{targetPath}': live file length ({targetStream.Length:N0} B) differs from batch pre-image length ({originalLength:N0} B).";
                return false;
            }

            // SR-02: Fail-closed whenever PreFileWriteGuid or PreDataWriteGuid is missing!
            if (!hasCompletePreGuids)
            {
                errorMessage =
                    $"Refusing automatic rollback of Stage 2 mini-WAL '{journalPath}' onto '{targetPath}': " +
                    $"journal is missing required PreFileWriteGuid ({preFileWriteGuid}) or PreDataWriteGuid ({preDataWriteGuid}) generation guards (SR-02). " +
                    "Manual inspection and explicit allowManualIdentityOverride are required.";
                return false;
            }

            var (ok, liveSeq, liveFileGuid, liveDataGuid, liveLogGuid) = TryReadActiveVhdxHeaderFromStream(targetStream);
            if (!ok)
            {
                errorMessage =
                    $"Refusing to replay Stage 2 mini-WAL '{journalPath}': target VHDX '{targetPath}' headers could not be parsed cleanly.";
                return false;
            }

            // SR-02: Strict coupled state-transition whitelist for Stage 2 single-log-tx mini-WAL batches
            // (never compare FileWriteGuid, DataWriteGuid, LogGuid, and SequenceNumber independently!):
            //   S0 (Pre-batch):    seq == pre,      FileGuid == preFile,  DataGuid == preData, LogGuid == preLog
            //   S1 (Log active):   seq in pre+1..2, FileGuid == postFile, DataGuid == preData, LogGuid == batchLog
            //   S2 (Log retired):  seq in pre+3..4, FileGuid == postFile, DataGuid == preData, LogGuid == Empty
            var matchesPreState = liveSeq == preSequenceNumber
                && liveFileGuid == preFileWriteGuid
                && liveDataGuid == preDataWriteGuid
                && liveLogGuid == preLogGuid;

            var matchesActivatedState = expectedPostFileWriteGuid != Guid.Empty
                && expectedBatchLogGuid != Guid.Empty
                && (liveSeq == preSequenceNumber + 1 || liveSeq == preSequenceNumber + 2)
                && liveFileGuid == expectedPostFileWriteGuid
                && liveDataGuid == preDataWriteGuid
                && liveLogGuid == expectedBatchLogGuid;

            var matchesRetiredState = expectedPostFileWriteGuid != Guid.Empty
                && (liveSeq == preSequenceNumber + 3 || liveSeq == preSequenceNumber + 4)
                && liveFileGuid == expectedPostFileWriteGuid
                && liveDataGuid == preDataWriteGuid
                && liveLogGuid == Guid.Empty;

            var withinUpperBound = allowedMaxSequenceNumber == 0 || liveSeq <= allowedMaxSequenceNumber;

            if (!withinUpperBound || (!matchesPreState && !matchesActivatedState && !matchesRetiredState))
            {
                errorMessage =
                    $"Refusing to replay Stage 2 mini-WAL '{journalPath}' onto '{targetPath}': live VHDX generation " +
                    $"(SequenceNumber={liveSeq}, FileWriteGuid={liveFileGuid}, DataWriteGuid={liveDataGuid}, LogGuid={liveLogGuid}) " +
                    $"does not match any legal coupled state of batch pre=({preSequenceNumber}, {preFileWriteGuid}, {preDataWriteGuid}, {preLogGuid}) " +
                    $"-> post=(FileWriteGuid={expectedPostFileWriteGuid}, LogGuid={expectedBatchLogGuid}, maxSeq={allowedMaxSequenceNumber}) (SR-02).";
                return false;
            }
        }
        else if (journalKind == UndoJournalKind.Stage1Undo)
        {
            if (targetIsVhdx || hasAnyPreGuid)
            {
                // SR-02: Fail-closed on incomplete/legacy journals missing PreFileWriteGuid or PreDataWriteGuid!
                if (!hasCompletePreGuids)
                {
                    errorMessage =
                        $"Refusing automatic rollback of Stage 1 undo journal '{journalPath}' onto '{targetPath}': " +
                        $"journal is missing required PreFileWriteGuid ({preFileWriteGuid}) or PreDataWriteGuid ({preDataWriteGuid}) generation guards (SR-02). " +
                        "Manual inspection and explicit allowManualIdentityOverride are required.";
                    return false;
                }

                if (targetStream.Length < checked((long)originalLength))
                {
                    errorMessage =
                        $"Refusing to replay Stage 1 undo journal '{journalPath}' onto '{targetPath}': live file length ({targetStream.Length:N0} B) is smaller than pre-transaction length ({originalLength:N0} B).";
                    return false;
                }

                var (ok, liveSeq, liveFileGuid, liveDataGuid, liveLogGuid) = TryReadActiveVhdxHeaderFromStream(targetStream);
                if (!ok)
                {
                    errorMessage =
                        $"Refusing to replay Stage 1 undo journal '{journalPath}': target VHDX '{targetPath}' headers could not be parsed cleanly.";
                    return false;
                }

                if (liveSeq < preSequenceNumber)
                {
                    errorMessage =
                        $"Refusing to replay Stage 1 undo journal '{journalPath}' onto '{targetPath}': VHDX SequenceNumber ({liveSeq}) regressed below pre-transaction SequenceNumber ({preSequenceNumber}).";
                    return false;
                }

                // State 1: Exact pre-transaction generation (zero bytes mutated yet)
                if (liveSeq == preSequenceNumber)
                {
                    if (liveFileGuid != preFileWriteGuid
                        || liveDataGuid != preDataWriteGuid
                        || liveLogGuid != preLogGuid
                        || targetStream.Length != checked((long)originalLength))
                    {
                        errorMessage =
                            $"Refusing to replay Stage 1 undo journal '{journalPath}' onto '{targetPath}': VHDX header/length at SequenceNumber {liveSeq} does not match recorded pre-transaction state (SR-02).";
                        return false;
                    }
                }
                else
                {
                    // SR-02: STRICT generation whitelist for liveSeq > preSequenceNumber!
                    // NEVER allow an arbitrary subsequent generation (e.g., an external mount/write on the same FileId)
                    // to pass just because liveSeq > preSequenceNumber!
                    if (expectedPostFileWriteGuid == Guid.Empty)
                    {
                        errorMessage =
                            $"Refusing to replay Stage 1 undo journal '{journalPath}' onto '{targetPath}': VHDX advanced to SequenceNumber {liveSeq} " +
                            $"(FileGuid={liveFileGuid}), but journal has no whitelisted transaction FileWriteGuid to prove this generation belongs to this transaction (SR-02).";
                        return false;
                    }

                    if (allowedMaxSequenceNumber > 0 && liveSeq > allowedMaxSequenceNumber)
                    {
                        errorMessage =
                            $"Refusing to replay Stage 1 undo journal '{journalPath}' onto '{targetPath}': VHDX SequenceNumber ({liveSeq}) exceeds transaction ceiling ({allowedMaxSequenceNumber}) (SR-02).";
                        return false;
                    }

                    if (liveFileGuid != expectedPostFileWriteGuid)
                    {
                        errorMessage =
                            $"Refusing to replay Stage 1 undo journal '{journalPath}' onto '{targetPath}': VHDX FileWriteGuid ({liveFileGuid}) at SequenceNumber {liveSeq} " +
                            $"does not match this transaction's whitelisted FileWriteGuid ({expectedPostFileWriteGuid}). " +
                            "The file appears to have been modified by a subsequent external generation (SR-02).";
                        return false;
                    }

                    var dataGuidAllowed = liveDataGuid == preDataWriteGuid
                        || (expectedPostDataWriteGuid != Guid.Empty && liveDataGuid == expectedPostDataWriteGuid);
                    if (!dataGuidAllowed)
                    {
                        errorMessage =
                            $"Refusing to replay Stage 1 undo journal '{journalPath}' onto '{targetPath}': VHDX DataWriteGuid ({liveDataGuid}) at SequenceNumber {liveSeq} " +
                            $"matches neither pre-transaction ({preDataWriteGuid}) nor whitelisted transaction ({expectedPostDataWriteGuid}) DataWriteGuid (SR-02).";
                        return false;
                    }

                    // Validate LogGuid against {Empty, preLogGuid, expectedBatchLogGuid, or O(1) deterministic DeriveTransactionLogGuid(txId, preHeaderSeq)}
                    var logGuidAllowed = liveLogGuid == Guid.Empty
                        || liveLogGuid == preLogGuid
                        || (expectedBatchLogGuid != Guid.Empty && liveLogGuid == expectedBatchLogGuid);
                    if (!logGuidAllowed && transactionId != Guid.Empty && liveSeq >= 2)
                    {
                        // Single-slot activation writes seq = preHeaderSeq + 1; dual-slot activation writes seq = preHeaderSeq + 2
                        var derivedFromMinus1 = DeriveTransactionLogGuid(transactionId, liveSeq - 1);
                        var derivedFromMinus2 = DeriveTransactionLogGuid(transactionId, liveSeq - 2);
                        logGuidAllowed = liveLogGuid == derivedFromMinus1 || liveLogGuid == derivedFromMinus2;
                    }
                    if (!logGuidAllowed)
                    {
                        errorMessage =
                            $"Refusing to replay Stage 1 undo journal '{journalPath}' onto '{targetPath}': VHDX LogGuid ({liveLogGuid}) at SequenceNumber {liveSeq} " +
                            "does not match any allowed or transaction-derived LogGuid (SR-02).";
                        return false;
                    }
                }
            }
        }

        errorMessage = null;
        return true;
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

        // SR-02: Fail-closed OS file identity check — NEVER skip verification when either side lacks valid identity!
        var liveIdentity = FileIdentityHelper.GetFromHandle(targetStream.SafeFileHandle);
        if (!liveIdentity.IsValid)
        {
            throw new InvalidOperationException(
                $"Refusing to replay undo journal '{journalPath}' onto '{targetPath}': could not obtain live OS file identity for target handle. Inspect manually before overriding.");
        }
        if (!hdr.TargetFileIdentity.IsValid)
        {
            throw new InvalidOperationException(
                $"Refusing to replay undo journal '{journalPath}' onto '{targetPath}': journal does not record a valid OS file identity (legacy or unbound WAL). Inspect manually before overriding.");
        }
        if (!hdr.TargetFileIdentity.Matches(liveIdentity))
        {
            throw new InvalidOperationException(
                $"Refusing to replay undo journal '{journalPath}' onto '{targetPath}': target file identity ({liveIdentity}) does not match journal-recorded identity ({hdr.TargetFileIdentity}). " +
                "The file at this path appears to have been replaced. Inspect manually before overriding.");
        }

        // SR-02: Strict VHDX generation & file-length gate for BOTH Stage 1 and Stage 2 journals!
        if (!CheckTargetStreamGeneration(
                journalPath,
                targetPath,
                hdr.TransactionId,
                hdr.JournalKind,
                hdr.OriginalLength,
                hdr.PreSequenceNumber,
                hdr.PreFileWriteGuid,
                hdr.PreDataWriteGuid,
                hdr.PreLogGuid,
                hdr.ExpectedPostFileWriteGuid,
                hdr.ExpectedPostDataWriteGuid,
                hdr.ExpectedBatchLogGuid,
                hdr.AllowedMaxSequenceNumber,
                targetStream,
                out var genError))
        {
            throw new InvalidOperationException(genError);
        }
    }

    private static (bool Ok, ulong SequenceNumber, Guid FileWriteGuid, Guid DataWriteGuid, Guid LogGuid) TryReadActiveVhdxHeaderFromStream(FileStream fs)
    {
        if (fs.Length < (long)(VhdxRawDisk.Header2Offset + VhdxRawDisk.HeaderChecksummedSize))
        {
            return (false, 0, Guid.Empty, Guid.Empty, Guid.Empty);
        }

        var h1 = TryParseHeaderSlot(fs, VhdxRawDisk.Header1Offset);
        var h2 = TryParseHeaderSlot(fs, VhdxRawDisk.Header2Offset);
        if (h1.Ok && h2.Ok)
        {
            return h2.Seq > h1.Seq
                ? (true, h2.Seq, h2.FileGuid, h2.DataGuid, h2.LogGuid)
                : (true, h1.Seq, h1.FileGuid, h1.DataGuid, h1.LogGuid);
        }
        if (h1.Ok) return (true, h1.Seq, h1.FileGuid, h1.DataGuid, h1.LogGuid);
        if (h2.Ok) return (true, h2.Seq, h2.FileGuid, h2.DataGuid, h2.LogGuid);
        return (false, 0, Guid.Empty, Guid.Empty, Guid.Empty);
    }

    private static (bool Ok, ulong Seq, Guid FileGuid, Guid DataGuid, Guid LogGuid) TryParseHeaderSlot(FileStream fs, ulong offset)
    {
        var buf = new byte[VhdxRawDisk.HeaderChecksummedSize];
        fs.Seek((long)offset, SeekOrigin.Begin);
        var total = 0;
        while (total < buf.Length)
        {
            var n = fs.Read(buf, total, buf.Length - total);
            if (n == 0) return (false, 0, Guid.Empty, Guid.Empty, Guid.Empty);
            total += n;
        }
        if (!buf.AsSpan(0, 4).SequenceEqual("head"u8)) return (false, 0, Guid.Empty, Guid.Empty, Guid.Empty);
        var stored = BinaryPrimitives.ReadUInt32LittleEndian(buf.AsSpan(4, 4));
        var computed = VhdxChecksums.ComputeStructureChecksum(buf);
        if (stored != computed) return (false, 0, Guid.Empty, Guid.Empty, Guid.Empty);
        var seq = BinaryPrimitives.ReadUInt64LittleEndian(buf.AsSpan(8, 8));
        var fileGuid = new Guid(buf.AsSpan(16, 16));
        var dataGuid = new Guid(buf.AsSpan(32, 16));
        var logGuid = new Guid(buf.AsSpan(48, 16));
        return (true, seq, fileGuid, dataGuid, logGuid);
    }

    private readonly record struct FrameScanResult(
        int ValidEntryCount,
        long LastValidOffset,
        long? FirstErrorOffset,
        UndoJournalIntegrityStatus IntegrityStatus,
        string? FirstErrorMessage,
        List<(long DataFilePosition, ulong TargetOffset, int Length)>? Entries,
        bool IsSealed,
        long? SealStartOffset = null);

    private static FrameScanResult ScanFramesOnOpenStream(
        Stream jfs,
        ulong originalTargetLength,
        bool requireCompletionSeal,
        bool collectEntryTable)
    {
        var entries = collectEntryTable ? new List<(long DataFilePosition, ulong TargetOffset, int Length)>() : null;
        var lastValidOffset = jfs.Position;
        var validCount = 0;
        var isSealed = false;
        long? sealStartOffset = null;
        Span<byte> prefix = stackalloc byte[16];
        Span<byte> sealTail = stackalloc byte[TailSealSizeBytes - 16];
        Span<byte> fullSeal = stackalloc byte[TailSealSizeBytes];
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
                    entries,
                    isSealed);
            }

            ReadExact(jfs, prefix);
            var targetOff = BinaryPrimitives.ReadUInt64LittleEndian(prefix.Slice(0, 8));
            var length = BinaryPrimitives.ReadUInt32LittleEndian(prefix.Slice(8, 4));
            var storedCrc = BinaryPrimitives.ReadUInt32LittleEndian(prefix.Slice(12, 4));

            // Recognize 28-byte CRC-protected SDDEND completion seal (SR-22)
            if (length == 0 && prefix.Slice(0, 8).SequenceEqual(TailSealMagic))
            {
                if (jfs.Length - frameStart < TailSealSizeBytes)
                {
                    return new FrameScanResult(
                        validCount,
                        lastValidOffset,
                        frameStart,
                        UndoJournalIntegrityStatus.TruncatedTail,
                        $"Truncated SDDEND completion seal ({jfs.Length - frameStart} < {TailSealSizeBytes} bytes).",
                        entries,
                        IsSealed: false);
                }

                ReadExact(jfs, sealTail);
                prefix.CopyTo(fullSeal.Slice(0, 16));
                sealTail.CopyTo(fullSeal.Slice(16, TailSealSizeBytes - 16));

                var sealedEntryCount = BinaryPrimitives.ReadUInt32LittleEndian(fullSeal.Slice(12, 4));
                var sealedOffset = BinaryPrimitives.ReadInt64LittleEndian(fullSeal.Slice(16, 8));
                var sealStoredCrc = BinaryPrimitives.ReadUInt32LittleEndian(fullSeal.Slice(24, 4));
                var sealComputedCrc = VhdxChecksums.ComputeCrc32C(fullSeal.Slice(0, 24));

                if (sealStoredCrc != sealComputedCrc || sealedEntryCount != (uint)validCount || sealedOffset != frameStart)
                {
                    return new FrameScanResult(
                        validCount,
                        lastValidOffset,
                        frameStart,
                        UndoJournalIntegrityStatus.CorruptedFrame,
                        $"Corrupted SDDEND seal at offset {frameStart:N0} (entries={sealedEntryCount}/{validCount}, sealedOff={sealedOffset:N0}, crc=0x{sealStoredCrc:X8}/0x{sealComputedCrc:X8}).",
                        entries,
                        IsSealed: false);
                }

                if (jfs.Position != jfs.Length)
                {
                    return new FrameScanResult(
                        validCount,
                        lastValidOffset,
                        jfs.Position,
                        UndoJournalIntegrityStatus.CorruptedFrame,
                        $"Unexpected trailing bytes ({jfs.Length - jfs.Position:N0} B) after SDDEND completion seal.",
                        entries,
                        IsSealed: false);
                }

                isSealed = true;
                sealStartOffset = frameStart;
                lastValidOffset = jfs.Position;
                break;
            }

            if (length == 0 || length > MaxSingleFrameBytes)
            {
                return new FrameScanResult(
                    validCount,
                    lastValidOffset,
                    frameStart,
                    UndoJournalIntegrityStatus.InvalidFrameBounds,
                    $"Frame {validCount} has invalid length {length:N0} (cap {MaxSingleFrameBytes:N0}).",
                    entries,
                    isSealed);
            }

            if (targetOff > (ulong)long.MaxValue || targetOff > originalTargetLength || length > originalTargetLength - targetOff)
            {
                return new FrameScanResult(
                    validCount,
                    lastValidOffset,
                    frameStart,
                    UndoJournalIntegrityStatus.InvalidFrameBounds,
                    $"Frame {validCount} range [0x{targetOff:X}..+0x{length:X}) exceeds original file length 0x{originalTargetLength:X}.",
                    entries,
                    isSealed);
            }

            if ((ulong)(jfs.Length - jfs.Position) < length)
            {
                return new FrameScanResult(
                    validCount,
                    lastValidOffset,
                    frameStart,
                    UndoJournalIntegrityStatus.TruncatedTail,
                    $"Frame {validCount} payload truncated (need {length:N0} B, only {jfs.Length - jfs.Position:N0} B available).",
                    entries,
                    isSealed);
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
                    entries,
                    isSealed);
            }

            entries?.Add((dataPos, targetOff, (int)length));
            validCount++;
            lastValidOffset = jfs.Position;
        }

        if (requireCompletionSeal && !isSealed)
        {
            return new FrameScanResult(
                validCount,
                lastValidOffset,
                lastValidOffset,
                UndoJournalIntegrityStatus.TruncatedTail,
                "Undo journal is missing required SDDEND completion seal (incomplete write or whole-frame tail truncation).",
                entries,
                IsSealed: false);
        }

        return new FrameScanResult(validCount, lastValidOffset, null, UndoJournalIntegrityStatus.Valid, null, entries, isSealed, sealStartOffset);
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
        string? OriginalPath,
        DateTimeOffset CreatedUtc,
        Guid TransactionId,
        UndoJournalKind JournalKind,
        int BatchNumber,
        FileIdentityInfo TargetFileIdentity,
        ulong PreSequenceNumber,
        Guid PreFileWriteGuid,
        Guid PreDataWriteGuid,
        Guid PreLogGuid,
        Guid ExpectedPostFileWriteGuid,
        Guid ExpectedPostDataWriteGuid,
        Guid ExpectedBatchLogGuid,
        ulong AllowedMaxSequenceNumber,
        bool RequiresCompletionSeal);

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
            return new ParsedHeader(true, origLen, null, null, DateTimeOffset.MinValue, Guid.Empty, UndoJournalKind.Stage1Undo, 0, default, 0, Guid.Empty, Guid.Empty, Guid.Empty, Guid.Empty, Guid.Empty, Guid.Empty, 0, false);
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
            return new ParsedHeader(true, origLen, targetPath, targetPath, created, Guid.Empty, UndoJournalKind.Stage1Undo, 0, default, 0, Guid.Empty, Guid.Empty, Guid.Empty, Guid.Empty, Guid.Empty, Guid.Empty, 0, false);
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
                targetPath,
                created,
                txId,
                kind,
                batchNum,
                new FileIdentityInfo(volSerial, fidLow, fidHigh),
                preSeq,
                preFileGuid,
                preDataGuid,
                Guid.Empty,
                Guid.Empty,
                Guid.Empty,
                Guid.Empty,
                0,
                false);
        }

        if (magic.SequenceEqual(MagicV4))
        {
            if (jfs.Length < 176)
            {
                return default;
            }
            Span<byte> fixedRest = stackalloc byte[164]; // offsets [8..171]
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
            var preLogGuid = new Guid(fixedRest.Slice(104, 16));
            var expPostFileGuid = new Guid(fixedRest.Slice(120, 16));
            var expBatchLogGuid = new Guid(fixedRest.Slice(136, 16));
            var hdrFlags = BinaryPrimitives.ReadUInt32LittleEndian(fixedRest.Slice(152, 4));
            var pathLen = BinaryPrimitives.ReadUInt32LittleEndian(fixedRest.Slice(156, 4));
            var origPathLen = BinaryPrimitives.ReadUInt32LittleEndian(fixedRest.Slice(160, 4));

            if (pathLen > 65536 || origPathLen > 65536 || jfs.Length < 176L + pathLen + origPathLen)
            {
                return default;
            }

            var varLen = (int)(pathLen + origPathLen);
            var headerBuf = new byte[172 + varLen + 4];
            magic.CopyTo(headerBuf.AsSpan(0, 8));
            fixedRest.CopyTo(headerBuf.AsSpan(8, 164));
            ReadExact(jfs, headerBuf.AsSpan(172, varLen + 4));

            var stored = BinaryPrimitives.ReadUInt32LittleEndian(headerBuf.AsSpan(172 + varLen, 4));
            var computed = VhdxChecksums.ComputeCrc32C(headerBuf.AsSpan(0, 172 + varLen));
            if (stored != computed)
            {
                return default;
            }

            var targetPath = pathLen > 0 ? Encoding.UTF8.GetString(headerBuf, 172, (int)pathLen) : null;
            var origPath = origPathLen > 0 ? Encoding.UTF8.GetString(headerBuf, 172 + (int)pathLen, (int)origPathLen) : targetPath;
            var created = ticks >= DateTimeOffset.MinValue.UtcTicks && ticks <= DateTimeOffset.MaxValue.UtcTicks
                ? new DateTimeOffset(ticks, TimeSpan.Zero)
                : DateTimeOffset.MinValue;
            return new ParsedHeader(
                true,
                origLen,
                targetPath,
                origPath,
                created,
                txId,
                kind,
                batchNum,
                new FileIdentityInfo(volSerial, fidLow, fidHigh),
                preSeq,
                preFileGuid,
                preDataGuid,
                preLogGuid,
                expPostFileGuid,
                Guid.Empty,
                expBatchLogGuid,
                0,
                (hdrFlags & HeaderFlagRequireCompletionSeal) != 0);
        }

        if (magic.SequenceEqual(MagicV5))
        {
            if (jfs.Length < 200)
            {
                return default;
            }
            Span<byte> fixedRest = stackalloc byte[188]; // offsets [8..195]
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
            var preLogGuid = new Guid(fixedRest.Slice(104, 16));
            var expPostFileGuid = new Guid(fixedRest.Slice(120, 16));
            var expBatchLogGuid = new Guid(fixedRest.Slice(136, 16));
            var expPostDataGuid = new Guid(fixedRest.Slice(152, 16));
            var allowedMaxSeq = BinaryPrimitives.ReadUInt64LittleEndian(fixedRest.Slice(168, 8));
            var hdrFlags = BinaryPrimitives.ReadUInt32LittleEndian(fixedRest.Slice(176, 4));
            var pathLen = BinaryPrimitives.ReadUInt32LittleEndian(fixedRest.Slice(180, 4));
            var origPathLen = BinaryPrimitives.ReadUInt32LittleEndian(fixedRest.Slice(184, 4));

            if (pathLen > 65536 || origPathLen > 65536 || jfs.Length < 200L + pathLen + origPathLen)
            {
                return default;
            }

            var varLen = (int)(pathLen + origPathLen);
            var headerBuf = new byte[196 + varLen + 4];
            magic.CopyTo(headerBuf.AsSpan(0, 8));
            fixedRest.CopyTo(headerBuf.AsSpan(8, 188));
            ReadExact(jfs, headerBuf.AsSpan(196, varLen + 4));

            var stored = BinaryPrimitives.ReadUInt32LittleEndian(headerBuf.AsSpan(196 + varLen, 4));
            var computed = VhdxChecksums.ComputeCrc32C(headerBuf.AsSpan(0, 196 + varLen));
            if (stored != computed)
            {
                return default;
            }

            var targetPath = pathLen > 0 ? Encoding.UTF8.GetString(headerBuf, 196, (int)pathLen) : null;
            var origPath = origPathLen > 0 ? Encoding.UTF8.GetString(headerBuf, 196 + (int)pathLen, (int)origPathLen) : targetPath;
            var created = ticks >= DateTimeOffset.MinValue.UtcTicks && ticks <= DateTimeOffset.MaxValue.UtcTicks
                ? new DateTimeOffset(ticks, TimeSpan.Zero)
                : DateTimeOffset.MinValue;
            return new ParsedHeader(
                true,
                origLen,
                targetPath,
                origPath,
                created,
                txId,
                kind,
                batchNum,
                new FileIdentityInfo(volSerial, fidLow, fidHigh),
                preSeq,
                preFileGuid,
                preDataGuid,
                preLogGuid,
                expPostFileGuid,
                expPostDataGuid,
                expBatchLogGuid,
                allowedMaxSeq,
                (hdrFlags & HeaderFlagRequireCompletionSeal) != 0);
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
