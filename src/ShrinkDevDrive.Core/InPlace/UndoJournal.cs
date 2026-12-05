using System.Buffers.Binary;
using System.Text;
using ShrinkDevDrive.Core.InPlace.Vhdx;

namespace ShrinkDevDrive.Core.InPlace;

public sealed record UndoJournalHeaderInfo(
    string JournalPath,
    string? TargetVhdxPath,
    ulong OriginalFileLength,
    DateTimeOffset CreatedUtc,
    int ValidEntryCount,
    ulong JournalFileSizeBytes,
    bool IsHeaderValid);

/// <summary>
/// Crash-safe host-file Undo Journal (.shrink-undo) for offline in-place VHDX shrink operations.
/// Every overwrite to the target .vhdx is logged with its exact pre-image and a CRC-32C frame checksum
/// before the target bytes are mutated, allowing byte-identical rollback on any error, cancellation, or fault.
/// Header v2 (SDDUNDO2) embeds the target VHDX path and creation timestamp under header CRC-32C protection
/// so RecoveryService can discover and safely roll back orphaned .shrink-undo files across directories.
/// </summary>
public sealed class UndoJournal : IDisposable
{
    public const string DefaultFileExtension = ".shrink-undo";
    public const string CompactUndoExtension = ".shrink-compact-undo";

    private static ReadOnlySpan<byte> MagicV1 => "SDDUNDO1"u8;
    private static ReadOnlySpan<byte> MagicV2 => "SDDUNDO2"u8;

    private const int JournalBufferSizeBytes = 1024 * 1024; // 1 MiB sequential buffer with explicit WAL Flush() barriers
    private const int RollbackCopyBufferSizeBytes = 8 * 1024 * 1024; // 8 MiB rollback replay buffer

    private readonly string _journalPath;
    private readonly FileStream _stream;
    private bool _disposed;

    public string JournalPath => _journalPath;
    public string? TargetVhdxPath { get; }
    public ulong OriginalFileLength { get; }
    public DateTimeOffset CreatedUtc { get; }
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
        int existingEntryCount = 0,
        bool truncatedIncompleteTailOnOpen = false)
    {
        _journalPath = journalPath;
        _stream = stream;
        OriginalFileLength = originalFileLength;
        TargetVhdxPath = targetVhdxPath;
        CreatedUtc = createdUtc;
        EntryCount = existingEntryCount;
        TruncatedIncompleteTailOnOpen = truncatedIncompleteTailOnOpen;
    }

    public static UndoJournal Create(
        string journalPath,
        ulong originalTargetFileLength,
        string? targetVhdxPath = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(journalPath);
        var fullPath = Path.GetFullPath(journalPath);
        var dir = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var normalizedTarget = string.IsNullOrWhiteSpace(targetVhdxPath)
            ? null
            : Path.GetFullPath(targetVhdxPath);
        var createdUtc = DateTimeOffset.UtcNow;
        var pathBytes = normalizedTarget is not null ? Encoding.UTF8.GetBytes(normalizedTarget) : [];

        var stream = new FileStream(fullPath, FileMode.Create, FileAccess.ReadWrite, FileShare.None, JournalBufferSizeBytes, FileOptions.SequentialScan);
        try
        {
            var headerLen = 28 + pathBytes.Length + 4;
            var header = new byte[headerLen];
            MagicV2.CopyTo(header.AsSpan(0, 8));
            BinaryPrimitives.WriteUInt64LittleEndian(header.AsSpan(8, 8), originalTargetFileLength);
            BinaryPrimitives.WriteInt64LittleEndian(header.AsSpan(16, 8), createdUtc.UtcTicks);
            BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(24, 4), (uint)pathBytes.Length);
            if (pathBytes.Length > 0)
            {
                pathBytes.CopyTo(header.AsSpan(28));
            }

            var hdrCrc = VhdxChecksums.ComputeCrc32C(header.AsSpan(0, headerLen - 4));
            BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(headerLen - 4, 4), hdrCrc);
            stream.Write(header);
            stream.Flush(flushToDisk: true);
            return new UndoJournal(fullPath, stream, originalTargetFileLength, normalizedTarget, createdUtc);
        }
        catch
        {
            stream.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Opens an existing Undo Journal (.shrink-undo) for resumable append across checkpointed Stage 1 sessions.
    /// Validates the header CRC, target VHDX path, and every complete frame CRC-32C; if a crash/power-loss
    /// left an incomplete or corrupted trailing partial frame at EOF, truncates safely to the exact end of the
    /// last valid complete frame and seeks to EOF for appending new pre-images.
    /// </summary>
    public static UndoJournal OpenForAppend(
        string journalPath,
        string expectedTargetVhdxPath,
        long? expectedValidLength = null)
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
            var (origLen, targetPath, createdUtc, headerValid) = ReadHeader(stream);
            if (!headerValid)
            {
                throw new InvalidDataException($"Invalid or corrupted Undo Journal header in '{fullPath}'.");
            }

            if (!string.IsNullOrWhiteSpace(targetPath))
            {
                var normalizedRecorded = Path.GetFullPath(targetPath);
                if (!string.Equals(normalizedRecorded, normalizedExpectedTarget, StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidDataException(
                        $"Undo journal '{fullPath}' targets '{normalizedRecorded}', which does not match expected VHDX '{normalizedExpectedTarget}'.");
                }
            }

            var lastValidEndPos = stream.Position;
            var validEntries = 0;
            var hadIncompleteTail = false;

            Span<byte> prefix = stackalloc byte[16];
            var buf = new byte[1024 * 1024];

            while (stream.Position < stream.Length)
            {
                if (stream.Length - stream.Position < 16)
                {
                    hadIncompleteTail = true;
                    break;
                }

                ReadExact(stream, prefix);
                var length = BinaryPrimitives.ReadUInt32LittleEndian(prefix.Slice(8, 4));
                var storedCrc = BinaryPrimitives.ReadUInt32LittleEndian(prefix.Slice(12, 4));
                if ((ulong)(stream.Length - stream.Position) < length)
                {
                    hadIncompleteTail = true;
                    break;
                }

                var crc = 0xFFFF_FFFFu;
                crc = VhdxChecksums.UpdateCrc32C(crc, prefix.Slice(0, 12));
                var remaining = (long)length;
                while (remaining > 0)
                {
                    var chunk = (int)Math.Min(buf.Length, remaining);
                    ReadExact(stream, buf.AsSpan(0, chunk));
                    crc = VhdxChecksums.UpdateCrc32C(crc, buf.AsSpan(0, chunk));
                    remaining -= chunk;
                }
                crc = ~crc;
                if (crc != storedCrc)
                {
                    // If corruption occurred BEFORE the checkpoint-confirmed valid length, refuse to silently truncate!
                    if (expectedValidLength.HasValue && lastValidEndPos < expectedValidLength.Value)
                    {
                        throw new InvalidDataException(
                            $"Undo journal '{fullPath}' failed CRC-32C verification at frame {validEntries} (offset {lastValidEndPos:N0}) before checkpoint valid length {expectedValidLength.Value:N0}.");
                    }

                    // Otherwise treat as a crashed/torn trailing frame past the last checkpoint barrier and truncate safely.
                    hadIncompleteTail = true;
                    break;
                }

                validEntries++;
                lastValidEndPos = stream.Position;
            }

            if (expectedValidLength.HasValue && lastValidEndPos < expectedValidLength.Value)
            {
                throw new InvalidDataException(
                    $"Undo journal '{fullPath}' valid length ({lastValidEndPos:N0} B) is shorter than checkpoint-recorded length ({expectedValidLength.Value:N0} B).");
            }

            if (lastValidEndPos < stream.Length)
            {
                stream.SetLength(lastValidEndPos);
                stream.Flush(flushToDisk: true);
                hadIncompleteTail = true;
            }

            stream.Seek(lastValidEndPos, SeekOrigin.Begin);
            return new UndoJournal(
                fullPath,
                stream,
                origLen,
                targetPath ?? normalizedExpectedTarget,
                createdUtc,
                existingEntryCount: validEntries,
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
    /// Reads and validates an Undo Journal file strictly read-only without modifying the journal or target VHDX.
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
            var (origLen, targetPath, createdUtc, headerValid) = ReadHeader(jfs);
            if (!headerValid)
            {
                return new UndoJournalHeaderInfo(fullJournalPath, InferTargetPathFromJournalName(fullJournalPath), 0, fi.LastWriteTimeUtc, 0, (ulong)fi.Length, IsHeaderValid: false);
            }

            var validEntries = 0;
            Span<byte> prefix = stackalloc byte[16];
            var buf = new byte[1024 * 1024];
            while (jfs.Length - jfs.Position >= 16)
            {
                ReadExact(jfs, prefix);
                var length = BinaryPrimitives.ReadUInt32LittleEndian(prefix.Slice(8, 4));
                var storedCrc = BinaryPrimitives.ReadUInt32LittleEndian(prefix.Slice(12, 4));
                if ((ulong)(jfs.Length - jfs.Position) < length)
                {
                    break;
                }

                var crc = 0xFFFF_FFFFu;
                crc = VhdxChecksums.UpdateCrc32C(crc, prefix.Slice(0, 12));
                var remaining = (long)length;
                while (remaining > 0)
                {
                    var chunk = (int)Math.Min(buf.Length, remaining);
                    ReadExact(jfs, buf.AsSpan(0, chunk));
                    crc = VhdxChecksums.UpdateCrc32C(crc, buf.AsSpan(0, chunk));
                    remaining -= chunk;
                }
                crc = ~crc;
                if (crc != storedCrc)
                {
                    break;
                }
                validEntries++;
            }

            var resolvedTarget = !string.IsNullOrWhiteSpace(targetPath)
                ? targetPath
                : InferTargetPathFromJournalName(fullJournalPath);

            return new UndoJournalHeaderInfo(
                JournalPath: fullJournalPath,
                TargetVhdxPath: resolvedTarget,
                OriginalFileLength: origLen,
                CreatedUtc: createdUtc == DateTimeOffset.MinValue ? fi.LastWriteTimeUtc : createdUtc,
                ValidEntryCount: validEntries,
                JournalFileSizeBytes: (ulong)fi.Length,
                IsHeaderValid: true);
        }
        catch
        {
            return new UndoJournalHeaderInfo(
                fullJournalPath,
                InferTargetPathFromJournalName(fullJournalPath),
                0,
                fi.LastWriteTimeUtc,
                0,
                (ulong)fi.Length,
                IsHeaderValid: false);
        }
    }

    /// <summary>
    /// Replays all logged pre-images in strictly reverse order and restores the original host file length,
    /// leaving the target .vhdx byte-for-byte identical to before the shrink began.
    /// </summary>
    public static int Rollback(string journalPath, string? targetVhdxPath = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(journalPath);
        var fullJournalPath = Path.GetFullPath(journalPath);

        var entryOffsetsInJournal = new List<(long DataFilePosition, ulong TargetOffset, int Length)>();
        ulong originalLength;
        string? headerTargetPath;

        using (var jfs = new FileStream(fullJournalPath, FileMode.Open, FileAccess.Read, FileShare.Read, JournalBufferSizeBytes, FileOptions.SequentialScan))
        {
            var (origLen, hdrTarget, _, headerValid) = ReadHeader(jfs);
            if (!headerValid)
            {
                throw new InvalidDataException($"Invalid or corrupted Undo Journal header in '{fullJournalPath}'.");
            }

            originalLength = origLen;
            headerTargetPath = hdrTarget;

            Span<byte> prefix = stackalloc byte[16];
            var crcBuf = new byte[1024 * 1024];
            while (jfs.Position < jfs.Length)
            {
                if (jfs.Length - jfs.Position < 16)
                {
                    break;
                }
                ReadExact(jfs, prefix);
                var targetOff = BinaryPrimitives.ReadUInt64LittleEndian(prefix.Slice(0, 8));
                var length = BinaryPrimitives.ReadUInt32LittleEndian(prefix.Slice(8, 4));
                var storedCrc = BinaryPrimitives.ReadUInt32LittleEndian(prefix.Slice(12, 4));
                if ((ulong)(jfs.Length - jfs.Position) < length)
                {
                    break;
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
                    throw new InvalidDataException($"Corrupted Undo Journal entry CRC at frame {entryOffsetsInJournal.Count}.");
                }

                entryOffsetsInJournal.Add((dataPos, targetOff, (int)length));
            }
        }

        var resolvedTarget = !string.IsNullOrWhiteSpace(targetVhdxPath)
            ? Path.GetFullPath(targetVhdxPath)
            : !string.IsNullOrWhiteSpace(headerTargetPath)
                ? Path.GetFullPath(headerTargetPath)
                : InferTargetPathFromJournalName(fullJournalPath)
                    ?? throw new InvalidOperationException($"Cannot determine target VHDX path for undo journal '{fullJournalPath}'.");

        using (var jfs = new FileStream(fullJournalPath, FileMode.Open, FileAccess.Read, FileShare.Read, JournalBufferSizeBytes, FileOptions.RandomAccess))
        using (var tfs = new FileStream(resolvedTarget, FileMode.Open, FileAccess.ReadWrite, FileShare.None, JournalBufferSizeBytes, FileOptions.RandomAccess))
        {
            ReplayEntriesToStream(jfs, tfs, entryOffsetsInJournal, originalLength);
        }

        return entryOffsetsInJournal.Count;
    }

    /// <summary>
    /// Replays a closed Undo Journal directly into an already-open writable target stream (e.g., Stage 2
    /// mini BAT protection journal rollback while VhdxRawDisk holds an exclusive FileShare.None stream).
    /// </summary>
    internal static int RollbackIntoOpenStream(string journalPath, FileStream targetStream)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(journalPath);
        ArgumentNullException.ThrowIfNull(targetStream);
        var fullJournalPath = Path.GetFullPath(journalPath);

        var entryOffsetsInJournal = new List<(long DataFilePosition, ulong TargetOffset, int Length)>();
        ulong originalLength;

        using (var jfs = new FileStream(fullJournalPath, FileMode.Open, FileAccess.Read, FileShare.Read, JournalBufferSizeBytes, FileOptions.SequentialScan))
        {
            var (origLen, _, _, headerValid) = ReadHeader(jfs);
            if (!headerValid)
            {
                throw new InvalidDataException($"Invalid or corrupted Undo Journal header in '{fullJournalPath}'.");
            }
            originalLength = origLen;

            Span<byte> prefix = stackalloc byte[16];
            var crcBuf = new byte[1024 * 1024];
            while (jfs.Position < jfs.Length)
            {
                if (jfs.Length - jfs.Position < 16)
                {
                    break;
                }
                ReadExact(jfs, prefix);
                var targetOff = BinaryPrimitives.ReadUInt64LittleEndian(prefix.Slice(0, 8));
                var length = BinaryPrimitives.ReadUInt32LittleEndian(prefix.Slice(8, 4));
                var storedCrc = BinaryPrimitives.ReadUInt32LittleEndian(prefix.Slice(12, 4));
                if ((ulong)(jfs.Length - jfs.Position) < length)
                {
                    break;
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
                    throw new InvalidDataException($"Corrupted Undo Journal entry CRC at frame {entryOffsetsInJournal.Count}.");
                }

                entryOffsetsInJournal.Add((dataPos, targetOff, (int)length));
            }
        }

        using (var jfs = new FileStream(fullJournalPath, FileMode.Open, FileAccess.Read, FileShare.Read, JournalBufferSizeBytes, FileOptions.RandomAccess))
        {
            ReplayEntriesToStream(jfs, targetStream, entryOffsetsInJournal, originalLength);
        }

        return entryOffsetsInJournal.Count;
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
            tfs.Seek((long)targetOff, SeekOrigin.Begin);
            var remaining = length;
            while (remaining > 0)
            {
                var chunk = Math.Min(copyBuf.Length, remaining);
                ReadExact(jfs, copyBuf.AsSpan(0, chunk));
                tfs.Write(copyBuf, 0, chunk);
                remaining -= chunk;
            }
        }

        tfs.SetLength((long)originalLength);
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

    private static (ulong OriginalLength, string? TargetPath, DateTimeOffset CreatedUtc, bool IsValid) ReadHeader(Stream jfs)
    {
        if (jfs.Length < 20)
        {
            return (0, null, DateTimeOffset.MinValue, false);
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
                return (0, null, DateTimeOffset.MinValue, false);
            }
            var origLen = BinaryPrimitives.ReadUInt64LittleEndian(fullV1.Slice(8, 8));
            return (origLen, null, DateTimeOffset.MinValue, true);
        }

        if (magic.SequenceEqual(MagicV2))
        {
            if (jfs.Length < 32)
            {
                return (0, null, DateTimeOffset.MinValue, false);
            }
            Span<byte> fixedRest = stackalloc byte[20];
            ReadExact(jfs, fixedRest);
            var origLen = BinaryPrimitives.ReadUInt64LittleEndian(fixedRest.Slice(0, 8));
            var ticks = BinaryPrimitives.ReadInt64LittleEndian(fixedRest.Slice(8, 8));
            var pathLen = BinaryPrimitives.ReadUInt32LittleEndian(fixedRest.Slice(16, 4));
            if (pathLen > 65536 || jfs.Length < 32L + pathLen)
            {
                return (0, null, DateTimeOffset.MinValue, false);
            }

            var headerBuf = new byte[28 + pathLen + 4];
            magic.CopyTo(headerBuf.AsSpan(0, 8));
            fixedRest.CopyTo(headerBuf.AsSpan(8, 20));
            ReadExact(jfs, headerBuf.AsSpan(28, (int)pathLen + 4));

            var stored = BinaryPrimitives.ReadUInt32LittleEndian(headerBuf.AsSpan(28 + (int)pathLen, 4));
            var computed = VhdxChecksums.ComputeCrc32C(headerBuf.AsSpan(0, 28 + (int)pathLen));
            if (stored != computed)
            {
                return (0, null, DateTimeOffset.MinValue, false);
            }

            var targetPath = pathLen > 0 ? Encoding.UTF8.GetString(headerBuf, 28, (int)pathLen) : null;
            var created = ticks >= DateTimeOffset.MinValue.UtcTicks && ticks <= DateTimeOffset.MaxValue.UtcTicks
                ? new DateTimeOffset(ticks, TimeSpan.Zero)
                : DateTimeOffset.MinValue;
            return (origLen, targetPath, created, true);
        }

        return (0, null, DateTimeOffset.MinValue, false);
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
