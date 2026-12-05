using System.Buffers.Binary;
using System.Security.Cryptography;

namespace ShrinkDevDrive.Core.InPlace.ReFs;

public enum ReFsChecksumAlgorithm
{
    Unknown = 0,
    Crc32CZeroInit = 1,
    Crc32CStandard = 2,
    Crc64NvmeZeroInit = 3,
    Crc64NvmeStandard = 4,
    Crc64Ecma182ZeroInit = 5,
    Crc64Ecma182Standard = 6,
    Sha256 = 7
}

public sealed record ChecksumProbeMatch(
    ReFsChecksumAlgorithm Algorithm,
    bool SkipRangeInsteadOfZeroFill,
    int ByteLength,
    string ComputedHex);

/// <summary>
/// Checksum primitives for ReFS 3.14:
/// - VBR 16-bit rotate-right-1-then-add checksum
/// - CRC-32C (Castagnoli)
/// - CRC-64/NVME (Rocksoft polynomial 0xAD93D23594C93659 / reflected 0x9A6C9329AC4BC9B5)
/// - CRC-64/ECMA-182 (reflected 0xC96C5795D7870F42)
/// - SHA-256
/// </summary>
public static class ReFsChecksums
{
    // Castagnoli CRC-32C reflected polynomial
    private const uint Crc32CReflectedPoly = 0x82F63B78u;

    // Rocksoft / NVMe CRC-64 reflected polynomial (normal: 0xAD93D23594C93659)
    private const ulong Crc64NvmeReflectedPoly = 0x9A6C9329AC4BC9B5UL;

    // ECMA-182 (XZ) CRC-64 reflected polynomial (normal: 0x42F0E1EBA9EA3693)
    private const ulong Crc64EcmaReflectedPoly = 0xC96C5795D7870F42UL;

    private static readonly uint[] Crc32CTable = BuildCrc32Table(Crc32CReflectedPoly);
    private static readonly ulong[] Crc64NvmeTable = BuildCrc64Table(Crc64NvmeReflectedPoly);
    private static readonly ulong[] Crc64EcmaTable = BuildCrc64Table(Crc64EcmaReflectedPoly);

    private static uint[] BuildCrc32Table(uint poly)
    {
        var table = new uint[256];
        for (uint i = 0; i < 256; i++)
        {
            var crc = i;
            for (var b = 0; b < 8; b++)
            {
                crc = (crc & 1) != 0 ? (crc >> 1) ^ poly : crc >> 1;
            }
            table[i] = crc;
        }
        return table;
    }

    private static ulong[] BuildCrc64Table(ulong poly)
    {
        var table = new ulong[256];
        for (ulong i = 0; i < 256; i++)
        {
            var crc = i;
            for (var b = 0; b < 8; b++)
            {
                crc = (crc & 1) != 0 ? (crc >> 1) ^ poly : crc >> 1;
            }
            table[i] = crc;
        }
        return table;
    }

    /// <summary>
    /// Computes the ReFS VBR 16-bit checksum: from byte 3 to end of VBR (length from offset 0x14, usually 512),
    /// skipping bytes 0x16 and 0x17: sum = ror16(sum, 1) + byte.
    /// </summary>
    public static ushort ComputeVbrChecksum(ReadOnlySpan<byte> vbrSector, int length = 512)
    {
        if (length < 0x18 || length > vbrSector.Length)
        {
            throw new ArgumentOutOfRangeException(nameof(length), $"Invalid VBR checksum length {length}.");
        }

        ushort sum = 0;
        for (var i = 3; i < length; i++)
        {
            if (i == 0x16 || i == 0x17)
            {
                continue;
            }
            sum = (ushort)(((sum >> 1) | ((sum & 1) << 15)) + vbrSector[i]);
        }
        return sum;
    }

    public static uint UpdateCrc32C(uint crc, ReadOnlySpan<byte> data)
    {
        for (var i = 0; i < data.Length; i++)
        {
            crc = Crc32CTable[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
        }
        return crc;
    }

    public static uint ComputeCrc32C(ReadOnlySpan<byte> data, bool zeroInit)
    {
        var init = zeroInit ? 0u : 0xFFFF_FFFFu;
        var crc = UpdateCrc32C(init, data);
        return zeroInit ? crc : ~crc;
    }

    public static ulong UpdateCrc64Nvme(ulong crc, ReadOnlySpan<byte> data)
    {
        for (var i = 0; i < data.Length; i++)
        {
            crc = Crc64NvmeTable[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
        }
        return crc;
    }

    public static ulong ComputeCrc64Nvme(ReadOnlySpan<byte> data, bool zeroInit)
    {
        var init = zeroInit ? 0UL : 0xFFFF_FFFF_FFFF_FFFFUL;
        var crc = UpdateCrc64Nvme(init, data);
        return zeroInit ? crc : ~crc;
    }

    public static ulong UpdateCrc64Ecma182(ulong crc, ReadOnlySpan<byte> data)
    {
        for (var i = 0; i < data.Length; i++)
        {
            crc = Crc64EcmaTable[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
        }
        return crc;
    }

    public static ulong ComputeCrc64Ecma182(ReadOnlySpan<byte> data, bool zeroInit)
    {
        var init = zeroInit ? 0UL : 0xFFFF_FFFF_FFFF_FFFFUL;
        var crc = UpdateCrc64Ecma182(init, data);
        return zeroInit ? crc : ~crc;
    }

    public static byte[] ComputePageChecksum(
        ReFsChecksumAlgorithm algorithm,
        ReadOnlySpan<byte> page,
        int? excludeOffset = null,
        int excludeLength = 0,
        bool skipRangeInsteadOfZeroFill = true)
    {
        var hasExclude = excludeOffset.HasValue && excludeLength > 0;
        var exOff = excludeOffset ?? 0;
        if (hasExclude && (exOff < 0 || exOff + excludeLength > page.Length))
        {
            throw new ArgumentOutOfRangeException(nameof(excludeOffset), "Exclude range outside page bounds.");
        }

        if (algorithm == ReFsChecksumAlgorithm.Sha256)
        {
            using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            FeedSegments(page, hasExclude, exOff, excludeLength, skipRangeInsteadOfZeroFill, span => sha.AppendData(span));
            return sha.GetHashAndReset();
        }

        if (algorithm is ReFsChecksumAlgorithm.Crc32CZeroInit or ReFsChecksumAlgorithm.Crc32CStandard)
        {
            var zeroInit = algorithm == ReFsChecksumAlgorithm.Crc32CZeroInit;
            var crc = zeroInit ? 0u : 0xFFFF_FFFFu;
            FeedSegments(page, hasExclude, exOff, excludeLength, skipRangeInsteadOfZeroFill, span => crc = UpdateCrc32C(crc, span));
            if (!zeroInit) crc = ~crc;
            var outBytes = new byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(outBytes, crc);
            return outBytes;
        }

        if (algorithm is ReFsChecksumAlgorithm.Crc64NvmeZeroInit or ReFsChecksumAlgorithm.Crc64NvmeStandard)
        {
            var zeroInit = algorithm == ReFsChecksumAlgorithm.Crc64NvmeZeroInit;
            var crc = zeroInit ? 0UL : 0xFFFF_FFFF_FFFF_FFFFUL;
            FeedSegments(page, hasExclude, exOff, excludeLength, skipRangeInsteadOfZeroFill, span => crc = UpdateCrc64Nvme(crc, span));
            if (!zeroInit) crc = ~crc;
            var outBytes = new byte[8];
            BinaryPrimitives.WriteUInt64LittleEndian(outBytes, crc);
            return outBytes;
        }

        if (algorithm is ReFsChecksumAlgorithm.Crc64Ecma182ZeroInit or ReFsChecksumAlgorithm.Crc64Ecma182Standard)
        {
            var zeroInit = algorithm == ReFsChecksumAlgorithm.Crc64Ecma182ZeroInit;
            var crc = zeroInit ? 0UL : 0xFFFF_FFFF_FFFF_FFFFUL;
            FeedSegments(page, hasExclude, exOff, excludeLength, skipRangeInsteadOfZeroFill, span => crc = UpdateCrc64Ecma182(crc, span));
            if (!zeroInit) crc = ~crc;
            var outBytes = new byte[8];
            BinaryPrimitives.WriteUInt64LittleEndian(outBytes, crc);
            return outBytes;
        }

        throw new NotSupportedException($"Unsupported ReFS checksum algorithm: {algorithm}.");
    }

    /// <summary>
    /// Maps ReFS 3.14 ChecksumType byte to the verified Windows 11 refs.sys algorithm:
    /// Type 1 = standard Castagnoli CRC-32C (init=0xFFFFFFFF, xorout=0xFFFFFFFF),
    /// Type 2 = standard Rocksoft/NVMe CRC-64 (init=0xFFFFFFFFFFFFFFFF, xorout=0xFFFFFFFFFFFFFFFF),
    /// Type 4/8 or 32-byte = SHA-256.
    /// </summary>
    public static ReFsChecksumAlgorithm ResolveDefaultAlgorithm(byte checksumType, int checksumLength)
    {
        return (checksumType, checksumLength) switch
        {
            (1, 4) => ReFsChecksumAlgorithm.Crc32CStandard,
            (2, 8) => ReFsChecksumAlgorithm.Crc64NvmeStandard,
            (_, 32) => ReFsChecksumAlgorithm.Sha256,
            (_, 4) => ReFsChecksumAlgorithm.Crc32CStandard,
            (_, 8) => ReFsChecksumAlgorithm.Crc64NvmeStandard,
            _ => ReFsChecksumAlgorithm.Unknown
        };
    }

    /// <summary>
    /// Diagnostic helper: tests all known ReFS checksum algorithm variants and skip vs zero-fill modes
    /// against a stored checksum to empirically verify exact driver behavior.
    /// </summary>
    public static ChecksumProbeMatch? ProbeMatchingVariant(
        ReadOnlySpan<byte> page,
        ReadOnlySpan<byte> storedChecksum,
        int? excludeOffset = null,
        int excludeLength = 0)
    {
        ReFsChecksumAlgorithm[] candidates = storedChecksum.Length switch
        {
            4 => [ReFsChecksumAlgorithm.Crc32CZeroInit, ReFsChecksumAlgorithm.Crc32CStandard],
            8 => [
                ReFsChecksumAlgorithm.Crc64NvmeZeroInit,
                ReFsChecksumAlgorithm.Crc64NvmeStandard,
                ReFsChecksumAlgorithm.Crc64Ecma182ZeroInit,
                ReFsChecksumAlgorithm.Crc64Ecma182Standard
            ],
            32 => [ReFsChecksumAlgorithm.Sha256],
            _ => []
        };

        bool[] modes = excludeOffset.HasValue && excludeLength > 0 ? [true, false] : [true];
        foreach (var algo in candidates)
        {
            foreach (var skip in modes)
            {
                var computed = ComputePageChecksum(algo, page, excludeOffset, excludeLength, skip);
                if (computed.AsSpan().SequenceEqual(storedChecksum))
                {
                    return new ChecksumProbeMatch(algo, skip, computed.Length, Convert.ToHexString(computed));
                }
            }
        }
        return null;
    }

    private delegate void SpanConsumer(ReadOnlySpan<byte> span);

    private static void FeedSegments(
        ReadOnlySpan<byte> page,
        bool hasExclude,
        int exOff,
        int exLen,
        bool skipRangeInsteadOfZeroFill,
        SpanConsumer consumer)
    {
        if (!hasExclude)
        {
            consumer(page);
            return;
        }

        if (exOff > 0)
        {
            consumer(page.Slice(0, exOff));
        }

        if (!skipRangeInsteadOfZeroFill)
        {
            Span<byte> zeros = exLen <= 64 ? stackalloc byte[exLen] : new byte[exLen];
            zeros.Clear();
            consumer(zeros);
        }

        var tailStart = exOff + exLen;
        if (tailStart < page.Length)
        {
            consumer(page.Slice(tailStart));
        }
    }
}
