using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics.Arm;
using System.Runtime.Intrinsics.X86;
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
/// - CRC-32C (Castagnoli) — hardware SSE4.2 / ARM64 CRC32C with Slicing-by-8 fallback
/// - CRC-64/NVME (Rocksoft polynomial 0xAD93D23594C93659 / reflected 0x9A6C9329AC4BC9B5) — Slicing-by-8
/// - CRC-64/ECMA-182 (reflected 0xC96C5795D7870F42) — Slicing-by-8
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

    // Flat lookup tables: 8 x 256 Slicing-by-8 for CRC-32C software fallback, 16 x 256 Slicing-by-16 for CRC-64
    private static readonly uint[] Crc32CTables = BuildCrc32SlicingBy8Tables(Crc32CReflectedPoly);
    private static readonly ulong[] Crc64NvmeTables = BuildCrc64SlicingBy16Tables(Crc64NvmeReflectedPoly);
    private static readonly ulong[] Crc64EcmaTables = BuildCrc64SlicingBy16Tables(Crc64EcmaReflectedPoly);

    private static uint[] BuildCrc32SlicingBy8Tables(uint poly)
    {
        var tables = new uint[8 * 256];
        for (uint i = 0; i < 256; i++)
        {
            var crc = i;
            for (var b = 0; b < 8; b++)
            {
                crc = (crc & 1) != 0 ? (crc >> 1) ^ poly : crc >> 1;
            }
            tables[i] = crc;
        }
        for (var slice = 1; slice < 8; slice++)
        {
            var prevOff = (slice - 1) * 256;
            var curOff = slice * 256;
            for (var i = 0; i < 256; i++)
            {
                var prev = tables[prevOff + i];
                tables[curOff + i] = (prev >> 8) ^ tables[prev & 0xFF];
            }
        }
        return tables;
    }

    private static ulong[] BuildCrc64SlicingBy16Tables(ulong poly)
    {
        var tables = new ulong[16 * 256];
        for (ulong i = 0; i < 256; i++)
        {
            var crc = i;
            for (var b = 0; b < 8; b++)
            {
                crc = (crc & 1) != 0 ? (crc >> 1) ^ poly : crc >> 1;
            }
            tables[i] = crc;
        }
        for (var slice = 1; slice < 16; slice++)
        {
            var prevOff = (slice - 1) * 256;
            var curOff = slice * 256;
            for (var i = 0; i < 256; i++)
            {
                var prev = tables[prevOff + i];
                tables[curOff + i] = (prev >> 8) ^ tables[prev & 0xFF];
            }
        }
        return tables;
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
        var offset = 0;
        var len = data.Length;

        if (Sse42.X64.IsSupported)
        {
            ulong acc = crc;
            ref var dataRef = ref MemoryMarshal.GetReference(data);
            while (len - offset >= 32)
            {
                acc = Sse42.X64.Crc32(acc, Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref dataRef, offset)));
                acc = Sse42.X64.Crc32(acc, Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref dataRef, offset + 8)));
                acc = Sse42.X64.Crc32(acc, Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref dataRef, offset + 16)));
                acc = Sse42.X64.Crc32(acc, Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref dataRef, offset + 24)));
                offset += 32;
            }
            while (len - offset >= 8)
            {
                acc = Sse42.X64.Crc32(acc, Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref dataRef, offset)));
                offset += 8;
            }
            crc = (uint)acc;
        }

        if (Sse42.IsSupported)
        {
            while (len - offset >= 4)
            {
                crc = Sse42.Crc32(crc, BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(offset, 4)));
                offset += 4;
            }
            while (offset < len)
            {
                crc = Sse42.Crc32(crc, data[offset++]);
            }
            return crc;
        }

        if (Crc32.Arm64.IsSupported)
        {
            while (len - offset >= 8)
            {
                crc = Crc32.Arm64.ComputeCrc32C(crc, BinaryPrimitives.ReadUInt64LittleEndian(data.Slice(offset, 8)));
                offset += 8;
            }
            while (len - offset >= 4)
            {
                crc = Crc32.ComputeCrc32C(crc, BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(offset, 4)));
                offset += 4;
            }
            while (offset < len)
            {
                crc = Crc32.ComputeCrc32C(crc, data[offset++]);
            }
            return crc;
        }

        return UpdateCrc32CSoftwareSlicingBy8(crc, data.Slice(offset));
    }

    internal static uint UpdateCrc32CSoftwareSlicingBy8(uint crc, ReadOnlySpan<byte> data)
    {
        var len = data.Length;
        var offset = 0;
        ref var t = ref MemoryMarshal.GetArrayDataReference(Crc32CTables);
        ref var dataRef = ref MemoryMarshal.GetReference(data);

        while (len - offset >= 8)
        {
            uint low = BitConverter.IsLittleEndian
                ? crc ^ Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref dataRef, offset))
                : crc ^ BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(offset, 4));
            uint high = BitConverter.IsLittleEndian
                ? Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref dataRef, offset + 4))
                : BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(offset + 4, 4));

            crc = Unsafe.Add(ref t, (7 * 256) + (byte)low)
                ^ Unsafe.Add(ref t, (6 * 256) + (byte)(low >> 8))
                ^ Unsafe.Add(ref t, (5 * 256) + (byte)(low >> 16))
                ^ Unsafe.Add(ref t, (4 * 256) + (byte)(low >> 24))
                ^ Unsafe.Add(ref t, (3 * 256) + (byte)high)
                ^ Unsafe.Add(ref t, (2 * 256) + (byte)(high >> 8))
                ^ Unsafe.Add(ref t, (1 * 256) + (byte)(high >> 16))
                ^ Unsafe.Add(ref t, (byte)(high >> 24));
            offset += 8;
        }

        while (offset < len)
        {
            crc = Unsafe.Add(ref t, (byte)(crc ^ Unsafe.Add(ref dataRef, offset++))) ^ (crc >> 8);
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
        => UpdateCrc64SlicingBy8(crc, data, Crc64NvmeTables);

    public static ulong ComputeCrc64Nvme(ReadOnlySpan<byte> data, bool zeroInit)
    {
        var init = zeroInit ? 0UL : 0xFFFF_FFFF_FFFF_FFFFUL;
        var crc = UpdateCrc64SlicingBy8(init, data, Crc64NvmeTables);
        return zeroInit ? crc : ~crc;
    }

    public static ulong UpdateCrc64Ecma182(ulong crc, ReadOnlySpan<byte> data)
        => UpdateCrc64SlicingBy8(crc, data, Crc64EcmaTables);

    public static ulong ComputeCrc64Ecma182(ReadOnlySpan<byte> data, bool zeroInit)
    {
        var init = zeroInit ? 0UL : 0xFFFF_FFFF_FFFF_FFFFUL;
        var crc = UpdateCrc64SlicingBy8(init, data, Crc64EcmaTables);
        return zeroInit ? crc : ~crc;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong UpdateCrc64SlicingBy8(ulong crc, ReadOnlySpan<byte> data, ulong[] tables)
    {
        var len = data.Length;
        var offset = 0;
        ref var t = ref MemoryMarshal.GetArrayDataReference(tables);
        ref var dataRef = ref MemoryMarshal.GetReference(data);

        if (BitConverter.IsLittleEndian)
        {
            while (len - offset >= 16)
            {
                var low = crc ^ Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref dataRef, offset));
                var high = Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref dataRef, offset + 8));

                var r0 = Unsafe.Add(ref t, (15 * 256) + (int)(byte)low)
                       ^ Unsafe.Add(ref t, (14 * 256) + (int)(byte)(low >> 8));
                var r1 = Unsafe.Add(ref t, (13 * 256) + (int)(byte)(low >> 16))
                       ^ Unsafe.Add(ref t, (12 * 256) + (int)(byte)(low >> 24));
                var r2 = Unsafe.Add(ref t, (11 * 256) + (int)(byte)(low >> 32))
                       ^ Unsafe.Add(ref t, (10 * 256) + (int)(byte)(low >> 40));
                var r3 = Unsafe.Add(ref t, (9 * 256) + (int)(byte)(low >> 48))
                       ^ Unsafe.Add(ref t, (8 * 256) + (int)(byte)(low >> 56));
                var r4 = Unsafe.Add(ref t, (7 * 256) + (int)(byte)high)
                       ^ Unsafe.Add(ref t, (6 * 256) + (int)(byte)(high >> 8));
                var r5 = Unsafe.Add(ref t, (5 * 256) + (int)(byte)(high >> 16))
                       ^ Unsafe.Add(ref t, (4 * 256) + (int)(byte)(high >> 24));
                var r6 = Unsafe.Add(ref t, (3 * 256) + (int)(byte)(high >> 32))
                       ^ Unsafe.Add(ref t, (2 * 256) + (int)(byte)(high >> 40));
                var r7 = Unsafe.Add(ref t, (1 * 256) + (int)(byte)(high >> 48))
                       ^ Unsafe.Add(ref t, (int)(byte)(high >> 56));

                crc = ((r0 ^ r1) ^ (r2 ^ r3)) ^ ((r4 ^ r5) ^ (r6 ^ r7));
                offset += 16;
            }

            while (len - offset >= 8)
            {
                var x = crc ^ Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref dataRef, offset));
                var a = Unsafe.Add(ref t, (7 * 256) + (int)(byte)x)
                      ^ Unsafe.Add(ref t, (6 * 256) + (int)(byte)(x >> 8));
                var b = Unsafe.Add(ref t, (5 * 256) + (int)(byte)(x >> 16))
                      ^ Unsafe.Add(ref t, (4 * 256) + (int)(byte)(x >> 24));
                var c = Unsafe.Add(ref t, (3 * 256) + (int)(byte)(x >> 32))
                      ^ Unsafe.Add(ref t, (2 * 256) + (int)(byte)(x >> 40));
                var d = Unsafe.Add(ref t, (1 * 256) + (int)(byte)(x >> 48))
                      ^ Unsafe.Add(ref t, (int)(byte)(x >> 56));
                crc = (a ^ b) ^ (c ^ d);
                offset += 8;
            }
        }
        else
        {
            while (len - offset >= 8)
            {
                var x = crc ^ BinaryPrimitives.ReadUInt64LittleEndian(data.Slice(offset, 8));
                crc = ((Unsafe.Add(ref t, (7 * 256) + (int)(byte)x) ^ Unsafe.Add(ref t, (6 * 256) + (int)(byte)(x >> 8)))
                    ^ (Unsafe.Add(ref t, (5 * 256) + (int)(byte)(x >> 16)) ^ Unsafe.Add(ref t, (4 * 256) + (int)(byte)(x >> 24))))
                    ^ ((Unsafe.Add(ref t, (3 * 256) + (int)(byte)(x >> 32)) ^ Unsafe.Add(ref t, (2 * 256) + (int)(byte)(x >> 40)))
                    ^ (Unsafe.Add(ref t, (1 * 256) + (int)(byte)(x >> 48)) ^ Unsafe.Add(ref t, (int)(byte)(x >> 56))));
                offset += 8;
            }
        }

        while (offset < len)
        {
            crc = Unsafe.Add(ref t, (int)(byte)(crc ^ Unsafe.Add(ref dataRef, offset++))) ^ (crc >> 8);
        }

        return crc;
    }

    public static byte[] ComputePageChecksum(
        ReFsChecksumAlgorithm algorithm,
        ReadOnlySpan<byte> page,
        int? excludeOffset = null,
        int excludeLength = 0,
        bool skipRangeInsteadOfZeroFill = true)
    {
        Span<byte> tmp = stackalloc byte[32];
        var written = ComputePageChecksum(algorithm, page, tmp, excludeOffset, excludeLength, skipRangeInsteadOfZeroFill);
        return tmp.Slice(0, written).ToArray();
    }

    /// <summary>
    /// Allocation-free page checksum computation into a caller-provided span (at least 4/8/32 bytes depending on algorithm).
    /// Returns the number of checksum bytes written.
    /// </summary>
    public static int ComputePageChecksum(
        ReFsChecksumAlgorithm algorithm,
        ReadOnlySpan<byte> page,
        Span<byte> destination,
        int? excludeOffset = null,
        int excludeLength = 0,
        bool skipRangeInsteadOfZeroFill = true)
    {
        var hasExclude = excludeOffset.HasValue && excludeLength > 0;
        var exOff = excludeOffset ?? 0;
        if (hasExclude && (exOff < 0 || excludeLength < 0 || exOff > page.Length || excludeLength > page.Length - exOff))
        {
            throw new ArgumentOutOfRangeException(nameof(excludeOffset), "Exclude range outside page bounds.");
        }

        if (algorithm is ReFsChecksumAlgorithm.Crc64NvmeZeroInit or ReFsChecksumAlgorithm.Crc64NvmeStandard)
        {
            if (destination.Length < 8)
            {
                throw new ArgumentException("Destination span must be at least 8 bytes for CRC-64.", nameof(destination));
            }
            var zeroInit = algorithm == ReFsChecksumAlgorithm.Crc64NvmeZeroInit;
            var crc = ComputeSegmentedCrc64(zeroInit ? 0UL : 0xFFFF_FFFF_FFFF_FFFFUL, page, hasExclude, exOff, excludeLength, skipRangeInsteadOfZeroFill, Crc64NvmeTables);
            if (!zeroInit) crc = ~crc;
            BinaryPrimitives.WriteUInt64LittleEndian(destination, crc);
            return 8;
        }

        if (algorithm is ReFsChecksumAlgorithm.Crc32CZeroInit or ReFsChecksumAlgorithm.Crc32CStandard)
        {
            if (destination.Length < 4)
            {
                throw new ArgumentException("Destination span must be at least 4 bytes for CRC-32C.", nameof(destination));
            }
            var zeroInit = algorithm == ReFsChecksumAlgorithm.Crc32CZeroInit;
            var crc = ComputeSegmentedCrc32C(zeroInit ? 0u : 0xFFFF_FFFFu, page, hasExclude, exOff, excludeLength, skipRangeInsteadOfZeroFill);
            if (!zeroInit) crc = ~crc;
            BinaryPrimitives.WriteUInt32LittleEndian(destination, crc);
            return 4;
        }

        if (algorithm is ReFsChecksumAlgorithm.Crc64Ecma182ZeroInit or ReFsChecksumAlgorithm.Crc64Ecma182Standard)
        {
            if (destination.Length < 8)
            {
                throw new ArgumentException("Destination span must be at least 8 bytes for CRC-64.", nameof(destination));
            }
            var zeroInit = algorithm == ReFsChecksumAlgorithm.Crc64Ecma182ZeroInit;
            var crc = ComputeSegmentedCrc64(zeroInit ? 0UL : 0xFFFF_FFFF_FFFF_FFFFUL, page, hasExclude, exOff, excludeLength, skipRangeInsteadOfZeroFill, Crc64EcmaTables);
            if (!zeroInit) crc = ~crc;
            BinaryPrimitives.WriteUInt64LittleEndian(destination, crc);
            return 8;
        }

        if (algorithm == ReFsChecksumAlgorithm.Sha256)
        {
            if (destination.Length < 32)
            {
                throw new ArgumentException("Destination span must be at least 32 bytes for SHA-256.", nameof(destination));
            }
            if (!hasExclude)
            {
                return SHA256.HashData(page, destination);
            }
            using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            if (exOff > 0)
            {
                sha.AppendData(page.Slice(0, exOff));
            }
            if (!skipRangeInsteadOfZeroFill)
            {
                Span<byte> zeros = excludeLength <= 128 ? stackalloc byte[excludeLength] : new byte[excludeLength];
                zeros.Clear();
                sha.AppendData(zeros);
            }
            var tailStart = exOff + excludeLength;
            if (tailStart < page.Length)
            {
                sha.AppendData(page.Slice(tailStart));
            }
            return sha.GetHashAndReset(destination);
        }

        throw new NotSupportedException($"Unsupported ReFS checksum algorithm: {algorithm}.");
    }

    private static uint ComputeSegmentedCrc32C(
        uint crc,
        ReadOnlySpan<byte> page,
        bool hasExclude,
        int exOff,
        int exLen,
        bool skipRangeInsteadOfZeroFill)
    {
        if (!hasExclude)
        {
            return UpdateCrc32C(crc, page);
        }
        if (exOff > 0)
        {
            crc = UpdateCrc32C(crc, page.Slice(0, exOff));
        }
        if (!skipRangeInsteadOfZeroFill)
        {
            Span<byte> zeros = exLen <= 128 ? stackalloc byte[exLen] : new byte[exLen];
            zeros.Clear();
            crc = UpdateCrc32C(crc, zeros);
        }
        var tailStart = exOff + exLen;
        if (tailStart < page.Length)
        {
            crc = UpdateCrc32C(crc, page.Slice(tailStart));
        }
        return crc;
    }

    private static ulong ComputeSegmentedCrc64(
        ulong crc,
        ReadOnlySpan<byte> page,
        bool hasExclude,
        int exOff,
        int exLen,
        bool skipRangeInsteadOfZeroFill,
        ulong[] tables)
    {
        if (!hasExclude)
        {
            return UpdateCrc64SlicingBy8(crc, page, tables);
        }
        if (exOff > 0)
        {
            crc = UpdateCrc64SlicingBy8(crc, page.Slice(0, exOff), tables);
        }
        if (!skipRangeInsteadOfZeroFill)
        {
            Span<byte> zeros = exLen <= 128 ? stackalloc byte[exLen] : new byte[exLen];
            zeros.Clear();
            crc = UpdateCrc64SlicingBy8(crc, zeros, tables);
        }
        var tailStart = exOff + exLen;
        if (tailStart < page.Length)
        {
            crc = UpdateCrc64SlicingBy8(crc, page.Slice(tailStart), tables);
        }
        return crc;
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
        Span<byte> computed = stackalloc byte[32];
        foreach (var algo in candidates)
        {
            foreach (var skip in modes)
            {
                var len = ComputePageChecksum(algo, page, computed, excludeOffset, excludeLength, skip);
                if (computed.Slice(0, len).SequenceEqual(storedChecksum))
                {
                    return new ChecksumProbeMatch(algo, skip, len, Convert.ToHexString(computed.Slice(0, len)));
                }
            }
        }
        return null;
    }
}
