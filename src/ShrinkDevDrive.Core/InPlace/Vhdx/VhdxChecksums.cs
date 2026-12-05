using System.Buffers.Binary;
using System.Runtime.Intrinsics.X86;

namespace ShrinkDevDrive.Core.InPlace.Vhdx;

/// <summary>
/// Castagnoli CRC-32C checksum as specified by [MS-VHDX] (standard init=0xFFFFFFFF, xorout=0xFFFFFFFF).
/// </summary>
public static class VhdxChecksums
{
    private const uint CastagnoliReflectedPoly = 0x82F63B78u;
    private static readonly uint[] Table = BuildTable();

    private static uint[] BuildTable()
    {
        var table = new uint[256];
        for (uint i = 0; i < 256; i++)
        {
            var crc = i;
            for (var bit = 0; bit < 8; bit++)
            {
                crc = (crc & 1) != 0 ? (crc >> 1) ^ CastagnoliReflectedPoly : crc >> 1;
            }
            table[i] = crc;
        }
        return table;
    }

    public static uint ComputeCrc32C(ReadOnlySpan<byte> data)
    {
        return ~UpdateCrc32C(0xFFFF_FFFFu, data);
    }

    public static uint UpdateCrc32C(uint crc, ReadOnlySpan<byte> data)
    {
        var offset = 0;
        if (Sse42.X64.IsSupported)
        {
            ulong acc = crc;
            while (offset + 8 <= data.Length)
            {
                acc = Sse42.X64.Crc32(acc, BinaryPrimitives.ReadUInt64LittleEndian(data.Slice(offset, 8)));
                offset += 8;
            }
            crc = (uint)acc;
        }

        if (Sse42.IsSupported)
        {
            while (offset + 4 <= data.Length)
            {
                crc = Sse42.Crc32(crc, BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(offset, 4)));
                offset += 4;
            }
            while (offset < data.Length)
            {
                crc = Sse42.Crc32(crc, data[offset++]);
            }
            return crc;
        }

        for (; offset < data.Length; offset++)
        {
            crc = Table[(crc ^ data[offset]) & 0xFF] ^ (crc >> 8);
        }
        return crc;
    }

    /// <summary>
    /// Computes the [MS-VHDX] checksum over a header or region table buffer where the 4-byte checksum field at offset 4 is treated as zero.
    /// </summary>
    public static uint ComputeStructureChecksum(ReadOnlySpan<byte> structure)
    {
        if (structure.Length < 8)
        {
            throw new ArgumentException("VHDX checksummed structure must be at least 8 bytes.", nameof(structure));
        }

        uint crc = 0xFFFF_FFFFu;
        crc = UpdateCrc32C(crc, structure.Slice(0, 4));
        ReadOnlySpan<byte> zero4 = [0, 0, 0, 0];
        crc = UpdateCrc32C(crc, zero4);
        crc = UpdateCrc32C(crc, structure.Slice(8));
        return ~crc;
    }
}
