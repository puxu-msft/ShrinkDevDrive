namespace ShrinkDevDrive.Core.InPlace.Gpt;

public sealed record GptHeader(
    ulong Lba,
    uint Revision,
    uint HeaderSize,
    uint StoredHeaderCrc32,
    uint ComputedHeaderCrc32,
    ulong MyLba,
    ulong AlternateLba,
    ulong FirstUsableLba,
    ulong LastUsableLba,
    Guid DiskGuid,
    ulong PartitionEntryLba,
    uint NumberOfPartitionEntries,
    uint SizeOfPartitionEntry,
    uint StoredPartitionArrayCrc32,
    uint ComputedPartitionArrayCrc32,
    bool IsSignatureValid)
{
    public bool IsHeaderCrcValid => IsSignatureValid && StoredHeaderCrc32 == ComputedHeaderCrc32;
    public bool IsPartitionArrayCrcValid => StoredPartitionArrayCrc32 == ComputedPartitionArrayCrc32;
    public bool IsValid => IsHeaderCrcValid && IsPartitionArrayCrcValid;
}

public sealed record GptPartitionEntry(
    int SlotIndex,
    Guid PartitionTypeGuid,
    Guid UniquePartitionGuid,
    ulong StartingLba,
    ulong EndingLba,
    ulong Attributes,
    string Name)
{
    public bool IsUnused => PartitionTypeGuid == Guid.Empty;
    public ulong SectorCount => IsUnused || EndingLba < StartingLba ? 0 : checked(EndingLba - StartingLba + 1);
    public ulong StartingOffsetBytes(uint sectorSize) => checked(StartingLba * sectorSize);
    public ulong LengthBytes(uint sectorSize) => checked(SectorCount * sectorSize);
}

public sealed record ProtectiveMbrInfo(
    bool HasBootSignature,
    bool HasGptProtectivePartition,
    byte PartitionType,
    uint StartingLba,
    uint SizeInLba,
    int ProtectivePartitionCount = 1,
    int NonEmptyNonProtectivePartitionCount = 0,
    bool HasNonZeroOtherMbrSlots = false,
    byte ProtectiveBootIndicator = 0);

public sealed record GptDiskLayout(
    uint LogicalSectorSizeBytes,
    ulong TotalSectors,
    ProtectiveMbrInfo ProtectiveMbr,
    GptHeader PrimaryHeader,
    GptHeader? BackupHeader,
    IReadOnlyList<GptPartitionEntry> Partitions,
    bool BackupPartitionArrayMatchesPrimary)
{
    public static readonly Guid BasicDataPartitionTypeGuid = new("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7");
    public static readonly Guid MicrosoftReservedPartitionTypeGuid = new("E3C9E316-0B5C-4DB8-817D-F92DF00215AE");
}
