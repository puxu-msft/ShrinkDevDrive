using ShrinkDevDrive.Core.Native;

namespace ShrinkDevDrive.Core.Migration;

/// <summary>
/// 128-bit file identifier compatible with both ReFS (true 128-bit FileId) and NTFS (64-bit zero-extended).
/// </summary>
public readonly record struct FileId128(ulong VolumeSerialNumber, ulong Low, ulong High)
{
    public bool IsZero => Low == 0 && High == 0;

    public override string ToString() => $"{VolumeSerialNumber:X16}:{High:X16}{Low:X16}";
}

public sealed record MigrationOptions(
    bool PreserveAcls = true,
    bool PreserveOwner = false,
    bool PreserveAlternateDataStreams = true,
    bool PreserveSparseFiles = true,
    bool PreserveTimestamps = true,
    bool PreserveAttributes = true,
    bool RemapInternalAbsoluteLinks = false,
    bool StrictMode = false,
    int BufferSizeBytes = 1024 * 1024,
    IReadOnlySet<string>? ExcludedTopLevelDirectories = null)
{
    public static readonly IReadOnlySet<string> DefaultExcludedTopLevelDirectories =
        new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "System Volume Information",
            "$RECYCLE.BIN",
            "Config.Msi"
        };

    public IReadOnlySet<string> EffectiveExcludedTopLevelDirectories =>
        ExcludedTopLevelDirectories ?? DefaultExcludedTopLevelDirectories;
}

public enum MigrationPhase
{
    Scanning,
    Copying,
    FinalizingDirectories,
    Verifying,
    PreCheck,
    CreatingUndoJournal,
    RelocatingContainers,
    RebuildingMetadata,
    ShrinkingGptAndVhdx,
    VerifyingMount,
    CompactingHostVhdx,
    Completed
}

public sealed record MigrationProgress(
    MigrationPhase Phase,
    long DirectoriesProcessed,
    long TotalDirectories,
    long FilesProcessed,
    long TotalFiles,
    long HardLinksCreated,
    long ReparsePointsCreated,
    long BytesCopied,
    long TotalBytes,
    string CurrentRelativePath,
    double? ExplicitPercentOverride = null)
{
    public double PercentComplete =>
        ExplicitPercentOverride.HasValue
            ? Math.Clamp(ExplicitPercentOverride.Value, 0.0, 100.0)
            : TotalBytes > 0
                ? Math.Clamp((double)BytesCopied * 100.0 / TotalBytes, 0.0, 100.0)
                : TotalFiles > 0
                    ? Math.Clamp((double)FilesProcessed * 100.0 / TotalFiles, 0.0, 100.0)
                    : 100.0;
}

public sealed record MigrationWarning(
    string RelativePath,
    string Category,
    string Message);

public sealed record MigrationReport(
    string SourceRoot,
    string DestinationRoot,
    PrivilegeActivationResult Privileges,
    long DirectoriesCopied,
    long UniqueFilesCopied,
    long HardLinksCreated,
    long ReparsePointsCopied,
    long AlternateDataStreamsCopied,
    long SparseFilesPreserved,
    long TotalLogicalBytes,
    long PhysicalBytesWritten,
    TimeSpan Duration,
    IReadOnlyList<MigrationWarning> Warnings);

public sealed record VerificationMismatch(
    string RelativePath,
    string Category,
    string Details);

public sealed record VerificationReport(
    bool Passed,
    long SourceDirectories,
    long DestinationDirectories,
    long SourceFiles,
    long DestinationFiles,
    long SourceLogicalBytes,
    long DestinationLogicalBytes,
    int HardLinkGroupsVerified,
    int ReparsePointsVerified,
    int AlternateDataStreamsVerified,
    int FilesHashed,
    TimeSpan Duration,
    IReadOnlyList<VerificationMismatch> Mismatches);
