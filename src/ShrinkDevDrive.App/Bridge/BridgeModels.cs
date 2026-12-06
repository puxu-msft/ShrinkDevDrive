using System.Text.Json;
using ShrinkDevDrive.Core.Ipc;
using ShrinkDevDrive.Core.Migration;
using ShrinkDevDrive.Core.Volume;
using ShrinkDevDrive.Core.Workflows;

namespace ShrinkDevDrive.App.Bridge;

public sealed record BridgeRequest(
    string RequestId,
    string Action,
    JsonElement? Payload = null);

public sealed record BridgeOutboundMessage(
    string Type,
    string? RequestId = null,
    bool? Ok = null,
    JsonElement? Data = null,
    int? ExitCode = null,
    string? ErrorCode = null,
    string? ErrorMessage = null,
    IReadOnlyList<OccupyingProcessInfo>? OccupyingProcesses = null,
    IpcProgressPayload? Progress = null,
    IpcLogPayload? Log = null,
    string? EventName = null,
    WorkerTerminalState? TerminalState = null);

public sealed record ExecutionConfirmationSnapshot(
    string SnapshotId,
    string Action,
    string TargetPath,
    string TargetFileIdentity,
    string ParametersFingerprint,
    bool ForceDismount,
    DateTimeOffset CreatedUtc,
    long PlanGeneration = 0,
    bool CanForceDismount = true,
    IReadOnlyList<RecoveryApprovedItem>? ApprovedRecoveryItems = null,
    IReadOnlyList<string>? BoundVolumeGuidPaths = null);

public sealed record ShutdownWaitResult(
    bool AllSettled,
    bool AnyUnknownOrStillRunning,
    IReadOnlyList<string> UnsettledActions);

public sealed record BridgeInspectPayload(
    string VhdxPath,
    bool AttachReadOnly = false);

public sealed record BridgeInspectLocksPayload(
    string VhdxOrVolumePath,
    string? StagingDirectory = null,
    bool UseElevatedWorker = false,
    bool ProbeActiveVolumeLock = false);

public sealed record BridgeDetachPayload(
    string VhdxPath,
    bool ForceDismount = false,
    bool TerminateUserProcesses = false,
    IReadOnlyList<TerminateProcessTarget>? ProcessTargetsToTerminate = null,
    string? StagingDirectory = null,
    string? ConfirmationSnapshotId = null);

public sealed record BridgeTerminateProcessPayload(
    string TargetVhdxOrVolumePath,
    int ProcessId,
    string CreationTimeFileTime,
    string? ExpectedProcessName = null,
    string? StagingDirectory = null,
    bool UseElevatedWorker = false,
    string? ConfirmationSnapshotId = null);

public sealed record BridgeCompactPayload(
    string VhdxPath,
    bool ReTrimBeforeCompact = true,
    bool ZeroScan = true,
    bool UseElevatedWorker = false,
    bool ForceDismount = false,
    bool ProbeActiveVolumeLock = false,
    string? ConfirmationSnapshotId = null);

public sealed record BridgeShrinkPayload(
    string VhdxPath,
    string? TargetSizeInput = null,
    ulong? TargetVirtualSizeBytes = null,
    ShrinkStrategy Strategy = ShrinkStrategy.Auto,
    bool AllowRebuildFallbackForNtfs = true,
    bool VerifyContentHashes = true,
    bool KeepBackup = true,
    bool RestoreDriveLetter = true,
    bool DowngradeDevDriveToStandardReFs = false,
    bool AllowOnlineSource = false,
    string? StagingDirectory = null,
    bool UseElevatedWorker = false,
    bool ReclaimExcessMetadataPools = true,
    bool ReclaimFreeLowRegionVhdxBlocks = true,
    bool PreserveCheckpointOnCancel = false,
    bool ForceDismount = false,
    bool ProbeActiveVolumeLock = false,
    string? ConfirmationSnapshotId = null);

public sealed record BridgeResumePayload(
    string CheckpointOrVhdxPath,
    bool RestoreDriveLetter = true,
    string? StagingDirectory = null,
    bool UseElevatedWorker = false,
    bool PreserveCheckpointOnCancel = false,
    string? ConfirmationSnapshotId = null);

public sealed record BridgeRecoverScanPayload(
    string Path,
    bool Recursive = false,
    bool RestoreDriveLetter = true,
    string? StagingDirectory = null,
    bool PreserveCheckpointOnCancel = false);

public sealed record BridgeRecoverApplyPayload(
    string Path,
    bool Recursive = false,
    bool Rollback = true,
    bool CleanupStaging = true,
    bool DeleteJournal = false,
    bool Elevated = false,
    RecoveryApprovalManifest? ApprovedManifest = null,
    string? ConfirmationSnapshotId = null);

public sealed record BridgeCancelPayload(string TargetRequestId);

public sealed record BridgePausePayload(string TargetRequestId);

public sealed record BridgePickPayload(string? InitialDirectory = null);

public sealed record BridgeRevealPayload(string Path);

public sealed record BridgeThemePayload(string Theme);

public interface IAppNativeServices
{
    Task<string?> PickVhdxFileAsync(string? initialDirectory = null);

    Task<string?> PickDirectoryAsync(string? initialDirectory = null);

    void RevealInExplorer(string path);

    string GetSystemTheme();

    void ApplyTitleBarTheme(string theme);
}
