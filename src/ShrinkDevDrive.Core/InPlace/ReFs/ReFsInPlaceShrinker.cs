using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.InteropServices;
using ShrinkDevDrive.Core.InPlace.Gpt;
using ShrinkDevDrive.Core.InPlace.Vhdx;
using ShrinkDevDrive.Core.Ipc;
using ShrinkDevDrive.Core.Native;

namespace ShrinkDevDrive.Core.InPlace.ReFs;

/// <summary>
/// Pure C# offline In-Place ReFS 3.14 + GPT + VHDX shrink engine.
/// Relocates high-band containers into low free physical slots via Container Table virtualization,
/// reclaims optional excess empty metadata pools, rebuilds affected B+ trees with full CRC-64/NVME
/// and CRC-32C checksums, rewrites tail Backup SUPB/VBR, shrinks GPT + Protective MBR, truncates
/// VHDX with host block compaction, and protects every write with a byte-exact Undo Journal.
/// </summary>
public sealed partial class ReFsInPlaceShrinker
{
    private const ulong OneMiB = 1024UL * 1024UL;
    private const ulong UndoJournalSafetyHeadroomBytes = 32UL * OneMiB;
    private const int ContainerCopyBufferBytes = 16 * 1024 * 1024; // 16 MiB WAL pre-image buffer
    internal const int ContainerCopyChunkBytes = 4 * 1024 * 1024;  // 4 MiB sparse-aware container copy chunk
    private const int PageSize = 16384;
    private const int ClusterSize4K = 4096;

    private long _readSnapshotInvocations;
    private long _vhdxOpenCount;
    private long _preWriteAuditReuseCount;

    internal long ReadSnapshotInvocations => Volatile.Read(ref _readSnapshotInvocations);
    internal long VhdxOpenCount => Volatile.Read(ref _vhdxOpenCount);
    internal long PreWriteAuditReuseCount => Volatile.Read(ref _preWriteAuditReuseCount);

    // Roots required for strictly read-only planning & probing (skips large ObjectTable/ParentChild trees for speed)
    private static readonly IReadOnlySet<int> PlanningRootIndices = new HashSet<int> { 1, 2, 7, 8, 10, 11, 12 };
    private static readonly IReadOnlySet<int> ProbeCollectedPageRoots = new HashSet<int> { 1, 2, 12 };
    private static readonly IReadOnlySet<int> PlanCollectedPageRoots = new HashSet<int> { 1, 2, 11, 12 };
    private static readonly IReadOnlySet<int> RebuiltPhysicalLcnRoots = new HashSet<int> { 1, 2, 7, 8, 11, 12 };

    // Container Table f14 flag classification (empirically verified on Windows 11 Build 26300 ReFS 3.14)
    private const uint FlagSystemFixed = 0x0001;
    private const uint FlagFreeContainer = 0x2000;
    private const uint FlagPartialData = 0x0000;
    private const uint FlagFullData = 0x4000;
    private const uint FlagSmallAllocPool = 0x4001;
    private const uint FlagContainerAllocPool = 0x4200;
    private const uint FlagMlogPrimary = 0x2040;
    private const uint FlagMlogSecondary = 0x2440;

    /// <summary>
    /// Strict 13-tree offline pre-write audit and plan.
    /// R3-03: Execution may reuse a PreparedOfflineShrinkAudit ONLY when it was captured on the EXACT SAME
    /// continuously-held exclusive (FileShare.None, writable) VhdxRawDisk handle. Audits captured on a shared
    /// read-only handle (CapturedExclusiveDisk == null) are NEVER reused to skip exclusive content re-audit.
    /// </summary>
    internal sealed class PreparedOfflineShrinkAudit
    {
        public required ReFsInPlaceShrinkPlan Plan { get; init; }
        public required GptDiskLayout Gpt { get; init; }
        public required ReFsVolumeSnapshot Snapshot { get; init; }
        public required ComputedRelocationModel? Computed { get; init; }
        public required ulong TargetVirtualDiskSizeBytes { get; init; }
        public required bool ReclaimExcessMetadataPools { get; init; }
        public required FileIdentityInfo CapturedFileIdentity { get; init; }
        public required VhdxHeaderInfo CapturedHeader { get; init; }
        public required ulong CapturedHostFileSizeBytes { get; init; }
        internal VhdxRawDisk? CapturedExclusiveDisk { get; init; }

        public bool MatchesExclusiveHandle(
            VhdxRawDisk vhdx,
            ulong targetVirtualDiskSizeBytes,
            bool reclaimExcessMetadataPools)
        {
            // R3-03: NEVER trust a cross-handle snapshot captured on a shared read-only handle!
            // FileId + Header + Length do NOT guarantee payload immutability against a concurrent shared writer.
            return CapturedExclusiveDisk is not null
                && ReferenceEquals(CapturedExclusiveDisk, vhdx)
                && !vhdx.IsReadOnly
                && Snapshot.IsValidAndComplete
                && Plan.CanProceed
                && Computed is not null
                && TargetVirtualDiskSizeBytes == targetVirtualDiskSizeBytes
                && ReclaimExcessMetadataPools == reclaimExcessMetadataPools
                && CapturedFileIdentity.IsValid
                && vhdx.FileIdentity.IsValid
                && CapturedFileIdentity.Matches(vhdx.FileIdentity)
                && CapturedHostFileSizeBytes == vhdx.HostFileSizeBytes
                && CapturedHeader == vhdx.ActiveHeader
                && !vhdx.HasPendingLog;
        }
    }

    /// <summary>
    /// Executes an offline two-stage in-place ReFS 3.14 + GPT + VHDX shrink on a detached .vhdx file
    /// with full Stage 1A + Stage 2 checkpointed resumability:
    /// Stage 1 (UndoJournal-protected): periodic/pause-checkpointed container relocation, metadata pool reclamation,
    /// Stage 1B atomic 13-tree/GPT/VHDX logical shrink commit, full 13-tree Merkle audit, and optional real refs.sys mount validation.
    /// Stage 2 (after Stage 1 commits &amp; deletes UndoJournal): batched crash-safe host block compaction with
    /// tiny per-batch BAT+Header mini-journal (.shrink-compact-undo), durable checkpoint updates, and safe host tail truncation.
    /// </summary>
    public ReFsInPlaceShrinkResult ShrinkVhdx(ReFsInPlaceShrinkOptions options)
        => ShrinkVhdx(options, preparedAudit: null);

    internal ReFsInPlaceShrinkResult ShrinkVhdx(ReFsInPlaceShrinkOptions options, PreparedOfflineShrinkAudit? preparedAudit)
    {
        ArgumentNullException.ThrowIfNull(options);
        var fullVhdxPath = Path.GetFullPath(options.VhdxPath);
        if (!File.Exists(fullVhdxPath))
        {
            throw new FileNotFoundException($"VHDX not found: {fullVhdxPath}", fullVhdxPath);
        }

        var journalPath = string.IsNullOrWhiteSpace(options.UndoJournalPath)
            ? fullVhdxPath + UndoJournal.DefaultFileExtension
            : Path.GetFullPath(options.UndoJournalPath);
        var checkpointPath = ResolveCheckpointPath(fullVhdxPath, journalPath, options.CheckpointPath);

        return ExecuteShrinkOrResumeCore(
            fullVhdxPath: fullVhdxPath,
            targetVirtualDiskSizeBytes: options.TargetVirtualDiskSizeBytes,
            reclaimExcessMetadataPools: options.ReclaimExcessMetadataPools,
            reclaimFreeLowRegionVhdxBlocks: options.ReclaimFreeLowRegionVhdxBlocks,
            compactHostVhdxFile: options.CompactHostVhdxFile,
            journalPath: journalPath,
            checkpointPath: checkpointPath,
            mountMetadata: options.MountMetadata ?? new ShrinkResumeMountMetadata(),
            resumeCheckpoint: null,
            faultInjectionHook: options.FaultInjectionHook,
            postShrinkMountValidator: options.PostShrinkMountValidator,
            preRollbackCleanup: options.PreRollbackCleanup,
            preStage2Detach: options.PreStage2Detach,
            progress: options.Progress,
            cancellationToken: options.CancellationToken,
            pauseToken: options.PauseToken,
            preserveCheckpointOnCancel: options.PreserveCheckpointOnCancel,
            stage1CheckpointIntervalContainers: options.Stage1CheckpointIntervalContainers,
            stage2CompactionBatchSizeBlocks: options.Stage2CompactionBatchSizeBlocks,
            usePersistentStage1Isolation: options.UsePersistentStage1Isolation,
            preparedAudit: preparedAudit);
    }

    /// <summary>
    /// Resumes an interrupted or paused offline ReFS 3.14 in-place shrink from a verified .shrink-resume.json checkpoint.
    /// Strictly validates target file identity + VHDX header fingerprint BEFORE mutating any byte, refuses half-written
    /// Stage 1B metadata commits (requiring UndoJournal rollback), seamlessly handles Stage 1 persistent isolation,
    /// Stage 1->2 handoff, Stage 2 mini-WAL recovery, and idempotent Stage 2 tail truncation.
    /// </summary>
    public ReFsInPlaceShrinkResult ResumeVhdx(ReFsInPlaceResumeOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var fullCheckpointPath = Path.GetFullPath(options.CheckpointPath);
        var cp = ShrinkResumeCheckpoint.Load(fullCheckpointPath);
        var fullVhdxPath = Path.GetFullPath(cp.VhdxPath);
        var effectivePath = cp.EffectiveVhdxPath;

        if (!File.Exists(effectivePath))
        {
            throw new FileNotFoundException($"Target VHDX referenced by checkpoint not found: '{effectivePath}'.", effectivePath);
        }

        if (cp.Phase == ShrinkResumePhase.Stage1CommittingMetadata)
        {
            throw new ResumeRequiresRollbackException(
                fullCheckpointPath,
                cp.UndoJournalPath,
                $"[{ResumeRequiresRollbackException.DefaultErrorCode}] Checkpoint '{fullCheckpointPath}' was interrupted during the Stage 1B atomic metadata commit window. " +
                "Direct resume is forbidden to prevent metadata inconsistency; roll back via the Undo Journal (.shrink-undo) to restore the byte-identical original VHDX.");
        }

        var journalPath = !string.IsNullOrWhiteSpace(cp.UndoJournalPath)
            ? Path.GetFullPath(cp.UndoJournalPath)
            : fullVhdxPath + UndoJournal.DefaultFileExtension;

        var mountMetadata = new ShrinkResumeMountMetadata(
            WasAlreadyAttached: cp.WasAlreadyAttached,
            OriginalMountPaths: cp.OriginalMountPaths,
            WasAutoAttach: cp.WasAutoAttach,
            WasTrustedDevDrive: cp.WasTrustedDevDrive,
            IsDevDrive: cp.IsDevDrive,
            RestoreDriveLetter: cp.RestoreDriveLetter);

        return ExecuteShrinkOrResumeCore(
            fullVhdxPath: fullVhdxPath,
            targetVirtualDiskSizeBytes: cp.TargetVirtualDiskSizeBytes,
            reclaimExcessMetadataPools: cp.ReclaimExcessMetadataPools,
            reclaimFreeLowRegionVhdxBlocks: cp.ReclaimFreeLowRegionVhdxBlocks,
            compactHostVhdxFile: cp.CompactHostVhdxFile,
            journalPath: journalPath,
            checkpointPath: fullCheckpointPath,
            mountMetadata: mountMetadata,
            resumeCheckpoint: cp,
            faultInjectionHook: options.FaultInjectionHook,
            postShrinkMountValidator: options.PostShrinkMountValidator,
            preRollbackCleanup: options.PreRollbackCleanup,
            preStage2Detach: options.PreStage2Detach,
            progress: options.Progress,
            cancellationToken: options.CancellationToken,
            pauseToken: options.PauseToken,
            preserveCheckpointOnCancel: options.PreserveCheckpointOnCancel,
            stage1CheckpointIntervalContainers: options.Stage1CheckpointIntervalContainers,
            stage2CompactionBatchSizeBlocks: options.Stage2CompactionBatchSizeBlocks,
            usePersistentStage1Isolation: !string.IsNullOrWhiteSpace(cp.IsolatedWorkingVhdxPath));
    }

    private ReFsInPlaceShrinkResult ExecuteShrinkOrResumeCore(
        string fullVhdxPath,
        ulong targetVirtualDiskSizeBytes,
        bool reclaimExcessMetadataPools,
        bool reclaimFreeLowRegionVhdxBlocks,
        bool compactHostVhdxFile,
        string journalPath,
        string checkpointPath,
        ShrinkResumeMountMetadata mountMetadata,
        ShrinkResumeCheckpoint? resumeCheckpoint,
        Action<string>? faultInjectionHook,
        Action<string>? postShrinkMountValidator,
        Action<string>? preRollbackCleanup,
        Action<string>? preStage2Detach,
        IProgress<ReFsInPlaceShrinkProgress>? progress,
        CancellationToken cancellationToken,
        CancellationToken pauseToken,
        bool preserveCheckpointOnCancel,
        int stage1CheckpointIntervalContainers,
        int stage2CompactionBatchSizeBlocks,
        bool usePersistentStage1Isolation = true,
        PreparedOfflineShrinkAudit? preparedAudit = null)
    {
        var ct = cancellationToken;
        if (!preserveCheckpointOnCancel)
        {
            ct.ThrowIfCancellationRequested();
        }

        // SR-27: Refuse any disk mutation if a prior temporary privilege scope failed to restore token state!
        PrivilegeManager.ThrowIfUnrestoredTemporaryPrivilege();

        var isResume = resumeCheckpoint is not null;
        var notes = new List<string>();
        var createdUtc = resumeCheckpoint?.CreatedUtc ?? DateTimeOffset.UtcNow;
        var transactionId = resumeCheckpoint is { TransactionId: var tid } && tid != Guid.Empty ? tid : Guid.NewGuid();
        var miniUndoPath = GetCompactUndoPath(fullVhdxPath, checkpointPath);

        // SR-01 & SR-24: Obtain fail-closed OS file identity and acquire the unified cross-process named lease
        // keyed on its full 256-bit SHA-256 hash BEFORE checking sidecars, renaming, or mutating any byte!
        var leaseTargetPath = isResume ? resumeCheckpoint!.EffectiveVhdxPath : fullVhdxPath;
        var leasedFileIdentity = FileIdentityHelper.GetRequiredFromPath(leaseTargetPath);
        if (isResume && resumeCheckpoint!.TargetFileIdentity.IsValid && !resumeCheckpoint.TargetFileIdentity.Matches(leasedFileIdentity))
        {
            throw new ResumeFingerprintMismatchException(
                checkpointPath,
                fullVhdxPath,
                $"[{ResumeFingerprintMismatchException.DefaultErrorCode}] Target VHDX file identity ({leasedFileIdentity}) does not match checkpoint identity ({resumeCheckpoint.TargetFileIdentity}).");
        }
        using var txLease = FileIdentityHelper.AcquireCrossProcessTransactionLease(
            leasedFileIdentity,
            leaseTargetPath,
            allowInheritedExecutionScope: true);

        // Best-effort low-frequency housekeeping of provably stale active-tx index entries before transaction start.
        FileIdentityHelper.TryPruneStaleActiveTransactionRecordsThrottled();

        // SR-01: Persistent FileId-keyed active transaction index gate (blocks re-entry across ANY StagingDirectory or path alias!)
        if (FileIdentityHelper.TryGetActiveTransaction(leasedFileIdentity, out var existingActiveTx, out var activeTxErr))
        {
            if (activeTxErr is not null)
            {
                throw new InvalidOperationException(
                    $"Refusing to start or resume shrink on '{fullVhdxPath}': {activeTxErr} (SR-01).");
            }
            if (existingActiveTx is not null && (!isResume || existingActiveTx.TransactionId != transactionId))
            {
                if (FileIdentityHelper.HasUnresolvedArtifactsForActiveTransaction(existingActiveTx, out var remaining, out var inaccessible))
                {
                    var detail = inaccessible ?? $"remaining artifact(s): {string.Join(", ", remaining)}";
                    throw new InvalidOperationException(
                        $"Refusing to start a new shrink on '{fullVhdxPath}': persistent FileId index ({leasedFileIdentity}) " +
                        $"records an unfinished transaction {existingActiveTx.TransactionId} ({detail}). " +
                        $"Use '--resume' with '{existingActiveTx.CheckpointPath}' or 'recover' before starting a new shrink (SR-01).");
                }
            }
        }

        // SR-01: A fresh shrink MUST NEVER overwrite or truncate any existing unfinished WAL / checkpoint / mini-WAL!
        if (!isResume)
        {
            if (File.Exists(journalPath) || File.Exists(checkpointPath) || File.Exists(miniUndoPath))
            {
                var existingArtifacts = new List<string>();
                if (File.Exists(checkpointPath)) existingArtifacts.Add(checkpointPath);
                if (File.Exists(journalPath)) existingArtifacts.Add(journalPath);
                if (File.Exists(miniUndoPath)) existingArtifacts.Add(miniUndoPath);
                throw new InvalidOperationException(
                    $"Refusing to start a new shrink on '{fullVhdxPath}': unfinished transaction artifact(s) already exist ({string.Join(", ", existingArtifacts)}). " +
                    "Use '--resume' to continue or 'recover' to inspect/roll back the prior transaction before starting a new shrink.");
            }
        }

        var workingVhdxPath = isResume ? resumeCheckpoint!.EffectiveVhdxPath : fullVhdxPath;
        var currentPhysicalPath = workingVhdxPath;
        var candidateIsolatedPath = !string.IsNullOrWhiteSpace(resumeCheckpoint?.IsolatedWorkingVhdxPath)
            ? Path.GetFullPath(resumeCheckpoint.IsolatedWorkingVhdxPath)
            : (usePersistentStage1Isolation ? FileIdentityHelper.GetIsolatedWorkingPath(fullVhdxPath, transactionId) : null);
        var isWorkingPathDirectoryFlushed = true;
        var stage1HandoffPersisted = false;
        var walWatermarkTracker = new WalWatermarkTracker(
            resumeCheckpoint is not null
                ? Math.Max(resumeCheckpoint.UndoJournalValidLengthBytes, resumeCheckpoint.RequiredUndoJournalLengthBytes)
                : 0L);
        var originalHostSize = resumeCheckpoint?.OriginalHostFileSizeBytes ?? (ulong)new FileInfo(workingVhdxPath).Length;
        var rollbackEntries = 0;

        // SR-01: Atomically register this transaction in the FileId-keyed persistent index BEFORE any rename or mutation!
        void PersistActiveTransactionIndex(string currentWorkingPath)
        {
            FileIdentityHelper.RegisterActiveTransaction(
                new ActiveFileTransactionRecord(
                    Version: ActiveFileTransactionRecord.CurrentVersion,
                    TransactionId: transactionId,
                    VolumeSerialNumber: leasedFileIdentity.VolumeSerialNumber,
                    FileIdLow: leasedFileIdentity.FileIdLow,
                    FileIdHigh: leasedFileIdentity.FileIdHigh,
                    OriginalVhdxPath: fullVhdxPath,
                    WorkingVhdxPath: currentWorkingPath,
                    CheckpointPath: checkpointPath,
                    UndoJournalPath: journalPath,
                    MiniUndoJournalPath: miniUndoPath,
                    CreatedUtc: createdUtc,
                    UpdatedUtc: DateTimeOffset.UtcNow),
                allowSameTransactionUpdate: true);
        }
        PersistActiveTransactionIndex(workingVhdxPath);

        ShrinkResumeCheckpoint? activeCheckpoint = resumeCheckpoint;
        ReFsInPlaceShrinkResult stage1Result;
        ulong stage1JournalPeakBytes = resumeCheckpoint?.Stage1UndoJournalPeakBytes ?? 0;
        ulong unmappedLowBatBlocks = resumeCheckpoint?.UnmappedLowRegionVhdxBlocks ?? 0;
        ulong lowRegionHostBytesReclaimed = resumeCheckpoint?.LowRegionHostBytesReclaimed ?? 0;
        var skippedAlreadyRelocatedContainers = 0;
        ulong stage2PriorCompletedBlocks = 0;
        ulong? stage2OverallTotalBlocks = null;
        var stage2PriorCommittedBatches = resumeCheckpoint?.Stage2CommittedBatchNumber ?? 0;
        var targetFileIdentity = leasedFileIdentity;

        if (resumeCheckpoint is { Phase: ShrinkResumePhase.Stage2CompactingHost or ShrinkResumePhase.Stage2RotatingHeader or ShrinkResumePhase.Stage2TruncatingTail })
        {
            stage1Result = RecoverAndPrepareStage2Resume(
                resumeCheckpoint: resumeCheckpoint,
                fullVhdxPath: fullVhdxPath,
                checkpointPath: checkpointPath,
                miniUndoPath: miniUndoPath,
                transactionId: transactionId,
                compactHostVhdxFile: compactHostVhdxFile,
                originalHostSize: originalHostSize,
                stage1JournalPeakBytes: stage1JournalPeakBytes,
                unmappedLowBatBlocks: unmappedLowBatBlocks,
                lowRegionHostBytesReclaimed: lowRegionHostBytesReclaimed,
                notes: notes,
                persistActiveTransactionIndex: PersistActiveTransactionIndex,
                activeCheckpoint: ref activeCheckpoint,
                targetFileIdentity: ref targetFileIdentity,
                stage2PriorCompletedBlocks: out stage2PriorCompletedBlocks,
                stage2OverallTotalBlocks: out stage2OverallTotalBlocks);
        }
        else
        {
            // =========================================================================
            // STAGE 1: UndoJournal-protected logical shrink + refs.sys mount validation
            //          with anchor-before-rename isolation (R2-02), in-handle exclusive lock (SR-01),
            //          deterministic generation whitelist (SR-02), per-barrier WAL watermark (SR-22),
            //          and checkpoint-before-publish handoff (SR-03)
            // =========================================================================
            progress?.Report(new ReFsInPlaceShrinkProgress(
                ReFsInPlaceShrinkPhase.PreCheck, 3, 0, 0, 0, 0,
                isResume
                    ? "Stage 1 (Resume): Validating target file identity, VHDX header fingerprint, Undo Journal CRC, and ReFS 3.14 baseline..."
                    : "Stage 1: Verifying VHDX geometry, GPT, and ReFS 3.14 baseline checksums..."));

            UndoJournal? journal = null;
            VhdxRawDisk? stage1Vhdx = null;
            var journalOwnedByThisTx = false;
            var isolatedByThisRun = false;
            var anchorPersistedByThisRun = false;
            string? activeIsolatedPath = resumeCheckpoint?.IsolatedWorkingVhdxPath;
            Guid allowedTxFileWriteGuid = resumeCheckpoint is { AllowedTxFileWriteGuid: var af } && af != Guid.Empty ? af : Guid.NewGuid();
            Guid allowedTxDataWriteGuid = resumeCheckpoint is { AllowedTxDataWriteGuid: var ad } && ad != Guid.Empty ? ad : Guid.NewGuid();
            ulong allowedMaxSequenceNumber = resumeCheckpoint?.AllowedMaxSequenceNumber ?? 0UL;

            try
            {
                if (resumeCheckpoint is { Phase: ShrinkResumePhase.Stage1IsolatingTarget })
                {
                    // R2-02: Recover seamlessly from crash either BEFORE or AFTER isolation rename (before WAL creation)!
                    var expectedIsolated = !string.IsNullOrWhiteSpace(resumeCheckpoint.IsolatedWorkingVhdxPath)
                        ? Path.GetFullPath(resumeCheckpoint.IsolatedWorkingVhdxPath)
                        : FileIdentityHelper.GetIsolatedWorkingPath(fullVhdxPath, transactionId);

                    var alreadyRenamed = File.Exists(expectedIsolated);
                    var openPath = alreadyRenamed ? expectedIsolated : fullVhdxPath;
                    var exclusiveStream = FileIdentityHelper.OpenExclusiveStreamWithRenameRight(openPath);
                    stage1Vhdx = VhdxRawDisk.OpenReadWriteFromExistingExclusiveStream(openPath, exclusiveStream);
                    resumeCheckpoint.ValidateFingerprintOrThrow(checkpointPath, stage1Vhdx);
                    targetFileIdentity = stage1Vhdx.FileIdentity;
                    originalHostSize = stage1Vhdx.HostFileSizeBytes;
                    if (allowedMaxSequenceNumber == 0)
                    {
                        allowedMaxSequenceNumber = checked(stage1Vhdx.ActiveHeader.SequenceNumber + 262_144UL);
                    }

                    if (!alreadyRenamed && usePersistentStage1Isolation)
                    {
                        FileIdentityHelper.RenameOpenHandleSameDirectory(exclusiveStream.SafeFileHandle, expectedIsolated);
                        // R4-01: Record on-disk physical rename IMMEDIATELY BEFORE flushing parent directory metadata!
                        stage1Vhdx.UpdateFilePathAfterInHandleRename(expectedIsolated);
                        currentPhysicalPath = expectedIsolated;
                        workingVhdxPath = expectedIsolated;
                        activeIsolatedPath = expectedIsolated;
                        isolatedByThisRun = true;
                        isWorkingPathDirectoryFlushed = false;

                        var isoDir = Path.GetDirectoryName(expectedIsolated);
                        if (!string.IsNullOrEmpty(isoDir)) FileIdentityHelper.FlushDirectoryMetadataOrThrow(isoDir);
                        isWorkingPathDirectoryFlushed = true;
                        PersistActiveTransactionIndex(workingVhdxPath);
                        notes.Add($"Resumed Stage1IsolatingTarget anchor and completed atomic in-handle isolation to '{Path.GetFileName(expectedIsolated)}'.");
                    }
                    else
                    {
                        currentPhysicalPath = openPath;
                        workingVhdxPath = openPath;
                        activeIsolatedPath = alreadyRenamed ? expectedIsolated : null;
                        isWorkingPathDirectoryFlushed = true;
                        PersistActiveTransactionIndex(workingVhdxPath);
                        notes.Add($"Resumed Stage1IsolatingTarget anchor with target already at '{Path.GetFileName(workingVhdxPath)}'.");
                    }

                    if (File.Exists(journalPath))
                    {
                        var expectedIsoWalMinLen = Math.Max(resumeCheckpoint.UndoJournalValidLengthBytes, resumeCheckpoint.RequiredUndoJournalLengthBytes);
                        journal = UndoJournal.OpenForAppend(
                            journalPath,
                            workingVhdxPath,
                            expectedValidLength: expectedIsoWalMinLen,
                            expectedTargetFileIdentity: targetFileIdentity,
                            expectedTransactionId: resumeCheckpoint.TransactionId,
                            onBeforeUnsealPauseSeal: unsealedLen =>
                            {
                                var baseCp = activeCheckpoint ?? resumeCheckpoint;
                                var unsealedCp = baseCp with
                                {
                                    UndoJournalValidLengthBytes = unsealedLen,
                                    RequiredUndoJournalLengthBytes = unsealedLen,
                                    UpdatedUtc = DateTimeOffset.UtcNow
                                };
                                ShrinkResumeCheckpoint.SaveAtomic(checkpointPath, unsealedCp);
                                activeCheckpoint = unsealedCp;
                                walWatermarkTracker.ResetAfterUnseal(unsealedLen);
                            });
                        if (journal.ExpectedPostFileWriteGuid != Guid.Empty) allowedTxFileWriteGuid = journal.ExpectedPostFileWriteGuid;
                        if (journal.ExpectedPostDataWriteGuid != Guid.Empty) allowedTxDataWriteGuid = journal.ExpectedPostDataWriteGuid;
                        if (journal.AllowedMaxSequenceNumber > 0) allowedMaxSequenceNumber = journal.AllowedMaxSequenceNumber;
                        journalOwnedByThisTx = true;
                    }
                    else
                    {
                        journal = UndoJournal.Create(
                            journalPath,
                            originalHostSize,
                            targetVhdxPath: workingVhdxPath,
                            transactionId: transactionId,
                            journalKind: UndoJournalKind.Stage1Undo,
                            batchNumber: 0,
                            targetFileIdentity: targetFileIdentity,
                            preSequenceNumber: stage1Vhdx.ActiveHeader.SequenceNumber,
                            preFileWriteGuid: stage1Vhdx.ActiveHeader.FileWriteGuid,
                            preDataWriteGuid: stage1Vhdx.ActiveHeader.DataWriteGuid,
                            overwriteExisting: false,
                            originalVhdxPath: fullVhdxPath,
                            preLogGuid: stage1Vhdx.ActiveHeader.LogGuid,
                            expectedPostFileWriteGuid: allowedTxFileWriteGuid,
                            expectedPostDataWriteGuid: allowedTxDataWriteGuid,
                            allowedMaxSequenceNumber: allowedMaxSequenceNumber);
                        journalOwnedByThisTx = true;
                    }
                }
                else if (resumeCheckpoint is not null)
                {
                    workingVhdxPath = resumeCheckpoint.EffectiveVhdxPath;
                    // Validate fingerprint + file identity strictly BEFORE opening journal or mutating anything
                    stage1Vhdx = VhdxRawDisk.OpenReadWrite(workingVhdxPath);
                    resumeCheckpoint.ValidateFingerprintOrThrow(checkpointPath, stage1Vhdx);
                    targetFileIdentity = stage1Vhdx.FileIdentity;

                    progress?.Report(new ReFsInPlaceShrinkProgress(
                        ReFsInPlaceShrinkPhase.CreatingUndoJournal, 6,
                        resumeCheckpoint.CompletedContainerCount,
                        resumeCheckpoint.RelocationPlan.Count, 0, 0,
                        $"Stage 1 (Resume): Verifying and reopening Undo Journal '{Path.GetFileName(journalPath)}' for append..."));

                    var expectedWalMinLen = Math.Max(resumeCheckpoint.UndoJournalValidLengthBytes, resumeCheckpoint.RequiredUndoJournalLengthBytes);
                    journal = UndoJournal.OpenForAppend(
                        journalPath,
                        workingVhdxPath,
                        expectedValidLength: expectedWalMinLen,
                        expectedTargetFileIdentity: targetFileIdentity,
                        expectedTransactionId: resumeCheckpoint.TransactionId,
                        onBeforeUnsealPauseSeal: unsealedLen =>
                        {
                            var baseCp = activeCheckpoint ?? resumeCheckpoint;
                            var unsealedCp = baseCp with
                            {
                                UndoJournalValidLengthBytes = unsealedLen,
                                RequiredUndoJournalLengthBytes = unsealedLen,
                                UpdatedUtc = DateTimeOffset.UtcNow
                            };
                            ShrinkResumeCheckpoint.SaveAtomic(checkpointPath, unsealedCp);
                            activeCheckpoint = unsealedCp;
                            walWatermarkTracker.ResetAfterUnseal(unsealedLen);
                        });
                    if (journal.ExpectedPostFileWriteGuid != Guid.Empty) allowedTxFileWriteGuid = journal.ExpectedPostFileWriteGuid;
                    if (journal.ExpectedPostDataWriteGuid != Guid.Empty) allowedTxDataWriteGuid = journal.ExpectedPostDataWriteGuid;
                    if (journal.AllowedMaxSequenceNumber > 0) allowedMaxSequenceNumber = journal.AllowedMaxSequenceNumber;
                    else if (allowedMaxSequenceNumber == 0) allowedMaxSequenceNumber = checked(journal.PreSequenceNumber + 262_144UL);
                    journalOwnedByThisTx = true;

                    if (journal.TruncatedIncompleteTailOnOpen)
                    {
                        notes.Add($"Truncated incomplete trailing frame from Undo Journal '{Path.GetFileName(journalPath)}' at valid length {journal.CurrentValidLengthBytes:N0} B.");
                    }

                    originalHostSize = journal.OriginalFileLength;
                    skippedAlreadyRelocatedContainers = resumeCheckpoint.CompletedContainerCount;
                    notes.Add(
                        $"Resumed Stage 1 from checkpoint '{Path.GetFileName(checkpointPath)}': " +
                        $"skipping {skippedAlreadyRelocatedContainers}/{resumeCheckpoint.RelocationPlan.Count} already-relocated container(s), " +
                        $"appending to Undo Journal ({journal.EntryCount} existing frame(s), {journal.CurrentValidLengthBytes:N0} B).");
                }
                else
                {
                    // SR-01 & SR-10: Acquire exclusive handle WITH rename right and keep it continuously held
                    // across pre-check, recovery-anchor persistence, in-handle rename, WAL creation, and Stage 1 execution!
                    var exclusiveStream = FileIdentityHelper.OpenExclusiveStreamWithRenameRight(fullVhdxPath);
                    stage1Vhdx = VhdxRawDisk.OpenReadWriteFromExistingExclusiveStream(fullVhdxPath, exclusiveStream);
                    if (!stage1Vhdx.FileIdentity.Matches(leasedFileIdentity))
                    {
                        throw new InvalidOperationException(
                            $"Target VHDX file identity changed between lease acquisition ({leasedFileIdentity}) and exclusive open ({stage1Vhdx.FileIdentity}); aborting before write (SR-01).");
                    }
                    targetFileIdentity = stage1Vhdx.FileIdentity;
                    originalHostSize = stage1Vhdx.HostFileSizeBytes;
                    var initialHeader = stage1Vhdx.ActiveHeader;
                    allowedMaxSequenceNumber = checked(initialHeader.SequenceNumber + 262_144UL);

                    // R2-02: Persist the durable recovery anchor (.shrink-resume.json with Phase = Stage1IsolatingTarget,
                    // OriginalVhdxPath, WorkingVhdxPath, TargetFileIdentity, and deterministic generation whitelist) BEFORE renaming!
                    if (usePersistentStage1Isolation)
                    {
                        var candidateIsolated = FileIdentityHelper.GetIsolatedWorkingPath(fullVhdxPath, transactionId);
                        var isolationAnchor = new ShrinkResumeCheckpoint(
                            Version: ShrinkResumeCheckpoint.CurrentVersion,
                            VhdxPath: fullVhdxPath,
                            TargetVirtualDiskSizeBytes: targetVirtualDiskSizeBytes,
                            ReclaimExcessMetadataPools: reclaimExcessMetadataPools,
                            ReclaimFreeLowRegionVhdxBlocks: reclaimFreeLowRegionVhdxBlocks,
                            CompactHostVhdxFile: compactHostVhdxFile,
                            UndoJournalPath: journalPath,
                            UndoJournalValidLengthBytes: 0,
                            Phase: ShrinkResumePhase.Stage1IsolatingTarget,
                            ExpectedSequenceNumber: initialHeader.SequenceNumber,
                            ExpectedFileWriteGuid: initialHeader.FileWriteGuid,
                            ExpectedDataWriteGuid: initialHeader.DataWriteGuid,
                            ExpectedHostFileLength: originalHostSize,
                            RelocationPlan: Array.Empty<ReFsContainerRelocationPlan>(),
                            CompletedContainerCount: 0,
                            Stage2TotalBlocksToMove: 0,
                            Stage2CompletedBlocksMoved: 0,
                            WasAlreadyAttached: mountMetadata.WasAlreadyAttached,
                            OriginalMountPaths: mountMetadata.OriginalMountPathsOrEmpty.ToList(),
                            WasAutoAttach: mountMetadata.WasAutoAttach,
                            WasTrustedDevDrive: mountMetadata.WasTrustedDevDrive,
                            OriginalVirtualDiskSizeBytes: stage1Vhdx.VirtualDiskSizeBytes,
                            OriginalHostFileSizeBytes: originalHostSize,
                            CreatedUtc: createdUtc,
                            UpdatedUtc: DateTimeOffset.UtcNow,
                            IsDevDrive: mountMetadata.IsDevDrive,
                            RestoreDriveLetter: mountMetadata.RestoreDriveLetter,
                            TransactionId: transactionId,
                            TargetVolumeSerial: targetFileIdentity.VolumeSerialNumber,
                            TargetFileIdLow: targetFileIdentity.FileIdLow,
                            TargetFileIdHigh: targetFileIdentity.FileIdHigh,
                            IsolatedWorkingVhdxPath: candidateIsolated,
                            AllowedTxFileWriteGuid: allowedTxFileWriteGuid,
                            AllowedTxDataWriteGuid: allowedTxDataWriteGuid,
                            AllowedMaxSequenceNumber: allowedMaxSequenceNumber);

                        ShrinkResumeCheckpoint.SaveAtomic(checkpointPath, isolationAnchor);
                        activeCheckpoint = isolationAnchor;
                        anchorPersistedByThisRun = true;

                        faultInjectionHook?.Invoke("Stage1AfterAnchorBeforeRename");

                        // SR-01 & R4-01: Atomic in-handle rename while continuously holding FileShare.None — zero handle release TOCTOU!
                        // Update physical path state IMMEDIATELY after File.Move/Rename succeeds, BEFORE flushing parent directory!
                        FileIdentityHelper.RenameOpenHandleSameDirectory(exclusiveStream.SafeFileHandle, candidateIsolated);
                        stage1Vhdx.UpdateFilePathAfterInHandleRename(candidateIsolated);
                        currentPhysicalPath = candidateIsolated;
                        workingVhdxPath = candidateIsolated;
                        activeIsolatedPath = candidateIsolated;
                        isolatedByThisRun = true;
                        isWorkingPathDirectoryFlushed = false;

                        var isoDir = Path.GetDirectoryName(candidateIsolated);
                        if (!string.IsNullOrEmpty(isoDir)) FileIdentityHelper.FlushDirectoryMetadataOrThrow(isoDir);
                        isWorkingPathDirectoryFlushed = true;
                        PersistActiveTransactionIndex(workingVhdxPath);
                        notes.Add($"Persisted Stage1IsolatingTarget anchor and isolated target VHDX in-handle as '{Path.GetFileName(candidateIsolated)}'.");

                        faultInjectionHook?.Invoke("Stage1AfterRenameBeforeWalCreate");
                    }
                    else
                    {
                        currentPhysicalPath = fullVhdxPath;
                        workingVhdxPath = fullVhdxPath;
                        activeIsolatedPath = null;
                        isWorkingPathDirectoryFlushed = true;
                    }

                    progress?.Report(new ReFsInPlaceShrinkProgress(
                        ReFsInPlaceShrinkPhase.CreatingUndoJournal, 6, 0, 0, 0, 0,
                        $"Stage 1: Creating WAL-protected Undo Journal '{Path.GetFileName(journalPath)}'..."));

                    journal = UndoJournal.Create(
                        journalPath,
                        originalHostSize,
                        targetVhdxPath: workingVhdxPath,
                        transactionId: transactionId,
                        journalKind: UndoJournalKind.Stage1Undo,
                        batchNumber: 0,
                        targetFileIdentity: targetFileIdentity,
                        preSequenceNumber: initialHeader.SequenceNumber,
                        preFileWriteGuid: initialHeader.FileWriteGuid,
                        preDataWriteGuid: initialHeader.DataWriteGuid,
                        overwriteExisting: false,
                        originalVhdxPath: fullVhdxPath,
                        preLogGuid: initialHeader.LogGuid,
                        expectedPostFileWriteGuid: allowedTxFileWriteGuid,
                        expectedPostDataWriteGuid: allowedTxDataWriteGuid,
                        allowedMaxSequenceNumber: allowedMaxSequenceNumber);
                    journalOwnedByThisTx = true;
                }

                using (var vhdx = stage1Vhdx)
                {
                    stage1Vhdx = null;
                    if (vhdx.HasPendingLog)
                    {
                        throw new InvalidOperationException("VHDX has a pending internal log (LogGuid != 0); cleanly detach first.");
                    }

                    if (!vhdx.FileIdentity.IsValid || !targetFileIdentity.Matches(vhdx.FileIdentity))
                    {
                        throw new InvalidOperationException(
                            $"Target VHDX file identity changed unexpectedly ({targetFileIdentity} -> {vhdx.FileIdentity}); aborting before write.");
                    }
                    targetFileIdentity = vhdx.FileIdentity;

                    Stage1CheckpointCoordinator? stage1CoordinatorRef = null;
                    var journaled = new JournaledVhdxDevice(
                        vhdx,
                        journal,
                        allowedTxFileWriteGuid: allowedTxFileWriteGuid,
                        allowedTxDataWriteGuid: allowedTxDataWriteGuid,
                        transactionId: transactionId,
                        onWalWatermarkPersist: requiredBytes =>
                        {
                            // SR-22: Synchronously update outer WalWatermarkTracker BEFORE inner returns so ANY exception
                            // caught by the outer Stage 1 handler always sees the latest required WAL byte watermark!
                            walWatermarkTracker.Advance(requiredBytes);
                            stage1CoordinatorRef?.PersistRequiredWalWatermark(requiredBytes);
                            if (stage1CoordinatorRef?.CurrentCheckpoint is { } latestCp)
                            {
                                activeCheckpoint = latestCp;
                            }
                        });

                    var stage1Coordinator = new Stage1CheckpointCoordinator(
                        checkpointPath: checkpointPath,
                        logicalOriginalVhdxPath: fullVhdxPath,
                        isolatedWorkingVhdxPath: activeIsolatedPath,
                        transactionId: transactionId,
                        targetFileIdentity: targetFileIdentity,
                        vhdx: vhdx,
                        journaled: journaled,
                        journal: journal,
                        targetVirtualDiskSizeBytes: targetVirtualDiskSizeBytes,
                        reclaimExcessMetadataPools: reclaimExcessMetadataPools,
                        reclaimFreeLowRegionVhdxBlocks: reclaimFreeLowRegionVhdxBlocks,
                        compactHostVhdxFile: compactHostVhdxFile,
                        mountMetadata: mountMetadata,
                        originalVirtualDiskSizeBytes: resumeCheckpoint?.OriginalVirtualDiskSizeBytes ?? vhdx.VirtualDiskSizeBytes,
                        originalHostFileSizeBytes: originalHostSize,
                        createdUtc: createdUtc,
                        resumeCheckpoint: activeCheckpoint ?? resumeCheckpoint,
                        checkpointIntervalOverride: stage1CheckpointIntervalContainers,
                        pauseToken: pauseToken,
                        cancellationToken: ct,
                        preserveCheckpointOnCancel: preserveCheckpointOnCancel,
                        allowedTxFileWriteGuid: allowedTxFileWriteGuid,
                        allowedTxDataWriteGuid: allowedTxDataWriteGuid,
                        allowedMaxSequenceNumber: allowedMaxSequenceNumber,
                        watermarkTracker: walWatermarkTracker,
                        onCheckpointUpdated: updatedCp => activeCheckpoint = updatedCp);
                    stage1CoordinatorRef = stage1Coordinator;

                    // R3-03: Strictly refuse any cross-handle preparedAudit captured on a shared read-only handle.
                    // Only reuse an audit captured on THIS exact continuously-held exclusive FileShare.None VhdxRawDisk handle;
                    // otherwise perform the single authoritative strict audit inside this exclusive handle.
                    var verifiedPreparedAudit = resumeCheckpoint is null
                        && stage1CheckpointIntervalContainers <= 0
                        && preparedAudit is not null
                        && preparedAudit.MatchesExclusiveHandle(vhdx, targetVirtualDiskSizeBytes, reclaimExcessMetadataPools)
                            ? preparedAudit
                            : null;

                    // 1. Shrink ReFS 3.14 volume metadata + checkpointed container relocation + self-audit 0-mismatch + GPT shrink
                    var (innerResult, provablyFreeBands, partOff, bytesPerContainer) = ShrinkReFsAndGptOnDeviceInternal(
                        journaled,
                        targetVirtualDiskSizeBytes,
                        reclaimExcessMetadataPools,
                        faultInjectionHook,
                        notes,
                        progress,
                        progressScaleMaxForReloc: compactHostVhdxFile ? 52.0 : 70.0,
                        ct,
                        stage1Coordinator,
                        verifiedPreparedAudit);

                    activeCheckpoint = stage1Coordinator.CurrentCheckpoint;

                    if (!preserveCheckpointOnCancel)
                    {
                        ct.ThrowIfCancellationRequested();
                    }

                    // 2. Identify provably-free low-region VHDX payload blocks (< newPayloadBlocks) safe to unmap in BAT
                    List<ulong>? lowBlocksToUnmap = null;
                    if (reclaimFreeLowRegionVhdxBlocks && !vhdx.LeaveBlocksAllocated && provablyFreeBands.Count > 0)
                    {
                        lowBlocksToUnmap = FindUnmappableLowRegionVhdxBlocks(
                            partOff,
                            innerResult.NewTotalContainers,
                            bytesPerContainer,
                            vhdx.BlockSizeBytes,
                            targetVirtualDiskSizeBytes,
                            provablyFreeBands,
                            blk => vhdx.GetPayloadBlockMapping(blk).State);
                    }

                    faultInjectionHook?.Invoke("BeforeVhdxTruncate");

                    progress?.Report(new ReFsInPlaceShrinkProgress(
                        ReFsInPlaceShrinkPhase.ShrinkingGptAndVhdx,
                        compactHostVhdxFile ? 64 : 85,
                        innerResult.ContainersRelocated,
                        innerResult.ContainersRelocated,
                        innerResult.DataBytesRelocated,
                        innerResult.DataBytesRelocated,
                        lowBlocksToUnmap is { Count: > 0 }
                            ? $"Stage 1: Updating VHDX VirtualDiskSize via internal redo log, clearing high BAT, and unmapping {lowBlocksToUnmap.Count:N0} free low-region VHDX block(s)..."
                            : "Stage 1: Updating VHDX VirtualDiskSize via internal redo log and clearing high BAT entries (host compaction deferred to Stage 2)..."));

                    // 3. Stage 1 VHDX logical shrink via compliant [MS-VHDX] Redo Log (VirtualDiskSize + dirty BAT sectors)
                    //    bound to this transaction's deterministic generation whitelist (SR-02) & per-barrier WAL watermark (SR-22).
                    var logicalRes = vhdx.CommitLogicalShrinkWithoutCompaction(
                        targetVirtualDiskSizeBytes,
                        lowBlocksToUnmap,
                        onBeforeRawFileOverwrite: journaled.RecordRawPreImageIfWithinOriginal,
                        onWalBarrier: journaled.FlushJournalAndPersistWatermark,
                        faultInjectionHook: faultInjectionHook,
                        explicitFileWriteGuid: allowedTxFileWriteGuid,
                        explicitDataWriteGuid: allowedTxDataWriteGuid,
                        logGuidProvider: journaled.DeriveStage1LogGuid);

                    unmappedLowBatBlocks = logicalRes.UnmappedLowBatBlocks;
                    lowRegionHostBytesReclaimed = unmappedLowBatBlocks * vhdx.BlockSizeBytes;

                    // SR-22: Seal Stage 1 UndoJournal with CRC-32C SDDEND completion seal & advance final watermark
                    // once all Stage 1 writes have landed, so whole-frame tail truncation is deterministically detected
                    // during post-verify failure rollback or crash recovery!
                    journal.SealAndFlush();
                    walWatermarkTracker.Advance(journal.CurrentValidLengthBytes);
                    stage1Coordinator.PersistRequiredWalWatermark(journal.CurrentValidLengthBytes);
                    if (stage1Coordinator.CurrentCheckpoint is { } sealedCp)
                    {
                        activeCheckpoint = sealedCp;
                    }

                    stage1JournalPeakBytes = journal.CurrentJournalSizeBytes;

                    notes.Add(
                        $"Stage 1 logical VHDX shrink committed via [MS-VHDX] redo log: virtual {logicalRes.OldVirtualDiskSizeBytes:N0} -> {logicalRes.NewVirtualDiskSizeBytes:N0}, " +
                        $"freedHighBat={logicalRes.FreedHighBatBlocks:N0}, unmappedLowBat={logicalRes.UnmappedLowBatBlocks:N0} " +
                        $"({lowRegionHostBytesReclaimed:N0} B), Stage1UndoJournalPeak={stage1JournalPeakBytes:N0} B.");

                    faultInjectionHook?.Invoke("AfterVhdxTruncate");

                    stage1Result = innerResult with
                    {
                        OldHostFileSizeBytes = originalHostSize,
                        NewHostFileSizeBytes = logicalRes.HostFileSizeBytes,
                        UnmappedLowRegionVhdxBlocks = unmappedLowBatBlocks,
                        LowRegionHostBytesReclaimed = lowRegionHostBytesReclaimed,
                        Stage1UndoJournalPeakBytes = stage1JournalPeakBytes,
                        ResumedFromCheckpoint = isResume,
                        SkippedAlreadyRelocatedContainers = skippedAlreadyRelocatedContainers,
                        Notes = notes
                    };
                }

                if (!preserveCheckpointOnCancel)
                {
                    ct.ThrowIfCancellationRequested();
                }

                // 4. Stage 1 full 13-tree reopened read-only strict Merkle + GPT verification (verifies AFTER low-region BAT unmap!)
                using (var verifyVhdx = VhdxRawDisk.OpenReadOnly(workingVhdxPath))
                {
                    var verifyGpt = GptDiskParser.Parse(verifyVhdx);
                    var verifyGptErrs = GptDiskParser.ValidateForWrite(verifyGpt);
                    if (verifyGptErrs.Count > 0)
                    {
                        throw new InvalidDataException($"Stage 1 post-shrink GPT verification failed: {string.Join(" | ", verifyGptErrs)}");
                    }
                    var verifyPart = verifyGpt.Partitions.First(p => p.PartitionTypeGuid == GptDiskLayout.BasicDataPartitionTypeGuid);
                    var verifyReader = new ReFsVolumeReader(
                        verifyVhdx,
                        verifyPart.StartingOffsetBytes(verifyGpt.LogicalSectorSizeBytes),
                        verifyPart.LengthBytes(verifyGpt.LogicalSectorSizeBytes));
                    var verifySnap = verifyReader.ReadSnapshotInternal(traverseAllTrees: true, strictChecksumMode: true, compactContainerTables: true);
                    if (!verifySnap.IsValidAndComplete)
                    {
                        var errDetail = string.Join("; ", verifySnap.Trees.SelectMany(t => t.Errors).Take(5));
                        throw new InvalidDataException(
                            $"Stage 1 post-shrink ReFS verification failed (completeness={verifySnap.Completeness}, checksumFailures={verifySnap.TotalChecksumsFailed}, ctMatch={verifySnap.ContainerTablesMatch}, supbConsistent={verifySnap.AllSuperblocksConsistent}, chkpsValid={verifySnap.AllCheckpointsStructurallyValid}): {errDetail}");
                    }
                    stage1Result = stage1Result with
                    {
                        PostShrinkChecksumsVerified = verifySnap.TotalChecksumsVerified,
                        PostShrinkChecksumsFailed = verifySnap.TotalChecksumsFailed
                    };
                }

                // 5. Optional Stage 1 real Windows refs.sys mount verification gate BEFORE publishing original filename or deleting Undo Journal!
                var mountVerified = false;
                if (postShrinkMountValidator is not null)
                {
                    progress?.Report(new ReFsInPlaceShrinkProgress(
                        ReFsInPlaceShrinkPhase.VerifyingMount,
                        compactHostVhdxFile ? 72 : 92,
                        stage1Result.ContainersRelocated,
                        stage1Result.ContainersRelocated,
                        stage1Result.DataBytesRelocated,
                        stage1Result.DataBytesRelocated,
                        "Stage 1: Verifying real Windows refs.sys mount before committing Undo Journal..."));

                    postShrinkMountValidator(workingVhdxPath);
                    mountVerified = true;
                    notes.Add("Stage 1 refs.sys mount verification gate passed.");
                }

                stage1Result = stage1Result with { MountVerificationPassed = mountVerified };

                // Detach read-only mount validator cleanly before capturing final Stage 1 fingerprint
                preStage2Detach?.Invoke(workingVhdxPath);

                // 6. SR-03 Zero-Dead-Window Stage 1 -> Stage 2 handoff:
                //    (a) FIRST atomically persist Stage 2 checkpoint (with post-Stage-1 fingerprint, IsolatedWorkingVhdxPath,
                //        and PendingCleanupJournalPath = journalPath) BEFORE restoring original filename!
                //    (b) SECOND atomically restore isolated working file back to original path and flush directory!
                //    (c) THIRD persist updated checkpoint clearing IsolatedWorkingVhdxPath = null!
                //    (d) FOURTH delete superseded Stage 1 Undo Journal!
                //    (e) FIFTH clear PendingCleanupJournalPath (or delete checkpoint if Stage 2 is disabled)!
                using (var roAfterStage1 = VhdxRawDisk.OpenReadOnly(workingVhdxPath))
                {
                    stage2OverallTotalBlocks = compactHostVhdxFile
                        ? (ulong)roAfterStage1.PlanHostCompaction().Moves.Count
                        : 0UL;

                    activeCheckpoint = BuildStage2Checkpoint(
                        existing: activeCheckpoint,
                        fullVhdxPath: fullVhdxPath,
                        transactionId: transactionId,
                        targetFileIdentity: roAfterStage1.FileIdentity,
                        targetVirtualDiskSizeBytes: targetVirtualDiskSizeBytes,
                        reclaimExcessMetadataPools: reclaimExcessMetadataPools,
                        reclaimFreeLowRegionVhdxBlocks: reclaimFreeLowRegionVhdxBlocks,
                        compactHostVhdxFile: compactHostVhdxFile,
                        mountMetadata: mountMetadata,
                        createdUtc: createdUtc,
                        vhdx: roAfterStage1,
                        stage1Result: stage1Result,
                        stage2TotalBlocks: stage2OverallTotalBlocks.Value,
                        stage2CompletedBlocks: 0,
                        stage2CommittedBatchNumber: 0,
                        pendingCleanupJournalPath: journalPath,
                        isolatedWorkingVhdxPath: activeIsolatedPath);

                    ShrinkResumeCheckpoint.SaveAtomic(checkpointPath, activeCheckpoint);
                    // SR-03: Irreversible Stage 1 -> Stage 2 handoff gate! Once the Stage 2 checkpoint is durably
                    // persisted, ANY subsequent rename/flush/WAL-delete error MUST NEVER fall back to Stage 1 rollback!
                    stage1HandoffPersisted = true;
                }

                faultInjectionHook?.Invoke("Stage1AfterStage2CheckpointBeforeRenameBack");

                if (!string.Equals(workingVhdxPath, fullVhdxPath, StringComparison.OrdinalIgnoreCase) && File.Exists(workingVhdxPath))
                {
                    File.Move(workingVhdxPath, fullVhdxPath, overwrite: false);
                    // R4-01: Record physical on-disk rename IMMEDIATELY BEFORE flushing parent directory metadata!
                    currentPhysicalPath = fullVhdxPath;
                    workingVhdxPath = fullVhdxPath;
                    activeIsolatedPath = null;
                    isWorkingPathDirectoryFlushed = false;

                    var pubDir = Path.GetDirectoryName(fullVhdxPath);
                    if (!string.IsNullOrEmpty(pubDir)) FileIdentityHelper.FlushDirectoryMetadataOrThrow(pubDir);
                    isWorkingPathDirectoryFlushed = true;
                    PersistActiveTransactionIndex(fullVhdxPath);

                    activeCheckpoint = activeCheckpoint with { IsolatedWorkingVhdxPath = null, UpdatedUtc = DateTimeOffset.UtcNow };
                    ShrinkResumeCheckpoint.SaveAtomic(checkpointPath, activeCheckpoint);
                }

                faultInjectionHook?.Invoke("Stage1ToStage2BeforeUndoDelete");

                journal.CommitAndDelete();
                journal = null;

                if (compactHostVhdxFile)
                {
                    activeCheckpoint = activeCheckpoint with { PendingCleanupJournalPath = null, UpdatedUtc = DateTimeOffset.UtcNow };
                    ShrinkResumeCheckpoint.SaveAtomic(checkpointPath, activeCheckpoint);
                }
                else
                {
                    ShrinkResumeCheckpoint.TryDelete(checkpointPath);
                    FileIdentityHelper.UnregisterActiveTransaction(targetFileIdentity, transactionId);
                    FileIdentityHelper.TryPruneStaleActiveTransactionRecordsThrottled();
                }
            }
            catch (ResumeFingerprintMismatchException)
            {
                stage1Vhdx?.Dispose();
                if (journal is not null)
                {
                    journal.Dispose();
                    journal = null;
                }
                throw;
            }
            catch (ResumeRequiresRollbackException)
            {
                stage1Vhdx?.Dispose();
                if (journal is not null)
                {
                    journal.Dispose();
                    journal = null;
                }
                throw;
            }
            catch (ShrinkPausedException)
            {
                stage1Vhdx?.Dispose();
                if (journal is not null)
                {
                    try { journal.Flush(); } catch { /* ignore */ }
                    journal.Dispose();
                    journal = null;
                }
                throw;
            }
            catch (SimulatedProcessCrashException)
            {
                stage1Vhdx?.Dispose();
                if (journal is not null)
                {
                    try { journal.Flush(); } catch { /* ignore */ }
                    journal.Dispose();
                    journal = null;
                }
                throw;
            }
            catch (Exception ex)
            {
                stage1Vhdx?.Dispose();
                if (journal is not null)
                {
                    try { journal.Flush(); } catch { /* ignore */ }
                    journal.Dispose();
                    journal = null;
                }

                // SR-03 & R2-09 & R4-01: IRREVERSIBLE HANDOFF GATE!
                // Once the Stage 2 checkpoint has been durably persisted on disk, Stage 1 is COMMITTED.
                // NEVER fall back into Stage 1 rollback (even if rename-back dir flush or CommitAndDelete fails)!
                // Preserve the Stage 2 checkpoint and return PartialCommit with idempotent cleanup guidance.
                if (stage1HandoffPersisted)
                {
                    var locatedAfterHandoff = ResolveCurrentPhysicalPathByFileIdentity(
                        targetFileIdentity,
                        currentPhysicalPath,
                        workingVhdxPath,
                        activeIsolatedPath,
                        candidateIsolatedPath,
                        fullVhdxPath);
                    var locationHint = locatedAfterHandoff is not null
                        ? $"current verified disk path='{locatedAfterHandoff}', dirFlushed={isWorkingPathDirectoryFlushed}"
                        : "disk path requires FileId inspection";
                    throw new Stage2CompactionFailedException(
                        checkpointPath,
                        fullVhdxPath,
                        committedStage2Batches: 0,
                        $"Stage 1 had already committed and persisted the Stage 2 handoff checkpoint '{checkpointPath}'; " +
                        $"Stage 1 rollback is permanently forbidden ({locationHint}). Pending idempotent cleanup/rename " +
                        $"is recorded in '{checkpointPath}'; run '--resume' to finish cleanup safely (SR-03/R4-01). Cause: {ex.Message}",
                        ex);
                }

                notes.Add($"Stage 1 shrink aborted ({ex.GetType().Name}: {ex.Message}); executing automatic Undo Journal rollback.");

                // R4-01: Relocate the target VHDX on disk by TargetFileIdentity instead of trusting any potentially stale
                // path string (e.g., if File.Move / RenameOpenHandleSameDirectory succeeded right before directory flush threw)!
                var relocatedPath = ResolveCurrentPhysicalPathByFileIdentity(
                    targetFileIdentity,
                    currentPhysicalPath,
                    workingVhdxPath,
                    activeIsolatedPath,
                    candidateIsolatedPath,
                    fullVhdxPath);
                var effectiveRollbackPath = relocatedPath ?? currentPhysicalPath;

                try
                {
                    preRollbackCleanup?.Invoke(effectiveRollbackPath);
                }
                catch
                {
                    // Best effort detach before rollback
                }

                // R2-02 & R2-09 & R4-01 & SR-02 & SR-22: Strict crash-safe rollback ordering:
                //   1) Locate target by FileId; if unlocatable, preserve WAL/anchor and emit RecoveryRequired;
                //   2) On a SINGLE verified exclusive handle (with rename access), replay full-integrity WAL pre-images
                //      verified against the LIVE WalWatermarkTracker high-water mark (never stale outer activeCheckpoint!)
                //      AND atomically rename isolated working file back to original filename;
                //   3) Durably flush parent directory metadata (FlushDirectoryMetadataOrThrow) whenever rename occurred
                //      OR prior directory flush was unconfirmed;
                //   4) Re-verify that fullVhdxPath exists and matches TargetFileIdentity (zero orphan working file);
                //   5) ONLY AFTER directory durability & identity restoration are confirmed, delete WAL, anchor/checkpoint,
                //      and unregister the persistent active-transaction index!
                var rollbackReplayVerified = false;
                var nameRestoreVerified = false;
                var artifactsCleanedCleanly = false;
                var rollbackErrorNote = (string?)null;
                var needsRenameBack = !string.Equals(effectiveRollbackPath, fullVhdxPath, StringComparison.OrdinalIgnoreCase);

                var trackedWalBytes = walWatermarkTracker.CurrentRequiredWalBytes;
                var checkpointWalBytes = activeCheckpoint is not null
                    ? Math.Max(activeCheckpoint.UndoJournalValidLengthBytes, activeCheckpoint.RequiredUndoJournalLengthBytes)
                    : 0L;
                var effectiveRequiredWalBytes = Math.Max(trackedWalBytes, checkpointWalBytes);
                long? expectedMinWalLen = effectiveRequiredWalBytes > 0 ? effectiveRequiredWalBytes : null;

                if (relocatedPath is null)
                {
                    rollbackErrorNote = $"Could not locate target VHDX matching FileId ({targetFileIdentity}) at original or isolated path; preserving all anchors and WAL for manual recovery (R4-01).";
                    notes.Add(rollbackErrorNote);
                }
                else if (journalOwnedByThisTx && File.Exists(journalPath))
                {
                    try
                    {
                        using (var rollbackStream = FileIdentityHelper.OpenExclusiveStreamWithRenameRight(relocatedPath))
                        {
                            var openId = FileIdentityHelper.GetRequiredFromHandle(rollbackStream.SafeFileHandle, relocatedPath);
                            if (!targetFileIdentity.Matches(openId))
                            {
                                throw new InvalidOperationException(
                                    $"Rollback target handle identity ({openId}) does not match transaction identity ({targetFileIdentity}).");
                            }

                            rollbackEntries = UndoJournal.RollbackIntoOpenStream(
                                journalPath,
                                rollbackStream,
                                allowManualIdentityOverride: false,
                                expectedMinValidLength: expectedMinWalLen,
                                allowTruncatedTailAfterExpectedLength: false);
                            rollbackReplayVerified = true;

                            if (needsRenameBack)
                            {
                                FileIdentityHelper.RenameOpenHandleSameDirectory(rollbackStream.SafeFileHandle, fullVhdxPath);
                                currentPhysicalPath = fullVhdxPath;
                                workingVhdxPath = fullVhdxPath;
                                activeIsolatedPath = null;
                                isWorkingPathDirectoryFlushed = false;

                                var restoreDir = Path.GetDirectoryName(fullVhdxPath);
                                if (!string.IsNullOrEmpty(restoreDir))
                                {
                                    FileIdentityHelper.FlushDirectoryMetadataOrThrow(restoreDir);
                                }
                                isWorkingPathDirectoryFlushed = true;
                            }
                            else if (!isWorkingPathDirectoryFlushed)
                            {
                                var restoreDir = Path.GetDirectoryName(fullVhdxPath);
                                if (!string.IsNullOrEmpty(restoreDir))
                                {
                                    FileIdentityHelper.FlushDirectoryMetadataOrThrow(restoreDir);
                                }
                                isWorkingPathDirectoryFlushed = true;
                            }
                        }

                        var restoredId = FileIdentityHelper.TryGetFromPath(fullVhdxPath);
                        nameRestoreVerified = isWorkingPathDirectoryFlushed
                            && File.Exists(fullVhdxPath)
                            && restoredId.IsValid
                            && targetFileIdentity.Matches(restoredId)
                            && (!needsRenameBack || !File.Exists(relocatedPath));

                        if (rollbackReplayVerified && nameRestoreVerified)
                        {
                            faultInjectionHook?.Invoke("Stage1RollbackAfterNameRestoreBeforeArtifactDelete");
                            File.Delete(journalPath);
                            ShrinkResumeCheckpoint.TryDelete(checkpointPath);
                            artifactsCleanedCleanly = !File.Exists(journalPath) && !File.Exists(checkpointPath);
                            if (artifactsCleanedCleanly)
                            {
                                FileIdentityHelper.UnregisterActiveTransaction(targetFileIdentity, transactionId);
                            }
                        }
                    }
                    catch (Exception rbEx)
                    {
                        rollbackErrorNote = rbEx.Message;
                        notes.Add($"Automatic Stage 1 rollback did not complete cleanly (preserving WAL/anchor for recovery): {rbEx.Message}");
                    }
                }
                else if ((anchorPersistedByThisRun || isolatedByThisRun || needsRenameBack) && !File.Exists(journalPath))
                {
                    // Failed after anchor persisted / isolation rename BEFORE WAL created -> zero bytes mutated;
                    // MUST relocate by FileId, restore isolated working name in-handle, and durably flush parent dir BEFORE deleting anchor (R2-02 & R4-01)!
                    try
                    {
                        if (needsRenameBack)
                        {
                            using var renameStream = FileIdentityHelper.OpenExclusiveStreamWithRenameRight(relocatedPath);
                            var openId = FileIdentityHelper.GetRequiredFromHandle(renameStream.SafeFileHandle, relocatedPath);
                            if (!targetFileIdentity.Matches(openId))
                            {
                                throw new InvalidOperationException(
                                    $"Isolated target handle identity ({openId}) does not match transaction identity ({targetFileIdentity}).");
                            }
                            FileIdentityHelper.RenameOpenHandleSameDirectory(renameStream.SafeFileHandle, fullVhdxPath);
                            currentPhysicalPath = fullVhdxPath;
                            workingVhdxPath = fullVhdxPath;
                            activeIsolatedPath = null;
                            isWorkingPathDirectoryFlushed = false;

                            var restoreDir = Path.GetDirectoryName(fullVhdxPath);
                            if (!string.IsNullOrEmpty(restoreDir))
                            {
                                FileIdentityHelper.FlushDirectoryMetadataOrThrow(restoreDir);
                            }
                            isWorkingPathDirectoryFlushed = true;
                        }
                        else if (!isWorkingPathDirectoryFlushed)
                        {
                            var restoreDir = Path.GetDirectoryName(fullVhdxPath);
                            if (!string.IsNullOrEmpty(restoreDir))
                            {
                                FileIdentityHelper.FlushDirectoryMetadataOrThrow(restoreDir);
                            }
                            isWorkingPathDirectoryFlushed = true;
                        }

                        var restoredId = FileIdentityHelper.TryGetFromPath(fullVhdxPath);
                        rollbackReplayVerified = true;
                        nameRestoreVerified = isWorkingPathDirectoryFlushed
                            && File.Exists(fullVhdxPath)
                            && restoredId.IsValid
                            && targetFileIdentity.Matches(restoredId)
                            && (!needsRenameBack || !File.Exists(relocatedPath));

                        if (nameRestoreVerified)
                        {
                            faultInjectionHook?.Invoke("Stage1RollbackAfterNameRestoreBeforeArtifactDelete");
                            ShrinkResumeCheckpoint.TryDelete(checkpointPath);
                            artifactsCleanedCleanly = !File.Exists(checkpointPath);
                            if (artifactsCleanedCleanly)
                            {
                                FileIdentityHelper.UnregisterActiveTransaction(targetFileIdentity, transactionId);
                            }
                        }
                    }
                    catch (Exception rbEx)
                    {
                        rollbackErrorNote = rbEx.Message;
                        notes.Add($"Failed to restore isolated Stage 1 filename cleanly (preserving anchor for recovery): {rbEx.Message}");
                    }
                }
                else if (!isResume && !journalOwnedByThisTx && !isolatedByThisRun && !anchorPersistedByThisRun && !needsRenameBack && isWorkingPathDirectoryFlushed)
                {
                    // Fresh pre-check rejected before any isolation, anchor, or WAL was created -> safe to clean active-tx registration
                    FileIdentityHelper.UnregisterActiveTransaction(targetFileIdentity, transactionId);
                }

                // R2-09: Emit WorkerTerminalState.RolledBack ONLY when full WAL replay + verified same-FileId original path
                // restoration + confirmed directory flush + artifact cleanup ALL succeeded; otherwise emit RecoveryRequired!
                WorkerTerminalState terminalState;
                if (!journalOwnedByThisTx && !isolatedByThisRun && !anchorPersistedByThisRun && !needsRenameBack && isWorkingPathDirectoryFlushed)
                {
                    terminalState = WorkerTerminalState.Rejected;
                }
                else if (rollbackReplayVerified && nameRestoreVerified && artifactsCleanedCleanly)
                {
                    terminalState = WorkerTerminalState.RolledBack;
                }
                else
                {
                    terminalState = WorkerTerminalState.RecoveryRequired;
                }

                var rollbackSummary = terminalState switch
                {
                    WorkerTerminalState.Rejected => $"rejected before write: {ex.Message}",
                    WorkerTerminalState.RolledBack => $"automatically rolled back and verified ({rollbackEntries} journal entries replayed): {ex.Message}",
                    _ => $"rollback incomplete ({rollbackErrorNote ?? "original path identity or cleanup unverified"}; WAL/anchor preserved for manual recovery): {ex.Message}"
                };

                if (ex is OperationCanceledException oce)
                {
                    throw TerminalStateMetadata.Attach(
                        new OperationCanceledException(
                            $"In-place ReFS shrink was cancelled during Stage 1 ({rollbackSummary}).",
                            oce,
                            ct),
                        terminalState,
                        errorCode: terminalState == WorkerTerminalState.RecoveryRequired ? "RECOVERY_REQUIRED" : "CANCELLED");
                }

                throw TerminalStateMetadata.Attach(
                    new InvalidOperationException(
                        $"In-place ReFS shrink failed during Stage 1 ({rollbackSummary})",
                        ex),
                    terminalState,
                    errorCode: terminalState switch
                    {
                        WorkerTerminalState.Rejected => "REFS_INPLACE_PRECHECK_FAILED",
                        WorkerTerminalState.RecoveryRequired => "RECOVERY_REQUIRED",
                        _ => "EXECUTION_FAILED"
                    });
            }
        }

        // =========================================================================
        // STAGE 2: Batched crash-safe host block compaction & idempotent tail truncation
        //          (Anchored pre-write header rotation R2-01 + checkpoint-before-miniWAL-delete SR-03
        //           + [MS-VHDX] Redo Log SR-08 + honest Stage2CompactionFailedException R2-09!)
        // =========================================================================
        ulong stage2BlocksMoved = 0;
        ulong stage2BytesMoved = 0;
        var stage2Cancelled = false;

        if (compactHostVhdxFile)
        {
            (stage2BlocksMoved, stage2BytesMoved, stage2Cancelled) = ExecuteStage2CompactionPhase(
                fullVhdxPath: fullVhdxPath,
                checkpointPath: checkpointPath,
                transactionId: transactionId,
                targetVirtualDiskSizeBytes: targetVirtualDiskSizeBytes,
                reclaimExcessMetadataPools: reclaimExcessMetadataPools,
                reclaimFreeLowRegionVhdxBlocks: reclaimFreeLowRegionVhdxBlocks,
                compactHostVhdxFile: compactHostVhdxFile,
                mountMetadata: mountMetadata,
                createdUtc: createdUtc,
                originalHostSize: originalHostSize,
                resumeCheckpoint: resumeCheckpoint,
                stage1Result: stage1Result,
                stage2PriorCompletedBlocks: stage2PriorCompletedBlocks,
                stage2OverallTotalBlocks: stage2OverallTotalBlocks,
                stage2PriorCommittedBatches: stage2PriorCommittedBatches,
                stage2CompactionBatchSizeBlocks: stage2CompactionBatchSizeBlocks,
                faultInjectionHook: faultInjectionHook,
                preStage2Detach: preStage2Detach,
                progress: progress,
                ct: ct,
                pauseToken: pauseToken,
                preserveCheckpointOnCancel: preserveCheckpointOnCancel,
                notes: notes,
                activeCheckpoint: activeCheckpoint,
                targetFileIdentity: targetFileIdentity);
        }

        var finalHostSize = (ulong)new FileInfo(fullVhdxPath).Length;
        var finalResult = stage1Result with
        {
            OldHostFileSizeBytes = originalHostSize,
            NewHostFileSizeBytes = finalHostSize,
            UnmappedLowRegionVhdxBlocks = unmappedLowBatBlocks,
            LowRegionHostBytesReclaimed = lowRegionHostBytesReclaimed,
            Stage2HostBlocksMoved = stage2BlocksMoved,
            Stage2HostBytesMoved = stage2BytesMoved,
            Stage1UndoJournalPeakBytes = stage1JournalPeakBytes,
            Stage2CompactionCancelled = stage2Cancelled,
            ResumedFromCheckpoint = isResume,
            SkippedAlreadyRelocatedContainers = skippedAlreadyRelocatedContainers,
            Stage2ResumedFromCompletedBlocks = stage2PriorCompletedBlocks,
            Notes = notes
        };

        progress?.Report(new ReFsInPlaceShrinkProgress(
            ReFsInPlaceShrinkPhase.Completed,
            100,
            finalResult.ContainersRelocated,
            finalResult.ContainersRelocated,
            stage2BytesMoved > 0 ? stage2BytesMoved : finalResult.DataBytesRelocated,
            stage2BytesMoved > 0 ? stage2BytesMoved : finalResult.DataBytesRelocated,
            stage2Cancelled
                ? "In-place ReFS 3.14 Stage 1 completed (Stage 2 compaction cancelled safely; VHDX is valid)."
                : isResume
                    ? "Resumed in-place ReFS 3.14 shrink and batched host compaction completed and verified."
                    : "In-place ReFS 3.14 shrink and crash-safe host compaction completed and verified.",
            HostBlocksMoved: stage2PriorCompletedBlocks + stage2BlocksMoved,
            TotalHostBlocksToMove: stage2PriorCompletedBlocks + stage2BlocksMoved));

        return finalResult;
    }

}

