export type VolumeHandleKind =
  | 'openFile'
  | 'openDirectory'
  | 'volumeHandle'
  | 'currentWorkingDirectory'
  | 'executable'
  | 'loadedModule';

export type VolumeOccupancyReasonSeverity = 'info' | 'warning' | 'blocker';

export interface VolumeOccupancyReason {
  code: string;
  title: string;
  message: string;
  severity: VolumeOccupancyReasonSeverity;
  relatedPaths?: string[] | null;
}

export interface UninspectableProcessInfo {
  processId: number;
  processName: string;
  reason: string;
  fileHandleCount: number;
  serviceNames?: string[] | null;
}

export interface OccupyingProcessInfo {
  processId: number;
  processName: string;
  displayName?: string | null;
  executablePath?: string | null;
  detectionSource: string;
  commandLine?: string | null;
  sessionId?: number | null;
  isSystemOrCritical?: boolean;
  handleCount?: number;
  occupiedPaths?: string[] | null;
  totalMatchedHandles?: number;
  handleKinds?: VolumeHandleKind[] | null;
  serviceNames?: string[] | null;
  /** Lossless unsigned decimal string for 64-bit Windows FILETIME (R2-05). */
  creationTimeFileTime?: string | null;
  ownerSid?: string | null;
}

export interface VolumeOccupancyReport {
  targetPath: string;
  lockProbeStatus: 'free' | 'inUse' | 'requiresElevation' | 'unknown';
  occupyingProcesses: OccupyingProcessInfo[];
  diagnosticMessage?: string | null;
  volumeGuidPath?: string | null;
  ntDevicePath?: string | null;
  mountPaths?: string[] | null;
  reasons?: VolumeOccupancyReason[] | null;
  uninspectableProcessCount?: number;
  uninspectableProcesses?: UninspectableProcessInfo[] | null;
  requiresElevationForFullHandleScan?: boolean;
  canForceDismount?: boolean;
  forceDismountSafetyBlockers?: string[] | null;
  isScanIncomplete?: boolean;
  scanIncompleteReason?: string | null;
  isInUse: boolean;
}

export interface VhdxLockInspectionReport {
  inputPath: string;
  vhdxPath?: string | null;
  isAttached: boolean;
  physicalDrivePath?: string | null;
  isAdministrator: boolean;
  hasElevatedHandleScanPrivilege: boolean;
  volumes: VolumeOccupancyReport[];
  occupyingProcesses: OccupyingProcessInfo[];
  reasons: VolumeOccupancyReason[];
  uninspectableProcessCount: number;
  uninspectableProcesses: UninspectableProcessInfo[];
  requiresElevationForFullHandleScan: boolean;
  anyVolumeInUse: boolean;
  canForceDismount: boolean;
  forceDismountSafetyBlockers: string[];
  anyScanIncomplete?: boolean;
  scanIncompleteReasons?: string[] | null;
  detachConfirmationSnapshot?: ExecutionConfirmationSnapshot | null;
  forceDetachConfirmationSnapshot?: ExecutionConfirmationSnapshot | null;
  gentleDetachConfirmationSnapshot?: ExecutionConfirmationSnapshot | null;
  terminateConfirmationSnapshots?: Record<string, ExecutionConfirmationSnapshot> | null;
}

export type RecoveryApprovedAction =
  | 'rollbackSwapJournal'
  | 'rollbackUndoJournal'
  | 'cleanupStagingFile'
  | 'cleanupStaleUndoJournal'
  | 'cleanupResumeCheckpoint'
  | 'restoreIsolatedCheckpoint'
  | 'cleanupCommittedSwapJournal';

export interface RecoveryApprovedItem {
  path: string;
  approvedAction: RecoveryApprovedAction;
  artifactFileIdentity?: string | null;
  transactionId?: string | null;
  targetPath?: string | null;
  targetFileIdentity?: string | null;
}

export interface ExecutionConfirmationSnapshot {
  snapshotId: string;
  action: string;
  targetPath: string;
  targetFileIdentity: string;
  parametersFingerprint: string;
  forceDismount: boolean;
  createdUtc: string;
  planGeneration?: number;
  canForceDismount?: boolean;
  approvedRecoveryItems?: RecoveryApprovedItem[] | null;
}

export interface RecoveryApprovalManifest {
  approvedSwapJournalPaths?: string[];
  approvedUndoJournalPaths?: string[];
  approvedStagingFilePaths?: string[];
  approvedStaleUndoJournalPaths?: string[];
  approvedResumeCheckpointPaths?: string[];
  approvedItems?: RecoveryApprovedItem[];
}

export interface TerminatedProcessOutcome {
  processId: number;
  processName: string;
  terminated: boolean;
  statusMessage: string;
}

export interface DetachWorkflowResult {
  vhdxPath: string;
  wasAttached: boolean;
  detached: boolean;
  forceDismountUsed: boolean;
  dismountedVolumes: string[];
  disconnectedProcesses: OccupyingProcessInfo[];
  terminatedProcesses: TerminatedProcessOutcome[];
  notes: string[];
}

export interface TokenPrivilegeInfo {
  name: string;
  isEnabled: boolean;
  enabledByDefault: boolean;
}

export interface DevDriveStatus {
  systemDevDriveEnabled: boolean;
  isDevDrive: boolean;
  isTrusted: boolean;
  rawQueryOutput: string;
}

export interface AutoAttachEntry {
  keyName: string;
  registeredPath: string;
}

export interface EnvInfo {
  osVersion: string;
  dotNetRuntime: string;
  isAdministrator: boolean;
  privileges: {
    isAdministrator: boolean;
    backupEnabled: boolean;
    restoreEnabled: boolean;
    securityEnabled: boolean;
    takeOwnershipEnabled: boolean;
  };
  tokenPrivileges: TokenPrivilegeInfo[];
  devDriveStatus: DevDriveStatus;
  autoAttachVirtualDisks: AutoAttachEntry[];
  workerExecutableExists: boolean;
  systemTheme: 'light' | 'dark';
}

export interface DiscoveredVhdxItem {
  id: string;
  vhdxPath: string | null;
  displayName: string;
  existsOnDisk: boolean;
  hostFileSizeBytes: number | null;
  virtualSizeBytes: number | null;
  allocationType: string | null;
  isAutoAttachRegistered: boolean;
  autoAttachKeyName: string | null;
  isCurrentlyAttached: boolean;
  diskNumber: number | null;
  volumeGuidPath: string | null;
  mountPaths: string[];
  fileSystem: string | null;
  volumeLabel: string | null;
  totalVolumeBytes: number | null;
  usedVolumeBytes: number | null;
  freeVolumeBytes: number | null;
  isDevDrive: boolean | null;
  isDevDriveTrusted: boolean | null;
  discoverySources: string[];
  notes: string[];
}

export interface VhdxDiscoveryReport {
  scannedUtc: string;
  isAdministrator: boolean;
  systemDevDriveEnabled: boolean;
  items: DiscoveredVhdxItem[];
  warnings: string[];
}

export interface VirtualDiskInfo {
  path: string;
  format: string;
  allocationType: string;
  virtualSizeBytes: number;
  physicalSizeBytes: number;
  hostFileSizeBytes: number;
  blockSizeBytes: number;
  logicalSectorSizeBytes: number;
  physicalSectorSizeBytes: number;
  identifier: string;
  virtualDiskId: string;
  is4kAligned: boolean;
  isLoaded: boolean;
  fragmentationPercentage?: number | null;
  smallestSafeVirtualSizeBytes?: number | null;
}

export interface VolumeInfo {
  volumeGuidPath: string;
  mountPaths: string[];
  diskNumber?: number | null;
  fileSystem: string;
  label: string;
  volumeSerialNumber: number;
  clusterSizeBytes: number;
  totalBytes: number;
  freeBytes: number;
  usedBytes: number;
  devDrive?: DevDriveStatus | null;
}

export interface ReFsOfflineProbeSummary {
  isReFs: boolean;
  version?: string | null;
  clusterSizeBytes: number;
  totalContainers: number;
  totalClusters: number;
  partitionOffsetBytes: number;
  partitionLengthBytes: number;
  supportsInPlaceShrink: boolean;
  unsupportedReason?: string | null;
  isCleanlyDismounted: boolean;
  hasPendingVhdxLog: boolean;
  checksumsVerified: number;
  checksumsFailed: number;
  activeDataContainers: number;
  allocatedDataBytes: number;
  emptyContainerAllocPoolBands: number;
  emptySmallAllocPoolBands: number;
  reclaimableMetadataPoolBytes: number;
  redoLogBands: number;
}

export interface VhdxInspectionReport {
  diskInfo: VirtualDiskInfo;
  wasAlreadyAttached: boolean;
  physicalDrivePath?: string | null;
  volumes: VolumeInfo[];
  autoAttachEntry?: AutoAttachEntry | null;
  reFsInPlaceSummary?: ReFsOfflineProbeSummary | null;
}

export interface InspectEnvelope {
  report: VhdxInspectionReport;
  estimatedMinimumSafeVirtualSizeBytes?: number | null;
  minimumSafeBasis?: string | null;
}

export interface PlanBlocker {
  code: string;
  message: string;
  remediation?: string | null;
}

export interface PlanWarning {
  code: string;
  message: string;
}

export interface HostStorageCheck {
  targetDirectory: string;
  stagingDirectory: string;
  backupDirectory: string;
  isCrossVolumeStaging: boolean;
  targetDriveFreeBytes: number;
  stagingDriveFreeBytes: number;
  estimatedRequiredStagingBytes: number;
  estimatedRequiredTargetBytes: number;
  hasSufficientSpace: boolean;
}

export interface CompactPlan {
  vhdxPath: string;
  inspection: VhdxInspectionReport;
  reTrimPlanned: boolean;
  zeroScanPlanned: boolean;
  requiresElevation: boolean;
  occupyingProcesses: OccupyingProcessInfo[];
  blockers: PlanBlocker[];
  warnings: PlanWarning[];
  steps: string[];
  forceDismountEnabled?: boolean;
  lockReport?: VhdxLockInspectionReport | null;
  canProceed: boolean;
  confirmationSnapshot?: ExecutionConfirmationSnapshot | null;
}

export interface InPlaceShrinkPlanSummary {
  oldTotalContainers: number;
  targetTotalContainers: number;
  containersToRelocate: number;
  containerRelocationSpanBytes: number;
  allocatedDataToRelocateBytes: number;
  reclaimedEmptyContainerAllocBands: number;
  reclaimedEmptySmallAllocBands: number;
  reclaimedMetadataPoolBytes: number;
  highRegionVhdxHostBytes: number;
  estimatedHostBytesReclaimed: number;
  estimatedUndoJournalBytes: number;
  checkpoint0Relocated: boolean;
  checkpoint1Relocated: boolean;
  isLiveMountedSampling: boolean;
  unmappedLowRegionVhdxBlocks?: number;
  estimatedLowRegionHostBytesReclaimed?: number;
  estimatedHighRegionHostBytesReclaimed?: number;
  estimatedStage2HostBlocksToMove?: number;
  estimatedStage2HostMoveBytes?: number;
}

export interface ShrinkPlan {
  vhdxPath: string;
  inspection: VhdxInspectionReport;
  recommendedStrategy: string;
  selectedStrategy: string;
  currentVirtualSizeBytes: number;
  currentHostFileSizeBytes: number;
  targetVirtualSizeBytes: number;
  sourceUsedBytes?: number | null;
  estimatedMinimumSafeVirtualSizeBytes?: number | null;
  isDevDrive: boolean;
  devDriveFloorApplies: boolean;
  requiresElevation: boolean;
  keepBackup: boolean;
  allowOnlineSource: boolean;
  stagingDirectory: string;
  backupDirectory: string;
  hostStorageCheck?: HostStorageCheck | null;
  occupyingProcesses: OccupyingProcessInfo[];
  blockers: PlanBlocker[];
  warnings: PlanWarning[];
  steps: string[];
  inPlaceSummary?: InPlaceShrinkPlanSummary | null;
  forceDismountEnabled?: boolean;
  lockReport?: VhdxLockInspectionReport | null;
  canProceed: boolean;
}

export interface PlanShrinkEnvelope {
  requestedSize: {
    bytes: number;
    originalInput: string;
    unit: string;
    isDecimalUnit: boolean;
  };
  plan: ShrinkPlan;
  confirmationSnapshot?: ExecutionConfirmationSnapshot | null;
  lockReportWithSnapshots?: VhdxLockInspectionReport | null;
}

export interface CompactWorkflowResult {
  vhdxPath: string;
  reTrimExecuted: boolean;
  compactResult: {
    path: string;
    physicalSizeBeforeBytes: number;
    physicalSizeAfterBytes: number;
    hostFileSizeBeforeBytes: number;
    hostFileSizeAfterBytes: number;
    reclaimedBytes: number;
    duration: string;
    diagnostics?: string | null;
  };
  notes: string[];
}

export interface InPlaceShrinkResultSummary {
  oldTotalContainers: number;
  newTotalContainers: number;
  containersRelocated: number;
  dataBytesRelocated: number;
  reclaimedEmptyContainerAllocBands: number;
  reclaimedEmptySmallAllocBands: number;
  reclaimedMetadataPoolBytes: number;
  postShrinkChecksumsVerified: number;
  postShrinkChecksumsFailed: number;
  mountVerificationPassed: boolean;
  rolledBack: boolean;
  unmappedLowRegionVhdxBlocks?: number;
  lowRegionHostBytesReclaimed?: number;
  stage2HostBlocksMoved?: number;
  stage2HostBytesMoved?: number;
  stage1UndoJournalPeakBytes?: number;
  stage2CompactionCancelled?: boolean;
  resumedFromCheckpoint?: boolean;
  skippedAlreadyRelocatedContainers?: number;
  stage2ResumedFromCompletedBlocks?: number;
}

export interface ShrinkWorkflowResult {
  vhdxPath: string;
  executedStrategy: string;
  virtualSizeBeforeBytes: number;
  virtualSizeAfterBytes: number;
  hostFileSizeBeforeBytes: number;
  hostFileSizeAfterBytes: number;
  backupVhdxPath?: string | null;
  migrationReport?: {
    directoriesCopied: number;
    uniqueFilesCopied: number;
    hardLinksCreated: number;
    reparsePointsCopied: number;
    alternateDataStreamsCopied: number;
    sparseFilesPreserved: number;
    totalLogicalBytes: number;
    physicalBytesWritten: number;
    duration: string;
  } | null;
  verificationReport?: {
    passed: boolean;
    sourceFiles: number;
    destinationFiles: number;
    hardLinkGroupsVerified: number;
    reparsePointsVerified: number;
    alternateDataStreamsVerified: number;
    filesHashed: number;
  } | null;
  inPlaceResult?: InPlaceShrinkResultSummary | null;
  totalDuration: string;
  notes: string[];
}

export type ShrinkResumePhase =
  | 'stage1IsolatingTarget'
  | 'stage1RelocatingContainers'
  | 'stage1CommittingMetadata'
  | 'stage2CompactingHost'
  | 'stage2RotatingHeader'
  | 'stage2TruncatingTail';

export interface DiscoveredResumeCheckpoint {
  checkpointPath: string;
  vhdxPath: string;
  phase: ShrinkResumePhase;
  targetVirtualDiskSizeBytes: number;
  originalVirtualDiskSizeBytes: number;
  originalHostFileSizeBytes: number;
  completedSteps: number;
  totalSteps: number;
  completedContainers: number;
  totalContainers: number;
  stage2CompletedBlocks: number;
  stage2TotalBlocks: number;
  undoJournalPath?: string | null;
  targetExists: boolean;
  targetIsAttached: boolean;
  fingerprintMatches: boolean;
  undoJournalIntact: boolean;
  canResume: boolean;
  canRollback: boolean;
  wasAlreadyAttached: boolean;
  originalMountPaths: string[];
  createdUtc: string;
  updatedUtc: string;
  diagnosticMessage: string;
  recommendedAction: string;
  needsManualReview?: boolean;
  isolatedWorkingVhdxPath?: string | null;
  artifactFileIdentity?: string | null;
  targetFileIdentity?: string | null;
  transactionId?: string | null;
}

export interface PausedSummaryPayload {
  checkpointPath: string;
  vhdxPath: string;
  phase: ShrinkResumePhase;
  completedContainers: number;
  totalContainers: number;
  stage2CompletedBlocks: number;
  stage2TotalBlocks: number;
  message: string;
}

export interface DiscoveredUndoJournal {
  journalPath: string;
  targetVhdxPath?: string | null;
  originalFileLengthBytes: number;
  journalSizeBytes: number;
  createdUtc: string;
  validEntryCount: number;
  isHeaderValid: boolean;
  targetExists: boolean;
  targetIsAttached: boolean;
  needsRollback: boolean;
  recommendedAction: string;
  needsManualReview?: boolean;
  integrityStatus?: string;
  artifactFileIdentity?: string | null;
  targetFileIdentity?: string | null;
  transactionId?: string | null;
}

export interface DiscoveredJournal {
  journalPath: string;
  journal: {
    originalPath: string;
    newPath: string;
    backupPath: string;
    state: string;
    updatedUtc: string;
  };
  originalExists: boolean;
  newExists: boolean;
  backupExists: boolean;
  needsRollback: boolean;
  recommendedAction: string;
  isCorrupted?: boolean;
  needsManualReview?: boolean;
  corruptionReason?: string | null;
  artifactFileIdentity?: string | null;
  targetFileIdentity?: string | null;
  transactionId?: string | null;
  needsCommittedCleanupRetry?: boolean;
}

export interface OrphanStagingFile {
  path: string;
  sizeBytes: number;
  lastWriteUtc: string;
  isAttached: boolean;
  referencedByActiveJournal: boolean;
  artifactFileIdentity?: string | null;
  provenanceVerified?: boolean;
  needsManualReview?: boolean;
  sourceVhdxPath?: string | null;
  diagnosticReason?: string | null;
}

export interface RetainedBackupFile {
  path: string;
  sizeBytes: number;
  lastWriteUtc: string;
}

export interface RecoveryScanResult {
  scannedPath: string;
  journals: DiscoveredJournal[];
  undoJournals?: DiscoveredUndoJournal[];
  resumeCheckpoints?: DiscoveredResumeCheckpoint[];
  orphanStagingFiles: OrphanStagingFile[];
  backupFiles: RetainedBackupFile[];
  recoveryConfirmationSnapshot?: ExecutionConfirmationSnapshot | null;
  resumeConfirmationSnapshots?: Record<string, ExecutionConfirmationSnapshot> | null;
}

export interface RecoveryActionResult {
  rolledBackJournals: string[];
  rolledBackUndoJournals?: string[];
  cleanedUndoJournals?: string[];
  cleanedResumeCheckpoints?: string[];
  cleanedStagingFiles: string[];
  notes: string[];
}

export interface ProgressEventPayload {
  phase: string;
  percentComplete: number;
  filesProcessed: number;
  totalFiles: number;
  hardLinksCreated: number;
  reparsePointsCreated: number;
  bytesCopied: number;
  totalBytes: number;
  currentPath: string;
  message?: string | null;
}

export interface LogEventPayload {
  level: string;
  message: string;
  timestampUtc: string;
}

export interface BridgeError extends Error {
  exitCode: number;
  errorCode: string;
  occupyingProcesses?: OccupyingProcessInfo[];
  data?: unknown;
  terminalState?: string;
}

export interface InvokeCallbacks {
  requestId?: string;
  onProgress?: (progress: ProgressEventPayload) => void;
  onLog?: (log: LogEventPayload) => void;
}
