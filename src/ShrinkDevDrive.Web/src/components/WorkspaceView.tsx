import { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ExternalLink,
  FolderOpen,
  HardDrive,
  Info,
  Loader2,
  Pause,
  Play,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  XCircle,
} from 'lucide-react';
import type { IHostBridge } from '../bridge/hostBridge';
import type {
  BridgeError,
  CompactPlan,
  CompactWorkflowResult,
  DetachWorkflowResult,
  DiscoveredResumeCheckpoint,
  InspectEnvelope,
  LogEventPayload,
  OccupyingProcessInfo,
  PausedSummaryPayload,
  PlanShrinkEnvelope,
  ProgressEventPayload,
  RecoveryActionResult,
  RecoveryScanResult,
  ShrinkResumePhase,
  ShrinkWorkflowResult,
  TerminatedProcessOutcome,
  VhdxLockInspectionReport,
} from '../bridge/types';
import { OccupancyDiagnosticsPanel } from './OccupancyDiagnosticsPanel';
import { bytesToGiB, clampPercent, DEV_DRIVE_MIN_BYTES, formatBytes, GIB, parseSizeInput } from '../utils/format';

interface WorkspaceViewProps {
  bridge: IHostBridge;
  vhdxPath: string;
  onBack: () => void;
  onBusyChange: (busy: boolean) => void;
}

type OperationMode = 'shrink' | 'compact';
type ShrinkStrategyOption = 'auto' | 'reFsInPlace' | 'nativeNtfsInPlace' | 'rebuildAndMigrate';

const IN_PLACE_PHASE_LABELS: Record<string, string> = {
  PreCheck: '阶段 1：基线校验与安全预检',
  CreatingUndoJournal: '阶段 1：创建 .shrink-undo WAL 撤销日志',
  RelocatingContainers: '阶段 1：原地重定位高区容器（保留 CoW / 硬链接）',
  RebuildingMetadata: '阶段 1：重建 Container Table / Allocator 与全树校验和',
  ShrinkingGptAndVhdx: '阶段 1：更新 GPT、逻辑缩容并释放高低区空闲 BAT 块',
  VerifyingMount: '阶段 1：真实 refs.sys 挂载验收（通过后提交撤销日志）',
  CompactingHostVhdx: '阶段 2：无死尾日志负担宿主机块紧致与尾部截断',
  Completed: '原地缩容完成',
};

function isInPlaceProgressPhase(phase?: string): boolean {
  return Boolean(phase && phase in IN_PLACE_PHASE_LABELS && phase !== 'Completed');
}

function formatResumePhase(phase: ShrinkResumePhase): string {
  switch (phase) {
    case 'stage1IsolatingTarget':
      return '阶段 1：目标盘原子隔离锚点';
    case 'stage1RelocatingContainers':
      return '阶段 1A：高区容器搬迁';
    case 'stage1CommittingMetadata':
      return '阶段 1B：元数据提交窗口（不可直接续跑，需回滚）';
    case 'stage2CompactingHost':
      return '阶段 2：宿主机分批紧致';
    case 'stage2RotatingHeader':
      return '阶段 2：VHDX 头代际锚定轮换';
    case 'stage2TruncatingTail':
      return '阶段 2：宿主机尾部截断收尾';
    default:
      return phase;
  }
}

function formatStrategyLabel(strategy: string): string {
  switch (strategy) {
    case 'reFsInPlace':
      return 'ReFsInPlace（ReFS 3.14 原地缩容）';
    case 'nativeNtfsInPlace':
      return 'NativeNtfsInPlace（NTFS 原地缩容）';
    case 'rebuildAndMigrate':
      return 'RebuildAndMigrate（重建高保真迁移）';
    default:
      return strategy;
  }
}

export function WorkspaceView({ bridge, vhdxPath, onBack, onBusyChange }: WorkspaceViewProps) {
  const [inspectEnv, setInspectEnv] = useState<InspectEnvelope | null>(null);
  const [inspectLoading, setInspectLoading] = useState(false);
  const [inspectError, setInspectError] = useState<string | null>(null);

  const [mode, setMode] = useState<OperationMode>('shrink');

  // Shrink parameters
  const [targetSizeText, setTargetSizeText] = useState('');
  const [strategy, setStrategy] = useState<ShrinkStrategyOption>('auto');
  const [reclaimMetadataPools, setReclaimMetadataPools] = useState(true);
  const [reclaimLowBlocks, setReclaimLowBlocks] = useState(true);
  const [stagingDir, setStagingDir] = useState('');
  const [keepBackup, setKeepBackup] = useState(true);
  const [verifyHashes, setVerifyHashes] = useState(true);
  const [downgradeDevDrive, setDowngradeDevDrive] = useState(false);
  const [allowOnlineSource, setAllowOnlineSource] = useState(false);
  const [forceDismount, setForceDismount] = useState(false);
  const [restoreMounts, setRestoreMounts] = useState(true);
  const [showAdvanced, setShowAdvanced] = useState(false);

  // Volume lock diagnostics & force-detach state
  const [lockReport, setLockReport] = useState<VhdxLockInspectionReport | null>(null);
  const [lockLoading, setLockLoading] = useState(false);
  const [lockNotice, setLockNotice] = useState<string | null>(null);
  const [lockError, setLockError] = useState<string | null>(null);
  const [detaching, setDetaching] = useState(false);
  const [terminatingPid, setTerminatingPid] = useState<number | null>(null);

  // Compact parameters
  const [reTrimBeforeCompact, setReTrimBeforeCompact] = useState(true);
  const [zeroScan, setZeroScan] = useState(true);

  // Pre-flight plans + SR-20 immutable execution confirmation snapshots + monotonic request epochs
  interface FrozenShrinkSnapshot {
    vhdxPath: string;
    targetSizeInput: string;
    targetBytes: number;
    strategy: ShrinkStrategyOption;
    reclaimExcessMetadataPools: boolean;
    reclaimFreeLowRegionVhdxBlocks: boolean;
    verifyContentHashes: boolean;
    keepBackup: boolean;
    restoreDriveLetter: boolean;
    downgradeDevDriveToStandardReFs: boolean;
    allowOnlineSource: boolean;
    forceDismount: boolean;
    stagingDirectory: string | null;
    confirmationSnapshotId: string | null;
  }

  interface FrozenCompactSnapshot {
    vhdxPath: string;
    reTrimBeforeCompact: boolean;
    zeroScan: boolean;
    forceDismount: boolean;
    confirmationSnapshotId: string | null;
  }

  const targetEpochRef = useRef(0);
  const planEpochRef = useRef(0);
  const [planLoading, setPlanLoading] = useState(false);
  const [shrinkPlanEnv, setShrinkPlanEnv] = useState<PlanShrinkEnvelope | null>(null);
  const [frozenShrinkSnapshot, setFrozenShrinkSnapshot] = useState<FrozenShrinkSnapshot | null>(null);
  const [compactPlan, setCompactPlan] = useState<CompactPlan | null>(null);
  const [frozenCompactSnapshot, setFrozenCompactSnapshot] = useState<FrozenCompactSnapshot | null>(null);
  const [planError, setPlanError] = useState<string | null>(null);
  const [confirmRollbackBanner, setConfirmRollbackBanner] = useState(false);

  const invalidatePlans = () => {
    planEpochRef.current += 1;
    setShrinkPlanEnv(null);
    setFrozenShrinkSnapshot(null);
    setCompactPlan(null);
    setFrozenCompactSnapshot(null);
    setConfirmExecute(false);
  };

  // Confirmation & Live Execution
  const [confirmExecute, setConfirmExecute] = useState(false);
  const [running, setRunning] = useState(false);
  const [runningOperationKind, setRunningOperationKind] = useState<'shrink' | 'resume' | 'compact' | null>(null);
  const [cancelling, setCancelling] = useState(false);
  const [pausing, setPausing] = useState(false);
  const activeRequestIdRef = useRef<string | null>(null);
  const [liveProgress, setLiveProgress] = useState<ProgressEventPayload | null>(null);
  const [liveLogs, setLiveLogs] = useState<LogEventPayload[]>([]);
  const [showLogs, setShowLogs] = useState(false);
  const [execError, setExecError] = useState<{
    message: string;
    code: string;
    occupyingProcesses?: OccupyingProcessInfo[];
  } | null>(null);
  const [pausedSummary, setPausedSummary] = useState<PausedSummaryPayload | null>(null);
  const [pendingCheckpoint, setPendingCheckpoint] = useState<DiscoveredResumeCheckpoint | null>(null);
  const [pendingRecoveryScan, setPendingRecoveryScan] = useState<RecoveryScanResult | null>(null);
  const [rollingBackCheckpoint, setRollingBackCheckpoint] = useState(false);
  const [rollbackBannerNotice, setRollbackBannerNotice] = useState<string | null>(null);
  const [shrinkResult, setShrinkResult] = useState<ShrinkWorkflowResult | null>(null);
  const [compactResult, setCompactResult] = useState<CompactWorkflowResult | null>(null);

  const anyMutatingBusy = running || detaching || terminatingPid !== null || rollingBackCheckpoint;

  const checkPendingCheckpoint = async (epoch = targetEpochRef.current) => {
    try {
      const scan = await bridge.invoke<RecoveryScanResult>('recoverScan', {
        path: vhdxPath,
        recursive: false,
        restoreDriveLetter: restoreMounts,
        stagingDirectory: stagingDir.trim() || null,
        preserveCheckpointOnCancel: false,
      });
      if (epoch !== targetEpochRef.current) return;
      setPendingRecoveryScan(scan ?? null);
      const list = scan?.resumeCheckpoints;
      if (Array.isArray(list) && list.length > 0) {
        setPendingCheckpoint(list[0]);
      } else {
        setPendingCheckpoint(null);
      }
    } catch {
      if (epoch === targetEpochRef.current) {
        setPendingCheckpoint(null);
        setPendingRecoveryScan(null);
      }
    }
  };

  const loadLockReport = async (useElevatedWorker: boolean, surfaceErrors: boolean, epoch = targetEpochRef.current) => {
    setLockLoading(true);
    if (surfaceErrors) {
      setLockError(null);
    }
    try {
      const report = await bridge.invoke<VhdxLockInspectionReport>('inspectLocks', {
        vhdxOrVolumePath: vhdxPath,
        stagingDirectory: stagingDir.trim() || null,
        useElevatedWorker,
      });
      if (epoch !== targetEpochRef.current) return;
      setLockReport(report);
    } catch (err) {
      if (epoch !== targetEpochRef.current) return;
      if (surfaceErrors) {
        setLockError((err as Error).message);
      } else {
        setLockReport(null);
      }
    } finally {
      if (epoch === targetEpochRef.current) {
        setLockLoading(false);
      }
    }
  };

  const handleTerminateOccupyingProcess = async (processId: number, processName: string, creationTimeFileTime: string) => {
    const trimmedFt = creationTimeFileTime.trim();
    if (anyMutatingBusy || !/^[1-9]\d*$/.test(trimmedFt)) return;
    const epoch = targetEpochRef.current;
    setTerminatingPid(processId);
    setLockError(null);
    setLockNotice(null);
    try {
      const procSnapKey = `${processId}:${trimmedFt}`;
      const snapshotId = lockReport?.terminateConfirmationSnapshots?.[procSnapKey]?.snapshotId ?? null;
      const res = await bridge.invoke<TerminatedProcessOutcome>('terminateProcess', {
        targetVhdxOrVolumePath: vhdxPath,
        processId,
        creationTimeFileTime: trimmedFt,
        expectedProcessName: processName,
        stagingDirectory: stagingDir.trim() || null,
        useElevatedWorker: false,
        confirmationSnapshotId: snapshotId,
      });
      if (epoch !== targetEpochRef.current) return;
      if (res.terminated) {
        setLockNotice(`已结束进程 ${res.processName} (PID ${res.processId})，正在重新扫描卷占用...`);
        await loadLockReport(false, true, epoch);
        if (shrinkPlanEnv) {
          await handlePlanShrink(false, forceDismount);
        } else if (compactPlan) {
          await handlePlanCompact(false, forceDismount);
        }
      } else {
        setLockError(res.statusMessage || `无法结束进程 ${processName} (PID ${processId})`);
      }
    } catch (err) {
      if (epoch === targetEpochRef.current) {
        setLockError((err as Error).message);
      }
    } finally {
      setTerminatingPid(null);
    }
  };

  const handleForceDetachVhdx = async () => {
    if (anyMutatingBusy) return;
    const epoch = targetEpochRef.current;
    setDetaching(true);
    setLockError(null);
    setLockNotice(null);
    try {
      const snapshotId =
        lockReport?.forceDetachConfirmationSnapshot?.snapshotId ??
        lockReport?.detachConfirmationSnapshot?.snapshotId ??
        null;
      const res = await bridge.invoke<DetachWorkflowResult>('detach', {
        vhdxPath,
        forceDismount: true,
        terminateUserProcesses: false,
        stagingDirectory: stagingDir.trim() || null,
        confirmationSnapshotId: snapshotId,
      });
      if (epoch !== targetEpochRef.current) return;
      const disconnectedCount = res.disconnectedProcesses?.length ?? 0;
      setLockNotice(
        `已完成刷盘并强制卸载 VHDX（已断开 ${disconnectedCount} 个占用进程句柄且未杀死宿主进程），现在可直接免 UAC 执行离线 ReFS 原地缩容。`,
      );
      setLockReport(null);
      setForceDismount(false);
      invalidatePlans();
      await runInspect(false);
    } catch (err) {
      if (epoch === targetEpochRef.current) {
        setLockError((err as Error).message);
      }
    } finally {
      setDetaching(false);
    }
  };

  const runInspect = async (attachReadOnly: boolean) => {
    const epoch = targetEpochRef.current;
    setInspectLoading(true);
    setInspectError(null);
    invalidatePlans();
    try {
      const res = await bridge.invoke<InspectEnvelope>('inspect', { vhdxPath, attachReadOnly });
      if (epoch !== targetEpochRef.current) return;
      setInspectEnv(res);
      const currentVirtual = res.report.diskInfo.virtualSizeBytes;
      const vol = res.report.volumes[0];
      const isDevDrive = vol?.devDrive?.isDevDrive === true;
      const minSafe = res.estimatedMinimumSafeVirtualSizeBytes ?? (isDevDrive ? DEV_DRIVE_MIN_BYTES : Math.round(currentVirtual * 0.5));
      const suggested = Math.min(
        Math.max(Math.round(currentVirtual * 0.5), minSafe),
        Math.max(currentVirtual - GIB, Math.round(currentVirtual * 0.8)),
      );
      if (suggested > 0 && suggested < currentVirtual) {
        const gibVal = Math.max(1, Math.round(suggested / GIB));
        setTargetSizeText(`${gibVal}GiB`);
      } else {
        setTargetSizeText('50GiB');
      }
      await checkPendingCheckpoint(epoch);
      if (epoch !== targetEpochRef.current) return;
      if (res.report.wasAlreadyAttached) {
        await loadLockReport(false, false, epoch);
      } else {
        setLockReport(null);
      }
    } catch (err) {
      if (epoch === targetEpochRef.current) {
        setInspectError((err as Error).message);
      }
    } finally {
      if (epoch === targetEpochRef.current) {
        setInspectLoading(false);
      }
    }
  };

  // SR-20: On disk switch, bump monotonic epochs AND immediately clear forceDismount, plans, checkpoints, lockReport, and confirmations!
  useEffect(() => {
    targetEpochRef.current += 1;
    planEpochRef.current += 1;
    setForceDismount(false);
    setInspectEnv(null);
    setPendingCheckpoint(null);
    setPendingRecoveryScan(null);
    setConfirmRollbackBanner(false);
    setLockReport(null);
    setLockError(null);
    setLockNotice(null);
    setShrinkPlanEnv(null);
    setFrozenShrinkSnapshot(null);
    setCompactPlan(null);
    setFrozenCompactSnapshot(null);
    setPlanError(null);
    setConfirmExecute(false);
    setShrinkResult(null);
    setCompactResult(null);
    setExecError(null);
    setPausedSummary(null);
    setRollbackBannerNotice(null);
    setLiveProgress(null);
    setLiveLogs([]);
    void runInspect(false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [vhdxPath]);

  // SR-24: Report ALL mutating operations (shrink/compact/resume/detach/terminate/rollback) to global busy guard!
  useEffect(() => {
    onBusyChange(anyMutatingBusy);
    return () => {
      onBusyChange(false);
    };
  }, [anyMutatingBusy, onBusyChange]);

  const diskInfo = inspectEnv?.report.diskInfo ?? null;
  const primaryVolume = inspectEnv?.report.volumes[0] ?? null;
  const reFsProbe = inspectEnv?.report.reFsInPlaceSummary ?? null;
  const isReFs = primaryVolume?.fileSystem.toUpperCase() === 'REFS' || reFsProbe?.isReFs === true;
  const isDevDrive = primaryVolume?.devDrive?.isDevDrive === true;

  const parsedTarget = useMemo(() => parseSizeInput(targetSizeText), [targetSizeText]);
  const devDriveBelowFloor =
    isDevDrive && !downgradeDevDrive && parsedTarget !== null && parsedTarget.bytes < DEV_DRIVE_MIN_BYTES;

  const sliderMinBytes = useMemo(() => {
    if (!diskInfo) return GIB;
    const minFromVolume = inspectEnv?.estimatedMinimumSafeVirtualSizeBytes ?? Math.min(GIB, Math.floor(diskInfo.virtualSizeBytes * 0.1));
    return Math.min(Math.max(minFromVolume, 512 * 1024 * 1024), Math.max(diskInfo.virtualSizeBytes - GIB, 512 * 1024 * 1024));
  }, [diskInfo, inspectEnv]);

  const sliderMaxBytes = diskInfo ? Math.max(diskInfo.virtualSizeBytes - 1024 * 1024, sliderMinBytes) : 100 * GIB;

  const handlePlanShrink = async (useElevatedWorker: boolean, forceDismountOverride?: boolean) => {
    const effectiveForceDismount = forceDismountOverride ?? forceDismount;
    const tEpoch = targetEpochRef.current;
    planEpochRef.current += 1;
    const pEpoch = planEpochRef.current;

    const capturedParams = {
      vhdxPath,
      targetSizeInput: targetSizeText,
      strategy,
      reclaimExcessMetadataPools: reclaimMetadataPools,
      reclaimFreeLowRegionVhdxBlocks: reclaimLowBlocks,
      verifyContentHashes: verifyHashes,
      keepBackup,
      restoreDriveLetter: restoreMounts,
      downgradeDevDriveToStandardReFs: downgradeDevDrive,
      allowOnlineSource,
      forceDismount: effectiveForceDismount,
      stagingDirectory: stagingDir.trim() || null,
    };

    setPlanLoading(true);
    setPlanError(null);
    setConfirmExecute(false);
    try {
      const res = await bridge.invoke<PlanShrinkEnvelope>('planShrink', {
        ...capturedParams,
        useElevatedWorker,
      });
      // SR-20: Discard stale async plan responses if target disk or form parameters changed while in flight!
      if (tEpoch !== targetEpochRef.current || pEpoch !== planEpochRef.current) return;
      setShrinkPlanEnv(res);
      setFrozenShrinkSnapshot({
        ...capturedParams,
        targetBytes: res.requestedSize.bytes,
        confirmationSnapshotId: res.confirmationSnapshot?.snapshotId ?? null,
      });
      if (res.lockReportWithSnapshots) {
        setLockReport(res.lockReportWithSnapshots);
      } else if (res.plan.lockReport) {
        setLockReport(res.plan.lockReport);
      }
    } catch (err) {
      if (tEpoch !== targetEpochRef.current || pEpoch !== planEpochRef.current) return;
      setPlanError((err as Error).message);
      setShrinkPlanEnv(null);
      setFrozenShrinkSnapshot(null);
    } finally {
      if (tEpoch === targetEpochRef.current && pEpoch === planEpochRef.current) {
        setPlanLoading(false);
      }
    }
  };

  const handlePlanCompact = async (useElevatedWorker: boolean, forceDismountOverride?: boolean) => {
    const effectiveForceDismount = forceDismountOverride ?? forceDismount;
    const tEpoch = targetEpochRef.current;
    planEpochRef.current += 1;
    const pEpoch = planEpochRef.current;

    const capturedParams = {
      vhdxPath,
      reTrimBeforeCompact,
      zeroScan,
      forceDismount: effectiveForceDismount,
    };

    setPlanLoading(true);
    setPlanError(null);
    setConfirmExecute(false);
    try {
      const res = await bridge.invoke<CompactPlan>('planCompact', {
        ...capturedParams,
        useElevatedWorker,
      });
      if (tEpoch !== targetEpochRef.current || pEpoch !== planEpochRef.current) return;
      setCompactPlan(res);
      setFrozenCompactSnapshot({
        ...capturedParams,
        confirmationSnapshotId: res.confirmationSnapshot?.snapshotId ?? null,
      });
      if (res.lockReport) {
        setLockReport(res.lockReport);
      }
    } catch (err) {
      if (tEpoch !== targetEpochRef.current || pEpoch !== planEpochRef.current) return;
      setPlanError((err as Error).message);
      setCompactPlan(null);
      setFrozenCompactSnapshot(null);
    } finally {
      if (tEpoch === targetEpochRef.current && pEpoch === planEpochRef.current) {
        setPlanLoading(false);
      }
    }
  };

  const handleToggleForceDismount = (checked: boolean, autoRefreshPlan: boolean) => {
    setForceDismount(checked);
    invalidatePlans();
    if (autoRefreshPlan) {
      if (mode === 'shrink' && parsedTarget) {
        void handlePlanShrink(false, checked);
      } else if (mode === 'compact') {
        void handlePlanCompact(false, checked);
      }
    }
  };

  const handleExecuteShrink = async () => {
    // SR-20: Execute STRICTLY using the immutable frozen confirmation snapshot matching current target!
    const snapshot = frozenShrinkSnapshot;
    if (!snapshot || snapshot.vhdxPath !== vhdxPath) {
      setExecError({
        code: 'CONFIRMATION_SNAPSHOT_DRIFT',
        message: '目标磁盘或参数在确认后发生了变化，请重新运行 Dry-Run 预检后再执行。',
      });
      invalidatePlans();
      return;
    }

    const reqId = `shrink-${Date.now()}`;
    activeRequestIdRef.current = reqId;
    // One-time snapshot consumption: clear frozen snapshot immediately so UI cannot replay it (SR-20)!
    setFrozenShrinkSnapshot(null);
    setRunning(true);
    setRunningOperationKind('shrink');
    setCancelling(false);
    setPausing(false);
    setConfirmExecute(false);
    setExecError(null);
    setPausedSummary(null);
    setRollbackBannerNotice(null);
    setShrinkResult(null);
    setLiveProgress(null);
    setLiveLogs([]);

    try {
      const res = await bridge.invoke<ShrinkWorkflowResult>(
        'shrink',
        {
          vhdxPath: snapshot.vhdxPath,
          targetSizeInput: snapshot.targetSizeInput,
          strategy: snapshot.strategy,
          reclaimExcessMetadataPools: snapshot.reclaimExcessMetadataPools,
          reclaimFreeLowRegionVhdxBlocks: snapshot.reclaimFreeLowRegionVhdxBlocks,
          verifyContentHashes: snapshot.verifyContentHashes,
          keepBackup: snapshot.keepBackup,
          restoreDriveLetter: snapshot.restoreDriveLetter,
          downgradeDevDriveToStandardReFs: snapshot.downgradeDevDriveToStandardReFs,
          allowOnlineSource: snapshot.allowOnlineSource,
          forceDismount: snapshot.forceDismount,
          stagingDirectory: snapshot.stagingDirectory,
          confirmationSnapshotId: snapshot.confirmationSnapshotId,
        },
        {
          requestId: reqId,
          onProgress: (p) => setLiveProgress(p),
          onLog: (l) => setLiveLogs((prev) => [...prev, l]),
        },
      );
      setShrinkResult(res);
      await runInspect(false);
    } catch (err) {
      const be = err as BridgeError;
      if (be.errorCode === 'PAUSED') {
        const data = (be.data as PausedSummaryPayload | undefined) ?? {
          checkpointPath: `${vhdxPath}.shrink-resume.json`,
          vhdxPath,
          phase: 'stage1RelocatingContainers',
          completedContainers: liveProgress?.filesProcessed ?? 0,
          totalContainers: liveProgress?.totalFiles ?? 0,
          stage2CompletedBlocks: 0,
          stage2TotalBlocks: 0,
          message: be.message,
        };
        setPausedSummary(data);
        await checkPendingCheckpoint();
      } else {
        setExecError({
          message: be.message,
          code: be.errorCode ?? 'EXECUTION_FAILED',
          occupyingProcesses: be.occupyingProcesses,
        });
      }
    } finally {
      activeRequestIdRef.current = null;
      setRunning(false);
      setRunningOperationKind(null);
      setCancelling(false);
      setPausing(false);
    }
  };

  const handleResumePendingCheckpoint = async (checkpointPathOverride?: string) => {
    const targetCheckpoint = checkpointPathOverride ?? pendingCheckpoint?.checkpointPath ?? pausedSummary?.checkpointPath;
    if (!targetCheckpoint || running) return;

    const reqId = `resume-${Date.now()}`;
    activeRequestIdRef.current = reqId;
    setRunning(true);
    setRunningOperationKind('resume');
    setCancelling(false);
    setPausing(false);
    setExecError(null);
    setPausedSummary(null);
    setRollbackBannerNotice(null);
    setShrinkResult(null);
    setLiveProgress(null);
    setLiveLogs([]);

    try {
      const resumeSnapshotId = pendingRecoveryScan?.resumeConfirmationSnapshots?.[targetCheckpoint]?.snapshotId ?? null;
      const res = await bridge.invoke<ShrinkWorkflowResult>(
        'resume',
        {
          checkpointOrVhdxPath: targetCheckpoint,
          restoreDriveLetter: restoreMounts,
          stagingDirectory: stagingDir.trim() || null,
          confirmationSnapshotId: resumeSnapshotId,
        },
        {
          requestId: reqId,
          onProgress: (p) => setLiveProgress(p),
          onLog: (l) => setLiveLogs((prev) => [...prev, l]),
        },
      );
      setShrinkResult(res);
      setPendingCheckpoint(null);
      await runInspect(false);
    } catch (err) {
      const be = err as BridgeError;
      if (be.errorCode === 'PAUSED') {
        const data = (be.data as PausedSummaryPayload | undefined) ?? {
          checkpointPath: targetCheckpoint,
          vhdxPath,
          phase: 'stage1RelocatingContainers',
          completedContainers: liveProgress?.filesProcessed ?? 0,
          totalContainers: liveProgress?.totalFiles ?? 0,
          stage2CompletedBlocks: 0,
          stage2TotalBlocks: 0,
          message: be.message,
        };
        setPausedSummary(data);
        await checkPendingCheckpoint();
      } else {
        setExecError({
          message: be.message,
          code: be.errorCode ?? 'RESUME_FAILED',
          occupyingProcesses: be.occupyingProcesses,
        });
        await checkPendingCheckpoint();
      }
    } finally {
      activeRequestIdRef.current = null;
      setRunning(false);
      setRunningOperationKind(null);
      setCancelling(false);
      setPausing(false);
    }
  };

  const isPendingIsolationAnchorRestore = Boolean(
    pendingCheckpoint &&
      pendingCheckpoint.phase === 'stage1IsolatingTarget' &&
      pendingCheckpoint.canRollback &&
      !pendingCheckpoint.needsManualReview &&
      (!pendingCheckpoint.undoJournalPath?.trim() ||
        !(pendingRecoveryScan?.undoJournals ?? []).some(
          (u) =>
            u.journalPath.toLowerCase() === pendingCheckpoint.undoJournalPath!.trim().toLowerCase() && u.needsRollback,
        )),
  );

  const canTriggerPendingRollbackOrRestore = Boolean(
    pendingCheckpoint &&
      pendingCheckpoint.canRollback &&
      (isPendingIsolationAnchorRestore || Boolean(pendingCheckpoint.undoJournalPath?.trim())),
  );

  const handleRollbackPendingCheckpoint = async () => {
    if (!pendingCheckpoint || anyMutatingBusy) return;
    const undoPath = pendingCheckpoint.undoJournalPath?.trim() ?? '';
    if (!isPendingIsolationAnchorRestore && !undoPath) return;

    setRollingBackCheckpoint(true);
    setConfirmRollbackBanner(false);
    setExecError(null);
    setPausedSummary(null);
    try {
      const recoverySnapshotId = pendingRecoveryScan?.recoveryConfirmationSnapshot?.snapshotId ?? null;
      if (isPendingIsolationAnchorRestore) {
        // R2-02 Web isolation anchor seam: invoke dedicated restoreIsolationAnchor with restoreIsolatedCheckpoint manifest!
        await bridge.invoke<RecoveryActionResult>('restoreIsolationAnchor', {
          path: pendingCheckpoint.checkpointPath,
          recursive: false,
          rollback: true,
          cleanupStaging: false,
          deleteJournal: true,
          confirmationSnapshotId: recoverySnapshotId,
          approvedManifest: {
            approvedItems: [
              {
                path: pendingCheckpoint.checkpointPath,
                approvedAction: 'restoreIsolatedCheckpoint',
                artifactFileIdentity: pendingCheckpoint.artifactFileIdentity ?? null,
                transactionId: pendingCheckpoint.transactionId ?? null,
                targetPath: pendingCheckpoint.vhdxPath,
                targetFileIdentity: pendingCheckpoint.targetFileIdentity ?? null,
              },
            ],
          },
        });
        setRollbackBannerNotice(`已恢复隔离锚点原始文件名（${pendingCheckpoint.vhdxPath}）并清理未使用的锚点记录。`);
      } else {
        const matchedUndo = pendingRecoveryScan?.undoJournals?.find(
          (u) => u.journalPath.toLowerCase() === undoPath.toLowerCase(),
        );
        const res = await bridge.invoke<RecoveryActionResult>('recoverApply', {
          path: undoPath,
          recursive: false,
          rollback: true,
          cleanupStaging: false,
          deleteJournal: true,
          confirmationSnapshotId: recoverySnapshotId,
          approvedManifest: {
            approvedUndoJournalPaths: [undoPath],
            approvedItems: [
              {
                path: undoPath,
                approvedAction: 'rollbackUndoJournal',
                artifactFileIdentity: matchedUndo?.artifactFileIdentity ?? null,
                transactionId: matchedUndo?.transactionId ?? pendingCheckpoint.transactionId ?? null,
                targetPath: matchedUndo?.targetVhdxPath ?? pendingCheckpoint.vhdxPath,
                targetFileIdentity: matchedUndo?.targetFileIdentity ?? pendingCheckpoint.targetFileIdentity ?? null,
              },
            ],
          },
        });
        const count = res.rolledBackUndoJournals?.length ?? 0;
        setRollbackBannerNotice(
          count > 0
            ? `已放弃断点并原子回滚原盘（已重放 ${count} 份撤销日志并清理断点文件）。`
            : '回滚操作已执行。',
        );
      }
      setPendingCheckpoint(null);
      await runInspect(false);
    } catch (err) {
      const be = err as BridgeError;
      setExecError({
        message: be.message,
        code: be.errorCode ?? 'ROLLBACK_FAILED',
        occupyingProcesses: be.occupyingProcesses,
      });
    } finally {
      setRollingBackCheckpoint(false);
    }
  };

  const handleExecuteCompact = async () => {
    // SR-20: Execute STRICTLY using frozen compact confirmation snapshot!
    const snapshot = frozenCompactSnapshot;
    if (!snapshot || snapshot.vhdxPath !== vhdxPath) {
      setExecError({
        code: 'CONFIRMATION_SNAPSHOT_DRIFT',
        message: '目标磁盘或压缩选项在确认后发生了变化，请重新运行 Dry-Run 压缩预检后再执行。',
      });
      invalidatePlans();
      return;
    }

    const reqId = `compact-${Date.now()}`;
    activeRequestIdRef.current = reqId;
    // One-time snapshot consumption: clear frozen snapshot immediately so UI cannot replay it (SR-20)!
    setFrozenCompactSnapshot(null);
    setRunning(true);
    setRunningOperationKind('compact');
    setCancelling(false);
    setPausing(false);
    setConfirmExecute(false);
    setExecError(null);
    setPausedSummary(null);
    setCompactResult(null);
    setLiveProgress(null);
    setLiveLogs([]);

    try {
      const res = await bridge.invoke<CompactWorkflowResult>(
        'compact',
        {
          vhdxPath: snapshot.vhdxPath,
          reTrimBeforeCompact: snapshot.reTrimBeforeCompact,
          zeroScan: snapshot.zeroScan,
          forceDismount: snapshot.forceDismount,
          confirmationSnapshotId: snapshot.confirmationSnapshotId,
        },
        {
          requestId: reqId,
          onProgress: (p) => setLiveProgress(p),
          onLog: (l) => setLiveLogs((prev) => [...prev, l]),
        },
      );
      setCompactResult(res);
      await runInspect(false);
    } catch (err) {
      const be = err as BridgeError;
      setExecError({
        message: be.message,
        code: be.errorCode ?? 'EXECUTION_FAILED',
        occupyingProcesses: be.occupyingProcesses,
      });
    } finally {
      activeRequestIdRef.current = null;
      setRunning(false);
      setRunningOperationKind(null);
      setCancelling(false);
      setPausing(false);
    }
  };

  const handleCancelRunning = async () => {
    const reqId = activeRequestIdRef.current;
    if (!reqId || cancelling) return;
    setCancelling(true);
    try {
      await bridge.cancel(reqId);
    } catch {
      // Pipe closing during cancel is expected.
    }
  };

  const handlePauseRunning = async () => {
    const reqId = activeRequestIdRef.current;
    if (!reqId || pausing || cancelling) return;
    setPausing(true);
    try {
      await bridge.pause(reqId);
    } catch {
      setPausing(false);
    }
  };

  const handlePickStagingDir = async () => {
    try {
      const res = await bridge.invoke<{ path: string | null }>('pickDirectory', { initialDirectory: stagingDir || null });
      if (res.path) {
        setStagingDir(res.path);
        invalidatePlans();
      }
    } catch {
      // Ignore user cancellation
    }
  };

  // Visual capacity ruler percentages
  const rulerMetrics = useMemo(() => {
    if (!diskInfo || diskInfo.virtualSizeBytes <= 0) return null;
    const total = diskInfo.virtualSizeBytes;
    const usedBytes = primaryVolume?.usedBytes ?? 0;
    const minSafeBytes = inspectEnv?.estimatedMinimumSafeVirtualSizeBytes ?? 0;
    const targetBytes = parsedTarget?.bytes ?? 0;

    return {
      usedPct: clampPercent((usedBytes / total) * 100),
      minSafePct: clampPercent((minSafeBytes / total) * 100),
      devDriveFloorPct: isDevDrive ? clampPercent((DEV_DRIVE_MIN_BYTES / total) * 100) : null,
      targetPct: clampPercent((targetBytes / total) * 100),
      hostPct: clampPercent((diskInfo.hostFileSizeBytes / total) * 100),
    };
  }, [diskInfo, primaryVolume, inspectEnv, parsedTarget, isDevDrive]);

  // For Dry-Run execution gating: ELEVATION_REQUIRED alone does NOT block launching the elevated worker!
  const shrinkHardBlockers = useMemo(
    () => (shrinkPlanEnv?.plan.blockers ?? []).filter((b) => b.code !== 'ELEVATION_REQUIRED'),
    [shrinkPlanEnv],
  );
  const compactHardBlockers = useMemo(
    () => (compactPlan?.blockers ?? []).filter((b) => b.code !== 'ELEVATION_REQUIRED'),
    [compactPlan],
  );

  const canRunShrink = Boolean(shrinkPlanEnv && frozenShrinkSnapshot && frozenShrinkSnapshot.vhdxPath === vhdxPath) && shrinkHardBlockers.length === 0 && !anyMutatingBusy;
  const canRunCompact = Boolean(compactPlan && frozenCompactSnapshot && frozenCompactSnapshot.vhdxPath === vhdxPath) && compactHardBlockers.length === 0 && !anyMutatingBusy;

  return (
    <div className="space-y-4">
      {/* Top breadcrumb & quick actions */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <button
          type="button"
          onClick={onBack}
          disabled={anyMutatingBusy}
          className="inline-flex items-center gap-1.5 rounded-md fluent-subtle px-2.5 py-1.5 text-xs font-medium hover:opacity-85 disabled:opacity-40 cursor-pointer"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          返回发现列表
        </button>

        <div className="flex items-center gap-2">
          {inspectEnv && inspectEnv.report.volumes.length === 0 && (
            <button
              type="button"
              onClick={() => runInspect(true)}
              disabled={inspectLoading || running}
              className="inline-flex items-center gap-1.5 rounded-md bg-amber-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-amber-700 disabled:opacity-50 cursor-pointer"
            >
              <ShieldAlert className="h-3.5 w-3.5" />
              提权深度探测（只读挂载）
            </button>
          )}
          <button
            type="button"
            onClick={() => runInspect(false)}
            disabled={inspectLoading || running}
            className="inline-flex items-center gap-1.5 rounded-md fluent-subtle px-2.5 py-1.5 text-xs hover:opacity-85 disabled:opacity-50 cursor-pointer"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${inspectLoading ? 'animate-spin' : ''}`} />
            刷新信息
          </button>
        </div>
      </div>

      {inspectError && (
        <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-3 text-xs text-red-700 dark:text-red-300 flex items-center gap-2">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>{inspectError}</span>
        </div>
      )}

      {/* VHDX & Volume detail header card */}
      {diskInfo && inspectEnv && (
        <div className="fluent-card p-4 space-y-3">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="space-y-1 min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <HardDrive className="h-4 w-4 text-[var(--accent)]" />
                <span className="font-semibold text-base">
                  {primaryVolume?.label ? `${primaryVolume.label} · ` : ''}
                  {diskInfo.path.split('\\').pop()}
                </span>
                {primaryVolume ? (
                  <span className="rounded px-1.5 py-0.5 text-[11px] font-medium bg-sky-500/15 text-sky-700 dark:text-sky-300">
                    {primaryVolume.fileSystem}
                  </span>
                ) : reFsProbe?.isReFs ? (
                  <span className="rounded px-1.5 py-0.5 text-[11px] font-medium bg-sky-500/15 text-sky-700 dark:text-sky-300">
                    ReFS {reFsProbe.version ?? '3.14'} (离线只读探测)
                  </span>
                ) : null}
                {reFsProbe?.supportsInPlaceShrink && (
                  <span className="rounded px-1.5 py-0.5 text-[11px] font-medium bg-teal-500/15 text-teal-700 dark:text-teal-300">
                    支持原地缩容
                  </span>
                )}
                {isDevDrive && (
                  <span className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-medium bg-emerald-500/15 text-emerald-700 dark:text-emerald-300">
                    <ShieldCheck className="h-3 w-3" />
                    Dev Drive · {primaryVolume?.devDrive?.isTrusted ? '已信任' : '未信任'}
                  </span>
                )}
                {inspectEnv.report.autoAttachEntry && (
                  <span className="rounded px-1.5 py-0.5 text-[11px] bg-indigo-500/15 text-indigo-700 dark:text-indigo-300">
                    开机自动挂载
                  </span>
                )}
              </div>
              <div className="font-mono-data text-xs text-[var(--text-secondary)] break-all">{diskInfo.path}</div>
            </div>

            <button
              type="button"
              onClick={() => bridge.invoke('revealInExplorer', { path: diskInfo.path }).catch(() => {})}
              className="inline-flex items-center gap-1 rounded-md fluent-subtle px-2.5 py-1.5 text-xs hover:opacity-85 cursor-pointer"
            >
              <ExternalLink className="h-3.5 w-3.5" />
              资源管理器定位
            </button>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 text-xs">
            <MetricTile label="虚拟上限容量" value={formatBytes(diskInfo.virtualSizeBytes)} sub={`${diskInfo.format} · ${diskInfo.allocationType}`} />
            <MetricTile label="宿主机文件占用" value={formatBytes(diskInfo.hostFileSizeBytes)} sub={`块大小 ${formatBytes(diskInfo.blockSizeBytes)}`} />
            <MetricTile
              label="卷内已用 / 可用"
              value={primaryVolume ? formatBytes(primaryVolume.usedBytes) : '需深度探测'}
              sub={primaryVolume ? `剩余 ${formatBytes(primaryVolume.freeBytes)}` : '未挂载卷'}
            />
            <MetricTile
              label="估算最小安全收缩"
              value={
                inspectEnv.estimatedMinimumSafeVirtualSizeBytes
                  ? formatBytes(inspectEnv.estimatedMinimumSafeVirtualSizeBytes)
                  : '待探测'
              }
              sub={`扇区 ${diskInfo.logicalSectorSizeBytes}B / ${diskInfo.physicalSectorSizeBytes}B`}
            />
          </div>

          <div className="flex flex-wrap items-center gap-x-5 gap-y-1 text-[11px] text-[var(--text-secondary)] font-mono-data">
            <span>GUID: {diskInfo.identifier}</span>
            <span>挂载状态: {inspectEnv.report.wasAlreadyAttached ? `已挂载 (${inspectEnv.report.physicalDrivePath})` : '未挂载'}</span>
            {primaryVolume && primaryVolume.mountPaths.length > 0 && (
              <span>挂载点: {primaryVolume.mountPaths.join(', ')}</span>
            )}
          </div>
        </div>
      )}

      {lockNotice && (
        <div className="rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-700 dark:text-emerald-300 flex items-center gap-2">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span>{lockNotice}</span>
        </div>
      )}

      {lockError && (
        <div className="rounded-lg border border-red-500/35 bg-red-500/10 px-4 py-3 text-xs text-red-700 dark:text-red-300 flex items-center gap-2">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>{lockError}</span>
        </div>
      )}

      {/* Top-level Volume Occupancy & Handle Diagnostics Panel (visible whenever VHDX is attached or lock report exists) */}
      {inspectEnv && (inspectEnv.report.wasAlreadyAttached || lockReport) && (
        <OccupancyDiagnosticsPanel
          title="实时卷占用与句柄诊断"
          targetPath={vhdxPath}
          lockReport={lockReport}
          loading={lockLoading}
          detaching={detaching}
          busy={anyMutatingBusy}
          terminatingPid={terminatingPid}
          onRescan={(elevated) => void loadLockReport(elevated, true)}
          onTerminateProcess={(pid, name, ct) => void handleTerminateOccupyingProcess(pid, name, ct)}
          onForceDetach={() => void handleForceDetachVhdx()}
        />
      )}

      {/* RESUMABLE CHECKPOINT BANNER (when .shrink-resume.json exists for this VHDX) */}
      {pendingCheckpoint && (
        <div className="rounded-lg border border-sky-500/40 bg-sky-500/10 p-4 space-y-2.5 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-semibold text-sm text-sky-800 dark:text-sky-200">
                检测到未完成的原地缩容断点
              </span>
              <span className="rounded px-1.5 py-0.5 text-[11px] font-medium bg-sky-500/20 text-sky-800 dark:text-sky-200">
                {formatResumePhase(pendingCheckpoint.phase)}
              </span>
              <span
                className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-medium ${
                  pendingCheckpoint.fingerprintMatches
                    ? 'bg-emerald-500/20 text-emerald-700 dark:text-emerald-300'
                    : 'bg-red-500/20 text-red-700 dark:text-red-300'
                }`}
              >
                {pendingCheckpoint.fingerprintMatches ? (
                  <ShieldCheck className="h-3 w-3" />
                ) : (
                  <AlertTriangle className="h-3 w-3" />
                )}
                {pendingCheckpoint.fingerprintMatches ? 'VHDX 指纹一致' : 'VHDX 指纹不匹配'}
              </span>
            </div>
            <span className="font-mono-data text-[11px] text-[var(--text-secondary)]">
              目标容量：{formatBytes(pendingCheckpoint.targetVirtualDiskSizeBytes)}
            </span>
          </div>

          <div className="space-y-1">
            <div className="flex items-center justify-between font-mono-data text-[11px]">
              <span>
                {pendingCheckpoint.phase === 'stage2CompactingHost'
                  ? `已完成宿主机块：${pendingCheckpoint.stage2CompletedBlocks}/${pendingCheckpoint.stage2TotalBlocks}`
                  : `已完成高区容器：${pendingCheckpoint.completedContainers}/${pendingCheckpoint.totalContainers}`}
              </span>
              <span>
                {pendingCheckpoint.totalSteps > 0
                  ? `${clampPercent((pendingCheckpoint.completedSteps / pendingCheckpoint.totalSteps) * 100).toFixed(1)}%`
                  : '0.0%'}
              </span>
            </div>
            <div className="h-2 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-neutral-700">
              <div
                className="h-full bg-[var(--accent)] transition-all"
                style={{
                  width: `${
                    pendingCheckpoint.totalSteps > 0
                      ? clampPercent((pendingCheckpoint.completedSteps / pendingCheckpoint.totalSteps) * 100)
                      : 0
                  }%`,
                }}
              />
            </div>
          </div>

          <div className="text-[var(--text-secondary)]">{pendingCheckpoint.diagnosticMessage}</div>
          <div className="flex flex-wrap items-center gap-2 pt-0.5">
            <button
              type="button"
              disabled={!pendingCheckpoint.canResume || running || rollingBackCheckpoint}
              onClick={() => handleResumePendingCheckpoint()}
              className="inline-flex items-center gap-1.5 rounded-md bg-[var(--accent)] px-3.5 py-1.5 text-xs font-medium text-white hover:opacity-90 disabled:opacity-40 cursor-pointer"
            >
              <Play className="h-3.5 w-3.5" />
              断点续跑 (Resume)
            </button>

            {canTriggerPendingRollbackOrRestore && (
              <button
                type="button"
                disabled={anyMutatingBusy}
                onClick={() => setConfirmRollbackBanner(true)}
                className="inline-flex items-center gap-1.5 rounded-md bg-amber-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-amber-700 disabled:opacity-40 cursor-pointer"
              >
                {rollingBackCheckpoint ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <RotateCcw className="h-3.5 w-3.5" />
                )}
                {isPendingIsolationAnchorRestore ? '恢复隔离锚点原名 (Restore Anchor)' : '放弃并回滚原盘 (Rollback)'}
              </button>
            )}
          </div>

          {confirmRollbackBanner && canTriggerPendingRollbackOrRestore && (
            <div className="rounded-lg border border-amber-500/45 bg-amber-500/10 p-3 space-y-2 text-xs">
              <div className="font-semibold text-amber-800 dark:text-amber-200 flex items-center gap-1.5">
                <ShieldAlert className="h-4 w-4 shrink-0" />
                {isPendingIsolationAnchorRestore
                  ? '二次确认：撤销隔离锚点并恢复原始文件名？'
                  : '二次确认：放弃断点并原子回滚原盘？'}
              </div>
              <div className="font-mono-data text-[11px] space-y-0.5 break-all">
                <div>目标磁盘：{pendingCheckpoint.vhdxPath}</div>
                {isPendingIsolationAnchorRestore ? (
                  <>
                    <div>隔离工作文件：{pendingCheckpoint.isolatedWorkingVhdxPath ?? pendingCheckpoint.vhdxPath}</div>
                    <div>锚点检查点：{pendingCheckpoint.checkpointPath}（0 字节改写）</div>
                  </>
                ) : (
                  <div>撤销日志：{pendingCheckpoint.undoJournalPath}</div>
                )}
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={anyMutatingBusy}
                  onClick={handleRollbackPendingCheckpoint}
                  className="inline-flex items-center gap-1.5 rounded-md bg-amber-600 px-3 py-1 text-xs font-medium text-white hover:bg-amber-700 disabled:opacity-40 cursor-pointer"
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  {isPendingIsolationAnchorRestore ? '确认恢复原始文件名' : '确认回滚原盘'}
                </button>
                <button
                  type="button"
                  onClick={() => setConfirmRollbackBanner(false)}
                  className="rounded-md fluent-card px-2.5 py-1 text-xs cursor-pointer"
                >
                  取消
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      {rollbackBannerNotice && (
        <div className="rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-700 dark:text-emerald-300 flex items-center gap-2">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span>{rollbackBannerNotice}</span>
        </div>
      )}

      {/* Mode Switcher Tabs */}
      {diskInfo && (
        <div className="flex items-center gap-2 border-b border-[var(--border-subtle)] pb-2">
          <button
            type="button"
            disabled={running}
            onClick={() => {
              setMode('shrink');
              setConfirmExecute(false);
              setPlanError(null);
            }}
            className={`rounded-md px-3.5 py-1.5 text-xs font-medium transition cursor-pointer ${
              mode === 'shrink'
                ? 'bg-[var(--accent)] text-white'
                : 'fluent-subtle text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
            }`}
          >
            Shrink 真正缩容（虚拟容量 + 物理体积）
          </button>
          <button
            type="button"
            disabled={running}
            onClick={() => {
              setMode('compact');
              setConfirmExecute(false);
              setPlanError(null);
            }}
            className={`rounded-md px-3.5 py-1.5 text-xs font-medium transition cursor-pointer ${
              mode === 'compact'
                ? 'bg-[var(--accent)] text-white'
                : 'fluent-subtle text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
            }`}
          >
            Compact 原地压缩（无 Hyper-V 回收宿主机空闲块）
          </button>
        </div>
      )}

      {/* SHRINK PANEL */}
      {diskInfo && mode === 'shrink' && (
        <div className="fluent-card p-4 space-y-4">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label htmlFor="target-size-input" className="text-xs font-semibold">
                目标虚拟容量（支持 GiB/G 二进制 与 GB 十进制）
              </label>
              <div className="flex flex-wrap items-center gap-1.5">
                {isDevDrive && (
                  <PresetChip
                    label="50 GiB (Dev Drive 下限)"
                    onClick={() => {
                      setTargetSizeText('50GiB');
                      invalidatePlans();
                    }}
                  />
                )}
                {inspectEnv?.estimatedMinimumSafeVirtualSizeBytes &&
                  inspectEnv.estimatedMinimumSafeVirtualSizeBytes < diskInfo.virtualSizeBytes && (
                    <PresetChip
                      label={`最小安全值 (${Math.ceil(inspectEnv.estimatedMinimumSafeVirtualSizeBytes / GIB)} GiB)`}
                      onClick={() => {
                        setTargetSizeText(`${Math.ceil(inspectEnv.estimatedMinimumSafeVirtualSizeBytes! / GIB)}GiB`);
                        invalidatePlans();
                      }}
                    />
                  )}
                <PresetChip
                  label="50%"
                  onClick={() => {
                    setTargetSizeText(`${Math.max(1, Math.round((diskInfo.virtualSizeBytes * 0.5) / GIB))}GiB`);
                    invalidatePlans();
                  }}
                />
                <PresetChip
                  label="75%"
                  onClick={() => {
                    setTargetSizeText(`${Math.max(1, Math.round((diskInfo.virtualSizeBytes * 0.75) / GIB))}GiB`);
                    invalidatePlans();
                  }}
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <input
                id="target-size-input"
                type="text"
                value={targetSizeText}
                onChange={(e) => {
                  setTargetSizeText(e.target.value);
                  invalidatePlans();
                }}
                disabled={anyMutatingBusy}
                placeholder="例如 50GiB、120G"
                className="font-mono-data w-44 rounded-md border border-[var(--border-subtle)] bg-transparent px-3 py-1.5 text-sm font-medium focus:outline-none focus:ring-2 focus:ring-[var(--accent)]/40"
              />

              <input
                type="range"
                aria-label="目标容量滑块"
                min={sliderMinBytes}
                max={sliderMaxBytes}
                step={GIB}
                value={Math.min(Math.max(parsedTarget?.bytes ?? sliderMinBytes, sliderMinBytes), sliderMaxBytes)}
                onChange={(e) => {
                  const v = Number(e.target.value);
                  setTargetSizeText(`${bytesToGiB(v)}GiB`);
                  invalidatePlans();
                }}
                disabled={anyMutatingBusy || sliderMaxBytes <= sliderMinBytes}
                className="flex-1 min-w-[200px] accent-[var(--accent)]"
              />
            </div>

            {parsedTarget ? (
              <div className="text-[11px] text-[var(--text-secondary)]">
                解析结果：<strong className="font-mono-data text-[var(--text-primary)]">{formatBytes(parsedTarget.bytes)}</strong>
                {parsedTarget.isDecimalUnit && (
                  <span className="ml-2 text-amber-600 dark:text-amber-400">
                    （注意：{parsedTarget.unit} 为十进制 1000 进制单位，不等于二进制 GiB）
                  </span>
                )}
              </div>
            ) : (
              <div className="text-[11px] text-red-600 dark:text-red-400">
                容量格式无效。示例：50GiB、120G、512MiB、1.5T。
              </div>
            )}

            {/* Visual Space Ruler */}
            {rulerMetrics && (
              <div className="pt-2 space-y-1.5">
                <div className="relative h-4 w-full rounded-md bg-slate-200 dark:bg-neutral-700 overflow-hidden">
                  {/* Host physical size */}
                  <div
                    className="absolute inset-y-0 left-0 bg-amber-400/50"
                    style={{ width: `${rulerMetrics.hostPct}%` }}
                    title={`宿主机占用: ${formatBytes(diskInfo.hostFileSizeBytes)}`}
                  />
                  {/* Used data */}
                  <div
                    className="absolute inset-y-0 left-0 bg-blue-500"
                    style={{ width: `${rulerMetrics.usedPct}%` }}
                    title={`卷内已用: ${formatBytes(primaryVolume?.usedBytes)}`}
                  />
                  {/* Dev Drive 50 GiB redline */}
                  {rulerMetrics.devDriveFloorPct !== null && rulerMetrics.devDriveFloorPct < 100 && (
                    <div
                      className="absolute inset-y-0 w-0.5 bg-red-500 z-10"
                      style={{ left: `${rulerMetrics.devDriveFloorPct}%` }}
                      title="Windows Dev Drive 最小 50 GiB 红线"
                    />
                  )}
                  {/* Selected target marker */}
                  {parsedTarget && (
                    <div
                      className="absolute inset-y-0 w-1 bg-emerald-500 z-20"
                      style={{ left: `${rulerMetrics.targetPct}%` }}
                      title={`目标虚拟容量: ${formatBytes(parsedTarget.bytes)}`}
                    />
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-4 text-[11px] text-[var(--text-secondary)]">
                  <span className="inline-flex items-center gap-1">
                    <span className="h-2 w-2 rounded-full bg-blue-500" /> 卷内已用
                  </span>
                  <span className="inline-flex items-center gap-1">
                    <span className="h-2 w-2 rounded-full bg-amber-400" /> 宿主机占用
                  </span>
                  {isDevDrive && (
                    <span className="inline-flex items-center gap-1 text-red-600 dark:text-red-400">
                      <span className="h-2 w-2 rounded-full bg-red-500" /> Dev Drive 50 GiB 红线
                    </span>
                  )}
                  <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                    <span className="h-2 w-2 rounded-full bg-emerald-500" /> 目标虚拟容量
                  </span>
                </div>
              </div>
            )}

            {/* Dev Drive < 50 GiB explicit guidance */}
            {devDriveBelowFloor && (
              <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs space-y-2">
                <div className="font-semibold text-amber-700 dark:text-amber-300 flex items-center gap-1.5">
                  <AlertTriangle className="h-4 w-4" />
                  Windows 强制 Dev Drive 最小容量为 50 GiB
                </div>
                <p className="text-[var(--text-secondary)]">
                  你选择的目标容量低于 50 GiB。可调整目标至 ≥ 50 GiB，或勾选下方选项降级重建为普通 ReFS 卷以突破 50 GiB 限制：
                </p>
                <label className="inline-flex items-center gap-2 font-medium cursor-pointer">
                  <input
                    type="checkbox"
                    checked={downgradeDevDrive}
                    onChange={(e) => {
                      setDowngradeDevDrive(e.target.checked);
                      invalidatePlans();
                    }}
                  />
                  降级为普通 ReFS 卷（--downgrade-devdrive）
                </label>
              </div>
            )}
          </div>

          {/* Collapsible Advanced Options */}
          <div className="border-t border-[var(--border-subtle)] pt-3">
            <button
              type="button"
              onClick={() => setShowAdvanced((v) => !v)}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
            >
              {showAdvanced ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
              <SlidersHorizontal className="h-3.5 w-3.5" />
              高级选项（策略 / 暂存目录 / 校验 / 备份）
            </button>

            {showAdvanced && (
              <div className="mt-3 grid grid-cols-1 md:grid-cols-2 gap-3 text-xs fluent-subtle p-3.5">
                <div className="space-y-1">
                  <label htmlFor="shrink-strategy-select" className="font-medium block">收缩策略</label>
                  <select
                    id="shrink-strategy-select"
                    value={strategy}
                    onChange={(e) => {
                      setStrategy(e.target.value as ShrinkStrategyOption);
                      invalidatePlans();
                    }}
                    className="w-full rounded border border-[var(--border-subtle)] bg-[var(--surface-card)] px-2.5 py-1.5 text-xs"
                  >
                    <option value="auto">自动推荐（优先 ReFS 3.14 / NTFS 原地缩容）</option>
                    <option value="reFsInPlace">ReFS 原地缩容（In-Place · 免双份全盘复制）</option>
                    <option value="nativeNtfsInPlace">NTFS 原地缩容（In-Place）</option>
                    <option value="rebuildAndMigrate">重建迁移（Rebuild &amp; Migrate · 降级备选）</option>
                  </select>
                </div>

                <div className="space-y-1">
                  <label className="font-medium block">自定义暂存目录（用于 Undo Journal 或跨盘重建）</label>
                  <div className="flex gap-1.5">
                    <input
                      type="text"
                      value={stagingDir}
                      onChange={(e) => {
                        setStagingDir(e.target.value);
                        invalidatePlans();
                      }}
                      placeholder="默认与原 VHDX 同目录"
                      className="font-mono-data flex-1 rounded border border-[var(--border-subtle)] bg-transparent px-2.5 py-1 text-xs"
                    />
                    <button
                      type="button"
                      onClick={handlePickStagingDir}
                      className="rounded fluent-card px-2 py-1 text-xs hover:opacity-85 cursor-pointer"
                    >
                      <FolderOpen className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>

                <label className="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={reclaimMetadataPools}
                    onChange={(e) => {
                      setReclaimMetadataPools(e.target.checked);
                      invalidatePlans();
                    }}
                  />
                  原地缩容时回收多余的静态空元数据预留池（推荐开启）
                </label>

                <label className="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={reclaimLowBlocks}
                    onChange={(e) => {
                      setReclaimLowBlocks(e.target.checked);
                      invalidatePlans();
                    }}
                  />
                  原地缩容时回收低区 100% 空闲 Band 的 VHDX 块（深度瘦身，推荐开启）
                </label>

                <label className="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={keepBackup}
                    onChange={(e) => {
                      setKeepBackup(e.target.checked);
                      invalidatePlans();
                    }}
                  />
                  重建迁移成功后保留原 VHDX 备份（Rebuild 模式）
                </label>

                <label className="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={verifyHashes}
                    onChange={(e) => {
                      setVerifyHashes(e.target.checked);
                      invalidatePlans();
                    }}
                  />
                  重建迁移后执行全量 SHA-256 内容哈希校验
                </label>

                <label className="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={restoreMounts}
                    onChange={(e) => {
                      setRestoreMounts(e.target.checked);
                      invalidatePlans();
                    }}
                  />
                  缩容后自动恢复原盘符 / 文件夹挂载点与信任态
                </label>

                <label className="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={downgradeDevDrive}
                    onChange={(e) => {
                      setDowngradeDevDrive(e.target.checked);
                      invalidatePlans();
                    }}
                  />
                  允许降级 Dev Drive 为普通 ReFS（需切至重建迁移以突破 50 GiB 限制）
                </label>

                <label className="inline-flex items-center gap-2 text-amber-700 dark:text-amber-300 md:col-span-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={forceDismount}
                    onChange={(e) => handleToggleForceDismount(e.target.checked, Boolean(shrinkPlanEnv))}
                  />
                  强制切断句柄并卸载卷以继续（--force-dismount；先刷盘再调用 FSCTL_DISMOUNT_VOLUME + IOCTL_VOLUME_OFFLINE，不杀宿主进程）
                </label>

                <label className="inline-flex items-center gap-2 text-amber-700 dark:text-amber-300 md:col-span-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={allowOnlineSource}
                    onChange={(e) => {
                      setAllowOnlineSource(e.target.checked);
                      invalidatePlans();
                    }}
                  />
                  允许在线源卷模式（仅重建迁移模式；后台并发写入可能导致校验失败）
                </label>
              </div>
            )}
          </div>

          {/* Dry-Run & Execute buttons */}
          <div className="flex flex-wrap items-center gap-2 pt-1">
            <button
              type="button"
              onClick={() => handlePlanShrink(false)}
              disabled={planLoading || running || !parsedTarget}
              className="inline-flex items-center gap-1.5 rounded-md bg-[var(--accent)] px-3.5 py-1.5 text-xs font-medium text-white hover:opacity-90 disabled:opacity-45 cursor-pointer"
            >
              {planLoading ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
              Dry-Run 预检规划
            </button>

            <button
              type="button"
              onClick={() => handlePlanShrink(true)}
              disabled={planLoading || running || !parsedTarget}
              className="inline-flex items-center gap-1.5 rounded-md fluent-subtle px-3 py-1.5 text-xs font-medium hover:opacity-85 disabled:opacity-45 cursor-pointer"
            >
              <ShieldAlert className="h-3.5 w-3.5 text-amber-600 dark:text-amber-400" />
              提权深度预检
            </button>
          </div>

          {planError && (
            <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-700 dark:text-red-300">
              {planError}
            </div>
          )}

          {/* Shrink Dry-Run Pre-Flight Card */}
          {shrinkPlanEnv && (
            <div className="fluent-subtle p-4 space-y-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-semibold text-sm flex flex-wrap items-center gap-2">
                  Dry-Run 预检结果
                  <span className="rounded px-1.5 py-0.5 text-[11px] bg-sky-500/15 text-sky-700 dark:text-sky-300">
                    策略：{formatStrategyLabel(shrinkPlanEnv.plan.selectedStrategy)}
                  </span>
                  {shrinkPlanEnv.plan.selectedStrategy === 'reFsInPlace' && (
                    <span className="rounded px-2 py-0.5 text-[11px] font-medium bg-emerald-500/15 text-emerald-700 dark:text-emerald-300">
                      原地缩容 · 免全盘双份复制 · 原样保留 CoW/硬链接
                    </span>
                  )}
                </div>
                {shrinkHardBlockers.length === 0 ? (
                  <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 font-medium">
                    <CheckCircle2 className="h-4 w-4" />{' '}
                    {shrinkPlanEnv.plan.requiresElevation
                      ? '预检通过（执行时将触发 Windows UAC）'
                      : '预检通过（无需 UAC，免提权离线执行）'}
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 text-red-600 dark:text-red-400 font-medium">
                    <XCircle className="h-4 w-4" /> 存在 {shrinkHardBlockers.length} 项硬阻塞
                  </span>
                )}
              </div>

              {shrinkPlanEnv.plan.inPlaceSummary && (
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
                  <MetricTile
                    label="需搬迁容器与有效数据"
                    value={`${shrinkPlanEnv.plan.inPlaceSummary.containersToRelocate.toLocaleString()} 个容器`}
                    sub={`有效 ${formatBytes(shrinkPlanEnv.plan.inPlaceSummary.allocatedDataToRelocateBytes)} · 跨度 ${formatBytes(shrinkPlanEnv.plan.inPlaceSummary.containerRelocationSpanBytes)}`}
                  />
                  <MetricTile
                    label="可回收静态空元数据池"
                    value={formatBytes(shrinkPlanEnv.plan.inPlaceSummary.reclaimedMetadataPoolBytes)}
                    sub={`${shrinkPlanEnv.plan.inPlaceSummary.reclaimedEmptyContainerAllocBands.toLocaleString()} ContainerAlloc + ${shrinkPlanEnv.plan.inPlaceSummary.reclaimedEmptySmallAllocBands.toLocaleString()} SmallAlloc`}
                  />
                  <MetricTile
                    label="预计总计释放宿主机空间"
                    value={`~${formatBytes(shrinkPlanEnv.plan.inPlaceSummary.estimatedHostBytesReclaimed)}`}
                    sub={`高区 ~${formatBytes(shrinkPlanEnv.plan.inPlaceSummary.estimatedHighRegionHostBytesReclaimed ?? shrinkPlanEnv.plan.inPlaceSummary.highRegionVhdxHostBytes)} + 低区 ~${formatBytes(shrinkPlanEnv.plan.inPlaceSummary.estimatedLowRegionHostBytesReclaimed ?? 0)}（${(shrinkPlanEnv.plan.inPlaceSummary.unmappedLowRegionVhdxBlocks ?? 0).toLocaleString()} 块）`}
                  />
                  <MetricTile
                    label="阶段 1 日志与阶段 2 紧致"
                    value={`日志 ~${formatBytes(shrinkPlanEnv.plan.inPlaceSummary.estimatedUndoJournalBytes)}`}
                    sub={`阶段 2 搬运 ${(shrinkPlanEnv.plan.inPlaceSummary.estimatedStage2HostBlocksToMove ?? 0).toLocaleString()} 块（${formatBytes(shrinkPlanEnv.plan.inPlaceSummary.estimatedStage2HostMoveBytes ?? 0)}）`}
                  />
                </div>
              )}

              {shrinkPlanEnv.plan.hostStorageCheck && (
                <div className="fluent-card p-3 grid grid-cols-1 sm:grid-cols-3 gap-2">
                  <div>
                    <span className="text-[var(--text-secondary)]">宿主机目标盘剩余：</span>
                    <strong className="font-mono-data">
                      {formatBytes(shrinkPlanEnv.plan.hostStorageCheck.targetDriveFreeBytes)}
                    </strong>
                  </div>
                  <div>
                    <span className="text-[var(--text-secondary)]">暂存盘剩余：</span>
                    <strong className="font-mono-data">
                      {formatBytes(shrinkPlanEnv.plan.hostStorageCheck.stagingDriveFreeBytes)}
                    </strong>
                  </div>
                  <div>
                    <span className="text-[var(--text-secondary)]">
                      {shrinkPlanEnv.plan.selectedStrategy === 'reFsInPlace' ? '预计 Undo Journal 需求：' : '预计暂存需求：'}
                    </span>
                    <strong className="font-mono-data">
                      {formatBytes(shrinkPlanEnv.plan.hostStorageCheck.estimatedRequiredStagingBytes)}
                    </strong>
                  </div>
                </div>
              )}

              {/* Hard blockers */}
              {shrinkHardBlockers.length > 0 && (
                <div className="rounded-lg border border-red-500/35 bg-red-500/10 p-3 space-y-2.5">
                  <div className="font-semibold text-red-700 dark:text-red-300">阻塞项（请解决后重新预检）</div>
                  {shrinkHardBlockers.map((b, i) => (
                    <div key={i} className="space-y-0.5">
                      <div>
                        <span className="font-mono-data font-semibold">[{b.code}]</span> {b.message}
                      </div>
                      {b.remediation && <div className="text-[var(--text-secondary)]">→ 建议：{b.remediation}</div>}
                    </div>
                  ))}

                  {shrinkHardBlockers.some((b) => b.code === 'VOLUME_IN_USE') && (
                    <div className="space-y-2.5 pt-1">
                      <label className="inline-flex items-center gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 font-medium text-amber-800 dark:text-amber-200 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={forceDismount}
                          disabled={planLoading || running}
                          onChange={(e) => handleToggleForceDismount(e.target.checked, true)}
                        />
                        强制切断句柄并卸载卷以继续（--force-dismount）
                      </label>

                      {(shrinkPlanEnv.plan.occupyingProcesses.length > 0 || shrinkPlanEnv.plan.lockReport) && (
                        <OccupancyDiagnosticsPanel
                          title="阻塞该卷的占用进程与句柄明细"
                          targetPath={vhdxPath}
                          lockReport={shrinkPlanEnv.plan.lockReport ?? lockReport}
                          fallbackProcesses={shrinkPlanEnv.plan.occupyingProcesses}
                          loading={planLoading || lockLoading}
                          detaching={detaching}
                          busy={anyMutatingBusy}
                          terminatingPid={terminatingPid}
                          compactLayout
                          rescanLabel="重新检测占用"
                          onRescan={(elevated) => void handlePlanShrink(elevated, forceDismount)}
                          onTerminateProcess={(pid, name, ct) => void handleTerminateOccupyingProcess(pid, name, ct)}
                          onForceDetach={() => void handleForceDetachVhdx()}
                        />
                      )}
                    </div>
                  )}
                </div>
              )}

              {/* Warnings */}
              {shrinkPlanEnv.plan.warnings.length > 0 && (
                <div className="rounded-lg border border-amber-500/35 bg-amber-500/10 p-3 space-y-1">
                  <div className="font-semibold text-amber-700 dark:text-amber-300">注意事项</div>
                  {shrinkPlanEnv.plan.warnings.map((w, i) => (
                    <div key={i}>
                      • <span className="font-mono-data">[{w.code}]</span> {w.message}
                    </div>
                  ))}
                </div>
              )}

              {/* Planned Steps */}
              <div className="space-y-1">
                <div className="font-medium text-[var(--text-secondary)]">预计执行步骤</div>
                <ol className="list-decimal list-inside space-y-1">
                  {shrinkPlanEnv.plan.steps.map((s, idx) => (
                    <li key={idx}>{s}</li>
                  ))}
                </ol>
              </div>

              {/* Execution trigger + Confirmation Card */}
              {canRunShrink && !confirmExecute && (
                <button
                  type="button"
                  onClick={() => setConfirmExecute(true)}
                  className="inline-flex items-center gap-1.5 rounded-md bg-emerald-600 px-4 py-2 text-xs font-medium text-white hover:bg-emerald-700 cursor-pointer"
                >
                  <ShieldCheck className="h-4 w-4" />
                  确认并开始收缩
                </button>
              )}

              {canRunShrink && confirmExecute && (
                <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-3.5 space-y-2.5">
                  <div className="font-semibold text-emerald-700 dark:text-emerald-300 flex items-center gap-2">
                    <ShieldAlert className="h-4 w-4" />
                    {shrinkPlanEnv.plan.requiresElevation
                      ? '最终确认 · 本操作将触发一次 Windows UAC 提权（独立削权 Worker）'
                      : '最终确认 · 本操作在非提权用户态离线执行，不会触发 Windows UAC'}
                  </div>
                  <p className="text-[var(--text-secondary)]">
                    目标将从 <strong className="font-mono-data">{formatBytes(diskInfo.virtualSizeBytes)}</strong> 收缩至{' '}
                    <strong className="font-mono-data">{formatBytes(shrinkPlanEnv.requestedSize.bytes)}</strong>（策略：
                    <strong>{formatStrategyLabel(shrinkPlanEnv.plan.selectedStrategy)}</strong>；
                    {shrinkPlanEnv.plan.selectedStrategy === 'reFsInPlace' ? (
                      <>
                        保护机制：<strong>全程 .shrink-undo 原子撤销日志，异常自动逐字节回滚</strong>
                      </>
                    ) : (
                      <>
                        备份：<strong>{keepBackup ? '保留原盘备份' : '校验成功后删除备份'}</strong>
                      </>
                    )}
                    ）。
                  </p>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={handleExecuteShrink}
                      className="inline-flex items-center gap-1.5 rounded-md bg-emerald-600 px-4 py-1.5 text-xs font-medium text-white hover:bg-emerald-700 cursor-pointer"
                    >
                      <Play className="h-3.5 w-3.5" />
                      立即执行收缩
                    </button>
                    <button
                      type="button"
                      onClick={() => setConfirmExecute(false)}
                      className="rounded-md fluent-card px-3 py-1.5 text-xs cursor-pointer"
                    >
                      取消
                    </button>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* COMPACT PANEL */}
      {diskInfo && mode === 'compact' && (
        <div className="fluent-card p-4 space-y-4 text-xs">
          {isReFs && (
            <div className="rounded-lg border border-sky-500/35 bg-sky-500/10 p-3 flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-start gap-2 max-w-2xl">
                <Info className="h-4 w-4 text-sky-600 dark:text-sky-400 shrink-0 mt-0.5" />
                <div>
                  <div className="font-semibold text-sky-800 dark:text-sky-200">关于 ReFS / Dev Drive 原地 Compact 的说明</div>
                  <div className="text-[var(--text-secondary)] mt-0.5">
                    默认 32 MiB 块动态 VHDX 上的 ReFS 常因系统钉住 slab 导致原地 ReTrim + CompactVirtualDisk 回收有限；若 Compact 回收不足，可直接切换至「Shrink 真正缩容」通过重建迁移回收全部膨胀空间。
                  </div>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setMode('shrink')}
                className="rounded-md fluent-card px-2.5 py-1 text-xs font-medium hover:opacity-85 cursor-pointer"
              >
                切至 Shrink 重建
              </button>
            </div>
          )}

          <div className="flex flex-wrap gap-5">
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={reTrimBeforeCompact}
                onChange={(e) => {
                  setReTrimBeforeCompact(e.target.checked);
                  invalidatePlans();
                }}
              />
              压缩前执行 SlabConsolidate + ReTrim（NTFS 强烈推荐，需管理员权限）
            </label>
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={zeroScan}
                onChange={(e) => {
                  setZeroScan(e.target.checked);
                  invalidatePlans();
                }}
              />
              启用零块扫描（Full 模式）
            </label>
            <label className="inline-flex items-center gap-2 text-amber-700 dark:text-amber-300 cursor-pointer">
              <input
                type="checkbox"
                checked={forceDismount}
                onChange={(e) => handleToggleForceDismount(e.target.checked, Boolean(compactPlan))}
              />
              强制切断句柄并卸载卷以继续（--force-dismount）
            </label>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => handlePlanCompact(false)}
              disabled={planLoading || running}
              className="inline-flex items-center gap-1.5 rounded-md bg-[var(--accent)] px-3.5 py-1.5 text-xs font-medium text-white hover:opacity-90 disabled:opacity-45 cursor-pointer"
            >
              {planLoading ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
              Dry-Run 压缩预检
            </button>
          </div>

          {compactPlan && (
            <div className="fluent-subtle p-4 space-y-3">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-sm">Compact 预检结果</span>
                <span className="text-[var(--text-secondary)]">
                  需要 UAC 提权：{compactPlan.requiresElevation ? '是' : '否（可直接非提权执行）'}
                </span>
              </div>

              {compactHardBlockers.length > 0 && (
                <div className="rounded-lg border border-red-500/35 bg-red-500/10 p-3 space-y-2.5">
                  {compactHardBlockers.map((b, idx) => (
                    <div key={idx}>
                      <span className="font-mono-data font-semibold">[{b.code}]</span> {b.message}
                    </div>
                  ))}
                  {compactHardBlockers.some((b) => b.code === 'VOLUME_IN_USE') && (
                    <div className="space-y-2.5 pt-1">
                      <label className="inline-flex items-center gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 font-medium text-amber-800 dark:text-amber-200 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={forceDismount}
                          disabled={planLoading || running}
                          onChange={(e) => handleToggleForceDismount(e.target.checked, true)}
                        />
                        强制切断句柄并卸载卷以继续（--force-dismount）
                      </label>

                      {(compactPlan.occupyingProcesses.length > 0 || compactPlan.lockReport) && (
                        <OccupancyDiagnosticsPanel
                          title="阻塞压缩的占用进程与句柄明细"
                          targetPath={vhdxPath}
                          lockReport={compactPlan.lockReport ?? lockReport}
                          fallbackProcesses={compactPlan.occupyingProcesses}
                          loading={planLoading || lockLoading}
                          detaching={detaching}
                          busy={anyMutatingBusy}
                          terminatingPid={terminatingPid}
                          compactLayout
                          rescanLabel="重新检测占用"
                          onRescan={(elevated) => void handlePlanCompact(elevated, forceDismount)}
                          onTerminateProcess={(pid, name, ct) => void handleTerminateOccupyingProcess(pid, name, ct)}
                          onForceDetach={() => void handleForceDetachVhdx()}
                        />
                      )}
                    </div>
                  )}
                </div>
              )}

              {compactPlan.warnings.length > 0 && (
                <div className="rounded-lg border border-amber-500/35 bg-amber-500/10 p-3 space-y-1">
                  <div className="font-semibold text-amber-700 dark:text-amber-300">注意事项</div>
                  {compactPlan.warnings.map((w, idx) => (
                    <div key={idx}>
                      • <span className="font-mono-data">[{w.code}]</span> {w.message}
                    </div>
                  ))}
                </div>
              )}

              <ol className="list-decimal list-inside space-y-1">
                {compactPlan.steps.map((s, idx) => (
                  <li key={idx}>{s}</li>
                ))}
              </ol>

              {canRunCompact && !confirmExecute && (
                <button
                  type="button"
                  onClick={() => setConfirmExecute(true)}
                  className="inline-flex items-center gap-1.5 rounded-md bg-emerald-600 px-4 py-1.5 text-xs font-medium text-white hover:bg-emerald-700 cursor-pointer"
                >
                  开始执行 Compact
                </button>
              )}

              {canRunCompact && confirmExecute && (
                <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-3 space-y-2">
                  <div className="font-semibold text-emerald-700 dark:text-emerald-300">
                    确认执行 Compact（{compactPlan.requiresElevation ? '将请求一次 Windows UAC 提权' : '无需 UAC，非提权本地压缩'}）
                  </div>
                  <div className="flex gap-2">
                    <button
                      type="button"
                      onClick={handleExecuteCompact}
                      className="rounded-md bg-emerald-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-emerald-700 cursor-pointer"
                    >
                      确认压缩
                    </button>
                    <button
                      type="button"
                      onClick={() => setConfirmExecute(false)}
                      className="rounded-md fluent-card px-3 py-1.5 text-xs cursor-pointer"
                    >
                      取消
                    </button>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* LIVE EXECUTION PROGRESS PANEL */}
      {(running || liveProgress || liveLogs.length > 0) && (
        <div className="fluent-card p-4 space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-semibold text-sm">
              {running ? (
                <Loader2 className="h-4 w-4 animate-spin text-[var(--accent)]" />
              ) : pausedSummary ? (
                <Pause className="h-4 w-4 text-amber-500" />
              ) : execError ? (
                <XCircle className="h-4 w-4 text-red-500" />
              ) : (
                <CheckCircle2 className="h-4 w-4 text-emerald-500" />
              )}
              <span>
                {running
                  ? pausing
                    ? '正在当前容器/批次边界刷盘保存断点...'
                    : cancelling
                      ? '正在发送取消信号并执行安全回滚...'
                      : `正在执行：${(liveProgress?.phase && IN_PLACE_PHASE_LABELS[liveProgress.phase]) ?? liveProgress?.phase ?? '准备 Worker'}`
                  : pausedSummary
                    ? '已保存断点并安全暂停'
                    : execError
                      ? '执行中断 / 失败'
                      : '执行已完成'}
              </span>
            </div>

            {running && (
              <div className="flex items-center gap-2">
                {(runningOperationKind === 'resume' ||
                  (runningOperationKind === 'shrink' &&
                    (liveProgress?.phase === 'RelocatingContainers' ||
                      liveProgress?.phase === 'CompactingHostVhdx' ||
                      (!liveProgress && (shrinkPlanEnv?.plan.selectedStrategy === 'reFsInPlace' || strategy === 'reFsInPlace'))))) && (
                  <button
                    type="button"
                    onClick={handlePauseRunning}
                    disabled={pausing || cancelling}
                    className="inline-flex items-center gap-1 rounded-md bg-amber-600 px-3 py-1 text-xs font-medium text-white hover:bg-amber-700 disabled:opacity-50 cursor-pointer"
                  >
                    <Pause className="h-3.5 w-3.5" />
                    {pausing ? '正在保存断点...' : '保存断点并暂停'}
                  </button>
                )}

                <button
                  type="button"
                  onClick={handleCancelRunning}
                  disabled={cancelling}
                  className="inline-flex items-center gap-1 rounded-md bg-red-600 px-3 py-1 text-xs font-medium text-white hover:bg-red-700 disabled:opacity-50 cursor-pointer"
                >
                  <XCircle className="h-3.5 w-3.5" />
                  {cancelling ? '正在取消...' : '取消任务'}
                </button>
              </div>
            )}
          </div>

          {liveProgress && (
            <div className="space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-2 font-mono-data">
                <span>
                  {liveProgress.phase === 'CompactingHostVhdx' ? (
                    <>
                      {liveProgress.percentComplete.toFixed(1)}% · 阶段 2 宿主机块 {liveProgress.filesProcessed}/{liveProgress.totalFiles}
                    </>
                  ) : isInPlaceProgressPhase(liveProgress.phase) ? (
                    <>
                      {liveProgress.percentComplete.toFixed(1)}% · 容器 {liveProgress.filesProcessed}/{liveProgress.totalFiles}
                    </>
                  ) : (
                    <>
                      {liveProgress.percentComplete.toFixed(1)}% · 文件 {liveProgress.filesProcessed}/{liveProgress.totalFiles} · 硬链接{' '}
                      {liveProgress.hardLinksCreated}
                    </>
                  )}
                </span>
                <span>
                  {formatBytes(liveProgress.bytesCopied)} / {formatBytes(liveProgress.totalBytes)}
                </span>
              </div>
              <div className="h-2.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-neutral-700">
                <div
                  className="h-full bg-[var(--accent)] transition-all duration-150"
                  style={{ width: `${clampPercent(liveProgress.percentComplete)}%` }}
                />
              </div>
              {(liveProgress.currentPath || liveProgress.message) && (
                <div className="font-mono-data text-[11px] text-[var(--text-secondary)] truncate">
                  {liveProgress.message ?? liveProgress.currentPath}
                </div>
              )}
            </div>
          )}

          {liveLogs.length > 0 && (
            <div>
              <button
                type="button"
                onClick={() => setShowLogs((v) => !v)}
                className="inline-flex items-center gap-1 text-[11px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
              >
                {showLogs ? <ChevronDown className="h-3 w-3" /> : <ChevronRight className="h-3 w-3" />}
                Worker 实时日志（{liveLogs.length} 条）
              </button>
              {showLogs && (
                <div className="mt-2 max-h-40 overflow-y-auto fluent-subtle p-2.5 font-mono-data text-[11px] space-y-1">
                  {liveLogs.map((l, idx) => (
                    <div key={idx}>
                      [{l.level.toUpperCase()}] {l.message}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* GRACEFUL PAUSE SUMMARY */}
      {pausedSummary && !running && (
        <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-4 text-xs space-y-2.5">
          <div className="flex items-center gap-2 font-semibold text-sm text-amber-800 dark:text-amber-200">
            <Pause className="h-4 w-4" />
            原地缩容已暂停，断点已持久化落盘
          </div>
          <div className="font-mono-data text-[11px] text-[var(--text-secondary)] break-all">
            断点文件：{pausedSummary.checkpointPath} · 阶段：{formatResumePhase(pausedSummary.phase)} ·{' '}
            {pausedSummary.phase === 'stage2CompactingHost'
              ? `已完成宿主机块 ${pausedSummary.stage2CompletedBlocks}/${pausedSummary.stage2TotalBlocks}`
              : `已完成容器 ${pausedSummary.completedContainers}/${pausedSummary.totalContainers}`}
          </div>
          <div>{pausedSummary.message}</div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => handleResumePendingCheckpoint(pausedSummary.checkpointPath)}
              className="inline-flex items-center gap-1.5 rounded-md bg-[var(--accent)] px-3.5 py-1.5 text-xs font-medium text-white hover:opacity-90 cursor-pointer"
            >
              <Play className="h-3.5 w-3.5" />
              立即断点续跑 (Resume)
            </button>
          </div>
        </div>
      )}

      {/* EXECUTION ERROR */}
      {execError && (
        <div className="rounded-lg border border-red-500/35 bg-red-500/10 p-4 text-xs space-y-2">
          <div className="font-semibold text-red-700 dark:text-red-300">
            [{execError.code}] {execError.message}
          </div>
          {execError.occupyingProcesses && execError.occupyingProcesses.length > 0 && (
            <OccupancyDiagnosticsPanel
              title="导致执行中止的占用进程明细"
              targetPath={vhdxPath}
              fallbackProcesses={execError.occupyingProcesses}
              loading={planLoading || lockLoading}
              detaching={detaching}
              busy={anyMutatingBusy}
              terminatingPid={terminatingPid}
              compactLayout
              onRescan={(elevated) =>
                void (mode === 'shrink' ? handlePlanShrink(elevated, forceDismount) : handlePlanCompact(elevated, forceDismount))
              }
              onTerminateProcess={(pid, name, ct) => void handleTerminateOccupyingProcess(pid, name, ct)}
              onForceDetach={() => void handleForceDetachVhdx()}
            />
          )}
        </div>
      )}

      {/* RESULT COMPARISON SUMMARY (SHRINK) */}
      {shrinkResult && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-4 space-y-3 text-xs">
          <div className="flex items-center gap-2 font-semibold text-sm text-emerald-700 dark:text-emerald-300">
            <CheckCircle2 className="h-4 w-4" />
            Shrink 收缩成功（策略：{formatStrategyLabel(shrinkResult.executedStrategy)}）
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
            <MetricTile
              label="虚拟容量变化"
              value={`${formatBytes(shrinkResult.virtualSizeBeforeBytes)} → ${formatBytes(shrinkResult.virtualSizeAfterBytes)}`}
              sub="已永久缩小虚拟上限"
            />
            <MetricTile
              label="宿主机体积变化"
              value={`${formatBytes(shrinkResult.hostFileSizeBeforeBytes)} → ${formatBytes(shrinkResult.hostFileSizeAfterBytes)}`}
              sub={`释放 ${formatBytes(Math.max(0, shrinkResult.hostFileSizeBeforeBytes - shrinkResult.hostFileSizeAfterBytes))}`}
            />
            <MetricTile
              label="校验与保真"
              value={
                shrinkResult.inPlaceResult
                  ? `${shrinkResult.inPlaceResult.postShrinkChecksumsVerified.toLocaleString()} 项校验 0 失败`
                  : shrinkResult.verificationReport
                    ? shrinkResult.verificationReport.passed
                      ? 'SHA-256 全通过'
                      : '存在差异'
                    : '原生原地完成'
              }
              sub={
                shrinkResult.inPlaceResult
                  ? `挂载验收：${shrinkResult.inPlaceResult.mountVerificationPassed ? '真实 refs.sys 挂载通过' : '离线全树验证通过'}`
                  : shrinkResult.verificationReport
                    ? `${shrinkResult.verificationReport.destinationFiles} 文件 · ${shrinkResult.verificationReport.hardLinkGroupsVerified} 硬链接组 · ${shrinkResult.verificationReport.reparsePointsVerified} 重解析点`
                    : '分区与 VHDX 已对齐缩容'
              }
            />
          </div>

          {shrinkResult.inPlaceResult && (
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
              <MetricTile
                label="重定位高区容器"
                value={`${shrinkResult.inPlaceResult.containersRelocated.toLocaleString()} 个容器`}
                sub={`搬迁 ${formatBytes(shrinkResult.inPlaceResult.dataBytesRelocated)} · 总容器 ${shrinkResult.inPlaceResult.oldTotalContainers.toLocaleString()} → ${shrinkResult.inPlaceResult.newTotalContainers.toLocaleString()}`}
              />
              <MetricTile
                label="释放空元数据预留池"
                value={formatBytes(shrinkResult.inPlaceResult.reclaimedMetadataPoolBytes)}
                sub={`${shrinkResult.inPlaceResult.reclaimedEmptyContainerAllocBands.toLocaleString()} ContainerAlloc + ${shrinkResult.inPlaceResult.reclaimedEmptySmallAllocBands.toLocaleString()} SmallAlloc`}
              />
              <MetricTile
                label="低区空闲 VHDX 块回收"
                value={`${(shrinkResult.inPlaceResult.unmappedLowRegionVhdxBlocks ?? 0).toLocaleString()} 块`}
                sub={`额外释放 ${formatBytes(shrinkResult.inPlaceResult.lowRegionHostBytesReclaimed ?? 0)} · 日志峰值 ${formatBytes(shrinkResult.inPlaceResult.stage1UndoJournalPeakBytes ?? 0)}`}
              />
              <MetricTile
                label="阶段 2 宿主机紧致"
                value={
                  shrinkResult.inPlaceResult.stage2CompactionCancelled
                    ? '已安全取消'
                    : `${(shrinkResult.inPlaceResult.stage2HostBlocksMoved ?? 0).toLocaleString()} 块搬运`
                }
                sub={
                  shrinkResult.inPlaceResult.stage2CompactionCancelled
                    ? '阶段 1 缩容结果 100% 有效'
                    : `紧致搬运 ${formatBytes(shrinkResult.inPlaceResult.stage2HostBytesMoved ?? 0)} · 原地保留 CoW/硬链接`
                }
              />
            </div>
          )}

          {shrinkResult.backupVhdxPath && (
            <div className="fluent-card p-3 flex flex-wrap items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="text-[11px] text-[var(--text-secondary)]">原盘备份文件（确认无误后可手动删除）：</div>
                <div className="font-mono-data break-all">{shrinkResult.backupVhdxPath}</div>
              </div>
              <button
                type="button"
                onClick={() => bridge.invoke('revealInExplorer', { path: shrinkResult.backupVhdxPath }).catch(() => {})}
                className="inline-flex items-center gap-1 rounded fluent-subtle px-2.5 py-1.5 text-xs hover:opacity-85 cursor-pointer"
              >
                <ExternalLink className="h-3.5 w-3.5" /> 在资源管理器中定位
              </button>
            </div>
          )}
        </div>
      )}

      {/* RESULT COMPARISON SUMMARY (COMPACT) */}
      {compactResult && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-4 space-y-3 text-xs">
          <div className="flex items-center gap-2 font-semibold text-sm text-emerald-700 dark:text-emerald-300">
            <CheckCircle2 className="h-4 w-4" />
            Compact 空间压缩完成
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
            <MetricTile label="压缩前宿主机占用" value={formatBytes(compactResult.compactResult.hostFileSizeBeforeBytes)} />
            <MetricTile label="压缩后宿主机占用" value={formatBytes(compactResult.compactResult.hostFileSizeAfterBytes)} />
            <MetricTile label="本次释放空间" value={formatBytes(compactResult.compactResult.reclaimedBytes)} sub={`ReTrim=${compactResult.reTrimExecuted ? '已执行' : '跳过'}`} />
          </div>
          {compactResult.notes.length > 0 && (
            <div className="space-y-1 text-[var(--text-secondary)]">
              {compactResult.notes.map((n, idx) => (
                <div key={idx}>• {n}</div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function MetricTile({ label, value, sub }: { label: string; value: string; sub?: string }) {
  return (
    <div className="fluent-subtle p-2.5">
      <div className="text-[11px] text-[var(--text-secondary)]">{label}</div>
      <div className="font-mono-data font-semibold text-xs mt-0.5">{value}</div>
      {sub && <div className="text-[11px] text-[var(--text-secondary)] mt-0.5 truncate">{sub}</div>}
    </div>
  );
}

function PresetChip({ label, onClick }: { label: string; onClick: () => void }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="rounded-md fluent-subtle px-2 py-0.5 text-[11px] hover:border-[var(--accent)] transition cursor-pointer"
    >
      {label}
    </button>
  );
}
