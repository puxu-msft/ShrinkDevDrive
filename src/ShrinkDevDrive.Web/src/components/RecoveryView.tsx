import { useEffect, useState } from 'react';
import {
  FolderSearch,
  RotateCcw,
  Trash2,
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  ShieldAlert,
  ShieldCheck,
  Loader2,
  Play,
} from 'lucide-react';
import type { IHostBridge } from '../bridge/hostBridge';
import type {
  BridgeError,
  DiscoveredResumeCheckpoint,
  DiscoveredUndoJournal,
  ProgressEventPayload,
  RecoveryActionResult,
  RecoveryApprovalManifest,
  RecoveryScanResult,
  ShrinkResumePhase,
  ShrinkWorkflowResult,
} from '../bridge/types';
import { clampPercent, formatBytes } from '../utils/format';

function isIsolationAnchorRestore(
  cp: DiscoveredResumeCheckpoint,
  undoJournals: DiscoveredUndoJournal[] = [],
): boolean {
  if (cp.phase !== 'stage1IsolatingTarget' || !cp.canRollback || cp.needsManualReview) {
    return false;
  }
  const undoPath = cp.undoJournalPath?.trim();
  if (!undoPath) {
    return true;
  }
  const matchedUndo = undoJournals.find((u) => u.journalPath.toLowerCase() === undoPath.toLowerCase());
  return !matchedUndo || !matchedUndo.needsRollback;
}

interface RecoveryViewProps {
  bridge: IHostBridge;
  initialPath?: string;
  onBusyChange?: (busy: boolean) => void;
}

function formatResumePhaseLabel(phase: ShrinkResumePhase): string {
  switch (phase) {
    case 'stage1IsolatingTarget':
      return '阶段 1：目标盘原子隔离锚点';
    case 'stage1RelocatingContainers':
      return '阶段 1A：高区容器搬迁';
    case 'stage1CommittingMetadata':
      return '阶段 1B：元数据提交窗口（需回滚）';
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

function computeCheckpointPercent(cp: DiscoveredResumeCheckpoint): number {
  if (cp.totalSteps <= 0) {
    return cp.phase === 'stage2CompactingHost'
      || cp.phase === 'stage2RotatingHeader'
      || cp.phase === 'stage2TruncatingTail'
      ? 75
      : 0;
  }
  return clampPercent((cp.completedSteps / cp.totalSteps) * 100);
}

export function RecoveryView({ bridge, initialPath = '', onBusyChange }: RecoveryViewProps) {
  const [scanPath, setScanPath] = useState(initialPath);
  const [recursive, setRecursive] = useState(false);
  const [scannedRecursive, setScannedRecursive] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [applying, setApplying] = useState(false);
  const [resumingPath, setResumingPath] = useState<string | null>(null);
  const [resumeProgress, setResumeProgress] = useState<ProgressEventPayload | null>(null);
  const [resumeResult, setResumeResult] = useState<ShrinkWorkflowResult | null>(null);
  const [scanResult, setScanResult] = useState<RecoveryScanResult | null>(null);
  const [actionResult, setActionResult] = useState<RecoveryActionResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [doRollback, setDoRollback] = useState(true);
  const [doCleanup, setDoCleanup] = useState(true);
  const [deleteJournal, setDeleteJournal] = useState(true);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [confirmRollbackCp, setConfirmRollbackCp] = useState<DiscoveredResumeCheckpoint | null>(null);

  // SR-24: Propagate RecoveryView mutating state up to App global busy guard!
  useEffect(() => {
    onBusyChange?.(applying || Boolean(resumingPath));
    return () => {
      onBusyChange?.(false);
    };
  }, [applying, resumingPath, onBusyChange]);

  const handlePickFolder = async () => {
    try {
      const res = await bridge.invoke<{ path: string | null }>('pickDirectory', { initialDirectory: scanPath || null });
      if (res.path) {
        setScanPath(res.path);
        setScanResult(null);
        setConfirmOpen(false);
        setConfirmRollbackCp(null);
      }
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const handleScan = async (targetOverride?: string, recursiveOverride?: boolean) => {
    const target = (targetOverride ?? scanPath).trim();
    const useRecursive = recursiveOverride ?? recursive;
    if (!target) return;
    setScanning(true);
    setError(null);
    setActionResult(null);
    setResumeResult(null);
    setConfirmOpen(false);
    setConfirmRollbackCp(null);
    try {
      const res = await bridge.invoke<RecoveryScanResult>('recoverScan', { path: target, recursive: useRecursive });
      setScanResult(res);
      setScannedRecursive(useRecursive);
    } catch (err) {
      setError((err as Error).message);
      setScanResult(null);
    } finally {
      setScanning(false);
    }
  };

  const handleResumeCheckpoint = async (cp: DiscoveredResumeCheckpoint) => {
    if (!scanResult || resumingPath || applying) return;
    setResumingPath(cp.checkpointPath);
    setResumeProgress(null);
    setResumeResult(null);
    setActionResult(null);
    setConfirmRollbackCp(null);
    setError(null);
    try {
      const resumeSnapshotId = scanResult.resumeConfirmationSnapshots?.[cp.checkpointPath]?.snapshotId ?? null;
      const res = await bridge.invoke<ShrinkWorkflowResult>(
        'resume',
        {
          checkpointOrVhdxPath: cp.checkpointPath,
          restoreDriveLetter: true,
          confirmationSnapshotId: resumeSnapshotId,
        },
        {
          onProgress: (p) => setResumeProgress(p),
        },
      );
      setResumeResult(res);
      const refreshed = await bridge.invoke<RecoveryScanResult>('recoverScan', {
        path: scanResult.scannedPath,
        recursive: scannedRecursive,
      });
      setScanResult(refreshed);
    } catch (err) {
      const be = err as BridgeError;
      setError(`[${be.errorCode ?? 'RESUME_FAILED'}] ${be.message}`);
    } finally {
      setResumingPath(null);
    }
  };

  const handleRollbackCheckpoint = async (cp: DiscoveredResumeCheckpoint) => {
    if (!scanResult || resumingPath || applying) return;
    const isAnchorOnly = isIsolationAnchorRestore(cp, scanResult.undoJournals ?? []);
    const undoPath = cp.undoJournalPath?.trim() ?? '';
    if (!isAnchorOnly && !undoPath) return;

    setApplying(true);
    setConfirmRollbackCp(null);
    setError(null);
    setResumeResult(null);
    try {
      let res: RecoveryActionResult;
      if (isAnchorOnly) {
        // R2-02 Web isolation anchor seam: dispatch dedicated restoreIsolationAnchor action with identity-bound
        // restoreIsolatedCheckpoint manifest item — NEVER fabricate rollbackUndoJournal from empty undoJournalPath!
        const approvedManifest: RecoveryApprovalManifest = {
          approvedItems: [
            {
              path: cp.checkpointPath,
              approvedAction: 'restoreIsolatedCheckpoint',
              artifactFileIdentity: cp.artifactFileIdentity ?? null,
              transactionId: cp.transactionId ?? null,
              targetPath: cp.vhdxPath,
              targetFileIdentity: cp.targetFileIdentity ?? null,
            },
          ],
        };
        res = await bridge.invoke<RecoveryActionResult>('restoreIsolationAnchor', {
          path: cp.checkpointPath,
          recursive: false,
          rollback: true,
          cleanupStaging: false,
          deleteJournal: true,
          confirmationSnapshotId: scanResult.recoveryConfirmationSnapshot?.snapshotId ?? null,
          approvedManifest,
        });
      } else {
        // SR-21 & SR-20: Pass explicit identity-bound single-item approvedManifest + host confirmationSnapshotId!
        const matchedUndo = (scanResult.undoJournals ?? []).find(
          (u) => u.journalPath.toLowerCase() === undoPath.toLowerCase(),
        );
        const approvedManifest: RecoveryApprovalManifest = {
          approvedUndoJournalPaths: [undoPath],
          approvedItems: [
            {
              path: undoPath,
              approvedAction: 'rollbackUndoJournal',
              artifactFileIdentity: matchedUndo?.artifactFileIdentity ?? null,
              transactionId: matchedUndo?.transactionId ?? cp.transactionId ?? null,
              targetPath: matchedUndo?.targetVhdxPath ?? cp.vhdxPath,
              targetFileIdentity: matchedUndo?.targetFileIdentity ?? cp.targetFileIdentity ?? null,
            },
          ],
        };
        res = await bridge.invoke<RecoveryActionResult>('recoverApply', {
          path: undoPath,
          recursive: false,
          rollback: true,
          cleanupStaging: false,
          deleteJournal: true,
          confirmationSnapshotId: scanResult.recoveryConfirmationSnapshot?.snapshotId ?? null,
          approvedManifest,
        });
      }
      setActionResult(res);
      const refreshed = await bridge.invoke<RecoveryScanResult>('recoverScan', {
        path: scanResult.scannedPath,
        recursive: scannedRecursive,
      });
      setScanResult(refreshed);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setApplying(false);
    }
  };

  const resumeCheckpoints = scanResult?.resumeCheckpoints ?? [];
  const resumableCheckpoints = resumeCheckpoints.filter((c) => c.canResume).length;
  const cleanableCheckpointsList = resumeCheckpoints.filter((c) => !c.canResume && !c.canRollback && !c.needsManualReview);
  const undoJournals = scanResult?.undoJournals ?? [];
  const actionableSwapJournals = (scanResult?.journals ?? []).filter((j) => j.needsRollback && !j.isCorrupted && !j.needsManualReview);
  const actionableCommittedSwapCleanups = (scanResult?.journals ?? []).filter(
    (j) => j.needsCommittedCleanupRetry && !j.isCorrupted && !j.needsManualReview,
  );
  const actionableUndoJournals = undoJournals.filter((u) => u.needsRollback && !u.needsManualReview);
  const actionableIsolationAnchors = resumeCheckpoints.filter((cp) => isIsolationAnchorRestore(cp, undoJournals));
  const cleanableStaleUndoList = undoJournals.filter((u) => !u.needsRollback && !u.needsManualReview);
  const cleanableStagingList = (scanResult?.orphanStagingFiles ?? []).filter(
    (s) => !s.needsManualReview && s.provenanceVerified !== false && (!s.referencedByActiveJournal || doRollback),
  );

  const pendingSwapRollbacks = actionableSwapJournals.length;
  const pendingUndoRollbacks = actionableUndoJournals.length;
  const pendingRollbacks = pendingSwapRollbacks + pendingUndoRollbacks + actionableIsolationAnchors.length;
  const cleanableStaging =
    cleanableStagingList.length +
    cleanableStaleUndoList.length +
    cleanableCheckpointsList.length +
    actionableCommittedSwapCleanups.length;
  const hasActionable = (doRollback && pendingRollbacks > 0) || (doCleanup && cleanableStaging > 0);

  const handleApply = async () => {
    if (!scanResult) return;
    setApplying(true);
    setError(null);
    setConfirmOpen(false);
    try {
      // SR-21 & SR-20: Build explicit identity-bound approvedManifest + host confirmationSnapshotId!
      const approvedItems: NonNullable<RecoveryApprovalManifest['approvedItems']> = [];
      if (doRollback) {
        for (const j of actionableSwapJournals) {
          approvedItems.push({
            path: j.journalPath,
            approvedAction: 'rollbackSwapJournal',
            artifactFileIdentity: j.artifactFileIdentity ?? null,
            transactionId: j.transactionId ?? null,
            targetPath: j.journal.originalPath,
            targetFileIdentity: j.targetFileIdentity ?? null,
          });
        }
        for (const u of actionableUndoJournals) {
          approvedItems.push({
            path: u.journalPath,
            approvedAction: 'rollbackUndoJournal',
            artifactFileIdentity: u.artifactFileIdentity ?? null,
            transactionId: u.transactionId ?? null,
            targetPath: u.targetVhdxPath ?? null,
            targetFileIdentity: u.targetFileIdentity ?? null,
          });
        }
        for (const cp of actionableIsolationAnchors) {
          approvedItems.push({
            path: cp.checkpointPath,
            approvedAction: 'restoreIsolatedCheckpoint',
            artifactFileIdentity: cp.artifactFileIdentity ?? null,
            transactionId: cp.transactionId ?? null,
            targetPath: cp.vhdxPath,
            targetFileIdentity: cp.targetFileIdentity ?? null,
          });
        }
      }
      if (doCleanup) {
        for (const s of cleanableStagingList) {
          approvedItems.push({
            path: s.path,
            approvedAction: 'cleanupStagingFile',
            artifactFileIdentity: s.artifactFileIdentity ?? null,
            ...(s.sourceVhdxPath ? { targetPath: s.sourceVhdxPath } : {}),
          });
        }
        for (const j of actionableCommittedSwapCleanups) {
          approvedItems.push({
            path: j.journalPath,
            approvedAction: 'cleanupCommittedSwapJournal',
            artifactFileIdentity: j.artifactFileIdentity ?? null,
            transactionId: j.transactionId ?? null,
            targetPath: j.journal.originalPath,
            targetFileIdentity: j.targetFileIdentity ?? null,
          });
        }
        for (const u of cleanableStaleUndoList) {
          approvedItems.push({
            path: u.journalPath,
            approvedAction: 'cleanupStaleUndoJournal',
            artifactFileIdentity: u.artifactFileIdentity ?? null,
            transactionId: u.transactionId ?? null,
            targetPath: u.targetVhdxPath ?? null,
            targetFileIdentity: u.targetFileIdentity ?? null,
          });
        }
        for (const c of cleanableCheckpointsList) {
          approvedItems.push({
            path: c.checkpointPath,
            approvedAction: 'cleanupResumeCheckpoint',
            artifactFileIdentity: c.artifactFileIdentity ?? null,
            transactionId: c.transactionId ?? null,
            targetPath: c.vhdxPath,
            targetFileIdentity: c.targetFileIdentity ?? null,
          });
        }
      }

      const approvedManifest: RecoveryApprovalManifest = {
        approvedSwapJournalPaths: doRollback ? actionableSwapJournals.map((j) => j.journalPath) : [],
        approvedUndoJournalPaths: doRollback ? actionableUndoJournals.map((u) => u.journalPath) : [],
        approvedStagingFilePaths: doCleanup ? cleanableStagingList.map((s) => s.path) : [],
        approvedStaleUndoJournalPaths: doCleanup ? cleanableStaleUndoList.map((u) => u.journalPath) : [],
        approvedResumeCheckpointPaths: doCleanup ? cleanableCheckpointsList.map((c) => c.checkpointPath) : [],
        approvedItems,
      };
      const res = await bridge.invoke<RecoveryActionResult>('recoverApply', {
        path: scanResult.scannedPath,
        recursive: scannedRecursive,
        rollback: doRollback,
        cleanupStaging: doCleanup,
        deleteJournal,
        confirmationSnapshotId: scanResult.recoveryConfirmationSnapshot?.snapshotId ?? null,
        approvedManifest,
      });
      setActionResult(res);
      const refreshed = await bridge.invoke<RecoveryScanResult>('recoverScan', {
        path: scanResult.scannedPath,
        recursive: scannedRecursive,
      });
      setScanResult(refreshed);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setApplying(false);
    }
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">崩溃恢复、断点续跑与残留清理</h1>
        <p className="text-xs text-[var(--text-secondary)] mt-0.5">
          扫描指定目录或 VHDX 中的原地断点检查点（<code className="font-mono-data">.shrink-resume.json</code>）、原地撤销日志（<code className="font-mono-data">.shrink-undo</code>）、重建事务日志（<code className="font-mono-data">.shrink-journal.json</code>）与孤儿暂存文件，支持一键断点续跑或原子回滚（保留备份永不自动删除）。
        </p>
      </div>

      <div className="fluent-card p-4 space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <input
            type="text"
            value={scanPath}
            onChange={(e) => {
              setScanPath(e.target.value);
              setScanResult(null);
              setConfirmOpen(false);
              setConfirmRollbackCp(null);
            }}
            placeholder="输入 VHDX 路径或所在目录，例如 D:\DevDrive"
            aria-label="恢复扫描路径"
            className="font-mono-data flex-1 min-w-[260px] rounded-md border border-[var(--border-subtle)] bg-transparent px-3 py-1.5 text-xs focus:outline-none focus:ring-2 focus:ring-[var(--accent)]/40"
          />
          <button
            type="button"
            disabled={scanning || applying || Boolean(resumingPath)}
            onClick={handlePickFolder}
            className="inline-flex items-center gap-1.5 rounded-md fluent-subtle px-3 py-1.5 text-xs font-medium hover:opacity-85 disabled:opacity-45 cursor-pointer"
          >
            <FolderSearch className="h-3.5 w-3.5" />
            选择目录
          </button>
          <button
            type="button"
            onClick={() => handleScan()}
            disabled={scanning || applying || Boolean(resumingPath) || !scanPath.trim()}
            className="inline-flex items-center gap-1.5 rounded-md bg-[var(--accent)] px-3.5 py-1.5 text-xs font-medium text-white hover:opacity-90 disabled:opacity-45 cursor-pointer"
          >
            {scanning ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <FolderSearch className="h-3.5 w-3.5" />}
            扫描残留
          </button>
        </div>

        <label className="inline-flex items-center gap-2 text-xs text-[var(--text-secondary)] cursor-pointer">
          <input
            type="checkbox"
            checked={recursive}
            disabled={scanning || applying || Boolean(resumingPath)}
            onChange={(e) => {
              // SR-21: Toggling recursive IMMEDIATELY invalidates previous scan preview so stale counts cannot be applied!
              setRecursive(e.target.checked);
              setScanResult(null);
              setConfirmOpen(false);
              setConfirmRollbackCp(null);
            }}
          />
          递归扫描子目录（切换范围后需重新扫描）
        </label>
      </div>

      {error && (
        <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-3 text-xs text-red-700 dark:text-red-300 flex items-center gap-2">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {resumeProgress && resumingPath && (
        <div className="fluent-card p-4 space-y-2 text-xs">
          <div className="flex items-center gap-2 font-semibold text-sm">
            <Loader2 className="h-4 w-4 animate-spin text-[var(--accent)]" />
            <span>正在断点续跑：{resumeProgress.phase}（{resumeProgress.percentComplete.toFixed(1)}%）</span>
          </div>
          <div className="h-2.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-neutral-700">
            <div
              className="h-full bg-[var(--accent)] transition-all duration-150"
              style={{ width: `${clampPercent(resumeProgress.percentComplete)}%` }}
            />
          </div>
          {resumeProgress.message && (
            <div className="font-mono-data text-[11px] text-[var(--text-secondary)] truncate">{resumeProgress.message}</div>
          )}
        </div>
      )}

      {resumeResult && (
        <div className="rounded-lg border border-emerald-500/35 bg-emerald-500/10 p-4 text-xs space-y-1.5">
          <div className="flex items-center gap-2 font-semibold text-emerald-700 dark:text-emerald-300">
            <CheckCircle2 className="h-4 w-4" />
            断点续跑已全部完成并通过校验
          </div>
          <div className="font-mono-data">
            虚拟容量：{formatBytes(resumeResult.virtualSizeBeforeBytes)} → {formatBytes(resumeResult.virtualSizeAfterBytes)} · 宿主机体积：
            {formatBytes(resumeResult.hostFileSizeBeforeBytes)} → {formatBytes(resumeResult.hostFileSizeAfterBytes)}
          </div>
          {resumeResult.inPlaceResult && (
            <div className="text-[var(--text-secondary)]">
              已跳过已完成容器：{resumeResult.inPlaceResult.skippedAlreadyRelocatedContainers ?? 0} 个 · 校验：
              {resumeResult.inPlaceResult.postShrinkChecksumsVerified} 项 0 失败
            </div>
          )}
        </div>
      )}

      {actionResult && (
        <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-4 text-xs space-y-1.5">
          <div className="flex items-center gap-2 font-semibold text-emerald-700 dark:text-emerald-300">
            <CheckCircle2 className="h-4 w-4" />
            恢复操作已完成
          </div>
          <div>
            已回滚重建日志：<strong>{actionResult.rolledBackJournals.length}</strong> 项 · 已回滚原地撤销日志：
            <strong>{actionResult.rolledBackUndoJournals?.length ?? 0}</strong> 项 · 已清理暂存/陈旧日志：
            <strong>
              {actionResult.cleanedStagingFiles.length +
                (actionResult.cleanedUndoJournals?.length ?? 0) +
                (actionResult.cleanedResumeCheckpoints?.length ?? 0)}
            </strong>{' '}
            项
          </div>
          {actionResult.notes.map((n, i) => (
            <div key={i} className="text-[var(--text-secondary)]">
              • {n}
            </div>
          ))}
        </div>
      )}

      {scanResult && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
            <div className="fluent-card p-3.5">
              <div className="text-xs text-[var(--text-secondary)]">断点续跑检查点 (.shrink-resume.json)</div>
              <div className="text-lg font-semibold font-mono-data mt-1">{resumeCheckpoints.length}</div>
              <div className="text-[11px] text-sky-600 dark:text-sky-400">可续跑：{resumableCheckpoints} 项</div>
            </div>
            <div className="fluent-card p-3.5">
              <div className="text-xs text-[var(--text-secondary)]">原地撤销日志 (.shrink-undo)</div>
              <div className="text-lg font-semibold font-mono-data mt-1">{undoJournals.length}</div>
              <div className="text-[11px] text-amber-600 dark:text-amber-400">待回滚：{pendingUndoRollbacks} 项</div>
            </div>
            <div className="fluent-card p-3.5">
              <div className="text-xs text-[var(--text-secondary)]">重建事务日志 (.shrink-journal.json)</div>
              <div className="text-lg font-semibold font-mono-data mt-1">{scanResult.journals.length}</div>
              <div className="text-[11px] text-amber-600 dark:text-amber-400">待回滚：{pendingSwapRollbacks} 项</div>
            </div>
            <div className="fluent-card p-3.5">
              <div className="text-xs text-[var(--text-secondary)]">孤儿暂存文件 (.shrink-staging-*)</div>
              <div className="text-lg font-semibold font-mono-data mt-1">{scanResult.orphanStagingFiles.length}</div>
              <div className="text-[11px] text-[var(--text-secondary)]">
                总计 {formatBytes(scanResult.orphanStagingFiles.reduce((acc, s) => acc + s.sizeBytes, 0))}
              </div>
            </div>
            <div className="fluent-card p-3.5">
              <div className="text-xs text-[var(--text-secondary)]">保留备份文件 (.shrink-backup-*)</div>
              <div className="text-lg font-semibold font-mono-data mt-1">{scanResult.backupFiles.length}</div>
              <div className="text-[11px] text-[var(--text-secondary)]">受保护，仅展示永不自动删除</div>
            </div>
          </div>

          {resumeCheckpoints.length > 0 && (
            <div className="fluent-card p-4 space-y-3">
              <div className="font-semibold text-sm">发现的原地缩容断点 (.shrink-resume.json)</div>
              {resumeCheckpoints.map((cp) => {
                const pct = computeCheckpointPercent(cp);
                const isBusyThis = resumingPath === cp.checkpointPath;
                const anchorOnly = isIsolationAnchorRestore(cp, undoJournals);
                const canTriggerRollbackOrRestore = cp.canRollback && (anchorOnly || Boolean(cp.undoJournalPath?.trim()));
                return (
                  <div key={cp.checkpointPath} className="fluent-subtle p-3.5 space-y-2.5 text-xs border border-[var(--border-subtle)] rounded-lg">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2 min-w-0">
                        <span className="font-mono-data font-medium break-all">{cp.vhdxPath || cp.checkpointPath}</span>
                        <span className="rounded px-1.5 py-0.5 text-[11px] font-medium bg-sky-500/15 text-sky-700 dark:text-sky-300">
                          {formatResumePhaseLabel(cp.phase)}
                        </span>
                        <span
                          className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-medium ${
                            cp.fingerprintMatches
                              ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                              : 'bg-red-500/15 text-red-700 dark:text-red-300'
                          }`}
                        >
                          {cp.fingerprintMatches ? <ShieldCheck className="h-3 w-3" /> : <AlertTriangle className="h-3 w-3" />}
                          {cp.fingerprintMatches ? 'VHDX 指纹一致' : 'VHDX 指纹不匹配'}
                        </span>
                      </div>

                      <button
                        type="button"
                        onClick={() => bridge.invoke('revealInExplorer', { path: cp.checkpointPath }).catch(() => {})}
                        className="inline-flex items-center gap-1 rounded fluent-card px-2 py-0.5 text-[11px] hover:opacity-85 cursor-pointer"
                      >
                        <ExternalLink className="h-3 w-3" /> 定位断点
                      </button>
                    </div>

                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center justify-between gap-2 font-mono-data text-[11px] text-[var(--text-secondary)]">
                        <span>
                          {cp.phase === 'stage2CompactingHost'
                            ? `宿主机紧致进度：${cp.stage2CompletedBlocks}/${cp.stage2TotalBlocks} 块 (${pct.toFixed(1)}%)`
                            : `容器搬迁进度：${cp.completedContainers}/${cp.totalContainers} 个容器 (${pct.toFixed(1)}%)`}
                        </span>
                        <span>目标虚拟容量：{formatBytes(cp.targetVirtualDiskSizeBytes)}</span>
                      </div>
                      <div className="h-2 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-neutral-700">
                        <div className="h-full bg-[var(--accent)] transition-all" style={{ width: `${pct}%` }} />
                      </div>
                    </div>

                    <div className="text-[var(--text-secondary)]">{cp.diagnosticMessage}</div>
                    <div className="text-[var(--text-primary)]">建议：{cp.recommendedAction}</div>

                    <div className="flex flex-wrap items-center gap-2 pt-1">
                      <button
                        type="button"
                        disabled={!cp.canResume || Boolean(resumingPath) || applying}
                        onClick={() => handleResumeCheckpoint(cp)}
                        className="inline-flex items-center gap-1.5 rounded-md bg-[var(--accent)] px-3 py-1.5 text-xs font-medium text-white hover:opacity-90 disabled:opacity-40 cursor-pointer"
                      >
                        {isBusyThis ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
                        断点续跑 (Resume)
                      </button>

                      {canTriggerRollbackOrRestore && (
                        <button
                          type="button"
                          disabled={Boolean(resumingPath) || applying}
                          onClick={() => setConfirmRollbackCp(cp)}
                          className="inline-flex items-center gap-1.5 rounded-md bg-amber-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-amber-700 disabled:opacity-40 cursor-pointer"
                        >
                          <RotateCcw className="h-3.5 w-3.5" />
                          {anchorOnly ? '恢复隔离锚点原名 (Restore Anchor)' : '放弃并回滚原盘 (Rollback)'}
                        </button>
                      )}
                    </div>

                    {confirmRollbackCp?.checkpointPath === cp.checkpointPath && canTriggerRollbackOrRestore && (
                      <div className="rounded-lg border border-amber-500/45 bg-amber-500/10 p-3 space-y-2 text-xs">
                        <div className="font-semibold text-amber-800 dark:text-amber-200 flex items-center gap-1.5">
                          <ShieldAlert className="h-4 w-4 shrink-0" />
                          {anchorOnly
                            ? '二次确认：撤销隔离锚点并恢复原始文件名？'
                            : '二次确认：放弃断点并原子回滚原盘？'}
                        </div>
                        <div className="font-mono-data text-[11px] space-y-0.5 break-all">
                          <div>目标磁盘：{cp.vhdxPath}</div>
                          {anchorOnly ? (
                            <>
                              <div>隔离工作文件：{cp.isolatedWorkingVhdxPath ?? cp.vhdxPath}</div>
                              <div>锚点检查点：{cp.checkpointPath}（0 字节改写）</div>
                            </>
                          ) : (
                            <div>撤销日志：{cp.undoJournalPath}</div>
                          )}
                          <div>挂载影响：{cp.targetIsAttached ? '目标盘已挂载，操作前将先卸载' : '离线执行，不修改宿主机挂载'}</div>
                        </div>
                        <div className="flex items-center gap-2">
                          <button
                            type="button"
                            disabled={applying || Boolean(resumingPath)}
                            onClick={() => handleRollbackCheckpoint(cp)}
                            className="inline-flex items-center gap-1.5 rounded-md bg-amber-600 px-3 py-1 text-xs font-medium text-white hover:bg-amber-700 disabled:opacity-40 cursor-pointer"
                          >
                            <RotateCcw className="h-3.5 w-3.5" />
                            {anchorOnly ? '确认恢复原始文件名' : '确认回滚此原盘'}
                          </button>
                          <button
                            type="button"
                            onClick={() => setConfirmRollbackCp(null)}
                            className="rounded-md fluent-card px-2.5 py-1 text-xs cursor-pointer"
                          >
                            取消
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}

          {undoJournals.length > 0 && (
            <div className="fluent-card p-4 space-y-2.5">
              <div className="font-semibold text-sm">发现的原地缩容撤销日志 (.shrink-undo)</div>
              {undoJournals.map((u) => (
                <div key={u.journalPath} className="fluent-subtle p-3 space-y-1 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono-data font-medium break-all">{u.journalPath}</span>
                    <div className="flex items-center gap-2">
                      <span
                        className={`rounded px-1.5 py-0.5 text-[11px] font-medium ${
                          u.needsRollback
                            ? 'bg-amber-500/20 text-amber-700 dark:text-amber-300'
                            : 'bg-slate-500/15 text-[var(--text-secondary)]'
                        }`}
                      >
                        {u.needsRollback ? '待回滚 (原地撤销)' : u.isHeaderValid ? '可清理' : '日志头损坏'}
                      </span>
                      <button
                        type="button"
                        onClick={() => bridge.invoke('revealInExplorer', { path: u.journalPath }).catch(() => {})}
                        className="inline-flex items-center gap-1 rounded fluent-card px-2 py-0.5 text-[11px] hover:opacity-85 cursor-pointer"
                      >
                        <ExternalLink className="h-3 w-3" /> 定位
                      </button>
                    </div>
                  </div>
                  <div className="font-mono-data text-[11px] text-[var(--text-secondary)]">
                    目标盘 ({u.targetExists ? (u.targetIsAttached ? '已挂载' : '未挂载') : '缺失'})：{u.targetVhdxPath ?? '(未知)'} · 原长 {formatBytes(u.originalFileLengthBytes)} · 已录 {u.validEntryCount} 帧 ({formatBytes(u.journalSizeBytes)})
                  </div>
                  <div className="text-[var(--text-primary)]">建议：{u.recommendedAction}</div>
                </div>
              ))}
            </div>
          )}

          {scanResult.journals.length > 0 && (
            <div className="fluent-card p-4 space-y-2.5">
              <div className="font-semibold text-sm">发现的事务日志</div>
              {scanResult.journals.map((j) => (
                <div key={j.journalPath} className="fluent-subtle p-3 space-y-1 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono-data font-medium break-all">{j.journalPath}</span>
                    <span
                      className={`rounded px-1.5 py-0.5 text-[11px] font-medium ${
                        j.needsRollback
                          ? 'bg-amber-500/20 text-amber-700 dark:text-amber-300'
                          : 'bg-slate-500/15 text-[var(--text-secondary)]'
                      }`}
                    >
                      状态：{j.journal.state}
                    </span>
                  </div>
                  <div className="font-mono-data text-[11px] text-[var(--text-secondary)]">
                    原盘 ({j.originalExists ? '存在' : '缺失'})：{j.journal.originalPath}
                  </div>
                  <div className="font-mono-data text-[11px] text-[var(--text-secondary)]">
                    备份 ({j.backupExists ? '存在' : '缺失'})：{j.journal.backupPath}
                  </div>
                  <div className="text-[var(--text-primary)]">建议：{j.recommendedAction}</div>
                </div>
              ))}
            </div>
          )}

          {scanResult.orphanStagingFiles.length > 0 && (
            <div className="fluent-card p-4 space-y-2.5">
              <div className="font-semibold text-sm">发现的孤儿暂存 VHDX</div>
              {scanResult.orphanStagingFiles.map((s) => (
                <div key={s.path} className="fluent-subtle p-3 flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div className="min-w-0">
                    <div className="font-mono-data break-all">{s.path}</div>
                    <div className="text-[11px] text-[var(--text-secondary)] mt-0.5">
                      大小：{formatBytes(s.sizeBytes)} · {s.isAttached ? '已挂载（清理前将先卸载）' : '未挂载'}
                      {s.referencedByActiveJournal ? ' · 被活动日志引用（回滚后可安全删除）' : ''}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => bridge.invoke('revealInExplorer', { path: s.path }).catch(() => {})}
                    className="inline-flex items-center gap-1 rounded fluent-card px-2 py-1 text-[11px] hover:opacity-85 cursor-pointer"
                  >
                    <ExternalLink className="h-3 w-3" /> 定位
                  </button>
                </div>
              ))}
            </div>
          )}

          {scanResult.backupFiles.length > 0 && (
            <div className="fluent-card p-4 space-y-2.5">
              <div className="font-semibold text-sm">保留的备份文件（仅展示，不自动删除）</div>
              {scanResult.backupFiles.map((b) => (
                <div key={b.path} className="fluent-subtle p-3 flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div className="font-mono-data break-all">
                    {b.path} <span className="text-[var(--text-secondary)]">({formatBytes(b.sizeBytes)})</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => bridge.invoke('revealInExplorer', { path: b.path }).catch(() => {})}
                    className="inline-flex items-center gap-1 rounded fluent-card px-2 py-1 text-[11px] hover:opacity-85 cursor-pointer"
                  >
                    <ExternalLink className="h-3 w-3" /> 定位
                  </button>
                </div>
              ))}
            </div>
          )}

          {(pendingRollbacks > 0 || cleanableStaging > 0) && (
            <div className="fluent-card p-4 space-y-3">
              <div className="font-semibold text-sm">恢复执行选项</div>
              <div className="flex flex-wrap gap-4 text-xs">
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input type="checkbox" checked={doRollback} onChange={(e) => setDoRollback(e.target.checked)} />
                  回滚未完成事务日志（恢复原盘备份）
                </label>
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input type="checkbox" checked={doCleanup} onChange={(e) => setDoCleanup(e.target.checked)} />
                  清理孤儿暂存文件 (.shrink-staging-*.vhdx)
                </label>
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input type="checkbox" checked={deleteJournal} onChange={(e) => setDeleteJournal(e.target.checked)} />
                  回滚完成后删除日志
                </label>
              </div>

              {!confirmOpen ? (
                <button
                  type="button"
                  disabled={!hasActionable || applying}
                  onClick={() => setConfirmOpen(true)}
                  className="inline-flex items-center gap-1.5 rounded-md bg-amber-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-amber-700 disabled:opacity-45 cursor-pointer"
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  执行恢复与清理
                </button>
              ) : (
                <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3.5 space-y-2.5 text-xs">
                  <div className="flex items-center gap-2 font-semibold text-amber-700 dark:text-amber-300">
                    <ShieldAlert className="h-4 w-4" />
                    确认执行恢复（如涉及已挂载 VHDX 将触发 Windows UAC 提权卸载）
                  </div>
                  <p className="text-[var(--text-secondary)]">
                    将回滚 {doRollback ? pendingRollbacks : 0} 份事务日志并删除 {doCleanup ? cleanableStaging : 0} 个孤儿暂存文件，保留的 <code className="font-mono-data">.shrink-backup-*.vhdx</code> 不会被删除。
                  </p>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      disabled={applying}
                      onClick={handleApply}
                      className="inline-flex items-center gap-1.5 rounded-md bg-amber-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-amber-700 disabled:opacity-50 cursor-pointer"
                    >
                      {applying ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Trash2 className="h-3.5 w-3.5" />}
                      确认执行
                    </button>
                    <button
                      type="button"
                      onClick={() => setConfirmOpen(false)}
                      className="rounded-md fluent-subtle px-3 py-1.5 text-xs cursor-pointer"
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
    </div>
  );
}
