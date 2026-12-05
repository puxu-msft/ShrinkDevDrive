import { useState } from 'react';
import {
  FolderSearch,
  RotateCcw,
  Trash2,
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  ShieldAlert,
  Loader2,
} from 'lucide-react';
import type { IHostBridge } from '../bridge/hostBridge';
import type { RecoveryActionResult, RecoveryScanResult } from '../bridge/types';
import { formatBytes } from '../utils/format';

interface RecoveryViewProps {
  bridge: IHostBridge;
  initialPath?: string;
}

export function RecoveryView({ bridge, initialPath = '' }: RecoveryViewProps) {
  const [scanPath, setScanPath] = useState(initialPath);
  const [recursive, setRecursive] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [applying, setApplying] = useState(false);
  const [scanResult, setScanResult] = useState<RecoveryScanResult | null>(null);
  const [actionResult, setActionResult] = useState<RecoveryActionResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [doRollback, setDoRollback] = useState(true);
  const [doCleanup, setDoCleanup] = useState(true);
  const [deleteJournal, setDeleteJournal] = useState(true);
  const [confirmOpen, setConfirmOpen] = useState(false);

  const handlePickFolder = async () => {
    try {
      const res = await bridge.invoke<{ path: string | null }>('pickDirectory', { initialDirectory: scanPath || null });
      if (res.path) {
        setScanPath(res.path);
      }
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const handleScan = async (targetOverride?: string) => {
    const target = (targetOverride ?? scanPath).trim();
    if (!target) return;
    setScanning(true);
    setError(null);
    setActionResult(null);
    setConfirmOpen(false);
    try {
      const res = await bridge.invoke<RecoveryScanResult>('recoverScan', { path: target, recursive });
      setScanResult(res);
    } catch (err) {
      setError((err as Error).message);
      setScanResult(null);
    } finally {
      setScanning(false);
    }
  };

  const handleApply = async () => {
    if (!scanResult) return;
    setApplying(true);
    setError(null);
    setConfirmOpen(false);
    try {
      const res = await bridge.invoke<RecoveryActionResult>('recoverApply', {
        path: scanResult.scannedPath,
        recursive,
        rollback: doRollback,
        cleanupStaging: doCleanup,
        deleteJournal,
      });
      setActionResult(res);
      // Re-scan to reflect clean state
      const refreshed = await bridge.invoke<RecoveryScanResult>('recoverScan', {
        path: scanResult.scannedPath,
        recursive,
      });
      setScanResult(refreshed);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setApplying(false);
    }
  };

  const undoJournals = scanResult?.undoJournals ?? [];
  const pendingSwapRollbacks = scanResult?.journals.filter((j) => j.needsRollback).length ?? 0;
  const pendingUndoRollbacks = undoJournals.filter((u) => u.needsRollback).length;
  const cleanableStaleUndos = undoJournals.filter((u) => !u.needsRollback).length;
  const pendingRollbacks = pendingSwapRollbacks + pendingUndoRollbacks;
  const cleanableStaging = (scanResult?.orphanStagingFiles.length ?? 0) + cleanableStaleUndos;
  const hasActionable = (doRollback && pendingRollbacks > 0) || (doCleanup && cleanableStaging > 0);

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">崩溃恢复与残留清理</h1>
        <p className="text-xs text-[var(--text-secondary)] mt-0.5">
          扫描指定目录或 VHDX 中的原地撤销日志（<code className="font-mono-data">.shrink-undo</code>）、重建事务日志（<code className="font-mono-data">.shrink-journal.json</code>）与孤儿暂存文件（<code className="font-mono-data">.shrink-staging-*.vhdx</code>），一键原子回滚并清理残留（保留备份永不自动删除）。
        </p>
      </div>

      <div className="fluent-card p-4 space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <input
            type="text"
            value={scanPath}
            onChange={(e) => setScanPath(e.target.value)}
            placeholder="输入 VHDX 路径或所在目录，例如 D:\DevDrive"
            aria-label="恢复扫描路径"
            className="font-mono-data flex-1 min-w-[260px] rounded-md border border-[var(--border-subtle)] bg-transparent px-3 py-1.5 text-xs focus:outline-none focus:ring-2 focus:ring-[var(--accent)]/40"
          />
          <button
            type="button"
            onClick={handlePickFolder}
            className="inline-flex items-center gap-1.5 rounded-md fluent-subtle px-3 py-1.5 text-xs font-medium hover:opacity-85 cursor-pointer"
          >
            <FolderSearch className="h-3.5 w-3.5" />
            选择目录
          </button>
          <button
            type="button"
            onClick={() => handleScan()}
            disabled={scanning || !scanPath.trim()}
            className="inline-flex items-center gap-1.5 rounded-md bg-[var(--accent)] px-3.5 py-1.5 text-xs font-medium text-white hover:opacity-90 disabled:opacity-45 cursor-pointer"
          >
            {scanning ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <FolderSearch className="h-3.5 w-3.5" />}
            扫描残留
          </button>
        </div>

        <label className="inline-flex items-center gap-2 text-xs text-[var(--text-secondary)] cursor-pointer">
          <input type="checkbox" checked={recursive} onChange={(e) => setRecursive(e.target.checked)} />
          递归扫描子目录
        </label>
      </div>

      {error && (
        <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-3 text-xs text-red-700 dark:text-red-300 flex items-center gap-2">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>{error}</span>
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
            <strong>{actionResult.cleanedStagingFiles.length + (actionResult.cleanedUndoJournals?.length ?? 0)}</strong> 项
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
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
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
