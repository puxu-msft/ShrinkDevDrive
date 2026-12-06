import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Loader2,
  Power,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Skull,
  Unplug,
} from 'lucide-react';
import type {
  OccupyingProcessInfo,
  UninspectableProcessInfo,
  VhdxLockInspectionReport,
  VolumeHandleKind,
  VolumeOccupancyReason,
} from '../bridge/types';

interface OccupancyDiagnosticsPanelProps {
  title?: string;
  targetPath?: string;
  lockReport?: VhdxLockInspectionReport | null;
  fallbackProcesses?: OccupyingProcessInfo[];
  loading?: boolean;
  detaching?: boolean;
  busy?: boolean;
  terminatingPid?: number | null;
  compactLayout?: boolean;
  rescanLabel?: string;
  onRescan: (elevated: boolean) => void;
  onTerminateProcess?: (processId: number, processName: string, creationTimeFileTime: string) => void;
  onForceDetach?: () => void;
}

function formatHandleKindBadge(kind: VolumeHandleKind): { label: string; className: string } {
  switch (kind) {
    case 'currentWorkingDirectory':
      return { label: 'CWD', className: 'bg-purple-500/15 text-purple-700 dark:text-purple-300' };
    case 'openFile':
      return { label: '打开文件', className: 'bg-sky-500/15 text-sky-700 dark:text-sky-300' };
    case 'openDirectory':
      return { label: '目录', className: 'bg-indigo-500/15 text-indigo-700 dark:text-indigo-300' };
    case 'volumeHandle':
      return { label: '卷句柄', className: 'bg-amber-500/15 text-amber-700 dark:text-amber-300' };
    case 'executable':
      return { label: '可执行文件', className: 'bg-rose-500/15 text-rose-700 dark:text-rose-300' };
    case 'loadedModule':
      return { label: '模块', className: 'bg-teal-500/15 text-teal-700 dark:text-teal-300' };
    default:
      return { label: kind, className: 'bg-slate-500/15 text-slate-700 dark:text-slate-300' };
  }
}

export function OccupancyDiagnosticsPanel({
  title = '卷占用与句柄诊断',
  targetPath,
  lockReport,
  fallbackProcesses,
  loading = false,
  detaching = false,
  busy = false,
  terminatingPid = null,
  compactLayout = false,
  rescanLabel = '重新扫描占用',
  onRescan,
  onTerminateProcess,
  onForceDetach,
}: OccupancyDiagnosticsPanelProps) {
  const [confirmKillPid, setConfirmKillPid] = useState<number | null>(null);
  const [confirmForceDetach, setConfirmForceDetach] = useState(false);
  const [expandedPids, setExpandedPids] = useState<Record<number, boolean>>({});
  const [showUninspectableList, setShowUninspectableList] = useState(false);

  const canForceDismount = lockReport?.canForceDismount ?? true;
  const isAttached = lockReport?.isAttached ?? true;

  // SR-20: Close open inline confirmations immediately on disk switch, rescan, or guardrail change!
  useEffect(() => {
    setConfirmKillPid(null);
    setConfirmForceDetach(false);
    setExpandedPids({});
  }, [targetPath, lockReport?.vhdxPath, lockReport?.inputPath]);

  useEffect(() => {
    if (loading || !canForceDismount || !isAttached) {
      setConfirmForceDetach(false);
    }
  }, [loading, canForceDismount, isAttached]);

  const processes: OccupyingProcessInfo[] =
    lockReport?.occupyingProcesses && lockReport.occupyingProcesses.length > 0
      ? lockReport.occupyingProcesses
      : fallbackProcesses ?? lockReport?.occupyingProcesses ?? [];

  const reasons: VolumeOccupancyReason[] = lockReport?.reasons ?? [];
  const uninspectableCount = lockReport?.uninspectableProcessCount ?? 0;
  const uninspectableProcesses: UninspectableProcessInfo[] = lockReport?.uninspectableProcesses ?? [];
  const requiresElevationScan = lockReport?.requiresElevationForFullHandleScan ?? false;
  const safetyBlockers = lockReport?.forceDismountSafetyBlockers ?? [];
  const anyVolumeInUse = lockReport?.anyVolumeInUse ?? processes.length > 0;

  const toggleExpandPaths = (pid: number) => {
    setExpandedPids((prev) => ({ ...prev, [pid]: !prev[pid] }));
  };

  return (
    <div className={`${compactLayout ? 'fluent-card p-3' : 'fluent-card p-4'} space-y-3 text-xs`}>
      {/* Header & Action Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-semibold text-sm">{title}</span>
          {loading ? (
            <span className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] bg-sky-500/15 text-sky-700 dark:text-sky-300">
              <Loader2 className="h-3 w-3 animate-spin" />
              正在扫描内核句柄表...
            </span>
          ) : anyVolumeInUse ? (
            <span className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-medium bg-red-500/15 text-red-700 dark:text-red-300">
              <AlertTriangle className="h-3 w-3" />
              {processes.length > 0 ? `已定位 ${processes.length} 个占用进程` : '卷存在活动句柄'}
            </span>
          ) : (
            <span className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-medium bg-emerald-500/15 text-emerald-700 dark:text-emerald-300">
              <CheckCircle2 className="h-3 w-3" />
              未发现用户态占用进程
            </span>
          )}
          {lockReport?.hasElevatedHandleScanPrivilege && (
            <span className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] bg-emerald-500/15 text-emerald-700 dark:text-emerald-300">
              <ShieldCheck className="h-3 w-3" />
              完整提权句柄扫描
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            disabled={loading || detaching || busy}
            onClick={() => onRescan(false)}
            className="inline-flex items-center gap-1 rounded-md fluent-subtle px-2.5 py-1 text-xs font-medium hover:opacity-85 disabled:opacity-45 cursor-pointer"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            {rescanLabel}
          </button>

          {(requiresElevationScan || (lockReport && !lockReport.isAdministrator)) && (
            <button
              type="button"
              disabled={loading || detaching || busy}
              onClick={() => onRescan(true)}
              className="inline-flex items-center gap-1 rounded-md bg-amber-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-amber-700 disabled:opacity-45 cursor-pointer"
            >
              <ShieldAlert className="h-3.5 w-3.5" />
              提权扫描完整句柄
            </button>
          )}

          {isAttached && onForceDetach && (
            <button
              type="button"
              disabled={loading || detaching || busy || !canForceDismount}
              title={
                !canForceDismount && safetyBlockers.length > 0
                  ? safetyBlockers.join('；')
                  : '刷盘后强制使该卷打开句柄失效并分离 VHDX'
              }
              onClick={() => setConfirmForceDetach(true)}
              className="inline-flex items-center gap-1 rounded-md bg-red-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-red-700 disabled:opacity-45 cursor-pointer"
            >
              {detaching ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Unplug className="h-3.5 w-3.5" />}
              强制切断句柄并卸载 VHDX
            </button>
          )}
        </div>
      </div>

      {/* Inline Force Detach Risk Confirmation */}
      {confirmForceDetach && onForceDetach && isAttached && canForceDismount && (
        <div className="rounded-lg border border-red-500/45 bg-red-500/10 p-3 space-y-2">
          <div className="font-semibold text-red-700 dark:text-red-300 flex items-center gap-1.5">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            确认强制切断句柄并卸载 VHDX？（将请求 Windows UAC 提权）
          </div>
          {targetPath && (
            <div className="font-mono-data text-[11px] text-[var(--text-primary)] break-all">
              目标磁盘：{targetPath}
            </div>
          )}
          <p className="text-[var(--text-secondary)]">
            操作会先执行 <code>FlushFileBuffers</code> 落盘，再调用 <code>FSCTL_DISMOUNT_VOLUME</code> +{' '}
            <code>IOCTL_VOLUME_OFFLINE</code> 使该卷上所有打开的文件/目录句柄立即失效并分离虚拟磁盘（不会杀死宿主机进程）。请确保该盘内没有未保存的编辑器内容；卸载完成后即可免 UAC 直接执行离线原地缩容。
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={detaching || loading || busy || !canForceDismount || !isAttached}
              onClick={() => {
                if (detaching || loading || busy || !canForceDismount || !isAttached) return;
                setConfirmForceDetach(false);
                onForceDetach();
              }}
              className="inline-flex items-center gap-1 rounded-md bg-red-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-red-700 disabled:opacity-50 cursor-pointer"
            >
              <Power className="h-3.5 w-3.5" />
              确认强制卸载 VHDX
            </button>
            <button
              type="button"
              onClick={() => setConfirmForceDetach(false)}
              className="rounded-md fluent-card px-3 py-1.5 text-xs cursor-pointer"
            >
              取消
            </button>
          </div>
        </div>
      )}

      {/* Safety blockers */}
      {!canForceDismount && safetyBlockers.length > 0 && (
        <div className="rounded-lg border border-red-500/35 bg-red-500/10 p-2.5 text-red-700 dark:text-red-300 space-y-1">
          <div className="font-semibold">安全护栏已禁用强制卸载：</div>
          {safetyBlockers.map((msg, i) => (
            <div key={i}>• {msg}</div>
          ))}
        </div>
      )}

      {/* System / Diagnostic Reasons */}
      {reasons.length > 0 && (
        <div className="space-y-1.5">
          {reasons.map((r, i) => (
            <div
              key={`${r.code}-${i}`}
              className={`rounded-lg border p-2.5 space-y-1 ${
                r.severity === 'blocker'
                  ? 'border-red-500/35 bg-red-500/10 text-red-700 dark:text-red-300'
                  : r.severity === 'warning'
                    ? 'border-amber-500/35 bg-amber-500/10 text-amber-800 dark:text-amber-200'
                    : 'border-sky-500/35 bg-sky-500/10 text-sky-800 dark:text-sky-200'
              }`}
            >
              <div className="font-semibold">
                [{r.code}] {r.title}
              </div>
              <div>{r.message}</div>
              {r.relatedPaths && r.relatedPaths.length > 0 && (
                <div className="font-mono-data text-[11px] opacity-90 space-y-0.5 pt-0.5">
                  {r.relatedPaths.map((rp, idx) => (
                    <div key={idx} className="break-all">
                      • {rp}
                    </div>
                  ))}
                </div>
              )}
            </div>
          ))}
        </div>
      )}

      {/* Detailed Occupying Processes Table / List */}
      {processes.length > 0 && (
        <div className="space-y-2">
          {processes.map((proc) => {
            const paths = proc.occupiedPaths ?? [];
            const isExpanded = Boolean(expandedPids[proc.processId]);
            const visiblePaths = isExpanded ? paths : paths.slice(0, 3);
            const handleCount = proc.totalMatchedHandles ?? proc.handleCount ?? Math.max(paths.length, 1);
            const isCritical = Boolean(proc.isSystemOrCritical);
            const isConfirmingKill = confirmKillPid === proc.processId;
            const isTerminatingThis = terminatingPid === proc.processId;
            const creationTimeText =
              typeof proc.creationTimeFileTime === 'string' && /^[1-9]\d*$/.test(proc.creationTimeFileTime.trim())
                ? proc.creationTimeFileTime.trim()
                : null;

            return (
              <div key={proc.processId} className="fluent-subtle p-3 space-y-2">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-semibold text-xs">
                        {proc.processName} (PID {proc.processId})
                      </span>
                      <span className="font-mono-data rounded px-1.5 py-0.5 text-[11px] bg-slate-500/15">
                        {handleCount} 个句柄
                      </span>
                      {(proc.handleKinds ?? []).map((k) => {
                        const badge = formatHandleKindBadge(k);
                        return (
                          <span key={k} className={`rounded px-1.5 py-0.5 text-[11px] font-medium ${badge.className}`}>
                            {badge.label}
                          </span>
                        );
                      })}
                      {proc.serviceNames && proc.serviceNames.length > 0 && (
                        <span className="rounded px-1.5 py-0.5 text-[11px] font-medium bg-amber-500/15 text-amber-800 dark:text-amber-200">
                          服务：{proc.serviceNames.slice(0, 2).join(', ')}
                        </span>
                      )}
                    </div>

                    {proc.displayName && (
                      <div className="text-[11px] text-[var(--text-secondary)] truncate">{proc.displayName}</div>
                    )}
                    {proc.executablePath && (
                      <div className="font-mono-data text-[11px] text-[var(--text-secondary)] break-all">
                        程序：{proc.executablePath}
                      </div>
                    )}
                    {proc.commandLine && (
                      <div className="font-mono-data text-[11px] text-[var(--text-secondary)] break-all line-clamp-2">
                        命令行：{proc.commandLine}
                      </div>
                    )}
                  </div>

                  {/* Terminate user process control (strictly disabled/hidden for critical/system processes) */}
                  <div className="shrink-0">
                    {isCritical ? (
                      <span className="inline-flex items-center gap-1 rounded px-2 py-1 text-[11px] bg-slate-500/15 text-[var(--text-secondary)]">
                        <ShieldCheck className="h-3 w-3" />
                        受保护进程
                      </span>
                    ) : onTerminateProcess ? (
                      isConfirmingKill ? (
                        <div className="flex items-center gap-1.5">
                          <button
                            type="button"
                            disabled={isTerminatingThis || busy || loading || !creationTimeText}
                            onClick={() => {
                              if (!creationTimeText) return;
                              setConfirmKillPid(null);
                              onTerminateProcess(proc.processId, proc.processName, creationTimeText);
                            }}
                            className="rounded bg-red-600 px-2 py-1 text-[11px] font-medium text-white hover:bg-red-700 disabled:opacity-50 cursor-pointer"
                          >
                            确认结束
                          </button>
                          <button
                            type="button"
                            onClick={() => setConfirmKillPid(null)}
                            className="rounded fluent-card px-2 py-1 text-[11px] cursor-pointer"
                          >
                            取消
                          </button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          disabled={isTerminatingThis || busy || loading || !creationTimeText}
                          title={!creationTimeText ? '缺少无损 64 位进程创建时间戳校验，禁止裸 PID 结束' : undefined}
                          onClick={() => setConfirmKillPid(proc.processId)}
                          className="inline-flex items-center gap-1 rounded-md border border-red-500/35 bg-red-500/10 px-2 py-1 text-[11px] font-medium text-red-700 dark:text-red-300 hover:bg-red-500/20 disabled:opacity-45 cursor-pointer"
                        >
                          {isTerminatingThis ? (
                            <Loader2 className="h-3 w-3 animate-spin" />
                          ) : (
                            <Skull className="h-3 w-3" />
                          )}
                          结束进程
                        </button>
                      )
                    ) : null}
                  </div>
                </div>

                {/* Concrete Occupied Paths */}
                {paths.length > 0 && (
                  <div className="rounded bg-black/[0.03] dark:bg-white/[0.04] p-2 space-y-1 font-mono-data text-[11px]">
                    <div className="text-[10px] uppercase tracking-wide text-[var(--text-secondary)]">
                      占用的具体文件 / 目录路径（展示 {visiblePaths.length}/{paths.length}）
                    </div>
                    {visiblePaths.map((p, idx) => (
                      <div key={idx} className="break-all text-[var(--text-primary)]">
                        • {p}
                      </div>
                    ))}
                    {paths.length > 3 && (
                      <button
                        type="button"
                        onClick={() => toggleExpandPaths(proc.processId)}
                        className="inline-flex items-center gap-1 text-[11px] text-[var(--accent)] hover:underline pt-0.5 cursor-pointer"
                      >
                        {isExpanded ? (
                          <>
                            <ChevronDown className="h-3 w-3" /> 收起路径
                          </>
                        ) : (
                          <>
                            <ChevronRight className="h-3 w-3" /> 展开全部 {paths.length} 条路径
                          </>
                        )}
                      </button>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {/* Uninspectable elevated / system processes collapsible reminder */}
      {uninspectableCount > 0 && (
        <div className="rounded-lg border border-amber-500/30 bg-amber-500/5 p-2.5 space-y-1.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <button
              type="button"
              onClick={() => setShowUninspectableList((v) => !v)}
              className="inline-flex items-center gap-1 text-[11px] font-medium text-amber-800 dark:text-amber-200 cursor-pointer"
            >
              {showUninspectableList ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
              另有 {uninspectableCount} 个系统/服务/提权进程未在当前权限下扫描句柄
              {requiresElevationScan ? '（建议点击「提权扫描完整句柄」）' : ''}
            </button>
          </div>
          {showUninspectableList && uninspectableProcesses.length > 0 && (
            <div className="max-h-36 overflow-y-auto space-y-1 font-mono-data text-[11px] text-[var(--text-secondary)] pt-1">
              {uninspectableProcesses.slice(0, 20).map((u) => (
                <div key={u.processId} className="flex flex-wrap items-center justify-between gap-2">
                  <span>
                    {u.processName} (PID {u.processId}, {u.fileHandleCount} 句柄)
                    {u.serviceNames && u.serviceNames.length > 0 ? ` [服务: ${u.serviceNames.slice(0, 2).join(', ')}]` : ''}
                  </span>
                  <span className="text-[10px]">{u.reason}</span>
                </div>
              ))}
              {uninspectableCount > uninspectableProcesses.length && (
                <div className="text-[10px] text-amber-800/80 dark:text-amber-200/80 pt-0.5">
                  已显示前 {uninspectableProcesses.length} 个代表性进程（共 {uninspectableCount} 个）；点击「重新扫描 / 提权扫描完整句柄」可获取完整清单。
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
