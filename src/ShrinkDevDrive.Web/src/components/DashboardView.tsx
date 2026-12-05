import { useState } from 'react';
import {
  FolderOpen,
  HardDrive,
  RefreshCw,
  ShieldCheck,
  ShieldAlert,
  ArrowRight,
  ExternalLink,
  Upload,
  CheckCircle2,
  AlertTriangle,
} from 'lucide-react';
import type { DiscoveredVhdxItem, VhdxDiscoveryReport } from '../bridge/types';
import { clampPercent, formatBytes } from '../utils/format';

interface DashboardViewProps {
  discovery: VhdxDiscoveryReport | null;
  loading: boolean;
  error: string | null;
  onRefresh: () => void;
  onSelectVhdx: (vhdxPath: string) => void;
  onPickVhdxFile: () => void;
  onRevealPath: (path: string) => void;
}

export function DashboardView({
  discovery,
  loading,
  error,
  onRefresh,
  onSelectVhdx,
  onPickVhdxFile,
  onRevealPath,
}: DashboardViewProps) {
  const [manualPath, setManualPath] = useState('');

  const handleManualSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = manualPath.trim();
    if (trimmed) {
      onSelectVhdx(trimmed);
    }
  };

  return (
    <div className="space-y-5">
      {/* Header bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">本机虚拟磁盘与 Dev Drive</h1>
          <p className="text-xs text-[var(--text-secondary)] mt-0.5">
            非提权只读自动发现本机 VHDX 与 ReFS / Dev Drive 卷，按需执行操作时才会请求一次性 UAC 提权。
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={onPickVhdxFile}
            className="inline-flex items-center gap-1.5 rounded-md bg-[var(--accent)] px-3 py-1.5 text-xs font-medium text-white hover:opacity-90 transition cursor-pointer"
          >
            <FolderOpen className="h-3.5 w-3.5" />
            选择 .vhdx 文件
          </button>
          <button
            type="button"
            onClick={onRefresh}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-md fluent-subtle px-3 py-1.5 text-xs font-medium hover:opacity-85 transition disabled:opacity-50 cursor-pointer"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            刷新发现
          </button>
        </div>
      </div>

      {/* Quick open / drag-drop strip */}
      <form onSubmit={handleManualSubmit} className="fluent-card p-3.5 flex flex-wrap items-center gap-2.5">
        <div className="flex items-center gap-2 text-xs text-[var(--text-secondary)] shrink-0">
          <Upload className="h-4 w-4 text-[var(--accent)]" />
          <span>支持直接拖入任意 .vhdx 文件到窗口，或输入完整路径：</span>
        </div>
        <input
          type="text"
          value={manualPath}
          onChange={(e) => setManualPath(e.target.value)}
          placeholder="例如 D:\DevDrive\Work.vhdx"
          aria-label="输入 VHDX 路径"
          className="font-mono-data flex-1 min-w-[240px] rounded-md border border-[var(--border-subtle)] bg-transparent px-2.5 py-1.5 text-xs focus:outline-none focus:ring-2 focus:ring-[var(--accent)]/40"
        />
        <button
          type="submit"
          disabled={!manualPath.trim()}
          className="inline-flex items-center gap-1 rounded-md fluent-subtle px-3 py-1.5 text-xs font-medium hover:opacity-85 disabled:opacity-40 cursor-pointer"
        >
          打开检查
          <ArrowRight className="h-3.5 w-3.5" />
        </button>
      </form>

      {error && (
        <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-3 text-xs text-red-700 dark:text-red-300 flex items-center gap-2">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Discovered VHDX cards */}
      {loading && !discovery ? (
        <div className="fluent-card p-8 text-center text-xs text-[var(--text-secondary)]">
          正在非提权探测本机 AutoAttachVirtualDisks、挂载虚拟磁盘与 Dev Drive...
        </div>
      ) : discovery && discovery.items.length > 0 ? (
        <div className="grid grid-cols-1 gap-3.5">
          {discovery.items.map((item) => (
            <DiscoveredCard
              key={item.id}
              item={item}
              onSelectVhdx={onSelectVhdx}
              onRevealPath={onRevealPath}
            />
          ))}
        </div>
      ) : (
        <div className="fluent-card p-10 text-center space-y-3">
          <HardDrive className="h-9 w-9 mx-auto text-[var(--text-secondary)] opacity-60" />
          <div className="text-sm font-medium">未自动发现已登记或已挂载的 VHDX</div>
          <p className="text-xs text-[var(--text-secondary)] max-w-md mx-auto">
            你可以点击上方「选择 .vhdx 文件」或直接将本地任意 <code className="font-mono-data">.vhdx</code> 文件拖入本窗口开始空间探测与收缩规划。
          </p>
        </div>
      )}

      {discovery && discovery.warnings.length > 0 && (
        <div className="fluent-subtle p-3 text-xs text-[var(--text-secondary)] space-y-1">
          <div className="font-medium text-amber-600 dark:text-amber-400">发现阶段提示</div>
          {discovery.warnings.map((w, i) => (
            <div key={i}>• {w}</div>
          ))}
        </div>
      )}
    </div>
  );
}

function DiscoveredCard({
  item,
  onSelectVhdx,
  onRevealPath,
}: {
  item: DiscoveredVhdxItem;
  onSelectVhdx: (path: string) => void;
  onRevealPath: (path: string) => void;
}) {
  const virtualBytes = item.virtualSizeBytes ?? item.totalVolumeBytes ?? 0;
  const hostBytes = item.hostFileSizeBytes ?? 0;
  const usedBytes = item.usedVolumeBytes ?? 0;

  const hostPct = virtualBytes > 0 ? clampPercent((hostBytes / virtualBytes) * 100) : 0;
  const usedPct = virtualBytes > 0 ? clampPercent((usedBytes / virtualBytes) * 100) : 0;

  return (
    <div className="fluent-card p-4 transition hover:border-[var(--accent)]/50">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1 min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <HardDrive className="h-4 w-4 text-[var(--accent)] shrink-0" />
            <span className="font-semibold text-sm truncate">{item.displayName}</span>

            {item.fileSystem && (
              <span className="rounded px-1.5 py-0.5 text-[11px] font-medium bg-sky-500/15 text-sky-700 dark:text-sky-300">
                {item.fileSystem}
              </span>
            )}

            {item.isDevDrive && (
              <span
                className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-medium ${
                  item.isDevDriveTrusted
                    ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                    : 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
                }`}
              >
                {item.isDevDriveTrusted ? (
                  <>
                    <ShieldCheck className="h-3 w-3" /> Dev Drive · 已信任
                  </>
                ) : (
                  <>
                    <ShieldAlert className="h-3 w-3" /> Dev Drive · 未信任
                  </>
                )}
              </span>
            )}

            {item.isAutoAttachRegistered && (
              <span className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] bg-indigo-500/15 text-indigo-700 dark:text-indigo-300">
                <CheckCircle2 className="h-3 w-3" /> 开机自动挂载
              </span>
            )}

            <span className="rounded px-1.5 py-0.5 text-[11px] fluent-subtle text-[var(--text-secondary)]">
              {item.isCurrentlyAttached ? '已挂载' : '未挂载'}
            </span>
          </div>

          <div className="font-mono-data text-xs text-[var(--text-secondary)] break-all">
            {item.vhdxPath ?? '直接分区卷（无 VHDX 宿主机文件）'}
          </div>

          {item.mountPaths.length > 0 && (
            <div className="text-xs text-[var(--text-secondary)]">
              挂载点：<span className="font-mono-data text-[var(--text-primary)]">{item.mountPaths.join(', ')}</span>
            </div>
          )}
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {item.vhdxPath && item.existsOnDisk && (
            <>
              <button
                type="button"
                onClick={() => onRevealPath(item.vhdxPath!)}
                title="在文件资源管理器中定位"
                className="inline-flex items-center gap-1 rounded-md fluent-subtle px-2.5 py-1.5 text-xs hover:opacity-85 cursor-pointer"
              >
                <ExternalLink className="h-3.5 w-3.5" />
                定位
              </button>
              <button
                type="button"
                onClick={() => onSelectVhdx(item.vhdxPath!)}
                className="inline-flex items-center gap-1 rounded-md bg-[var(--accent)] px-3 py-1.5 text-xs font-medium text-white hover:opacity-90 cursor-pointer"
              >
                检查与收缩规划
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </>
          )}
        </div>
      </div>

      {/* Stacked proportion bar: Used Data vs Host Physical vs Virtual Size */}
      <div className="mt-3.5 space-y-1.5">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex flex-wrap items-center gap-4">
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-blue-500" />
              卷内已用：<strong className="font-mono-data">{formatBytes(item.usedVolumeBytes)}</strong>
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-amber-500" />
              宿主机物理占用：<strong className="font-mono-data">{formatBytes(item.hostFileSizeBytes)}</strong>
            </span>
          </div>
          <span className="text-[var(--text-secondary)]">
            虚拟上限：<strong className="font-mono-data text-[var(--text-primary)]">{formatBytes(item.virtualSizeBytes ?? item.totalVolumeBytes)}</strong>
            {item.allocationType ? ` (${item.allocationType})` : ''}
          </span>
        </div>

        <div className="relative h-2.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-neutral-700">
          {hostPct > 0 && (
            <div
              className="absolute inset-y-0 left-0 bg-amber-500/75 transition-all"
              style={{ width: `${Math.max(hostPct, 1.5)}%` }}
            />
          )}
          {usedPct > 0 && (
            <div
              className="absolute inset-y-0 left-0 bg-blue-500 transition-all"
              style={{ width: `${Math.max(usedPct, 1)}%` }}
            />
          )}
        </div>
      </div>

      {item.notes.length > 0 && (
        <div className="mt-2.5 text-xs text-amber-600 dark:text-amber-400">
          {item.notes.map((n, idx) => (
            <div key={idx}>• {n}</div>
          ))}
        </div>
      )}
    </div>
  );
}
