import { Shield, CheckCircle2, Lock, RefreshCw } from 'lucide-react';
import type { EnvInfo } from '../bridge/types';

interface EnvironmentViewProps {
  env: EnvInfo | null;
  loading: boolean;
  onRefresh: () => void;
}

export function EnvironmentView({ env, loading, onRefresh }: EnvironmentViewProps) {
  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">环境与最小权限安全状态</h1>
          <p className="text-xs text-[var(--text-secondary)] mt-0.5">
            零本地 TCP 端口架构：非提权 WebView2 界面 + 按需短生命周期提权 Named Pipe Worker（启动即通过 SE_PRIVILEGE_REMOVED 削权）。
          </p>
        </div>
        <button
          type="button"
          onClick={onRefresh}
          disabled={loading}
          className="inline-flex items-center gap-1.5 rounded-md fluent-subtle px-3 py-1.5 text-xs font-medium hover:opacity-85 disabled:opacity-50 cursor-pointer"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          刷新
        </button>
      </div>

      {!env ? (
        <div className="fluent-card p-6 text-xs text-[var(--text-secondary)]">正在读取本机环境信息...</div>
      ) : (
        <>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="fluent-card p-4 space-y-2.5">
              <div className="flex items-center gap-2 font-semibold text-sm">
                <Shield className="h-4 w-4 text-[var(--accent)]" />
                安全隔离模型
              </div>
              <dl className="grid grid-cols-[120px_1fr] gap-y-2 text-xs">
                <dt className="text-[var(--text-secondary)]">UI 进程权限</dt>
                <dd className="font-medium">
                  {env.isAdministrator ? '管理员（当前继承提权）' : '标准用户（非提权安全模式）'}
                </dd>
                <dt className="text-[var(--text-secondary)]">通信通道</dt>
                <dd className="font-mono-data">WebView2 进程内消息桥 + ACL 隔离 Named Pipe（零 TCP 端口）</dd>
                <dt className="text-[var(--text-secondary)]">提权后端</dt>
                <dd>
                  {env.workerExecutableExists ? (
                    <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 font-medium">
                      <CheckCircle2 className="h-3.5 w-3.5" /> shrinkdevdrive.exe 就绪（8 项最小特权白名单）
                    </span>
                  ) : (
                    <span className="text-amber-600 dark:text-amber-400">未检测到同目录 shrinkdevdrive.exe</span>
                  )}
                </dd>
                <dt className="text-[var(--text-secondary)]">鉴权机制</dt>
                <dd>一次性 256-bit ACL 令牌文件（读取覆零自毁）+ 常量时间校验</dd>
              </dl>
            </div>

            <div className="fluent-card p-4 space-y-2.5">
              <div className="flex items-center gap-2 font-semibold text-sm">
                <Lock className="h-4 w-4 text-[var(--accent)]" />
                运行环境
              </div>
              <dl className="grid grid-cols-[120px_1fr] gap-y-2 text-xs">
                <dt className="text-[var(--text-secondary)]">操作系统</dt>
                <dd className="font-mono-data">{env.osVersion}</dd>
                <dt className="text-[var(--text-secondary)]">.NET 运行时</dt>
                <dd className="font-mono-data">{env.dotNetRuntime}</dd>
                <dt className="text-[var(--text-secondary)]">Dev Drive 支持</dt>
                <dd>
                  {env.devDriveStatus.systemDevDriveEnabled ? (
                    <span className="text-emerald-600 dark:text-emerald-400 font-medium">已启用</span>
                  ) : (
                    <span className="text-amber-600 dark:text-amber-400">未启用或不支持</span>
                  )}
                </dd>
                <dt className="text-[var(--text-secondary)]">当前令牌特权</dt>
                <dd className="font-mono-data">{env.tokenPrivileges.length} 项</dd>
              </dl>
            </div>
          </div>

          <div className="fluent-card p-4 space-y-2.5">
            <div className="font-semibold text-sm">
              开机自动挂载注册表（AutoAttachVirtualDisks · {env.autoAttachVirtualDisks.length} 项）
            </div>
            {env.autoAttachVirtualDisks.length === 0 ? (
              <div className="text-xs text-[var(--text-secondary)]">当前无已注册的开机自动挂载 VHDX。</div>
            ) : (
              <div className="space-y-1.5">
                {env.autoAttachVirtualDisks.map((entry) => (
                  <div
                    key={entry.keyName}
                    className="fluent-subtle px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-xs"
                  >
                    <span className="font-mono-data font-medium">{entry.registeredPath}</span>
                    <span className="font-mono-data text-[var(--text-secondary)]">{entry.keyName}</span>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="fluent-card p-4 space-y-2.5">
            <div className="font-semibold text-sm">当前 UI 进程令牌特权列表</div>
            <div className="flex flex-wrap gap-1.5">
              {env.tokenPrivileges.map((priv) => (
                <span
                  key={priv.name}
                  className={`font-mono-data rounded px-2 py-0.5 text-[11px] border ${
                    priv.isEnabled
                      ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                      : 'border-[var(--border-subtle)] text-[var(--text-secondary)]'
                  }`}
                >
                  {priv.name}
                </span>
              ))}
            </div>
          </div>
        </>
      )}
    </div>
  );
}
