import { useCallback, useEffect, useRef, useState } from 'react';
import {
  HardDrive,
  LayoutDashboard,
  RotateCcw,
  Shield,
  Sun,
  Moon,
  Monitor,
} from 'lucide-react';
import { createDefaultHostBridge, type IHostBridge } from './bridge/hostBridge';
import type { EnvInfo, VhdxDiscoveryReport } from './bridge/types';
import { DashboardView } from './components/DashboardView';
import { WorkspaceView } from './components/WorkspaceView';
import { RecoveryView } from './components/RecoveryView';
import { EnvironmentView } from './components/EnvironmentView';

type NavTab = 'dashboard' | 'workspace' | 'recovery' | 'environment';
type ThemePreference = 'system' | 'light' | 'dark';

interface AppProps {
  bridge?: IHostBridge;
}

export function App({ bridge: injectedBridge }: AppProps) {
  const [bridge] = useState<IHostBridge>(() => injectedBridge ?? createDefaultHostBridge());
  const [activeTab, setActiveTab] = useState<NavTab>('dashboard');
  const [selectedVhdx, setSelectedVhdx] = useState<string | null>(null);
  const [workspaceBusy, setWorkspaceBusy] = useState(false);
  const [recoveryBusy, setRecoveryBusy] = useState(false);
  const isBusy = workspaceBusy || recoveryBusy;
  const isBusyRef = useRef(false);
  isBusyRef.current = isBusy;

  const [env, setEnv] = useState<EnvInfo | null>(null);
  const [envLoading, setEnvLoading] = useState(false);

  const [discovery, setDiscovery] = useState<VhdxDiscoveryReport | null>(null);
  const [discoveryLoading, setDiscoveryLoading] = useState(false);
  const [discoveryError, setDiscoveryError] = useState<string | null>(null);

  const [themePref, setThemePref] = useState<ThemePreference>('system');
  const [systemTheme, setSystemTheme] = useState<'light' | 'dark'>('light');

  const effectiveTheme: 'light' | 'dark' = themePref === 'system' ? systemTheme : themePref;

  useEffect(() => {
    const root = document.documentElement;
    if (effectiveTheme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }

    bridge.invoke('setTitleBarTheme', { theme: effectiveTheme }).catch(() => {});
  }, [effectiveTheme, bridge]);

  const loadEnv = useCallback(async () => {
    setEnvLoading(true);
    try {
      const info = await bridge.invoke<EnvInfo>('env');
      setEnv(info);
      if (info.systemTheme === 'dark' || info.systemTheme === 'light') {
        setSystemTheme(info.systemTheme);
      }
    } catch {
      // Handled gracefully if outside host bridge
    } finally {
      setEnvLoading(false);
    }
  }, [bridge]);

  const loadDiscovery = useCallback(async () => {
    setDiscoveryLoading(true);
    setDiscoveryError(null);
    try {
      const report = await bridge.invoke<VhdxDiscoveryReport>('discover');
      setDiscovery(report);
    } catch (err) {
      setDiscoveryError((err as Error).message);
    } finally {
      setDiscoveryLoading(false);
    }
  }, [bridge]);

  useEffect(() => {
    void loadEnv();
    void loadDiscovery();

    return bridge.onHostEvent((ev) => {
      if (ev.eventName === 'themeChanged' && ev.data?.theme) {
        const next = ev.data.theme === 'dark' ? 'dark' : 'light';
        setSystemTheme(next);
      } else if (ev.eventName === 'fileDropped' && typeof ev.data?.path === 'string') {
        // SR-24: Never switch disk / unmount active view while any mutating operation is running!
        if (isBusyRef.current) return;
        setSelectedVhdx(ev.data.path);
        setActiveTab('workspace');
      }
    });
  }, [bridge, loadEnv, loadDiscovery]);

  const handleSelectVhdx = (path: string) => {
    setSelectedVhdx(path);
    setActiveTab('workspace');
  };

  const handlePickVhdxFile = async () => {
    try {
      const res = await bridge.invoke<{ path: string | null }>('pickVhdxFile');
      if (res.path) {
        handleSelectVhdx(res.path);
      }
    } catch (err) {
      setDiscoveryError((err as Error).message);
    }
  };

  const handleRevealPath = (path: string) => {
    bridge.invoke('revealInExplorer', { path }).catch(() => {});
  };

  const cycleTheme = () => {
    setThemePref((prev) => (prev === 'system' ? 'light' : prev === 'light' ? 'dark' : 'system'));
  };

  return (
    <div className="flex h-screen w-screen overflow-hidden">
      {/* Fluent 2 NavigationView Sidebar */}
      <aside className="w-56 shrink-0 border-r border-[var(--border-subtle)] bg-[var(--surface-card)] flex flex-col justify-between p-3">
        <div className="space-y-4">
          <div className="px-2 pt-1">
            <div className="flex items-center gap-2">
              <div className="h-7 w-7 rounded-lg bg-[var(--accent)] text-white flex items-center justify-center shadow-sm">
                <HardDrive className="h-4 w-4" />
              </div>
              <div>
                <div className="font-semibold text-sm leading-tight">ShrinkDevDrive</div>
                <div className="text-[10px] text-[var(--text-secondary)]">VHDX · ReFS · Dev Drive</div>
              </div>
            </div>
          </div>

          <nav className="space-y-1" aria-label="主导航">
            <NavItem
              icon={<LayoutDashboard className="h-4 w-4" />}
              label="工作台与发现"
              active={activeTab === 'dashboard'}
              disabled={isBusy}
              onClick={() => setActiveTab('dashboard')}
            />
            <NavItem
              icon={<HardDrive className="h-4 w-4" />}
              label="磁盘规划"
              active={activeTab === 'workspace'}
              disabled={!selectedVhdx || (isBusy && activeTab !== 'workspace')}
              onClick={() => setActiveTab('workspace')}
            />
            <NavItem
              icon={<RotateCcw className="h-4 w-4" />}
              label="崩溃恢复与清理"
              active={activeTab === 'recovery'}
              disabled={isBusy}
              onClick={() => setActiveTab('recovery')}
            />
            <NavItem
              icon={<Shield className="h-4 w-4" />}
              label="环境与安全状态"
              active={activeTab === 'environment'}
              disabled={isBusy}
              onClick={() => setActiveTab('environment')}
            />
          </nav>
        </div>

        <div className="space-y-2 border-t border-[var(--border-subtle)] pt-3">
          <div className="px-2 text-[11px] text-[var(--text-secondary)] flex items-center justify-between">
            <span>权限模式</span>
            <span className="font-medium text-[var(--text-primary)]">
              {env?.isAdministrator ? '管理员' : '标准用户'}
            </span>
          </div>

          <button
            type="button"
            onClick={cycleTheme}
            className="w-full inline-flex items-center justify-between rounded-md fluent-subtle px-2.5 py-1.5 text-xs hover:opacity-85 cursor-pointer"
          >
            <span className="inline-flex items-center gap-1.5">
              {themePref === 'system' ? (
                <Monitor className="h-3.5 w-3.5" />
              ) : themePref === 'dark' ? (
                <Moon className="h-3.5 w-3.5" />
              ) : (
                <Sun className="h-3.5 w-3.5" />
              )}
              主题
            </span>
            <span className="text-[11px] text-[var(--text-secondary)]">
              {themePref === 'system' ? '跟随系统' : themePref === 'dark' ? '深色' : '浅色'}
            </span>
          </button>
        </div>
      </aside>

      {/* Main Content Area */}
      <main className="flex-1 overflow-y-auto p-6">
        <div className="max-w-5xl mx-auto">
          {activeTab === 'dashboard' && (
            <DashboardView
              discovery={discovery}
              loading={discoveryLoading}
              error={discoveryError}
              onRefresh={loadDiscovery}
              onSelectVhdx={handleSelectVhdx}
              onPickVhdxFile={handlePickVhdxFile}
              onRevealPath={handleRevealPath}
            />
          )}

          {activeTab === 'workspace' && selectedVhdx && (
            <WorkspaceView
              bridge={bridge}
              vhdxPath={selectedVhdx}
              onBack={() => {
                if (isBusyRef.current) return;
                setActiveTab('dashboard');
                void loadDiscovery();
              }}
              onBusyChange={setWorkspaceBusy}
            />
          )}

          {activeTab === 'recovery' && (
            <RecoveryView
              bridge={bridge}
              initialPath={selectedVhdx ? selectedVhdx.replace(/\\[^\\]+$/, '') : ''}
              onBusyChange={setRecoveryBusy}
            />
          )}

          {activeTab === 'environment' && (
            <EnvironmentView env={env} loading={envLoading} onRefresh={loadEnv} />
          )}
        </div>
      </main>
    </div>
  );
}

function NavItem({
  icon,
  label,
  active,
  disabled,
  onClick,
}: {
  icon: React.ReactNode;
  label: string;
  active: boolean;
  disabled?: boolean;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={disabled}
      className={`w-full flex items-center gap-2.5 rounded-md px-2.5 py-2 text-xs font-medium transition cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed ${
        active
          ? 'bg-[var(--accent)]/12 text-[var(--accent)] border-l-2 border-[var(--accent)]'
          : 'text-[var(--text-primary)] hover:bg-black/5 dark:hover:bg-white/5'
      }`}
    >
      {icon}
      <span>{label}</span>
    </button>
  );
}
export default App;
