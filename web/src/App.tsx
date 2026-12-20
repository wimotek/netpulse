import React, { useEffect, useState, useCallback } from 'react';
import {
  LayoutDashboard,
  Globe,
  Cloud,
  Server,
  Terminal as TerminalIcon,
  Activity,
  Shield,
  LogOut,
  Sun,
  Moon,
  Monitor,
  Menu,
  X,
} from 'lucide-react';
import { apiRequest, setStoredToken } from './lib/api';
import {
  applyThemePreference,
  getSavedTheme,
  subscribeSystemTheme,
  type ThemePreference,
} from './lib/theme';
import type { AuthStatus, NavSection } from './types';
import { LoginView } from './components/LoginView';
import { OverviewView } from './components/OverviewView';
import { DnsView } from './components/DnsView';
import { CloudView } from './components/CloudView';
import { PanelView } from './components/PanelView';
import { TerminalView } from './components/TerminalView';
import { OpsView } from './components/OpsView';
import { SecurityView } from './components/SecurityView';

const NAV_ITEMS: Array<{ id: NavSection; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { id: 'overview', label: '运行总览', icon: LayoutDashboard },
  { id: 'panel', label: '主机与 OpenResty', icon: Server },
  { id: 'dns', label: 'DNS 解析同步', icon: Globe },
  { id: 'cloud', label: '多云与 OCI', icon: Cloud },
  { id: 'terminal', label: 'WebSSH 终端', icon: TerminalIcon },
  { id: 'ops', label: '监控与自动化', icon: Activity },
  { id: 'security', label: '安全与入口设置', icon: Shield },
];

export const App: React.FC = () => {
  const [authStatus, setAuthStatus] = useState<AuthStatus | null>(null);
  const [section, setSection] = useState<NavSection>('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [themePref, setThemePref] = useState<ThemePreference>(() => getSavedTheme());

  useEffect(() => {
    applyThemePreference(themePref);
    return subscribeSystemTheme(() => {
      // keep DOM synced with OS color scheme when themePref === 'system'
    });
  }, [themePref]);

  const handleThemeChange = (next: ThemePreference) => {
    setThemePref(next);
    applyThemePreference(next);
  };

  const refreshAuth = useCallback(async () => {
    try {
      const status = await apiRequest<AuthStatus>('/api/auth/status');
      setAuthStatus(status);
    } catch {
      setAuthStatus({
        authenticated: false,
        securityEntranceEnabled: false,
        entranceUnlocked: true,
      });
    }
  }, []);

  useEffect(() => {
    void refreshAuth();
  }, [refreshAuth]);

  const handleLogout = async () => {
    try {
      await apiRequest('/api/auth/logout', { method: 'POST', body: '{}' });
    } catch {
      // ignore network error on logout
    } finally {
      setStoredToken(null);
      await refreshAuth();
    }
  };

  if (!authStatus) {
    return (
      <div className="min-h-screen bg-slate-50 dark:bg-slate-950 flex items-center justify-center text-xs text-slate-500">
        正在连接 NetPulse 控制面...
      </div>
    );
  }

  if (!authStatus.authenticated) {
    return (
      <LoginView
        authStatus={authStatus}
        themePref={themePref}
        onChangeTheme={handleThemeChange}
        onLoginSuccess={() => void refreshAuth()}
      />
    );
  }

  const currentNav = NAV_ITEMS.find((i) => i.id === section) || NAV_ITEMS[0];

  const renderSidebarContent = () => (
    <div className="flex flex-col h-full">
      <div className="h-14 px-5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
        <div className="flex items-center gap-2.5">
          <div className="w-7 h-7 rounded-md bg-blue-600 flex items-center justify-center shrink-0">
            <svg viewBox="0 0 32 32" className="w-5 h-5" fill="none">
              <path
                d="M7.5 20.5L12 12.5L16.5 19.5L20.5 13.5L24.5 20.5"
                stroke="#FFFFFF"
                strokeWidth="2.5"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
              <circle cx="24.5" cy="10.5" r="2.2" fill="#93C5FD" />
            </svg>
          </div>
          <div className="leading-tight">
            <div className="font-semibold text-sm tracking-tight">NetPulse</div>
            <div className="text-[10px] font-mono text-slate-400">Go Control Plane</div>
          </div>
        </div>
        <button
          type="button"
          onClick={() => setMobileMenuOpen(false)}
          className="lg:hidden p-1 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      <nav className="flex-1 p-3 space-y-0.5 overflow-y-auto">
        {NAV_ITEMS.map(({ id, label, icon: Icon }) => {
          const active = section === id;
          return (
            <button
              key={id}
              type="button"
              onClick={() => {
                setSection(id);
                setMobileMenuOpen(false);
              }}
              className={`w-full h-9 px-3 rounded-md text-xs font-medium flex items-center gap-2.5 transition-colors ${
                active
                  ? 'bg-blue-50 dark:bg-blue-950/50 text-blue-700 dark:text-blue-300'
                  : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/70 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              <Icon className="w-4 h-4 shrink-0" />
              <span>{label}</span>
            </button>
          );
        })}
      </nav>

      <div className="p-3 border-t border-slate-200 dark:border-slate-800 space-y-2">
        <div className="px-2 py-1 flex items-center justify-between text-xs">
          <div className="min-w-0">
            <div className="font-medium truncate">{authStatus.username || 'admin'}</div>
            <div className="text-[11px] text-slate-400">
              {authStatus.securityEntranceEnabled ? '安全入口已开启' : '标准入口模式'}
            </div>
          </div>
          <button
            type="button"
            onClick={() => void handleLogout()}
            title="退出登录"
            className="p-1.5 rounded-md text-slate-400 hover:text-red-600 hover:bg-red-50 dark:hover:bg-red-950/30"
          >
            <LogOut className="w-4 h-4" />
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block w-60 shrink-0 border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 sticky top-0 h-screen">
        {renderSidebarContent()}
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="fixed inset-0 bg-slate-950/50" onClick={() => setMobileMenuOpen(false)} />
          <aside className="relative w-64 max-w-[80vw] bg-white dark:bg-slate-900 border-r border-slate-200 dark:border-slate-800 h-full z-10">
            {renderSidebarContent()}
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-14 sticky top-0 z-20 border-b border-slate-200 dark:border-slate-800 bg-white/95 dark:bg-slate-900/95 backdrop-blur px-4 sm:px-6 flex items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-1.5 rounded-md border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400 truncate">
              <span>NetPulse</span>
              <span>/</span>
              <span className="font-semibold text-slate-900 dark:text-slate-100">{currentNav.label}</span>
            </div>
          </div>

          <div className="inline-flex items-center rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-0.5 shrink-0">
            {([
              { id: 'system', icon: Monitor, label: '跟随系统' },
              { id: 'light', icon: Sun, label: '亮色' },
              { id: 'dark', icon: Moon, label: '暗色' },
            ] as const).map(({ id, icon: Icon, label }) => (
              <button
                key={id}
                type="button"
                onClick={() => handleThemeChange(id)}
                title={label}
                className={`px-2 py-1 rounded text-xs font-medium flex items-center gap-1 transition-colors ${
                  themePref === id
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100'
                    : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">{label}</span>
              </button>
            ))}
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 max-w-7xl w-full mx-auto">
          {section === 'overview' && <OverviewView onNavigate={setSection} />}
          {section === 'panel' && <PanelView />}
          {section === 'dns' && <DnsView />}
          {section === 'cloud' && <CloudView />}
          {section === 'terminal' && <TerminalView />}
          {section === 'ops' && <OpsView />}
          {section === 'security' && <SecurityView />}
        </main>
      </div>
    </div>
  );
};

export default App;
