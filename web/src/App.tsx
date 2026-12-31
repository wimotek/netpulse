import React, { useEffect, useState, useCallback } from 'react';
import {
  LayoutDashboard,
  Box,
  FolderOpen,
  Server,
  Database,
  ShieldCheck,
  Cpu,
  Terminal as TerminalIcon,
  Globe,
  Cloud,
  Activity,
  LogOut,
  Menu,
  X,
  Search,
  Store,
  ChevronDown,
  ChevronRight,
  Layers,
  Users,
  ScrollText,
  Sparkles,
  Settings,
  Bell,
  Clock,
  Plus,
} from 'lucide-react';
import { apiRequest, setStoredToken, subscribeAuthExpired } from './lib/api';
import { canAccessSection, roleLabel } from './lib/permissions';
import {
  applyThemePreference,
  getSavedTheme,
  subscribeSystemTheme,
  type ThemePreference,
} from './lib/theme';
import type { AuthStatus, DockerExecRequest, NavSection, PanelNode, SshKeyItem } from './types';
import { LoginView } from './components/LoginView';
import { OverviewView } from './components/OverviewView';
import { ContainersView } from './components/ContainersView';
import { FileManagerView } from './components/FileManagerView';
import { PanelView } from './components/PanelView';
import { ServicesView } from './components/ServicesView';
import { TerminalView } from './components/TerminalView';
import { SshHostModal } from './components/SshHostModal';
import { DnsView } from './components/DnsView';
import { CloudView } from './components/CloudView';
import { OpsView } from './components/OpsView';
import { SecurityView } from './components/SecurityView';
import { AppStoreView } from './components/AppStoreView';
import { RuntimesView } from './components/RuntimesView';
import { AuditLogsView } from './components/AuditLogsView';
import { UsersView } from './components/UsersView';
import { McpApiView } from './components/McpApiView';
import { CommandPalette } from './components/CommandPalette';
import { FloatingWindow } from './components/FloatingWindow';
import { ThemeMenu } from './components/ThemeMenu';
import { FloatingNotice } from './components/FloatingNotice';
import { ErrorBoundary } from './components/ErrorBoundary';

interface NavItemDef {
  id: NavSection;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  children?: Array<{ id: NavSection; label: string; icon: React.ComponentType<{ className?: string }> }>;
}

interface NavGroup {
  label: string;
  items: NavItemDef[];
}

const NAV_GROUPS: NavGroup[] = [
  {
    label: '工作台',
    items: [
      { id: 'overview', label: '运行总览', icon: LayoutDashboard },
      { id: 'appstore', label: '应用商店', icon: Store },
      {
        id: 'websites',
        label: '网站',
        icon: Server,
        children: [
          { id: 'websites', label: '网站', icon: Globe },
          { id: 'ssl', label: '证书', icon: ShieldCheck },
          { id: 'runtimes', label: '环境', icon: Layers },
        ],
      },
      { id: 'databases', label: '数据库管理', icon: Database },
      { id: 'containers', label: '容器管理', icon: Box },
      { id: 'files', label: '文件管理', icon: FolderOpen },
      { id: 'services', label: '系统服务与防火墙', icon: Cpu },
      { id: 'monitors', label: '监控', icon: Activity },
      { id: 'terminal', label: '终端与快捷命令', icon: TerminalIcon },
    ],
  },
  {
    label: '云网与自动化',
    items: [
      { id: 'dns', label: 'DNS 解析同步', icon: Globe },
      { id: 'cloud', label: '多云与 OCI', icon: Cloud },
      { id: 'ops', label: '自动化任务', icon: Clock },
    ],
  },
  {
    label: '系统与审计',
    items: [
      { id: 'mcp', label: 'MCP / API', icon: Sparkles },
      { id: 'notifications', label: '通知渠道', icon: Bell },
      { id: 'audit', label: '审计日志', icon: ScrollText },
      { id: 'users', label: '用户与权限', icon: Users },
      { id: 'security', label: '设置', icon: Settings },
    ],
  },
];

const ALL_NAV_ITEMS: Array<{ id: NavSection; label: string; parentLabel?: string }> = NAV_GROUPS.flatMap((g) =>
  g.items.flatMap((item) =>
    item.children
      ? item.children.map((ch) => ({ id: ch.id, label: ch.label, parentLabel: item.label }))
      : [{ id: item.id, label: item.label }]
  )
);

export const App: React.FC = () => {
  const [authStatus, setAuthStatus] = useState<AuthStatus | null>(null);
  const [section, setSection] = useState<NavSection>('overview');
  const [expandedMenus, setExpandedMenus] = useState<Record<string, boolean>>({ websites: true });
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [themePref, setThemePref] = useState<ThemePreference>(() => getSavedTheme());

  const [nodes, setNodes] = useState<PanelNode[]>([{ id: 'local', name: '本机宿主机 (local)', kind: 'local', online: true }]);
  const [nodeId, setNodeId] = useState('local');
  const [fileManagerPath, setFileManagerPath] = useState<string | undefined>(undefined);
  const [pendingDockerExec, setPendingDockerExec] = useState<DockerExecRequest | null>(null);
  const [globalNotice, setGlobalNotice] = useState('');

  // Global floating windows (Alt+T Terminal, Alt+F File Browser)
  const [floatingTerminalOpen, setFloatingTerminalOpen] = useState(false);
  const [floatingFilesOpen, setFloatingFilesOpen] = useState(false);
  const [floatingFilesDir, setFloatingFilesDir] = useState<string>('/opt/netpulse/data/openresty');
  const [floatingFilesFile, setFloatingFilesFile] = useState<string | undefined>(undefined);
  const [topWindow, setTopWindow] = useState<'terminal' | 'files'>('terminal');
  const [quickAddSshOpen, setQuickAddSshOpen] = useState(false);
  const [quickSshKeys, setQuickSshKeys] = useState<SshKeyItem[]>([]);

  useEffect(() => {
    applyThemePreference(themePref);
    return subscribeSystemTheme(() => {
      // keep DOM synced with OS color scheme when themePref === 'system'
    });
  }, [themePref]);

  const canUseTerminal = canAccessSection(authStatus, 'terminal');
  const canUseFiles = canAccessSection(authStatus, 'files');

  const handleToggleFloatingTerminal = useCallback(() => {
    if (!canUseTerminal) return;
    setFloatingTerminalOpen((open) => {
      const next = !open;
      if (next) setTopWindow('terminal');
      return next;
    });
  }, [canUseTerminal]);

  const handleOpenFloatingFiles = useCallback((dirPath?: string, filePath?: string) => {
    if (!canUseFiles) return;
    if (dirPath) setFloatingFilesDir(dirPath);
    if (filePath !== undefined) {
      setFloatingFilesFile(filePath);
    }
    setFloatingFilesOpen(true);
    setTopWindow('files');
  }, [canUseFiles]);

  const handleToggleFloatingFiles = useCallback((dirPath?: string, filePath?: string) => {
    if (!canUseFiles) return;
    if (dirPath || filePath) {
      handleOpenFloatingFiles(dirPath, filePath);
      return;
    }
    setFloatingFilesOpen((open) => {
      const next = !open;
      if (next) setTopWindow('files');
      return next;
    });
  }, [canUseFiles, handleOpenFloatingFiles]);

  // Global shortcuts: Ctrl/Cmd+K (Command Palette), Alt+T (Floating Terminal), Alt+F (Floating File Browser)
  useEffect(() => {
    if (!authStatus?.authenticated) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && !e.altKey && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((v) => !v);
        return;
      }
      if (e.altKey && !e.ctrlKey && !e.metaKey && e.code === 'KeyT' && canUseTerminal) {
        e.preventDefault();
        handleToggleFloatingTerminal();
        return;
      }
      if (e.altKey && !e.ctrlKey && !e.metaKey && e.code === 'KeyF' && canUseFiles) {
        e.preventDefault();
        handleToggleFloatingFiles();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [authStatus?.authenticated, canUseTerminal, canUseFiles, handleToggleFloatingTerminal, handleToggleFloatingFiles]);

  // Network offline / online awareness
  useEffect(() => {
    const onOffline = () => setGlobalNotice('网络连接已断开，部分实时操作可能不可用');
    const onOnline = () => {
      setGlobalNotice('网络连接已恢复');
      window.setTimeout(() => setGlobalNotice(''), 3000);
    };
    window.addEventListener('offline', onOffline);
    window.addEventListener('online', onOnline);
    return () => {
      window.removeEventListener('offline', onOffline);
      window.removeEventListener('online', onOnline);
    };
  }, []);

  const handleThemeChange = (next: ThemePreference) => {
    setThemePref(next);
    applyThemePreference(next);
  };

  useEffect(() => {
    const title = authStatus?.panelSettings?.siteTitle?.trim();
    if (title) {
      document.title = title;
    }
  }, [authStatus?.panelSettings?.siteTitle]);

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

  // Automatically recover to login screen when session expires or is revoked on another device
  useEffect(() => {
    return subscribeAuthExpired(() => {
      setFloatingTerminalOpen(false);
      setFloatingFilesOpen(false);
      setPaletteOpen(false);
      void refreshAuth();
    });
  }, [refreshAuth]);

  useEffect(() => {
    if (!authStatus?.authenticated) return;
    if (!canAccessSection(authStatus, section)) {
      const firstAllowed = ALL_NAV_ITEMS.find((i) => canAccessSection(authStatus, i.id));
      if (firstAllowed) {
        setSection(firstAllowed.id);
      }
    }
  }, [authStatus, section]);

  const refreshNodes = useCallback(async () => {
    try {
      const res = await apiRequest<{ nodes?: PanelNode[] }>('/api/panel/nodes');
      if (res.nodes && res.nodes.length > 0) setNodes(res.nodes);
    } catch {
      // fallback to default local node
    }
  }, []);

  const refreshQuickSshKeys = useCallback(async () => {
    try {
      const res = await apiRequest<{ keys?: SshKeyItem[] }>('/api/terminal/keys');
      setQuickSshKeys(res.keys || []);
    } catch {
      // ignore if user lacks terminal permission
    }
  }, []);

  useEffect(() => {
    if (!authStatus?.authenticated) return;
    void refreshNodes();
  }, [authStatus?.authenticated, refreshNodes]);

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

  const handleOpenPathInFiles = useCallback((dirPath: string) => {
    setFileManagerPath(dirPath);
    setSection('files');
  }, []);

  const handleOpenDockerTerminal = useCallback((req: DockerExecRequest) => {
    setPendingDockerExec(req);
    setSection('terminal');
  }, []);

  const handleReloadOpenResty = useCallback(async () => {
    setGlobalNotice('正在热重载 OpenResty 配置...');
    try {
      const res = await apiRequest<{ message?: string }>('/api/panel/openresty/reload', {
        method: 'POST',
        body: JSON.stringify({ nodeId }),
      });
      setGlobalNotice(res.message || 'OpenResty 配置已热重载');
    } catch (err) {
      setGlobalNotice(err instanceof Error ? err.message : 'OpenResty 重载失败');
    }
    window.setTimeout(() => setGlobalNotice(''), 3500);
  }, [nodeId]);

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

  const currentNav = ALL_NAV_ITEMS.find((i) => i.id === section) || ALL_NAV_ITEMS[0];
  const isDark = document.documentElement.classList.contains('dark');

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
          <span className="font-semibold text-sm tracking-tight whitespace-nowrap">
            {authStatus.panelSettings?.siteTitle?.trim() || 'NetPulse'}
          </span>
        </div>
        <button
          type="button"
          onClick={() => setMobileMenuOpen(false)}
          className="lg:hidden p-1 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      <nav className="flex-1 p-3 space-y-4 overflow-y-auto">
        {NAV_GROUPS.map((group) => {
          const visibleItems = group.items
            .map((item) => {
              if (item.children && item.children.length > 0) {
                const visibleChildren = item.children.filter((c) => canAccessSection(authStatus, c.id));
                if (visibleChildren.length === 0) return null;
                return { ...item, children: visibleChildren };
              }
              return canAccessSection(authStatus, item.id) ? item : null;
            })
            .filter((x): x is NavItemDef => x !== null);
          if (visibleItems.length === 0) return null;
          return (
          <div key={group.label} className="space-y-0.5">
            <div className="px-3 pb-1 text-[11px] font-medium text-slate-400 dark:text-slate-500">
              {group.label}
            </div>
            {visibleItems.map((item) => {
              const Icon = item.icon;
              if (item.children && item.children.length > 0) {
                const hasActiveChild = item.children.some((c) => c.id === section);
                const isExpanded = expandedMenus[item.id] ?? hasActiveChild;
                return (
                  <div key={item.id} className="space-y-0.5">
                    <button
                      type="button"
                      onClick={() =>
                        setExpandedMenus((prev) => ({
                          ...prev,
                          [item.id]: !isExpanded,
                        }))
                      }
                      className={`w-full h-9 px-3 rounded-md text-xs font-medium flex items-center justify-between gap-2 transition-colors whitespace-nowrap ${
                        hasActiveChild
                          ? 'text-blue-700 dark:text-blue-300 bg-blue-50/60 dark:bg-blue-950/30'
                          : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/70 hover:text-slate-900 dark:hover:text-slate-100'
                      }`}
                    >
                      <span className="flex items-center gap-2.5 min-w-0">
                        <Icon className="w-4 h-4 shrink-0" />
                        <span className="truncate">{item.label}</span>
                      </span>
                      {isExpanded ? (
                        <ChevronDown className="w-3.5 h-3.5 shrink-0 opacity-70" />
                      ) : (
                        <ChevronRight className="w-3.5 h-3.5 shrink-0 opacity-70" />
                      )}
                    </button>
                    {isExpanded && (
                      <div className="ml-4 pl-3 border-l border-slate-200 dark:border-slate-800 space-y-0.5">
                        {item.children.map((ch) => {
                          const ChildIcon = ch.icon;
                          const active = section === ch.id;
                          return (
                            <button
                              key={ch.id}
                              type="button"
                              onClick={() => {
                                setSection(ch.id);
                                setMobileMenuOpen(false);
                              }}
                              className={`w-full h-8 px-2.5 rounded-md text-xs font-medium flex items-center gap-2 transition-colors whitespace-nowrap ${
                                active
                                  ? 'bg-blue-50 dark:bg-blue-950/50 text-blue-700 dark:text-blue-300'
                                  : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/70 hover:text-slate-900 dark:hover:text-slate-100'
                              }`}
                            >
                              <ChildIcon className="w-3.5 h-3.5 shrink-0" />
                              <span className="truncate">{ch.label}</span>
                            </button>
                          );
                        })}
                      </div>
                    )}
                  </div>
                );
              }
              const active = section === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    setSection(item.id);
                    setMobileMenuOpen(false);
                  }}
                  className={`w-full h-9 px-3 rounded-md text-xs font-medium flex items-center gap-2.5 transition-colors whitespace-nowrap ${
                    active
                      ? 'bg-blue-50 dark:bg-blue-950/50 text-blue-700 dark:text-blue-300'
                      : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/70 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  <Icon className="w-4 h-4 shrink-0" />
                  <span className="truncate">{item.label}</span>
                </button>
              );
            })}
          </div>
          );
        })}
      </nav>

      <div className="p-3 border-t border-slate-200 dark:border-slate-800">
        <div className="px-2 py-1 flex items-center justify-between text-xs">
          <div className="min-w-0">
            <div className="flex items-center gap-1.5">
              <span className="font-medium truncate">{authStatus.username || 'admin'}</span>
              <span className="px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-[10px] font-mono text-slate-600 dark:text-slate-300 shrink-0">
                {roleLabel(authStatus.role)}
              </span>
            </div>
            <div className="text-[11px] text-slate-400 truncate">
              {authStatus.email || (authStatus.securityEntranceEnabled ? '安全入口已开启' : '标准入口模式')}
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
        <header className="h-14 sticky top-0 z-20 border-b border-slate-200 dark:border-slate-800 bg-white/95 dark:bg-slate-900/95 backdrop-blur px-4 sm:px-6 flex items-center justify-between gap-4">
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
              {currentNav.parentLabel && (
                <>
                  <span>/</span>
                  <span>{currentNav.parentLabel}</span>
                </>
              )}
              <span>/</span>
              <span className="font-semibold text-slate-900 dark:text-slate-100">{currentNav.label}</span>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {/* Global Local-First Node Switcher */}
            <div className="hidden sm:inline-flex items-center gap-1 h-8 pl-2 pr-1 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 text-xs">
              <Server className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400 shrink-0" />
              <select
                value={nodeId}
                onChange={(e) => setNodeId(e.target.value)}
                aria-label="切换当前运维节点"
                className="bg-transparent text-xs font-medium text-slate-700 dark:text-slate-200 focus:outline-none max-w-[160px]"
              >
                {nodes.map((n) => (
                  <option key={n.id} value={n.id} className="bg-white dark:bg-slate-900">
                    {n.kind === 'local' ? `本机 · ${n.name}` : `SSH · ${n.name}`}
                  </option>
                ))}
              </select>
              {canUseTerminal && (
                <button
                  type="button"
                  onClick={() => {
                    void refreshQuickSshKeys();
                    setQuickAddSshOpen(true);
                  }}
                  title="快速添加 SSH 远程节点"
                  aria-label="快速添加 SSH 远程节点"
                  className="h-6 w-6 rounded hover:bg-slate-200/80 dark:hover:bg-slate-800 text-slate-500 hover:text-blue-600 dark:hover:text-blue-400 inline-flex items-center justify-center shrink-0 transition-colors"
                >
                  <Plus className="w-3.5 h-3.5" />
                </button>
              )}
            </div>

            {canUseTerminal && (
              <button
                type="button"
                onClick={handleToggleFloatingTerminal}
                title="调出悬浮终端 (Alt+T)"
                className={`h-8 px-2 rounded-md border text-xs inline-flex items-center gap-1.5 whitespace-nowrap transition-colors ${
                  floatingTerminalOpen
                    ? 'border-blue-500 bg-blue-50 dark:bg-blue-950/50 text-blue-700 dark:text-blue-300'
                    : 'border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 hover:border-slate-300 dark:hover:border-slate-700 text-slate-600 dark:text-slate-300'
                }`}
              >
                <TerminalIcon className="w-3.5 h-3.5" />
                <span className="hidden xl:inline">终端</span>
                <kbd className="hidden lg:inline font-mono text-[10px] border border-slate-200 dark:border-slate-700 rounded px-1">Alt+T</kbd>
              </button>
            )}

            {canUseFiles && (
              <button
                type="button"
                onClick={() => handleToggleFloatingFiles()}
                title="调出悬浮文件浏览器 (Alt+F)"
                className={`h-8 px-2 rounded-md border text-xs inline-flex items-center gap-1.5 whitespace-nowrap transition-colors ${
                  floatingFilesOpen
                    ? 'border-blue-500 bg-blue-50 dark:bg-blue-950/50 text-blue-700 dark:text-blue-300'
                    : 'border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 hover:border-slate-300 dark:hover:border-slate-700 text-slate-600 dark:text-slate-300'
                }`}
              >
                <FolderOpen className="w-3.5 h-3.5" />
                <span className="hidden xl:inline">文件</span>
                <kbd className="hidden lg:inline font-mono text-[10px] border border-slate-200 dark:border-slate-700 rounded px-1">Alt+F</kbd>
              </button>
            )}

            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              className="h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 hover:border-slate-300 dark:hover:border-slate-700 text-xs text-slate-500 inline-flex items-center gap-2 whitespace-nowrap"
            >
              <Search className="w-3.5 h-3.5" />
              <span className="hidden md:inline">快捷命令</span>
              <kbd className="font-mono text-[10px] border border-slate-200 dark:border-slate-700 rounded px-1">⌘K</kbd>
            </button>

            <ThemeMenu themePref={themePref} onChangeTheme={handleThemeChange} align="right" />

            <button
              type="button"
              onClick={() => void handleLogout()}
              title="退出登录"
              aria-label="退出登录"
              className="h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:border-red-300 dark:hover:border-red-900/70 hover:bg-red-50 dark:hover:bg-red-950/30 text-slate-600 dark:text-slate-300 hover:text-red-600 dark:hover:text-red-400 text-xs font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-500/30"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">退出</span>
            </button>
          </div>
        </header>

        <FloatingNotice
          message={globalNotice}
          type="auto"
          onClose={() => setGlobalNotice('')}
        />

        <main className="flex-1 p-4 sm:p-6 w-full">
          <ErrorBoundary resetKey={`${section}:${nodeId}`} onGoOverview={() => setSection('overview')}>
          {section === 'overview' && (
            <OverviewView
              nodeId={nodeId}
              onNavigate={setSection}
              onOpenCommandPalette={() => setPaletteOpen(true)}
              onOpenPathInFiles={handleOpenPathInFiles}
            />
          )}
          {section === 'containers' && (
            <ContainersView
              nodeId={nodeId}
              nodes={nodes}
              onChangeNode={setNodeId}
              onOpenDockerTerminal={handleOpenDockerTerminal}
              onOpenPathInFiles={handleOpenPathInFiles}
            />
          )}
          {section === 'files' && (
            <FileManagerView
              nodeId={nodeId}
              nodes={nodes}
              onChangeNode={setNodeId}
              initialPath={fileManagerPath}
            />
          )}
          {section === 'appstore' && (
            <AppStoreView
              nodeId={nodeId}
              nodes={nodes}
              onChangeNode={setNodeId}
              onNavigate={setSection}
              onOpenFloatingFiles={handleOpenFloatingFiles}
            />
          )}
          {section === 'runtimes' && (
            <RuntimesView
              nodeId={nodeId}
              nodes={nodes}
              onChangeNode={setNodeId}
              onOpenPathInFiles={handleOpenPathInFiles}
              onOpenFloatingFiles={handleOpenFloatingFiles}
            />
          )}
          {(section === 'websites' || section === 'databases' || section === 'ssl') && (
            <PanelView
              mode={section === 'websites' ? 'openresty' : section}
              nodeId={nodeId}
              nodes={nodes}
              onChangeNode={setNodeId}
              onNavigate={setSection}
              onOpenPathInFiles={handleOpenPathInFiles}
              onOpenFloatingFiles={handleOpenFloatingFiles}
            />
          )}
          {section === 'services' && (
            <ServicesView nodeId={nodeId} nodes={nodes} onChangeNode={setNodeId} />
          )}
          {section === 'terminal' && (
            <TerminalView
              pendingDockerExec={pendingDockerExec}
              onConsumeDockerExec={() => setPendingDockerExec(null)}
              onProfilesChanged={() => void refreshNodes()}
            />
          )}
          {section === 'dns' && <DnsView />}
          {section === 'cloud' && <CloudView />}
          {section === 'monitors' && <OpsView mode="monitors" onNavigate={setSection} />}
          {section === 'ops' && <OpsView mode="ops" onNavigate={setSection} />}
          {section === 'mcp' && <McpApiView authStatus={authStatus} />}
          {section === 'notifications' && <OpsView mode="notifications" onNavigate={setSection} />}
          {section === 'audit' && <AuditLogsView authStatus={authStatus} />}
          {section === 'users' && <UsersView authStatus={authStatus} />}
          {section === 'security' && (
            <SecurityView
              themePref={themePref}
              onChangeTheme={handleThemeChange}
              onNavigate={setSection}
              onSettingsChanged={() => void refreshAuth()}
            />
          )}
          </ErrorBoundary>
        </main>
      </div>

      {/* Global Floating Terminal Window (Alt+T) */}
      {canUseTerminal && (
        <FloatingWindow
          open={floatingTerminalOpen}
          title="悬浮终端"
          subtitle={nodes.find((n) => n.id === nodeId)?.name || '本机宿主机 (local)'}
          shortcut="Alt+T"
          icon={<TerminalIcon className="w-4 h-4 text-blue-600 dark:text-blue-400" />}
          zIndex={topWindow === 'terminal' ? 61 : 60}
          initialPos={{ x: 96, y: 76 }}
          initialWidth={980}
          initialHeight={600}
          onFocus={() => setTopWindow('terminal')}
          onClose={() => setFloatingTerminalOpen(false)}
        >
          <TerminalView
            compact
            pendingDockerExec={pendingDockerExec}
            onConsumeDockerExec={() => setPendingDockerExec(null)}
            onProfilesChanged={() => void refreshNodes()}
          />
        </FloatingWindow>
      )}

      {/* Global Quick Add SSH Node Modal */}
      {canUseTerminal && (
        <SshHostModal
          open={quickAddSshOpen}
          sshKeys={quickSshKeys}
          onClose={() => setQuickAddSshOpen(false)}
          onKeysChanged={refreshQuickSshKeys}
          onSaved={async (profile) => {
            await refreshNodes();
            if (profile?.id) setNodeId(profile.id);
          }}
        />
      )}

      {/* Global Floating File Browser & Nginx Config Editor Window (Alt+F) */}
      {canUseFiles && (
        <FloatingWindow
          open={floatingFilesOpen}
          title="悬浮文件浏览器与配置编辑"
          subtitle={floatingFilesFile || floatingFilesDir}
          shortcut="Alt+F"
          icon={<FolderOpen className="w-4 h-4 text-blue-600 dark:text-blue-400" />}
          zIndex={topWindow === 'files' ? 61 : 60}
          initialPos={{ x: 140, y: 96 }}
          initialWidth={1020}
          initialHeight={640}
          onFocus={() => setTopWindow('files')}
          onClose={() => setFloatingFilesOpen(false)}
        >
          <FileManagerView
            compact
            nodeId={nodeId}
            nodes={nodes}
            onChangeNode={setNodeId}
            initialPath={floatingFilesDir}
            initialFilePath={floatingFilesFile}
            onFilePathConsumed={() => setFloatingFilesFile(undefined)}
          />
        </FloatingWindow>
      )}

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        authStatus={authStatus}
        onNavigate={setSection}
        onOpenPathInFiles={handleOpenPathInFiles}
        onToggleFloatingTerminal={canUseTerminal ? handleToggleFloatingTerminal : undefined}
        onToggleFloatingFiles={canUseFiles ? handleToggleFloatingFiles : undefined}
        nodes={nodes}
        nodeId={nodeId}
        onChangeNode={setNodeId}
        onReloadOpenResty={() => void handleReloadOpenResty()}
        onToggleTheme={() => handleThemeChange(isDark ? 'light' : 'dark')}
        isDark={isDark}
      />
    </div>
  );
};

export default App;
