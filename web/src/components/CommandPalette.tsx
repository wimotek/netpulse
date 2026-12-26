import React, { useEffect, useState, useMemo, useRef } from 'react';
import {
  Search,
  LayoutDashboard,
  Box,
  FolderOpen,
  Globe,
  Cpu,
  Terminal as TerminalIcon,
  Cloud,
  Activity,
  Shield,
  ShieldCheck,
  Database,
  Server,
  RotateCw,
  Sun,
  Moon,
  CornerDownLeft,
  Store,
  Layers,
  Bell,
  Clock,
  Sparkles,
  ScrollText,
  Users,
} from 'lucide-react';
import type { AuthStatus, NavSection, PanelNode } from '../types';
import { canAccessSection, canWriteSection } from '../lib/permissions';

export interface PaletteAction {
  id: string;
  group: string;
  label: string;
  hint: string;
  icon: React.ComponentType<{ className?: string }>;
  onSelect: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  authStatus?: AuthStatus | null;
  onNavigate: (section: NavSection) => void;
  onOpenPathInFiles: (path: string) => void;
  onToggleFloatingTerminal?: () => void;
  onToggleFloatingFiles?: (dirPath?: string, filePath?: string) => void;
  nodes?: PanelNode[];
  nodeId?: string;
  onChangeNode?: (id: string) => void;
  onReloadOpenResty: () => void;
  onToggleTheme: () => void;
  isDark: boolean;
}

export const CommandPalette: React.FC<CommandPaletteProps> = ({
  open,
  onClose,
  authStatus,
  onNavigate,
  onOpenPathInFiles,
  onToggleFloatingTerminal,
  onToggleFloatingFiles,
  nodes = [],
  nodeId = 'local',
  onChangeNode,
  onReloadOpenResty,
  onToggleTheme,
  isDark,
}) => {
  const [query, setQuery] = useState('');
  const [activeIdx, setActiveIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);

  const actions: PaletteAction[] = useMemo(() => {
    const allow = (sec: NavSection) => !authStatus || canAccessSection(authStatus, sec);
    const allowWrite = (sec: NavSection) => !authStatus || canWriteSection(authStatus, sec);

    const navCandidates: Array<PaletteAction & { section: NavSection }> = [
      { section: 'overview', id: 'nav-overview', group: '页面导航', label: '运行总览', hint: '仪表盘与快捷入口', icon: LayoutDashboard, onSelect: () => onNavigate('overview') },
      { section: 'appstore', id: 'nav-appstore', group: '页面导航', label: '应用商店', hint: '1Panel 风格一键部署与服务编排', icon: Store, onSelect: () => onNavigate('appstore') },
      { section: 'websites', id: 'nav-websites', group: '页面导航', label: '网站 · OpenResty 与共用443端口', hint: '站点反代、共用443端口与 nginx.conf 优化', icon: Server, onSelect: () => onNavigate('websites') },
      { section: 'ssl', id: 'nav-ssl', group: '页面导航', label: '网站 · 证书 (SSL / ACME)', hint: 'ACME 自动签发、自签名与一键部署', icon: ShieldCheck, onSelect: () => onNavigate('ssl') },
      { section: 'runtimes', id: 'nav-runtimes', group: '页面导航', label: '网站 · 运行环境', hint: 'PHP / Java / Node.js / Go / Python / .NET 环境管理', icon: Layers, onSelect: () => onNavigate('runtimes') },
      { section: 'databases', id: 'nav-databases', group: '页面导航', label: '数据库管理', hint: 'MySQL / PostgreSQL / Redis 纳管与 SQL 查询', icon: Database, onSelect: () => onNavigate('databases') },
      { section: 'containers', id: 'nav-containers', group: '页面导航', label: '容器管理 (Docker)', hint: '容器 / Compose / 镜像 / 卷', icon: Box, onSelect: () => onNavigate('containers') },
      { section: 'files', id: 'nav-files', group: '页面导航', label: '文件管理', hint: '宿主机目录、书签与在线编辑器', icon: FolderOpen, onSelect: () => onNavigate('files') },
      { section: 'services', id: 'nav-services', group: '页面导航', label: '系统服务与防火墙', hint: '主机指标、Systemd、监听端口、防火墙管理', icon: Cpu, onSelect: () => onNavigate('services') },
      { section: 'monitors', id: 'nav-monitors', group: '页面导航', label: '监控', hint: 'HTTP / HTTPS / TCP / DNS 拨测与告警通知规则', icon: Activity, onSelect: () => onNavigate('monitors') },
      { section: 'terminal', id: 'nav-terminal', group: '页面导航', label: '终端与快捷命令', hint: 'WebSSH、本机 Shell、容器 Exec、命令片段', icon: TerminalIcon, onSelect: () => onNavigate('terminal') },
      { section: 'dns', id: 'nav-dns', group: '页面导航', label: 'DNS 解析同步', hint: '8 大服务商、域名、解析记录、DDNS 规则', icon: Globe, onSelect: () => onNavigate('dns') },
      { section: 'cloud', id: 'nav-cloud', group: '页面导航', label: '多云与 OCI', hint: 'AWS / 阿里云 / GCP / Oracle ARM 抢机', icon: Cloud, onSelect: () => onNavigate('cloud') },
      { section: 'ops', id: 'nav-ops', group: '页面导航', label: '自动化任务', hint: 'Cron 计划任务与系统事件中心', icon: Clock, onSelect: () => onNavigate('ops') },
      { section: 'mcp', id: 'nav-mcp', group: '页面导航', label: 'MCP 接口与自动化', hint: 'AI / 自动化令牌、权限范围与工具列表', icon: Sparkles, onSelect: () => onNavigate('mcp') },
      { section: 'notifications', id: 'nav-notifications', group: '页面导航', label: '通知渠道', hint: 'SMTP 邮件、Wimotek/Notify 与第三方消息推送', icon: Bell, onSelect: () => onNavigate('notifications') },
      { section: 'audit', id: 'nav-audit', group: '页面导航', label: '操作审计日志', hint: '登录、安全变更与关键运维操作记录', icon: ScrollText, onSelect: () => onNavigate('audit') },
      { section: 'users', id: 'nav-users', group: '页面导航', label: '用户与权限', hint: '角色模板、账号管理与模块细粒度授权', icon: Users, onSelect: () => onNavigate('users') },
      { section: 'security', id: 'nav-security', group: '页面导航', label: '设置', hint: '基础设置、安全入口、Turnstile、SMTP、OAuth、备份与迁移、Redis', icon: Shield, onSelect: () => onNavigate('security') },
    ];

    return [
      ...(onToggleFloatingTerminal && allow('terminal')
        ? [
            {
              id: 'win-terminal',
              group: '悬浮窗口',
              label: '打开 / 切换悬浮终端 (Alt+T)',
              hint: '不离开当前页面随时执行本机 / SSH / Docker 命令',
              icon: TerminalIcon,
              onSelect: onToggleFloatingTerminal,
            },
          ]
        : []),
      ...(onToggleFloatingFiles && allow('files')
        ? [
            {
              id: 'win-files',
              group: '悬浮窗口',
              label: '打开 / 切换悬浮文件浏览器 (Alt+F)',
              hint: '独立窗口浏览目录与在线编辑 Nginx / Compose 配置',
              icon: FolderOpen,
              onSelect: () => onToggleFloatingFiles(),
            },
          ]
        : []),
      ...nodes.map((n) => ({
        id: `node-${n.id}`,
        group: '切换节点',
        label: `切换运维节点：${n.name}${n.id === nodeId ? '（当前）' : ''}`,
        hint: n.id === 'local' ? '本机宿主机优先' : `远程 SSH · ${n.host || n.id}`,
        icon: Server,
        onSelect: () => onChangeNode?.(n.id),
      })),

      ...navCandidates
        .filter((item) => allow(item.section))
        .map(({ section: _section, ...rest }) => rest),

      ...(allow('files')
        ? [
            {
              id: 'dir-openresty',
              group: '快捷目录',
              label: '悬浮打开 /opt/netpulse/data/openresty',
              hint: 'OpenResty 统一目录（宿主机 1:1 对齐）',
              icon: FolderOpen,
              onSelect: () =>
                onToggleFloatingFiles
                  ? onToggleFloatingFiles('/opt/netpulse/data/openresty')
                  : onOpenPathInFiles('/opt/netpulse/data/openresty'),
            },
            { id: 'dir-data', group: '快捷目录', label: '打开 /opt/netpulse/data', hint: 'NetPulse 持久化数据目录（宿主机 1:1 对齐）', icon: FolderOpen, onSelect: () => onOpenPathInFiles('/opt/netpulse/data') },
            { id: 'dir-etc', group: '快捷目录', label: '打开 /etc', hint: 'Linux 系统配置目录', icon: FolderOpen, onSelect: () => onOpenPathInFiles('/etc') },
            { id: 'dir-log', group: '快捷目录', label: '打开 /var/log', hint: '系统与服务日志目录', icon: FolderOpen, onSelect: () => onOpenPathInFiles('/var/log') },
          ]
        : []),

      ...(allowWrite('websites')
        ? [{ id: 'act-reload-or', group: '快捷操作', label: '热重载 OpenResty 配置', hint: '校验 nginx -t 并 reload', icon: RotateCw, onSelect: onReloadOpenResty }]
        : []),
      {
        id: 'act-theme',
        group: '快捷操作',
        label: isDark ? '切换为亮色外观' : '切换为暗色外观',
        hint: '即时切换控制台明暗主题',
        icon: isDark ? Sun : Moon,
        onSelect: onToggleTheme,
      },
    ];
  }, [
    authStatus,
    onNavigate,
    onOpenPathInFiles,
    onToggleFloatingTerminal,
    onToggleFloatingFiles,
    nodes,
    nodeId,
    onChangeNode,
    onReloadOpenResty,
    onToggleTheme,
    isDark,
  ]);

  const filtered = useMemo(() => {
    const kw = query.trim().toLowerCase();
    if (!kw) return actions;
    return actions.filter(
      (a) =>
        a.label.toLowerCase().includes(kw) ||
        a.hint.toLowerCase().includes(kw) ||
        a.group.toLowerCase().includes(kw)
    );
  }, [actions, query]);

  useEffect(() => {
    if (open) {
      setQuery('');
      setActiveIdx(0);
      window.setTimeout(() => inputRef.current?.focus(), 20);
    }
  }, [open]);

  useEffect(() => {
    setActiveIdx(0);
  }, [query, filtered.length]);

  if (!open) return null;

  const runSelected = (item?: PaletteAction) => {
    const target = item || filtered[activeIdx];
    if (!target) return;
    onClose();
    target.onSelect();
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-950/55 flex items-start justify-center pt-[12vh] px-4"
      onClick={onClose}
    >
      <div
        className="w-full max-w-xl rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xl overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-2.5 px-4 h-12 border-b border-slate-200 dark:border-slate-800">
          <Search className="w-4 h-4 text-slate-400 shrink-0" />
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Escape') {
                e.preventDefault();
                onClose();
              } else if (e.key === 'ArrowDown') {
                e.preventDefault();
                setActiveIdx((i) => Math.min(filtered.length - 1, i + 1));
              } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                setActiveIdx((i) => Math.max(0, i - 1));
              } else if (e.key === 'Enter') {
                e.preventDefault();
                runSelected();
              }
            }}
            placeholder="输入模块名称、快捷目录路径或运维操作..."
            className="flex-1 bg-transparent text-sm focus:outline-none text-slate-900 dark:text-slate-100 placeholder:text-slate-400"
          />
          <kbd className="text-[11px] font-mono text-slate-400 border border-slate-200 dark:border-slate-700 rounded px-1.5 py-0.5">
            ESC
          </kbd>
        </div>

        <div className="max-h-80 overflow-y-auto py-2">
          {filtered.map((item, idx) => {
            const Icon = item.icon;
            const active = idx === activeIdx;
            return (
              <button
                key={item.id}
                type="button"
                onMouseEnter={() => setActiveIdx(idx)}
                onClick={() => runSelected(item)}
                className={`w-full px-4 py-2.5 text-left flex items-center justify-between gap-3 text-xs transition-colors ${
                  active
                    ? 'bg-blue-50 dark:bg-blue-950/50 text-blue-700 dark:text-blue-300'
                    : 'text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800/60'
                }`}
              >
                <div className="flex items-center gap-2.5 min-w-0">
                  <Icon className="w-4 h-4 shrink-0 opacity-80" />
                  <div className="min-w-0">
                    <div className="font-medium truncate">{item.label}</div>
                    <div className="text-[11px] text-slate-400 truncate">{item.hint}</div>
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0 text-[11px] text-slate-400">
                  <span>{item.group}</span>
                  {active && <CornerDownLeft className="w-3.5 h-3.5" />}
                </div>
              </button>
            );
          })}
          {filtered.length === 0 && (
            <div className="py-8 text-center text-xs text-slate-400">未找到匹配的快捷指令</div>
          )}
        </div>
      </div>
    </div>
  );
};
