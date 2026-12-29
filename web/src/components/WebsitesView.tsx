import React, { useMemo, useState } from 'react';
import { useConfirm } from './ConfirmModal';
import {
  AlertTriangle,
  ArrowUpDown,
  BarChart3,
  Bell,
  CheckCircle2,
  ChevronDown,
  Cpu,
  Database,
  Download,
  FileCode2,
  FolderOpen,
  FolderKanban,
  Globe,
  Layers,
  Network,
  Play,
  Plus,
  Power,
  RefreshCw,
  RotateCw,
  Search,
  Server,
  Settings2,
  ShieldCheck,
  Square,
  Trash2,
  X,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import { isPhpTraditional } from '../lib/nginxConfig';
import type {
  AcmeAccountItem,
  AppStoreTemplate,
  DnsProvider,
  NavSection,
  OpenRestyStatus,
  PanelDatabaseItem,
  PanelWebsite,
  RuntimeEnvironmentItem,
  SslCertificateItem,
  StreamSniConfig,
  WebsiteGroup,
  WebsiteProjectType,
  WebsiteRuntimeLanguage,
} from '../types';
import { WebsiteCreateDrawer } from './WebsiteCreateDrawer';
import { WebsiteSettingsModal, type WebsiteSettingsTab } from './WebsiteSettingsModal';

interface WebsitesViewProps {
  nodeId: string;
  loading: boolean;
  openresty: OpenRestyStatus | null;
  streamSni?: StreamSniConfig | null;
  websites: PanelWebsite[];
  groups: WebsiteGroup[];
  certs: SslCertificateItem[];
  acmeAccounts?: AcmeAccountItem[];
  dnsProviders?: DnsProvider[];
  databases: PanelDatabaseItem[];
  runtimes: RuntimeEnvironmentItem[];
  appTemplates: AppStoreTemplate[];
  busy: string | null;
  setBusy: (v: string | null) => void;
  onReloadData: () => Promise<void>;
  onNotify: (type: 'success' | 'error' | 'info', msg: string) => void;
  onOpenPopupFiles: (dirPath: string, filePath?: string) => void;
  onOpenInitOpenResty: () => void;
  onOpenNginxTuner: () => void;
  onOpenSharedPort443: () => void;
  onReloadOpenResty: () => Promise<void>;
  onNavigate?: (section: NavSection) => void;
}

type CategoryTabId =
  | 'all'
  | 'proxy'
  | 'static'
  | 'php'
  | 'java'
  | 'node'
  | 'go'
  | 'python'
  | 'dotnet'
  | 'subsite'
  | 'tcp_udp';

type SortOption = 'default' | 'domain_asc' | 'domain_desc' | 'updated_desc' | 'status';

const CATEGORY_TABS: Array<{ id: CategoryTabId; label: string }> = [
  { id: 'all', label: '全部项目' },
  { id: 'proxy', label: '反向代理' },
  { id: 'static', label: 'HTML / 静态' },
  { id: 'php', label: 'PHP 项目' },
  { id: 'java', label: 'Java 项目' },
  { id: 'node', label: 'Node 项目' },
  { id: 'go', label: 'Go 项目' },
  { id: 'python', label: 'Python 项目' },
  { id: 'dotnet', label: '.NET 项目' },
  { id: 'subsite', label: '子站 / 重定向' },
  { id: 'tcp_udp', label: 'TCP/UDP 代理' },
];

const GROUP_COLORS = ['#6366f1', '#10b981', '#3b82f6', '#f59e0b', '#ec4899', '#8b5cf6', '#64748b'];

function siteMatchesTab(site: PanelWebsite, tab: CategoryTabId): boolean {
  if (tab === 'all') return true;
  if (tab === 'php' || tab === 'java' || tab === 'node' || tab === 'go' || tab === 'python' || tab === 'dotnet') {
    return site.projectType === 'runtime' && site.runtimeLanguage === tab;
  }
  if (tab === 'subsite') {
    return site.type === 'redirect' || site.type === 'subsite' || site.projectType === 'subsite' || site.projectType === 'redirect';
  }
  if (tab === 'tcp_udp') {
    return site.type === 'tcp_udp' || site.projectType === 'tcp_udp';
  }
  if (tab === 'static') {
    return site.type === 'static' || site.projectType === 'static';
  }
  if (tab === 'proxy') {
    return (
      (site.type === 'proxy' || site.projectType === 'proxy' || site.projectType === 'deployment') &&
      site.projectType !== 'runtime'
    );
  }
  return true;
}

function siteTypeLabel(site: PanelWebsite): string {
  if (site.projectType === 'runtime' && site.runtimeLanguage) {
    if (isPhpTraditional(site)) return 'PHP-FPM';
    const modeMap: Record<string, string> = { swoole: 'Swoole', thinkphp: 'ThinkPHP', async: 'Async' };
    const modeText = site.runtimeMode ? modeMap[site.runtimeMode] || site.runtimeMode : '';
    return `${site.runtimeLanguage.toUpperCase()}${modeText ? ` · ${modeText}` : ''}`;
  }
  if (site.projectType === 'deployment') return site.appName ? `应用 · ${site.appName}` : '应用部署';
  if (site.type === 'tcp_udp') return `${(site.tcpProtocol || 'tcp').toUpperCase()} 代理`;
  if (site.type === 'redirect') return `重定向 ${site.redirectCode || 301}`;
  if (site.type === 'subsite') return `子站 ${site.subsitePath || '/'}`;
  if (site.type === 'static') return '静态站点';
  return '反向代理';
}

export const WebsitesView: React.FC<WebsitesViewProps> = ({
  nodeId,
  loading,
  openresty,
  streamSni,
  websites,
  groups,
  certs,
  acmeAccounts = [],
  dnsProviders = [],
  runtimes,
  appTemplates,
  busy,
  setBusy,
  onReloadData,
  onNotify,
  onOpenPopupFiles,
  onOpenInitOpenResty,
  onOpenNginxTuner,
  onOpenSharedPort443,
  onReloadOpenResty,
  onNavigate,
}) => {
  const { confirm, confirmDialog } = useConfirm();
  const [categoryTab, setCategoryTab] = useState<CategoryTabId>('all');
  const [groupFilter, setGroupFilter] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [sortBy, setSortBy] = useState<SortOption>('default');
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [batchAction, setBatchAction] = useState<'enable' | 'disable' | 'group' | 'delete'>('enable');
  const [batchTargetGroupId, setBatchTargetGroupId] = useState<string>(groups[0]?.id || 'grp-default');

  const [sortMenuOpen, setSortMenuOpen] = useState(false);
  const [advMenuOpen, setAdvMenuOpen] = useState(false);

  // Create slide-over drawer
  const [drawerOpen, setDrawerOpen] = useState(false);

  // Tabbed site settings & logs modal
  const [settingsSiteId, setSettingsSiteId] = useState<string | null>(null);
  const [settingsTab, setSettingsTab] = useState<WebsiteSettingsTab>('basic');

  // Group management modal
  const [groupModalOpen, setGroupModalOpen] = useState(false);
  const [groupForm, setGroupForm] = useState<{ id?: string; name: string; color: string; remark: string }>({
    name: '',
    color: '#6366f1',
    remark: '',
  });

  const baseDir = openresty?.baseDir || openresty?.paths?.baseDir || '/opt/netpulse/data/openresty';

  const certMap = useMemo(() => {
    const m = new Map<string, SslCertificateItem>();
    for (const c of certs) m.set(c.id, c);
    return m;
  }, [certs]);

  const tabCounts = useMemo(() => {
    const counts: Record<CategoryTabId, number> = {
      all: websites.length,
      proxy: 0,
      static: 0,
      php: 0,
      java: 0,
      node: 0,
      go: 0,
      python: 0,
      dotnet: 0,
      subsite: 0,
      tcp_udp: 0,
    };
    for (const w of websites) {
      for (const tab of CATEGORY_TABS) {
        if (tab.id !== 'all' && siteMatchesTab(w, tab.id)) counts[tab.id]++;
      }
    }
    return counts;
  }, [websites]);

  const filteredSites = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const list = websites.filter((w) => {
      if (!siteMatchesTab(w, categoryTab)) return false;
      if (groupFilter !== 'all' && (w.groupId || 'grp-default') !== groupFilter) return false;
      if (q) {
        const hay = [
          w.primaryDomain,
          w.name,
          ...(w.aliases || []),
          w.remark || '',
          w.proxyPass || '',
          w.groupName || '',
        ]
          .join(' ')
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (sortBy === 'domain_asc') {
      list.sort((a, b) => a.primaryDomain.localeCompare(b.primaryDomain));
    } else if (sortBy === 'domain_desc') {
      list.sort((a, b) => b.primaryDomain.localeCompare(a.primaryDomain));
    } else if (sortBy === 'updated_desc') {
      list.sort((a, b) => String(b.updatedAt || '').localeCompare(String(a.updatedAt || '')));
    } else if (sortBy === 'status') {
      list.sort((a, b) => Number(b.enabled) - Number(a.enabled));
    }
    return list;
  }, [websites, categoryTab, groupFilter, searchQuery, sortBy]);

  const allVisibleSelected =
    filteredSites.length > 0 && filteredSites.every((s) => selectedIds.includes(s.id));

  const toggleSelectAll = () => {
    if (allVisibleSelected) {
      const visibleSet = new Set(filteredSites.map((s) => s.id));
      setSelectedIds((prev) => prev.filter((id) => !visibleSet.has(id)));
    } else {
      setSelectedIds(Array.from(new Set([...selectedIds, ...filteredSites.map((s) => s.id)])));
    }
  };

  const toggleSelectOne = (id: string) => {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  // Default projectType / runtimeLang when user clicks "创建网站" from a specific category tab
  const drawerDefaults = useMemo((): { projectType: WebsiteProjectType; runtimeLang?: WebsiteRuntimeLanguage } => {
    if (categoryTab === 'php' || categoryTab === 'java' || categoryTab === 'node' || categoryTab === 'go' || categoryTab === 'python' || categoryTab === 'dotnet') {
      return { projectType: 'runtime', runtimeLang: categoryTab };
    }
    if (categoryTab === 'static') return { projectType: 'static' };
    if (categoryTab === 'subsite') return { projectType: 'subsite' };
    if (categoryTab === 'tcp_udp') return { projectType: 'tcp_udp' };
    if (categoryTab === 'proxy') return { projectType: 'proxy' };
    return { projectType: 'runtime', runtimeLang: 'php' };
  }, [categoryTab]);

  const handleOpenRestyAction = async (action: 'start' | 'stop' | 'restart') => {
    setBusy(`or-${action}`);
    try {
      const res = await apiRequest<{ message?: string }>('/api/panel/openresty/action', {
        method: 'POST',
        body: JSON.stringify({ nodeId, action }),
      });
      onNotify('success', res.message || `OpenResty 已${action === 'stop' ? '停止' : action === 'restart' ? '重启' : '启动'}`);
      await onReloadData();
    } catch (e: any) {
      onNotify('error', e?.message || '操作 OpenResty 失败');
    } finally {
      setBusy(null);
    }
  };

  const handleSweepWebsiteAlerts = async () => {
    setBusy('alert-sweep');
    try {
      const res = await apiRequest<{ message?: string; criticals?: number; warnings?: number }>(
        '/api/panel/websites/alerts/sweep',
        {
          method: 'POST',
          body: JSON.stringify({ nodeId, triggerNotify: true }),
        }
      );
      const tone = (res.criticals || 0) > 0 ? 'error' : (res.warnings || 0) > 0 ? 'info' : 'success';
      onNotify(tone, res.message || '站点 SSL 到期与健康巡检已完成');
      await onReloadData();
    } catch (e: any) {
      onNotify('error', e?.message || '执行站点告警巡检失败');
    } finally {
      setBusy(null);
    }
  };

  const handleToggleWebsite = async (site: PanelWebsite) => {
    setBusy(`toggle-site-${site.id}`);
    try {
      await apiRequest(`/api/panel/websites/${encodeURIComponent(site.id)}/toggle`, {
        method: 'POST',
        body: JSON.stringify({ enabled: !site.enabled }),
      });
      onNotify('success', site.enabled ? `已停用 ${site.primaryDomain}` : `已启用 ${site.primaryDomain}`);
      await onReloadData();
    } catch (e: any) {
      onNotify('error', e?.message || '切换站点状态失败');
    } finally {
      setBusy(null);
    }
  };

  const handleDeleteWebsite = async (site: PanelWebsite) => {
    if (!(await confirm(`确认删除站点「${site.primaryDomain}」及其 Nginx 配置文件？`))) return;
    setBusy(`del-site-${site.id}`);
    try {
      await apiRequest(`/api/panel/websites/${encodeURIComponent(site.id)}`, { method: 'DELETE' });
      setSelectedIds((prev) => prev.filter((id) => id !== site.id));
      onNotify('success', `已删除站点 ${site.primaryDomain}`);
      await onReloadData();
    } catch (e: any) {
      onNotify('error', e?.message || '删除站点失败');
    } finally {
      setBusy(null);
    }
  };

  const handleExecuteBatch = async () => {
    if (selectedIds.length === 0) {
      onNotify('info', '请先勾选需要操作的站点');
      return;
    }
    if (batchAction === 'delete' && !(await confirm(`确认批量删除选中的 ${selectedIds.length} 个站点及其配置文件？`))) {
      return;
    }
    setBusy('batch-site');
    try {
      const res = await apiRequest<{ message?: string }>('/api/panel/websites/batch', {
        method: 'POST',
        body: JSON.stringify({
          ids: selectedIds,
          action: batchAction,
          groupId: batchAction === 'group' ? batchTargetGroupId : undefined,
        }),
      });
      onNotify('success', res.message || '批量操作已执行');
      setSelectedIds([]);
      await onReloadData();
    } catch (e: any) {
      onNotify('error', e?.message || '批量操作失败');
    } finally {
      setBusy(null);
    }
  };

  const handleSaveGroup = async () => {
    if (!groupForm.name.trim()) return;
    setBusy('save-group');
    try {
      await apiRequest('/api/panel/website-groups', {
        method: 'POST',
        body: JSON.stringify(groupForm),
      });
      onNotify('success', groupForm.id ? '分组已更新' : '新分组已创建');
      setGroupForm({ name: '', color: '#6366f1', remark: '' });
      await onReloadData();
    } catch (e: any) {
      onNotify('error', e?.message || '保存分组失败');
    } finally {
      setBusy(null);
    }
  };

  const handleDeleteGroup = async (g: WebsiteGroup) => {
    if (!(await confirm(`确认删除分组「${g.name}」？组内站点将移至默认分组。`))) return;
    setBusy(`del-grp-${g.id}`);
    try {
      await apiRequest(`/api/panel/website-groups/${encodeURIComponent(g.id)}`, { method: 'DELETE' });
      onNotify('success', `已删除分组 ${g.name}`);
      if (groupFilter === g.id) setGroupFilter('all');
      await onReloadData();
    } catch (e: any) {
      onNotify('error', e?.message || '删除分组失败');
    } finally {
      setBusy(null);
    }
  };

  const orVersionShort = (openresty?.version || '')
    .replace(/^nginx version:\s*/i, '')
    .trim();

  return (
    <div className="space-y-4">
      {/* ===== Top Project Category Tabs ===== */}
      <div className="flex items-center gap-1 overflow-x-auto border-b border-slate-200 dark:border-slate-800 pb-px">
        {CATEGORY_TABS.map((t) => {
          const active = categoryTab === t.id;
          const count = tabCounts[t.id];
          return (
            <button
              key={t.id}
              type="button"
              onClick={() => setCategoryTab(t.id)}
              className={`shrink-0 inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium border-b-2 transition-colors whitespace-nowrap ${
                active
                  ? 'border-indigo-600 text-indigo-600 dark:border-indigo-400 dark:text-indigo-400'
                  : 'border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              <span>{t.label}</span>
              <span
                className={`text-[11px] font-mono ${
                  active ? 'text-indigo-600 dark:text-indigo-400' : 'text-slate-400 dark:text-slate-500'
                }`}
              >
                {count}
              </span>
            </button>
          );
        })}
      </div>

      {/* ===== Compact OpenResty Service Status Bar ===== */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 px-4 py-3 flex flex-col xl:flex-row xl:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-xs">
          <div className="inline-flex items-center gap-2">
            <Server className="w-4 h-4 text-indigo-500 shrink-0" />
            <span className="font-semibold text-slate-900 dark:text-white">OpenResty</span>
            <span
              className={`inline-flex items-center gap-1 font-medium ${
                openresty?.running
                  ? 'text-emerald-600 dark:text-emerald-400'
                  : 'text-amber-600 dark:text-amber-400'
              }`}
            >
              <span className={`w-1.5 h-1.5 rounded-full ${openresty?.running ? 'bg-emerald-500' : 'bg-amber-500'}`} />
              {openresty?.running ? '运行中' : openresty?.installed ? '已停止' : '未初始化'}
            </span>
          </div>
          {orVersionShort && (
            <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 border-l border-slate-200 dark:border-slate-700 pl-3">
              {orVersionShort}
            </span>
          )}
          <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 border-l border-slate-200 dark:border-slate-700 pl-3">
            {streamSni?.enabled ? (
              <>
                HTTP :{openresty?.httpPort || 80} /{' '}
                <button
                  type="button"
                  onClick={onOpenSharedPort443}
                  className="text-blue-600 dark:text-blue-400 hover:underline"
                  title="点击配置共用 443 端口（SNI 分流）"
                >
                  SNI :{streamSni.listenPort} → 内部 HTTPS :{streamSni.defaultPort}
                </button>
              </>
            ) : (
              <>
                HTTP :{openresty?.httpPort || 80} / HTTPS :{openresty?.httpsPort || 443}
              </>
            )}
          </span>
          <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 border-l border-slate-200 dark:border-slate-700 pl-3">
            {baseDir}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-1.5 shrink-0">
          {openresty?.running ? (
            <button
              type="button"
              onClick={() => void handleOpenRestyAction('stop')}
              disabled={busy === 'or-stop'}
              className="inline-flex items-center gap-1 px-2.5 py-1 text-xs rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              <Square className="w-3 h-3 text-amber-500" /> 停止
            </button>
          ) : (
            <button
              type="button"
              onClick={() => void handleOpenRestyAction('start')}
              disabled={busy === 'or-start' || !openresty?.installed}
              className="inline-flex items-center gap-1 px-2.5 py-1 text-xs rounded-lg border border-slate-200 dark:border-slate-700 text-emerald-600 dark:text-emerald-400 hover:bg-emerald-50 dark:hover:bg-emerald-950/30 whitespace-nowrap disabled:opacity-50"
            >
              <Play className="w-3 h-3" /> 启动
            </button>
          )}
          <button
            type="button"
            onClick={() => void handleOpenRestyAction('restart')}
            disabled={busy === 'or-restart' || !openresty?.installed}
            className="inline-flex items-center gap-1 px-2.5 py-1 text-xs rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap disabled:opacity-50"
          >
            <RefreshCw className={`w-3 h-3 ${busy === 'or-restart' ? 'animate-spin' : ''}`} /> 重启
          </button>
          <button
            type="button"
            onClick={() => void onReloadOpenResty()}
            disabled={busy === 'reload-or'}
            className="inline-flex items-center gap-1 px-2.5 py-1 text-xs rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            <RotateCw className={`w-3 h-3 ${busy === 'reload-or' ? 'animate-spin' : ''}`} /> 重载配置
          </button>
          <button
            type="button"
            onClick={onOpenSharedPort443}
            className={`inline-flex items-center gap-1 px-2.5 py-1 text-xs rounded-lg border whitespace-nowrap ${
              streamSni?.enabled
                ? 'border-blue-400 dark:border-blue-600 bg-blue-50 dark:bg-blue-950/50 text-blue-700 dark:text-blue-300 font-medium'
                : 'border-blue-200 dark:border-blue-800 text-blue-600 dark:text-blue-400 hover:bg-blue-50 dark:hover:bg-blue-950/40'
            }`}
          >
            <Layers className="w-3 h-3" />
            {streamSni?.enabled ? `共用${streamSni.listenPort} (已开启)` : '共用443'}
          </button>
        </div>
      </div>

      {/* ===== Not-installed pre-check alert ===== */}
      {!loading && openresty && !openresty.installed && (
        <div
          className={`rounded-xl border p-4 space-y-3 ${
            openresty.dockerPermissionOk === false
              ? 'border-amber-300 dark:border-amber-900/70 bg-amber-50/70 dark:bg-amber-950/25'
              : 'border-indigo-200 dark:border-indigo-900/70 bg-indigo-50/50 dark:bg-indigo-950/20'
          }`}
        >
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="space-y-1">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
                {openresty.dockerPermissionOk === false ? (
                  <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0" />
                ) : (
                  <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
                )}
                <span>检测到当前节点尚未安装 OpenResty</span>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-300">
                {openresty.dockerPermissionOk === false
                  ? '安装前检测宿主机 Docker 权限未通过，请先修复权限后再直接安装：'
                  : `宿主机 Docker 权限检测通过${openresty.dockerVersion ? `（Docker ${openresty.dockerVersion}）` : ''}，可一键部署 Host 网络模式的 OpenResty 网关。`}
              </p>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => void onReloadData()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900"
              >
                <RefreshCw className="w-3.5 h-3.5" /> 重新检测
              </button>
              <button
                type="button"
                onClick={onOpenInitOpenResty}
                disabled={openresty.dockerPermissionOk === false}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500 disabled:opacity-50"
              >
                <Download className="w-3.5 h-3.5" /> 直接安装 OpenResty
              </button>
            </div>
          </div>
          {openresty.dockerPermissionOk === false && openresty.dockerFixSteps && (
            <ol className="list-decimal list-inside space-y-1 text-xs text-slate-700 dark:text-slate-200 pt-2 border-t border-amber-200/80 dark:border-amber-900/50">
              {openresty.dockerFixSteps.map((step, idx) => (
                <li key={idx}>{step}</li>
              ))}
            </ol>
          )}
        </div>
      )}

      {/* ===== Action Toolbar ===== */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setDrawerOpen(true)}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500 whitespace-nowrap"
          >
            <Plus className="w-3.5 h-3.5" /> 创建网站
          </button>

          {/* Sort dropdown */}
          <div className="relative">
            <button
              type="button"
              onClick={() => {
                setSortMenuOpen((v) => !v);
                setAdvMenuOpen(false);
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              <ArrowUpDown className="w-3.5 h-3.5" />
              排序
              <ChevronDown className="w-3 h-3 opacity-60" />
            </button>
            {sortMenuOpen && (
              <div
                className="absolute left-0 mt-1 w-36 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 shadow-xl py-1 z-30 text-xs"
                onMouseLeave={() => setSortMenuOpen(false)}
              >
                {[
                  { id: 'default' as SortOption, label: '默认顺序' },
                  { id: 'domain_asc' as SortOption, label: '域名 A → Z' },
                  { id: 'domain_desc' as SortOption, label: '域名 Z → A' },
                  { id: 'updated_desc' as SortOption, label: '最近更新' },
                  { id: 'status' as SortOption, label: '运行状态' },
                ].map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => {
                      setSortBy(opt.id);
                      setSortMenuOpen(false);
                    }}
                    className={`w-full text-left px-3 py-1.5 hover:bg-slate-100 dark:hover:bg-slate-800 ${
                      sortBy === opt.id ? 'text-indigo-600 dark:text-indigo-400 font-medium' : 'text-slate-700 dark:text-slate-200'
                    }`}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
            )}
          </div>

          <button
            type="button"
            onClick={() => setGroupModalOpen(true)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            <FolderKanban className="w-3.5 h-3.5" />
            分组管理 ({groups.length})
          </button>

          {onNavigate && (
            <button
              type="button"
              onClick={() => onNavigate('runtimes')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
              title="预先定义 PHP / Node.js / Java / Go / Python / .NET 运行环境"
            >
              <Cpu className="w-3.5 h-3.5 text-indigo-500" />
              运行环境 ({runtimes.length})
            </button>
          )}

          <button
            type="button"
            disabled={busy === 'alert-sweep'}
            onClick={() => void handleSweepWebsiteAlerts()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap disabled:opacity-50"
            title="立即巡检本节点所有站点的 SSL 证书到期时间与 HTTP 可用性，并按策略推送告警"
          >
            <Bell className={`w-3.5 h-3.5 text-amber-500 ${busy === 'alert-sweep' ? 'animate-pulse' : ''}`} />
            {busy === 'alert-sweep' ? '巡检中...' : '站点巡检'}
          </button>

          {/* Advanced Settings dropdown */}
          <div className="relative">
            <button
              type="button"
              onClick={() => {
                setAdvMenuOpen((v) => !v);
                setSortMenuOpen(false);
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              <Settings2 className="w-3.5 h-3.5" />
              高级设置
              <ChevronDown className="w-3 h-3 opacity-60" />
            </button>
            {advMenuOpen && (
              <div
                className="absolute left-0 mt-1 w-48 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 shadow-xl py-1 z-30 text-xs"
                onMouseLeave={() => setAdvMenuOpen(false)}
              >
                <button
                  type="button"
                  onClick={() => {
                    setAdvMenuOpen(false);
                    onOpenNginxTuner();
                  }}
                  className="w-full text-left px-3 py-1.5 hover:bg-slate-100 dark:hover:bg-slate-800 flex items-center gap-2 text-slate-700 dark:text-slate-200"
                >
                  <FileCode2 className="w-3.5 h-3.5 text-slate-400" /> 优化 nginx.conf
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setAdvMenuOpen(false);
                    onOpenSharedPort443();
                  }}
                  className="w-full text-left px-3 py-1.5 hover:bg-slate-100 dark:hover:bg-slate-800 flex items-center gap-2 text-slate-700 dark:text-slate-200"
                >
                  <Layers className="w-3.5 h-3.5 text-slate-400" /> 共用 443 端口 (SNI)
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setAdvMenuOpen(false);
                    onOpenPopupFiles(baseDir);
                  }}
                  className="w-full text-left px-3 py-1.5 hover:bg-slate-100 dark:hover:bg-slate-800 flex items-center gap-2 text-slate-700 dark:text-slate-200"
                >
                  <FolderOpen className="w-3.5 h-3.5 text-slate-400" /> 弹出配置目录
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setAdvMenuOpen(false);
                    onOpenInitOpenResty();
                  }}
                  className="w-full text-left px-3 py-1.5 hover:bg-slate-100 dark:hover:bg-slate-800 flex items-center gap-2 text-slate-700 dark:text-slate-200"
                >
                  <Network className="w-3.5 h-3.5 text-slate-400" />
                  {openresty?.installed ? '重建 / 调整监听端口' : '安装 OpenResty'}
                </button>
              </div>
            )}
          </div>
        </div>

        {/* Right Filters: Group + Search */}
        <div className="flex flex-wrap items-center gap-2">
          <select
            value={groupFilter}
            onChange={(e) => setGroupFilter(e.target.value)}
            className="px-2.5 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200"
          >
            <option value="all">全部分组 ({websites.length})</option>
            {groups.map((g) => (
              <option key={g.id} value={g.id}>
                {g.name} ({g.siteCount ?? websites.filter((w) => (w.groupId || 'grp-default') === g.id).length})
              </option>
            ))}
          </select>
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="搜索域名、备注或上游…"
              className="pl-8 pr-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 w-52"
            />
          </div>
        </div>
      </div>

      {/* ===== Websites Table ===== */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 overflow-hidden">
        {filteredSites.length === 0 ? (
          <div className="p-12 text-center">
            <Globe className="w-8 h-8 text-slate-400 mx-auto mb-2" />
            <p className="text-sm font-medium text-slate-700 dark:text-slate-300">
              {websites.length === 0 ? '当前节点尚无托管网站' : '当前筛选条件下暂无匹配站点'}
            </p>
            <p className="text-xs text-slate-500 mt-1">
              支持应用部署、PHP/Java/Node/Go/Python/.NET 运行环境、静态网站、反向代理、重定向与 TCP/UDP 转发
            </p>
            <button
              type="button"
              onClick={() => setDrawerOpen(true)}
              className="mt-4 inline-flex items-center gap-1.5 px-4 py-1.5 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500"
            >
              <Plus className="w-3.5 h-3.5" /> 立即创建网站
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50/80 dark:bg-slate-950/60 border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                <tr>
                  <th className="py-2.5 pl-4 pr-2 w-9">
                    <input
                      type="checkbox"
                      checked={allVisibleSelected}
                      onChange={toggleSelectAll}
                      className="accent-indigo-600 rounded"
                      aria-label="全选"
                    />
                  </th>
                  <th className="py-2.5 px-3 font-medium">网站名 / 域名</th>
                  <th className="py-2.5 px-3 font-medium">状态</th>
                  <th className="py-2.5 px-3 font-medium">类型与目标</th>
                  <th className="py-2.5 px-3 font-medium">分组</th>
                  <th className="py-2.5 px-3 font-medium">SSL / 特性</th>
                  <th className="py-2.5 px-3 font-medium">关联</th>
                  <th className="py-2.5 px-4 font-medium text-right">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {filteredSites.map((site) => {
                  const checked = selectedIds.includes(site.id);
                  const boundCert = site.sslCertId ? certMap.get(site.sslCertId) : undefined;
                  const siteGrp = groups.find((g) => g.id === site.groupId);
                  return (
                    <tr
                      key={site.id}
                      className={`hover:bg-slate-50/70 dark:hover:bg-slate-800/40 transition-colors ${
                        checked ? 'bg-indigo-50/40 dark:bg-indigo-950/20' : ''
                      }`}
                    >
                      <td className="py-3 pl-4 pr-2">
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleSelectOne(site.id)}
                          className="accent-indigo-600 rounded"
                        />
                      </td>
                      <td className="py-3 px-3">
                        <button
                          type="button"
                          onClick={() => {
                            setSettingsTab('basic');
                            setSettingsSiteId(site.id);
                          }}
                          className="flex items-center gap-1.5 font-mono font-semibold text-slate-900 dark:text-white hover:text-indigo-600 dark:hover:text-indigo-400 text-left"
                          title="点击打开站点设置与日志"
                        >
                          {site.httpsEnabled && (
                            <ShieldCheck className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
                          )}
                          <span>{site.primaryDomain}</span>
                        </button>
                        {site.aliases && site.aliases.length > 0 && (
                          <div className="font-mono text-[11px] text-slate-400 truncate max-w-[240px]">
                            +{site.aliases.length}: {site.aliases.join(', ')}
                          </div>
                        )}
                        {site.remark && (
                          <div className="text-[11px] text-slate-500 truncate max-w-[260px]">
                            {site.remark}
                          </div>
                        )}
                      </td>
                      <td className="py-3 px-3">
                        <button
                          type="button"
                          onClick={() => void handleToggleWebsite(site)}
                          disabled={busy === `toggle-site-${site.id}`}
                          className={`inline-flex items-center gap-1.5 font-medium hover:opacity-80 ${
                            site.enabled
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : 'text-slate-400'
                          }`}
                          title="点击切换启停状态"
                        >
                          <span className={`w-1.5 h-1.5 rounded-full ${site.enabled ? 'bg-emerald-500' : 'bg-slate-400'}`} />
                          {site.enabled ? '运行中' : '已停用'}
                        </button>
                      </td>
                      <td className="py-3 px-3 font-mono">
                        <button
                          type="button"
                          onClick={() => {
                            setSettingsTab(site.projectType === 'runtime' || site.type === 'proxy' ? 'runtime' : 'basic');
                            setSettingsSiteId(site.id);
                          }}
                          className="text-left group"
                          title="点击切换运行环境或上游目标"
                        >
                          <div className="text-indigo-600 dark:text-indigo-400 font-medium group-hover:underline">
                            {site.runtimeName ? `${siteTypeLabel(site)} · ${site.runtimeName}` : siteTypeLabel(site)}
                          </div>
                          <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate max-w-[220px]">
                            {isPhpTraditional(site)
                              ? `fastcgi://${site.fastcgiPass || '127.0.0.1:9000'}`
                              : site.type === 'tcp_udp'
                              ? `:${site.tcpListenPort} → ${site.tcpTarget}`
                              : site.type === 'redirect'
                              ? `→ ${site.redirectUrl}`
                              : site.type === 'static'
                              ? site.rootDir || '-'
                              : site.proxyPass || '-'}
                          </div>
                        </button>
                      </td>
                      <td className="py-3 px-3">
                        <span className="inline-flex items-center gap-1.5 text-slate-700 dark:text-slate-300">
                          <span
                            className="w-2 h-2 rounded-full shrink-0"
                            style={{ backgroundColor: siteGrp?.color || '#6366f1' }}
                          />
                          {site.groupName || siteGrp?.name || '默认分组'}
                        </span>
                      </td>
                      <td className="py-3 px-3 font-mono text-slate-600 dark:text-slate-300">
                        {(() => {
                          const sniActive = Boolean(streamSni?.enabled);
                          const sniConflict =
                            sniActive &&
                            site.type !== 'tcp_udp' &&
                            site.httpsEnabled &&
                            Number(site.httpsPort || 443) === Number(streamSni?.listenPort || 443);
                          const sniRouted =
                            sniActive &&
                            site.type !== 'tcp_udp' &&
                            site.httpsEnabled &&
                            Number(site.httpsPort || 443) === Number(streamSni?.defaultPort || 9443);
                          return (
                            <>
                              {site.type === 'tcp_udp' ? (
                                <div>Stream :{site.tcpListenPort}</div>
                              ) : (
                                <button
                                  type="button"
                                  onClick={() => {
                                    setSettingsTab('ssl');
                                    setSettingsSiteId(site.id);
                                  }}
                                  className="text-left hover:underline"
                                  title="点击进入站点 SSL 证书配置（Let's Encrypt / 商用证书 / 证书夹）"
                                >
                                  {site.httpsEnabled ? (
                                    <span className="text-emerald-600 dark:text-emerald-400 font-medium">
                                      HTTPS :{site.httpsPort}
                                      {site.forceHttps ? ' · 强制' : ''}
                                    </span>
                                  ) : (
                                    <span className="text-slate-600 dark:text-slate-300">
                                      HTTP :{site.httpPort}{' '}
                                      <span className="text-indigo-600 dark:text-indigo-400 font-sans font-medium">
                                        · 未部署SSL
                                      </span>
                                    </span>
                                  )}
                                </button>
                              )}
                              {sniConflict && (
                                <button
                                  type="button"
                                  onClick={() => {
                                    setSettingsTab('ssl');
                                    setSettingsSiteId(site.id);
                                  }}
                                  className="inline-flex items-center gap-1 text-[11px] text-amber-600 dark:text-amber-400 hover:underline mt-0.5"
                                  title="点击修改 HTTPS 内部监听端口以解决冲突"
                                >
                                  <AlertTriangle className="w-3 h-3" />
                                  冲突：SNI 已占用 :{streamSni?.listenPort}
                                </button>
                              )}
                              {sniRouted && (
                                <div className="text-[11px] text-blue-600 dark:text-blue-400">
                                  经共用 :{streamSni?.listenPort} SNI 分流
                                </div>
                              )}
                              {!sniConflict && (
                                <div className="text-[11px] text-slate-400 tabular-nums">
                                  {boundCert ? (
                                    <button
                                      type="button"
                                      onClick={() => {
                                        setSettingsTab('ssl');
                                        setSettingsSiteId(site.id);
                                      }}
                                      className={`hover:underline ${
                                        (boundCert.daysRemaining ?? 99) <= 15
                                          ? 'text-amber-600 dark:text-amber-400'
                                          : 'text-emerald-600 dark:text-emerald-400'
                                      }`}
                                    >
                                      证书剩余 {boundCert.daysRemaining ?? '?'} 天
                                    </button>
                                  ) : site.type === 'tcp_udp' ? (
                                    site.listenIpv6 !== false ? 'IPv4/v6' : 'IPv4'
                                  ) : (
                                    [site.http2 && 'H2', site.gzip && 'Gzip', site.websocket && 'WS', site.listenIpv6 !== false && 'v6']
                                      .filter(Boolean)
                                      .join(' · ')
                                  )}
                                  {site.wafEnabled && site.type !== 'tcp_udp' && (
                                    <>
                                      <span className="mx-1 text-slate-300 dark:text-slate-700">·</span>
                                      <button
                                        type="button"
                                        onClick={() => {
                                          setSettingsTab('security');
                                          setSettingsSiteId(site.id);
                                        }}
                                        className="text-indigo-600 dark:text-indigo-400 hover:underline font-medium"
                                        title="已开启 OpenResty WAF 防护，点击管理规则与拦截日志"
                                      >
                                        WAF{site.wafCcEnabled ? '+CC' : ''}
                                      </button>
                                    </>
                                  )}
                                  {Array.isArray(site.proxyRules) && site.proxyRules.filter((r) => r.enabled).length > 0 && site.type !== 'tcp_udp' && (
                                    <>
                                      <span className="mx-1 text-slate-300 dark:text-slate-700">·</span>
                                      <button
                                        type="button"
                                        onClick={() => {
                                          setSettingsTab('runtime');
                                          setSettingsSiteId(site.id);
                                        }}
                                        className="text-sky-600 dark:text-sky-400 hover:underline font-medium"
                                        title="已配置多路径反向代理规则，点击编辑"
                                      >
                                        反代×{site.proxyRules.filter((r) => r.enabled).length}
                                      </button>
                                    </>
                                  )}
                                  {(site.alertEnabled || site.alertLastStatus === 'warning' || site.alertLastStatus === 'critical') &&
                                    site.type !== 'tcp_udp' && (
                                      <>
                                        <span className="mx-1 text-slate-300 dark:text-slate-700">·</span>
                                        <button
                                          type="button"
                                          onClick={() => {
                                            setSettingsTab('alerts');
                                            setSettingsSiteId(site.id);
                                          }}
                                          className={`hover:underline font-medium ${
                                            site.alertLastStatus === 'critical'
                                              ? 'text-rose-600 dark:text-rose-400'
                                              : site.alertLastStatus === 'warning'
                                                ? 'text-amber-600 dark:text-amber-400'
                                                : 'text-emerald-600 dark:text-emerald-400'
                                          }`}
                                          title={site.alertLastMessage || '已启用 SSL 到期与站点异常告警'}
                                        >
                                          {site.alertLastStatus === 'critical'
                                            ? '异常'
                                            : site.alertLastStatus === 'warning'
                                              ? '预警'
                                              : '告警'}
                                        </button>
                                      </>
                                    )}
                                </div>
                              )}
                            </>
                          );
                        })()}
                      </td>
                      <td className="py-3 px-3 text-[11px] text-slate-500 dark:text-slate-400">
                        <div className="flex flex-col gap-0.5">
                          {site.databaseName ? (
                            <span className="inline-flex items-center gap-1 text-slate-700 dark:text-slate-300">
                              <Database className="w-3 h-3 text-indigo-500" />
                              <span className="truncate max-w-[110px]">{site.databaseName}</span>
                            </span>
                          ) : null}
                          {site.ftpAccount ? (
                            <span className="font-mono text-slate-500">FTP: {site.ftpAccount}</span>
                          ) : null}
                          {!site.databaseName && !site.ftpAccount && <span className="text-slate-400">—</span>}
                        </div>
                      </td>
                      <td className="py-3 px-4 text-right">
                        <div className="inline-flex items-center gap-1">
                          {site.type !== 'tcp_udp' && (
                            <button
                              type="button"
                              onClick={() => onOpenPopupFiles(site.rootDir || `${baseDir}/sites/${site.primaryDomain}`)}
                              className="p-1.5 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
                              title="浏览站点目录"
                            >
                              <FolderOpen className="w-3.5 h-3.5" />
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => void handleToggleWebsite(site)}
                            disabled={busy === `toggle-site-${site.id}`}
                            className="p-1.5 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
                            title={site.enabled ? '停用站点' : '启用站点'}
                          >
                            <Power className="w-3.5 h-3.5" />
                          </button>
                          {site.type !== 'tcp_udp' && (
                            <>
                              <button
                                type="button"
                                onClick={() => {
                                  setSettingsTab('logs');
                                  setSettingsSiteId(site.id);
                                }}
                                className="p-1.5 rounded border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                                title="流量分析与访问日志"
                              >
                                <BarChart3 className="w-3.5 h-3.5" />
                              </button>
                              <button
                                type="button"
                                onClick={() => {
                                  setSettingsTab('ssl');
                                  setSettingsSiteId(site.id);
                                }}
                                className={`p-1.5 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 ${
                                  site.httpsEnabled ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-600 dark:text-slate-300'
                                }`}
                                title="SSL 证书配置（Let's Encrypt / 商用证书 / 证书夹）"
                              >
                                <ShieldCheck className="w-3.5 h-3.5" />
                              </button>
                            </>
                          )}
                          <button
                            type="button"
                            onClick={() => {
                              setSettingsTab('basic');
                              setSettingsSiteId(site.id);
                            }}
                            className="p-1.5 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
                            title="站点设置（域名 / 目录 / SSL / 运行环境 / 伪静态 / 安全 / 配置 / 日志）"
                          >
                            <Settings2 className="w-3.5 h-3.5" />
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleDeleteWebsite(site)}
                            className="p-1.5 rounded border border-slate-200 dark:border-slate-700 text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/30"
                            title="删除站点"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {/* ===== Bottom Batch Operation Bar ===== */}
        {filteredSites.length > 0 && (
          <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 border-t border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <label className="inline-flex items-center gap-1.5 cursor-pointer text-slate-600 dark:text-slate-300 mr-1">
                <input
                  type="checkbox"
                  checked={allVisibleSelected}
                  onChange={toggleSelectAll}
                  className="accent-indigo-600"
                />
                全选
              </label>
              <select
                value={batchAction}
                onChange={(e) => setBatchAction(e.target.value as 'enable' | 'disable' | 'group' | 'delete')}
                className="px-2.5 py-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900"
              >
                <option value="enable">批量启用</option>
                <option value="disable">批量停用</option>
                <option value="group">移动到分组</option>
                <option value="delete">批量删除</option>
              </select>
              {batchAction === 'group' && (
                <select
                  value={batchTargetGroupId}
                  onChange={(e) => setBatchTargetGroupId(e.target.value)}
                  className="px-2.5 py-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900"
                >
                  {groups.map((g) => (
                    <option key={g.id} value={g.id}>
                      {g.name}
                    </option>
                  ))}
                </select>
              )}
              <button
                type="button"
                disabled={selectedIds.length === 0 || busy === 'batch-site'}
                onClick={() => void handleExecuteBatch()}
                className="px-3 py-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-40 font-medium"
              >
                批量操作{selectedIds.length > 0 ? ` (${selectedIds.length})` : ''}
              </button>
            </div>
            <div className="text-[11px] text-slate-500 font-mono">
              共 {filteredSites.length} / {websites.length} 个站点
            </div>
          </div>
        )}
      </div>

      {/* ===== Create Slide-over Drawer ===== */}
      <WebsiteCreateDrawer
        open={drawerOpen}
        nodeId={nodeId}
        baseDir={baseDir}
        groups={groups}
        runtimes={runtimes}
        certs={certs}
        apps={appTemplates}
        existingWebsites={websites}
        initialProjectType={drawerDefaults.projectType}
        initialRuntimeLang={drawerDefaults.runtimeLang}
        onClose={() => setDrawerOpen(false)}
        onCreated={async (_site, message) => {
          onNotify('success', message || '站点已创建并重载 OpenResty');
          setDrawerOpen(false);
          await onReloadData();
        }}
        onRuntimeCreated={onReloadData}
        onNavigate={(sec) => onNavigate?.(sec)}
      />

      {/* ===== Site Settings, SSL, Runtime, Security, Nginx Config & Logs Modal ===== */}
      <WebsiteSettingsModal
        open={Boolean(settingsSiteId)}
        site={websites.find((w) => w.id === settingsSiteId) || null}
        initialTab={settingsTab}
        openresty={openresty}
        streamSni={streamSni}
        groups={groups}
        certs={certs}
        runtimes={runtimes}
        acmeAccounts={acmeAccounts}
        dnsProviders={dnsProviders}
        onClose={() => setSettingsSiteId(null)}
        onUpdated={onReloadData}
        onDeleted={(id) => setSelectedIds((prev) => prev.filter((x) => x !== id))}
        onNotify={onNotify}
        onOpenPopupFiles={onOpenPopupFiles}
        onNavigate={(sec) => onNavigate?.(sec)}
      />

      {/* ===== Group Management Modal ===== */}
      {groupModalOpen && (
        <div className="fixed inset-0 z-[60] bg-black/50 flex items-center justify-center p-4">
          <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 w-full max-w-lg shadow-2xl text-xs overflow-hidden">
            <div className="flex items-center justify-between px-5 py-3.5 border-b border-slate-200 dark:border-slate-800">
              <h3 className="font-semibold text-sm text-slate-900 dark:text-white">网站分组 / 分类管理</h3>
              <button
                type="button"
                onClick={() => setGroupModalOpen(false)}
                className="text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-5 space-y-4">
              {/* Group list */}
              <div className="border border-slate-200 dark:border-slate-800 rounded-lg divide-y divide-slate-100 dark:divide-slate-800 max-h-60 overflow-y-auto">
                {groups.map((g) => (
                  <div key={g.id} className="flex items-center justify-between px-3.5 py-2.5 gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      <span
                        className="w-2.5 h-2.5 rounded-full shrink-0"
                        style={{ backgroundColor: g.color || '#6366f1' }}
                      />
                      <span className="font-medium text-slate-800 dark:text-slate-200 truncate">{g.name}</span>
                      <span className="text-[11px] font-mono text-slate-400">
                        ({g.siteCount ?? websites.filter((w) => (w.groupId || 'grp-default') === g.id).length})
                      </span>
                      {g.remark && <span className="text-[11px] text-slate-400 truncate hidden sm:inline">{g.remark}</span>}
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <button
                        type="button"
                        onClick={() =>
                          setGroupForm({ id: g.id, name: g.name, color: g.color || '#6366f1', remark: g.remark || '' })
                        }
                        className="text-indigo-600 dark:text-indigo-400 hover:underline"
                      >
                        编辑
                      </button>
                      {g.id !== 'grp-default' && (
                        <button
                          type="button"
                          onClick={() => void handleDeleteGroup(g)}
                          className="text-rose-600 dark:text-rose-400 hover:underline"
                        >
                          删除
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>

              {/* Add / edit group form */}
              <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40 p-3.5 space-y-2.5">
                <div className="font-medium text-slate-700 dark:text-slate-200">
                  {groupForm.id ? '编辑分组' : '新增分组'}
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  <input
                    value={groupForm.name}
                    onChange={(e) => setGroupForm((f) => ({ ...f, name: e.target.value }))}
                    placeholder="分组名称（如：跨境电商）"
                    className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900"
                  />
                  <input
                    value={groupForm.remark}
                    onChange={(e) => setGroupForm((f) => ({ ...f, remark: e.target.value }))}
                    placeholder="备注（可选）"
                    className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900"
                  />
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                  <div className="flex items-center gap-1.5">
                    {GROUP_COLORS.map((c) => (
                      <button
                        key={c}
                        type="button"
                        onClick={() => setGroupForm((f) => ({ ...f, color: c }))}
                        className={`w-5 h-5 rounded-full border-2 ${
                          groupForm.color === c ? 'border-slate-900 dark:border-white scale-110' : 'border-transparent'
                        }`}
                        style={{ backgroundColor: c }}
                        aria-label={`选择颜色 ${c}`}
                      />
                    ))}
                  </div>
                  <div className="flex items-center gap-2">
                    {groupForm.id && (
                      <button
                        type="button"
                        onClick={() => setGroupForm({ name: '', color: '#6366f1', remark: '' })}
                        className="px-2.5 py-1 rounded-lg border border-slate-300 dark:border-slate-700"
                      >
                        取消编辑
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => void handleSaveGroup()}
                      disabled={!groupForm.name.trim() || busy === 'save-group'}
                      className="px-3.5 py-1 rounded-lg bg-indigo-600 text-white font-medium hover:bg-indigo-500 disabled:opacity-50"
                    >
                      {groupForm.id ? '保存分组' : '添加分组'}
                    </button>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
      {confirmDialog}
    </div>
  );
};
