import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Store,
  RefreshCw,
  FolderSync,
  Search,
  Download,
  ArrowUpCircle,
  CheckCircle2,
  Trash2,
  Settings,
  Sparkles,
  Copy,
  X,
  FolderOpen,
  ExternalLink,
  Cpu,
  ChevronLeft,
  ChevronRight,
  Terminal,
  Box,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import type { AppStoreSettings, AppStoreTemplate, NavSection, PanelNode } from '../types';

interface AppStoreViewProps {
  nodeId: string;
  nodes: PanelNode[];
  onChangeNode: (id: string) => void;
  onNavigate: (section: NavSection) => void;
  onOpenFloatingFiles?: (dirPath: string, filePath?: string) => void;
}

type StoreTab = 'all' | 'installed' | 'updates' | 'settings';

const CATEGORIES = [
  '全部',
  'AI',
  '网站',
  '数据库',
  'Web 服务器',
  '运行环境',
  '工具',
  '云存储',
  'BI',
  'CRM',
  '安全',
  '开发工具',
  'DevOps',
  '中间件',
  '监控',
  '邮件服务',
];

const AI_PROMPT_TEMPLATES = [
  {
    id: 'install-app',
    title: '一键安装应用并自动配好反代与 HTTPS',
    desc: '让 AI 调用 MCP API 从商店安装指定应用，并自动创建 OpenResty 反代站点',
    prompt: `请通过 NetPulse MCP API 完成以下操作：
1. 调用 list_appstore_apps 查询「MaxKB」（或我想安装的应用名称），确认最新版本与默认端口。
2. 调用 install_appstore_app 安装该应用，容器名称设为 maxkb，使用单目录挂载 ./data。
3. 调用 save_website 创建反向代理站点：domain = ai.example.com，proxyPass = http://127.0.0.1:8080，开启 WebSocket、Gzip 与 HTTP/2。
4. 调用 list_ssl_certificates 查看是否有匹配的泛域名证书并提示我是否绑定部署。
5. 最后返回安装状态、访问地址与管理命令。`,
  },
  {
    id: 'batch-audit-upgrade',
    title: '巡检商店已安装应用与可更新版本',
    desc: '自动检查过期版本、对比风险并按确认清单批量升级',
    prompt: `请调用 NetPulse MCP 工具对当前节点进行应用商店巡检：
1. 调用 sync_appstore 同步最新应用目录。
2. 调用 list_appstore_apps（installedOnly=true）列出所有已安装应用、版本与运行状态。
3. 标记 hasUpdate=true 的应用，输出当前版本 → 最新版本对比表。
4. 等待我确认后，逐一调用 upgrade_appstore_app 完成平滑升级，并在完成后检查 get_host_metrics 资源占用。`,
  },
  {
    id: 'stream-sni-443',
    title: '自动配置 443 端口 SNI Stream 分流',
    desc: '零门槛共享 443 端口，自动将现有 HTTP/HTTPS 站点迁移至 9443 兜底端口',
    prompt: `请使用 NetPulse MCP API 帮我配置 443 端口 SNI 分流共享：
1. 调用 get_stream_sni_config 检查当前 nginx.conf 是否已加载 stream.d/*.conf，以及哪些站点正在占用 443 端口。
2. 新增 SNI 分流规则：
   - us2.wimotek.com -> 127.0.0.1:8443（备注：服务A）
   - ntfy.wimotek.com -> 127.0.0.1:8443（备注：notify）
3. 将无 SNI 请求（""）直接拒绝（127.0.0.1:1），default 兜底指向 127.0.0.1:9443（交给 HTTP 模块）。
4. 调用 update_stream_sni_config 并设置 autoMigrate443=true，自动将原 443 监听站点迁移至 9443 并生成 stream.d/443-sni.conf。`,
  },
  {
    id: 'runtime-env',
    title: '创建 Node.js / PHP / Go 运行环境',
    desc: '让 AI 自动拉起运行环境并关联站点目录',
    prompt: `请调用 NetPulse MCP API 创建一个生产级运行环境：
1. 调用 list_runtimes 检查当前节点已有运行环境与占用端口，避免冲突。
2. 调用 manage_runtime 创建一个 Node.js 22 运行环境（名称：web-api，端口：3005，目录：/opt/netpulse-runtimes/web-api）。
3. 如有需要，再调用 save_website 将 api.example.com 反向代理到 http://127.0.0.1:3005。`,
  },
];

const ICON_BG_MAP: Record<string, string> = {
  blue: 'bg-blue-50 text-blue-600 dark:bg-blue-950/60 dark:text-blue-300 border-blue-200/70 dark:border-blue-900',
  emerald: 'bg-emerald-50 text-emerald-600 dark:bg-emerald-950/60 dark:text-emerald-300 border-emerald-200/70 dark:border-emerald-900',
  indigo: 'bg-indigo-50 text-indigo-600 dark:bg-indigo-950/60 dark:text-indigo-300 border-indigo-200/70 dark:border-indigo-900',
  amber: 'bg-amber-50 text-amber-600 dark:bg-amber-950/60 dark:text-amber-300 border-amber-200/70 dark:border-amber-900',
  rose: 'bg-rose-50 text-rose-600 dark:bg-rose-950/60 dark:text-rose-300 border-rose-200/70 dark:border-rose-900',
  cyan: 'bg-cyan-50 text-cyan-600 dark:bg-cyan-950/60 dark:text-cyan-300 border-cyan-200/70 dark:border-cyan-900',
  violet: 'bg-violet-50 text-violet-600 dark:bg-violet-950/60 dark:text-violet-300 border-violet-200/70 dark:border-violet-900',
  slate: 'bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-200 border-slate-200 dark:border-slate-700',
};

function matchesCategory(appCategory: string, selected: string): boolean {
  if (selected === '全部') return true;
  const c = (appCategory || '').toLowerCase();
  const s = selected.toLowerCase();
  if (c === s) return true;
  if (selected === 'Web 服务器') return c.includes('web') || c.includes('网关');
  if (selected === '数据库') return c.includes('database') || c.includes('数据库');
  if (selected === '中间件') return c.includes('cache') || c.includes('缓存') || c.includes('middleware') || c.includes('中间件');
  if (selected === '监控') return c.includes('monitor') || c.includes('监控');
  if (selected === '工具') return c.includes('tool') || c.includes('工具');
  if (selected === '安全') return c.includes('security') || c.includes('安全');
  if (selected === '云存储') return c.includes('storage') || c.includes('存储');
  if (selected === '运行环境') return c.includes('runtime') || c.includes('运行');
  if (selected === '网站') return c.includes('website') || c.includes('网站');
  if (selected === '开发工具') return c.includes('dev') && !c.includes('devops');
  if (selected === '邮件服务') return c.includes('mail') || c.includes('邮件');
  return c.includes(s);
}

export const AppStoreView: React.FC<AppStoreViewProps> = ({
  nodeId,
  nodes,
  onChangeNode,
  onNavigate,
  onOpenFloatingFiles,
}) => {
  const [tab, setTab] = useState<StoreTab>('all');
  const [apps, setApps] = useState<AppStoreTemplate[]>([]);
  const [settings, setSettings] = useState<AppStoreSettings>({
    repoUrl: 'https://apps-assets.fit2cloud.com/stable/1panel.json.zip',
    localDir: '/opt/netpulse/apps/local',
    autoSync: true,
    syncIntervalHours: 12,
    mcpAutoEnabled: true,
  });
  const [category, setCategory] = useState('全部');
  const [search, setSearch] = useState('');
  const [archFilter, setArchFilter] = useState(false);
  const [localOnly, setLocalOnly] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(12);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ type: 'success' | 'error' | 'info'; msg: string } | null>(null);

  // Install modal
  const [installApp, setInstallApp] = useState<AppStoreTemplate | null>(null);
  const [installForm, setInstallForm] = useState({
    name: '',
    version: '',
    port: '',
    workDir: '',
    autoCreateSite: false,
    siteDomain: '',
    composeYaml: '',
  });

  // AI / MCP Prompt Modal
  const [aiModalOpen, setAiModalOpen] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [appRes, cfgRes] = await Promise.all([
        apiRequest<{ templates?: AppStoreTemplate[] }>(`/api/panel/appstore?nodeId=${encodeURIComponent(nodeId)}`),
        apiRequest<{ settings?: AppStoreSettings }>('/api/panel/appstore/settings').catch(() => ({
          settings: undefined,
        })),
      ]);
      setApps(appRes.templates || []);
      if (cfgRes.settings) setSettings(cfgRes.settings);
    } catch (err) {
      setFeedback({ type: 'error', msg: err instanceof Error ? err.message : '加载应用商店失败' });
    } finally {
      setLoading(false);
    }
  }, [nodeId]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  useEffect(() => {
    setPage(1);
  }, [tab, category, search, archFilter, localOnly, pageSize]);

  const installedCount = useMemo(() => apps.filter((a) => a.installed).length, [apps]);
  const updatesCount = useMemo(() => apps.filter((a) => a.installed && a.hasUpdate).length, [apps]);

  const filteredApps = useMemo(() => {
    const kw = search.trim().toLowerCase();
    return apps.filter((app) => {
      if (tab === 'installed' && !app.installed) return false;
      if (tab === 'updates' && !(app.installed && app.hasUpdate)) return false;
      if (!matchesCategory(app.category, category)) return false;
      if (localOnly && !app.localApp) return false;
      if (archFilter && app.architectures && !app.architectures.includes('arm64')) return false;
      if (kw) {
        const hay = `${app.name} ${app.description} ${app.category} ${app.image}`.toLowerCase();
        if (!hay.includes(kw)) return false;
      }
      return true;
    });
  }, [apps, tab, category, search, localOnly, archFilter]);

  const totalPages = Math.max(1, Math.ceil(filteredApps.length / pageSize));
  const pagedApps = useMemo(() => {
    const start = (page - 1) * pageSize;
    return filteredApps.slice(start, start + pageSize);
  }, [filteredApps, page, pageSize]);

  const handleSync = async (local = false) => {
    setBusy(local ? 'sync-local' : 'sync');
    try {
      const res = await apiRequest<{ message?: string; total?: number }>(
        `/api/panel/appstore/${local ? 'sync-local' : 'sync'}`,
        { method: 'POST', body: JSON.stringify({ nodeId }) }
      );
      setFeedback({ type: 'success', msg: res.message || (local ? '本地应用已同步' : '应用商店目录同步成功') });
      await loadData();
    } catch (err) {
      setFeedback({ type: 'error', msg: err instanceof Error ? err.message : '同步失败' });
    } finally {
      setBusy(null);
    }
  };

  const openInstall = (app: AppStoreTemplate) => {
    setInstallApp(app);
    setInstallForm({
      name: app.installedName || app.defaultName || app.id,
      version: app.latestVersion || app.version || 'latest',
      port: app.port ? String(app.port) : app.defaultPort.replace(/[^0-9].*/, '') || '',
      workDir: `/opt/netpulse/apps/${app.defaultName || app.id}`,
      autoCreateSite: false,
      siteDomain: '',
      composeYaml: app.composeTemplate,
    });
  };

  const handleConfirmInstall = async () => {
    if (!installApp) return;
    setBusy('install');
    try {
      const res = await apiRequest<{ message?: string }>('/api/panel/appstore/install', {
        method: 'POST',
        body: JSON.stringify({
          nodeId,
          appId: installApp.id,
          name: installForm.name.trim() || installApp.defaultName,
          version: installForm.version.trim() || installApp.latestVersion || 'latest',
          port: installForm.port.trim(),
          workDir: installForm.workDir.trim(),
          composeYaml: installForm.composeYaml,
          autoCreateSite: installForm.autoCreateSite,
          siteDomain: installForm.siteDomain.trim(),
        }),
      });
      setFeedback({ type: 'success', msg: res.message || `${installApp.name} 已部署启动` });
      setInstallApp(null);
      await loadData();
    } catch (err) {
      setFeedback({ type: 'error', msg: err instanceof Error ? err.message : '安装应用失败' });
    } finally {
      setBusy(null);
    }
  };

  const handleUpgrade = async (app: AppStoreTemplate) => {
    setBusy(`upgrade-${app.id}`);
    try {
      const res = await apiRequest<{ message?: string }>('/api/panel/appstore/upgrade', {
        method: 'POST',
        body: JSON.stringify({ nodeId, appId: app.id }),
      });
      setFeedback({ type: 'success', msg: res.message || `${app.name} 已升级至最新版本` });
      await loadData();
    } catch (err) {
      setFeedback({ type: 'error', msg: err instanceof Error ? err.message : '升级失败' });
    } finally {
      setBusy(null);
    }
  };

  const handleUninstall = async (app: AppStoreTemplate) => {
    if (!window.confirm(`确认卸载已安装应用「${app.name}」？（将停止容器并移除纳管记录）`)) return;
    setBusy(`uninstall-${app.id}`);
    try {
      await apiRequest('/api/panel/appstore/uninstall', {
        method: 'POST',
        body: JSON.stringify({ nodeId, appId: app.id }),
      });
      setFeedback({ type: 'success', msg: `已卸载 ${app.name}` });
      await loadData();
    } catch (err) {
      setFeedback({ type: 'error', msg: err instanceof Error ? err.message : '卸载失败' });
    } finally {
      setBusy(null);
    }
  };

  const handleSaveSettings = async () => {
    setBusy('save-settings');
    try {
      await apiRequest('/api/panel/appstore/settings', {
        method: 'PUT',
        body: JSON.stringify(settings),
      });
      setFeedback({ type: 'success', msg: '应用商店设置已保存' });
    } catch (err) {
      setFeedback({ type: 'error', msg: err instanceof Error ? err.message : '保存设置失败' });
    } finally {
      setBusy(null);
    }
  };

  const copyText = (id: string, text: string, label: string) => {
    void navigator.clipboard?.writeText(text);
    setCopiedId(id);
    setFeedback({ type: 'success', msg: `已复制${label}` });
    window.setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 2000);
  };

  const mcpSnippet = JSON.stringify(
    {
      mcpServers: {
        netpulse: {
          url: `${typeof window !== 'undefined' ? window.location.origin : 'http://127.0.0.1:3000'}/api/mcp`,
          headers: {
            Authorization: 'Bearer <YOUR_NPMCP_TOKEN>',
          },
        },
      },
    },
    null,
    2
  );

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-900 dark:text-white tracking-tight flex items-center gap-2">
            <Store className="w-5 h-5 text-blue-600 dark:text-blue-400" />
            应用商店
          </h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            1Panel 风格一键 Docker Compose 部署（单目录持久化），原生开放 MCP API 与 AI 提示词实现全自动管理
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select
            value={nodeId}
            onChange={(e) => onChangeNode(e.target.value)}
            className="h-8 px-2.5 text-xs rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200"
          >
            {nodes.map((n) => (
              <option key={n.id} value={n.id}>
                节点: {n.name}
              </option>
            ))}
          </select>
          <button
            type="button"
            onClick={() => setAiModalOpen(true)}
            className="h-8 px-3 text-xs font-medium rounded-md border border-indigo-200 dark:border-indigo-800 bg-indigo-50 dark:bg-indigo-950/40 text-indigo-700 dark:text-indigo-300 hover:bg-indigo-100 dark:hover:bg-indigo-950/70 inline-flex items-center gap-1.5"
          >
            <Sparkles className="w-3.5 h-3.5" />
            AI 自动管理 & MCP 提示词
          </button>
          <button
            type="button"
            onClick={() => onNavigate('ops')}
            className="h-8 px-2.5 text-xs rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-300"
          >
            <Cpu className="w-3.5 h-3.5" />
            管理 MCP Token
          </button>
        </div>
      </div>

      {feedback && (
        <div
          className={`flex items-center justify-between gap-3 px-4 py-2 rounded-md border text-xs ${
            feedback.type === 'error'
              ? 'bg-rose-50 dark:bg-rose-950/40 border-rose-200 dark:border-rose-900 text-rose-700 dark:text-rose-300'
              : feedback.type === 'success'
              ? 'bg-emerald-50 dark:bg-emerald-950/40 border-emerald-200 dark:border-emerald-900 text-emerald-700 dark:text-emerald-300'
              : 'bg-blue-50 dark:bg-blue-950/40 border-blue-200 dark:border-blue-900 text-blue-700 dark:text-blue-300'
          }`}
        >
          <span>{feedback.msg}</span>
          <button type="button" onClick={() => setFeedback(null)} className="opacity-70 hover:opacity-100">
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Primary Top Tabs (matching 1Panel: All | Installed | Updates | Settings) */}
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-1 inline-flex flex-wrap items-center gap-1">
        {(
          [
            { id: 'all', label: `全部 (${apps.length})` },
            { id: 'installed', label: `已安装 (${installedCount})` },
            { id: 'updates', label: `可更新 (${updatesCount})` },
            { id: 'settings', label: '设置' },
          ] as const
        ).map((item) => {
          const active = tab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => setTab(item.id)}
              className={`h-8 px-4 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
                active
                  ? 'border border-blue-500 text-blue-700 dark:text-blue-300 bg-blue-50/70 dark:bg-blue-950/50'
                  : 'border border-transparent text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800'
              }`}
            >
              {item.label}
            </button>
          );
        })}
      </div>

      {/* Store Catalog View */}
      {tab !== 'settings' && (
        <div className="space-y-3">
          {/* Category Filter Chips */}
          <div className="flex flex-wrap items-center gap-1.5">
            {CATEGORIES.map((cat) => {
              const active = category === cat;
              return (
                <button
                  key={cat}
                  type="button"
                  onClick={() => setCategory(cat)}
                  className={`h-7 px-3 rounded text-xs font-medium transition-colors whitespace-nowrap ${
                    active
                      ? 'bg-blue-600 text-white'
                      : 'bg-slate-100 dark:bg-slate-800/80 text-slate-600 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-slate-800'
                  }`}
                >
                  {cat}
                </button>
              );
            })}
          </div>

          {/* Action Toolbar */}
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => void handleSync(false)}
                disabled={busy === 'sync'}
                className="h-8 px-3 rounded-md border border-blue-200 dark:border-blue-800 bg-white dark:bg-slate-900 text-blue-600 dark:text-blue-400 hover:bg-blue-50 dark:hover:bg-blue-950/40 text-xs font-medium inline-flex items-center gap-1.5"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${busy === 'sync' ? 'animate-spin' : ''}`} />
                同步
              </button>
              <button
                type="button"
                onClick={() => void handleSync(true)}
                disabled={busy === 'sync-local'}
                className="h-8 px-3 rounded-md border border-blue-200 dark:border-blue-800 bg-white dark:bg-slate-900 text-blue-600 dark:text-blue-400 hover:bg-blue-50 dark:hover:bg-blue-950/40 text-xs font-medium inline-flex items-center gap-1.5"
              >
                <FolderSync className={`w-3.5 h-3.5 ${busy === 'sync-local' ? 'animate-spin' : ''}`} />
                同步本地应用
              </button>
              {onOpenFloatingFiles && (
                <button
                  type="button"
                  onClick={() => onOpenFloatingFiles(settings.localDir || '/opt/netpulse/apps')}
                  className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs inline-flex items-center gap-1.5"
                >
                  <FolderOpen className="w-3.5 h-3.5" />
                  应用目录
                </button>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <label className="inline-flex items-center gap-1.5 text-xs text-slate-600 dark:text-slate-300 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={archFilter}
                  onChange={(e) => setArchFilter(e.target.checked)}
                  className="rounded border-slate-300 dark:border-slate-700"
                />
                仅兼容 ARM64
              </label>
              <label className="inline-flex items-center gap-1.5 text-xs text-slate-600 dark:text-slate-300 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={localOnly}
                  onChange={(e) => setLocalOnly(e.target.checked)}
                  className="rounded border-slate-300 dark:border-slate-700"
                />
                仅显示本地应用
              </label>
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                <input
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="搜索应用名称、描述..."
                  className="h-8 pl-8 pr-3 w-52 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
                />
              </div>
            </div>
          </div>

          {/* Info Tip Bar */}
          <div className="rounded-md bg-slate-100 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-800 px-3.5 py-2 text-xs text-slate-500 dark:text-slate-400 flex flex-wrap items-center justify-between gap-2">
            <span>所有应用均采用单目录 Compose 卷挂载（./data），方便备份与迁移；点击「AI 自动管理」可通过 MCP 一键安装、升级及联动反代。</span>
            {settings.lastSyncAt && (
              <span className="font-mono text-[11px] text-slate-400">
                上次同步: {new Date(settings.lastSyncAt).toLocaleString()}
              </span>
            )}
          </div>

          {/* App Cards Grid (3 columns like 1Panel screenshot) */}
          {loading ? (
            <div className="py-16 text-center text-xs text-slate-500">正在加载应用目录...</div>
          ) : pagedApps.length === 0 ? (
            <div className="rounded-lg border border-dashed border-slate-300 dark:border-slate-700 py-14 text-center space-y-2">
              <Box className="w-8 h-8 text-slate-400 mx-auto" />
              <div className="text-sm font-medium text-slate-700 dark:text-slate-300">未找到匹配的应用</div>
              <div className="text-xs text-slate-400">尝试切换分类、清空搜索关键字，或点击「同步」刷新目录</div>
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3.5">
              {pagedApps.map((app) => {
                const iconClass = ICON_BG_MAP[app.iconColor || 'blue'] || ICON_BG_MAP.blue;
                const glyph = app.iconText || app.name.slice(0, 2).toUpperCase();
                return (
                  <div
                    key={app.id}
                    className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 flex items-start gap-3.5 hover:border-blue-400/70 dark:hover:border-blue-600/70 transition-colors"
                  >
                    <div
                      className={`w-12 h-12 rounded-lg border flex items-center justify-center font-bold text-sm shrink-0 ${iconClass}`}
                    >
                      {glyph}
                    </div>
                    <div className="flex-1 min-w-0 flex flex-col justify-between min-h-[84px]">
                      <div>
                        <div className="flex items-center gap-2 flex-wrap">
                          <h3 className="text-sm font-semibold text-slate-900 dark:text-white truncate">
                            {app.name}
                          </h3>
                          {app.installed && (
                            <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-medium bg-emerald-50 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-900">
                              已安装
                            </span>
                          )}
                          {app.installed && app.hasUpdate && (
                            <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-medium bg-amber-50 text-amber-700 dark:bg-amber-950/60 dark:text-amber-300 border border-amber-200 dark:border-amber-900">
                              可升级
                            </span>
                          )}
                        </div>
                        <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 line-clamp-2 leading-relaxed">
                          {app.description}
                        </p>
                      </div>

                      <div className="flex items-center justify-between gap-2 mt-3">
                        <div className="flex items-center gap-1.5 min-w-0">
                          <span className="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-[11px] text-slate-600 dark:text-slate-300 truncate">
                            {app.category}
                          </span>
                          {(app.installedVersion || app.version) && (
                            <span className="font-mono text-[10px] text-slate-400 truncate">
                              v{app.installedVersion || app.version}
                            </span>
                          )}
                        </div>

                        <div className="flex items-center gap-1.5 shrink-0">
                          {app.installed && app.hasUpdate && (
                            <button
                              type="button"
                              onClick={() => void handleUpgrade(app)}
                              disabled={busy === `upgrade-${app.id}`}
                              className="h-7 px-2.5 rounded border border-amber-300 dark:border-amber-800 text-amber-700 dark:text-amber-300 hover:bg-amber-50 dark:hover:bg-amber-950/40 text-xs font-medium inline-flex items-center gap-1"
                            >
                              <ArrowUpCircle className="w-3.5 h-3.5" />
                              升级
                            </button>
                          )}
                          {app.installed ? (
                            <>
                              <button
                                type="button"
                                onClick={() => openInstall(app)}
                                className="h-7 px-2.5 rounded border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-medium"
                              >
                                管理
                              </button>
                              <button
                                type="button"
                                onClick={() => void handleUninstall(app)}
                                disabled={busy === `uninstall-${app.id}`}
                                title="卸载"
                                className="h-7 px-2 rounded border border-slate-200 dark:border-slate-700 text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/30"
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                              </button>
                            </>
                          ) : (
                            <button
                              type="button"
                              onClick={() => openInstall(app)}
                              className="h-7 px-3 rounded border border-blue-200 dark:border-blue-800 text-blue-600 dark:text-blue-400 hover:bg-blue-50 dark:hover:bg-blue-950/50 text-xs font-medium inline-flex items-center gap-1"
                            >
                              <Download className="w-3 h-3" />
                              安装
                            </button>
                          )}
                        </div>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          {/* Pagination Footer */}
          <div className="flex flex-wrap items-center justify-end gap-3 pt-2 text-xs text-slate-500 dark:text-slate-400">
            <span>共 {filteredApps.length} 个应用</span>
            <select
              value={pageSize}
              onChange={(e) => setPageSize(Number(e.target.value))}
              className="h-7 px-2 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs"
            >
              <option value={12}>12/页</option>
              <option value={24}>24/页</option>
              <option value={60}>60/页</option>
            </select>
            <div className="inline-flex items-center gap-1">
              <button
                type="button"
                disabled={page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="h-7 w-7 rounded border border-slate-200 dark:border-slate-700 inline-flex items-center justify-center disabled:opacity-40"
              >
                <ChevronLeft className="w-3.5 h-3.5" />
              </button>
              <span className="px-2 font-mono">
                {page} / {totalPages}
              </span>
              <button
                type="button"
                disabled={page >= totalPages}
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                className="h-7 w-7 rounded border border-slate-200 dark:border-slate-700 inline-flex items-center justify-center disabled:opacity-40"
              >
                <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Settings Tab */}
      {tab === 'settings' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
            <div className="flex items-center gap-2">
              <Settings className="w-4 h-4 text-blue-600 dark:text-blue-400" />
              <h3 className="text-sm font-semibold">商店源与同步策略</h3>
            </div>
            <div className="space-y-3 text-xs">
              <div>
                <label className="block text-slate-600 dark:text-slate-300 mb-1">远程应用库地址（兼容 1Panel 格式）</label>
                <input
                  value={settings.repoUrl}
                  onChange={(e) => setSettings({ ...settings, repoUrl: e.target.value })}
                  className="w-full h-9 px-3 rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono text-xs"
                />
              </div>
              <div>
                <label className="block text-slate-600 dark:text-slate-300 mb-1">本地应用目录</label>
                <input
                  value={settings.localDir}
                  onChange={(e) => setSettings({ ...settings, localDir: e.target.value })}
                  className="w-full h-9 px-3 rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono text-xs"
                />
              </div>
              <div className="flex flex-wrap items-center gap-5 pt-1">
                <label className="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={settings.autoSync}
                    onChange={(e) => setSettings({ ...settings, autoSync: e.target.checked })}
                  />
                  启用定时自动同步商店目录
                </label>
                <label className="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={settings.mcpAutoEnabled !== false}
                    onChange={(e) => setSettings({ ...settings, mcpAutoEnabled: e.target.checked })}
                  />
                  允许 MCP API 自动安装/升级应用
                </label>
              </div>
              <div className="flex items-center gap-2">
                <span className="text-slate-500">同步周期（小时）</span>
                <input
                  type="number"
                  min={1}
                  max={168}
                  value={settings.syncIntervalHours}
                  onChange={(e) => setSettings({ ...settings, syncIntervalHours: Number(e.target.value) || 12 })}
                  className="w-20 h-8 px-2 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
                />
              </div>
              <div className="pt-2">
                <button
                  type="button"
                  onClick={() => void handleSaveSettings()}
                  disabled={busy === 'save-settings'}
                  className="h-8 px-4 rounded-md bg-blue-600 text-white hover:bg-blue-500 text-xs font-medium"
                >
                  {busy === 'save-settings' ? '保存中...' : '保存设置'}
                </button>
              </div>
            </div>
          </div>

          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
                <h3 className="text-sm font-semibold">MCP API 快速接入</h3>
              </div>
              <button
                type="button"
                onClick={() => setAiModalOpen(true)}
                className="text-xs text-indigo-600 dark:text-indigo-400 hover:underline inline-flex items-center gap-1"
              >
                打开全部 AI 提示词 <ExternalLink className="w-3 h-3" />
              </button>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              将以下配置粘贴到 Claude Desktop / Cursor / Cline 的 MCP 设置中，即可用自然语言自动安装、升级、卸载应用并联动网站反代与 Stream 443 分流。
            </p>
            <div className="relative">
              <pre className="rounded-md bg-slate-950 text-slate-100 p-3 text-[11px] font-mono overflow-x-auto leading-relaxed">
                {mcpSnippet}
              </pre>
              <button
                type="button"
                onClick={() => copyText('mcp-snippet', mcpSnippet, ' MCP 配置')}
                className="absolute top-2 right-2 h-6 px-2 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 text-[10px] inline-flex items-center gap-1"
              >
                <Copy className="w-3 h-3" /> 复制
              </button>
            </div>
            <div className="text-[11px] text-slate-500 dark:text-slate-400 font-mono">
              新增 MCP 工具：list_appstore_apps · install_appstore_app · upgrade_appstore_app · uninstall_appstore_app · sync_appstore · get_stream_sni_config · update_stream_sni_config · list_runtimes · manage_runtime
            </div>
          </div>
        </div>
      )}

      {/* Install / Manage Modal */}
      {installApp && (
        <div className="fixed inset-0 z-50 bg-slate-950/60 flex items-center justify-center p-4" onClick={() => setInstallApp(null)}>
          <div
            className="w-full max-w-2xl rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xl overflow-hidden max-h-[90vh] flex flex-col"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                  {installApp.installed ? `管理应用 · ${installApp.name}` : `安装应用 · ${installApp.name}`}
                </h3>
                <p className="text-[11px] text-slate-500 mt-0.5">
                  单卷挂载：{installApp.singleMountSummary} · 镜像：{installApp.image}
                </p>
              </div>
              <button type="button" onClick={() => setInstallApp(null)} className="text-slate-400 hover:text-slate-600">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-5 space-y-3.5 overflow-y-auto text-xs">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div>
                  <label className="block text-slate-600 dark:text-slate-300 mb-1">容器 / Stack 名称</label>
                  <input
                    value={installForm.name}
                    onChange={(e) => setInstallForm({ ...installForm, name: e.target.value })}
                    className="w-full h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-slate-600 dark:text-slate-300 mb-1">版本</label>
                  <select
                    value={installForm.version}
                    onChange={(e) => setInstallForm({ ...installForm, version: e.target.value })}
                    className="w-full h-8 px-2 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
                  >
                    {(installApp.versions && installApp.versions.length > 0
                      ? installApp.versions
                      : [installApp.latestVersion || installApp.version || 'latest']
                    ).map((v) => (
                      <option key={v} value={v}>
                        {v}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-slate-600 dark:text-slate-300 mb-1">宿主机端口</label>
                  <input
                    value={installForm.port}
                    onChange={(e) => setInstallForm({ ...installForm, port: e.target.value })}
                    placeholder={installApp.defaultPort}
                    className="w-full h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
                  />
                </div>
              </div>
              <div>
                <label className="block text-slate-600 dark:text-slate-300 mb-1">单目录部署路径</label>
                <input
                  value={installForm.workDir}
                  onChange={(e) => setInstallForm({ ...installForm, workDir: e.target.value })}
                  className="w-full h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
                />
              </div>
              {!installApp.installed && (
                <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 p-3 space-y-2">
                  <label className="inline-flex items-center gap-2 font-medium cursor-pointer">
                    <input
                      type="checkbox"
                      checked={installForm.autoCreateSite}
                      onChange={(e) => setInstallForm({ ...installForm, autoCreateSite: e.target.checked })}
                    />
                    同时在 OpenResty 中创建反向代理网站
                  </label>
                  {installForm.autoCreateSite && (
                    <input
                      value={installForm.siteDomain}
                      onChange={(e) => setInstallForm({ ...installForm, siteDomain: e.target.value })}
                      placeholder="例如: app.example.com"
                      className="w-full h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 font-mono"
                    />
                  )}
                </div>
              )}
              <div>
                <label className="block text-slate-600 dark:text-slate-300 mb-1">docker-compose.yml 编排预览 / 编辑</label>
                <textarea
                  value={installForm.composeYaml}
                  onChange={(e) => setInstallForm({ ...installForm, composeYaml: e.target.value })}
                  rows={10}
                  className="w-full p-3 rounded border border-slate-200 dark:border-slate-700 bg-slate-950 text-slate-100 font-mono text-[11px] leading-relaxed focus:outline-none focus:border-blue-500"
                />
              </div>
            </div>
            <div className="px-5 py-3 border-t border-slate-200 dark:border-slate-800 flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setInstallApp(null)}
                className="h-8 px-3 rounded border border-slate-200 dark:border-slate-700 text-xs"
              >
                取消
              </button>
              <button
                type="button"
                disabled={busy === 'install'}
                onClick={() => void handleConfirmInstall()}
                className="h-8 px-4 rounded bg-blue-600 text-white hover:bg-blue-500 text-xs font-medium inline-flex items-center gap-1.5"
              >
                <CheckCircle2 className="w-3.5 h-3.5" />
                {busy === 'install' ? '部署中...' : installApp.installed ? '保存并重新部署' : '确认安装'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* AI Prompts & MCP Automation Modal */}
      {aiModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-950/60 flex items-center justify-center p-4" onClick={() => setAiModalOpen(false)}>
          <div
            className="w-full max-w-3xl rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xl overflow-hidden max-h-[88vh] flex flex-col"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-indigo-500" />
                <h3 className="text-sm font-semibold">AI 提示词模板 & MCP API 自动管理商店</h3>
              </div>
              <button type="button" onClick={() => setAiModalOpen(false)} className="text-slate-400 hover:text-slate-600">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-5 space-y-4 overflow-y-auto text-xs">
              <div className="rounded-lg border border-indigo-200 dark:border-indigo-900/60 bg-indigo-50/70 dark:bg-indigo-950/30 p-3.5 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <div className="font-semibold text-indigo-900 dark:text-indigo-200 flex items-center gap-1.5">
                    <Terminal className="w-3.5 h-3.5" />
                    第 1 步：配置 MCP 客户端（Claude / Cursor / Cline / OpenCode）
                  </div>
                  <button
                    type="button"
                    onClick={() => copyText('modal-mcp', mcpSnippet, ' MCP 配置')}
                    className="h-6 px-2 rounded bg-indigo-600 text-white text-[11px] inline-flex items-center gap-1"
                  >
                    <Copy className="w-3 h-3" /> {copiedId === 'modal-mcp' ? '已复制' : '复制 JSON'}
                  </button>
                </div>
                <pre className="rounded bg-slate-950 text-slate-100 p-2.5 text-[11px] font-mono overflow-x-auto">
                  {mcpSnippet}
                </pre>
              </div>

              <div className="space-y-3">
                <div className="font-semibold text-slate-700 dark:text-slate-200">
                  第 2 步：一键复制 AI 提示词，直接粘贴给 AI 助手自动执行
                </div>
                {AI_PROMPT_TEMPLATES.map((tpl) => (
                  <div
                    key={tpl.id}
                    className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/50 p-3.5 space-y-2"
                  >
                    <div className="flex items-start justify-between gap-3">
                      <div>
                        <div className="font-semibold text-slate-900 dark:text-white">{tpl.title}</div>
                        <div className="text-[11px] text-slate-500 mt-0.5">{tpl.desc}</div>
                      </div>
                      <button
                        type="button"
                        onClick={() => copyText(tpl.id, tpl.prompt, `提示词「${tpl.title}」`)}
                        className="h-7 px-2.5 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 text-[11px] font-medium inline-flex items-center gap-1 shrink-0"
                      >
                        <Copy className="w-3 h-3" /> {copiedId === tpl.id ? '已复制' : '复制提示词'}
                      </button>
                    </div>
                    <pre className="whitespace-pre-wrap font-mono text-[11px] text-slate-700 dark:text-slate-300 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded p-2.5 leading-relaxed">
                      {tpl.prompt}
                    </pre>
                  </div>
                ))}
              </div>
            </div>
            <div className="px-5 py-3 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between text-xs">
              <button
                type="button"
                onClick={() => {
                  setAiModalOpen(false);
                  onNavigate('ops');
                }}
                className="text-blue-600 dark:text-blue-400 hover:underline"
              >
                前往「监控与自动化 → MCP 网关」创建 Token →
              </button>
              <button
                type="button"
                onClick={() => setAiModalOpen(false)}
                className="h-8 px-3 rounded border border-slate-200 dark:border-slate-700"
              >
                关闭
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
