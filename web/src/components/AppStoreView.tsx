import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { useConfirm } from './ConfirmModal';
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
  Globe,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import type {
  AppStoreSettings,
  AppStoreTemplate,
  NavSection,
  OpenRestyStatus,
  PanelNode,
  PanelWebsite,
  SslCertificateItem,
  StreamSniConfig,
  WebsiteGroup,
} from '../types';
import { FloatingNotice } from './FloatingNotice';
import { HelpTip } from './HelpTip';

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

function syncComposeParams(
  yaml: string,
  params: {
    name?: string;
    version?: string;
    port?: string;
    isOpenResty?: boolean;
    httpPort?: number;
    httpsPort?: number;
    streamSni?: StreamSniConfig | null;
  }
): string {
  let out = yaml || '';
  if (!out.trim()) return out;

  // Sync container_name
  if (params.name && params.name.trim()) {
    const cleanName = params.name.trim();
    if (/^\s*container_name:\s*.+$/m.test(out)) {
      out = out.replace(/^(\s*container_name:\s*).+$/m, `$1${cleanName}`);
    } else if (/^(\s*image:\s*.+)$/m.test(out)) {
      out = out.replace(/^(\s*)image:\s*(.+)$/m, `$1image: $2\n$1container_name: ${cleanName}`);
    }
  }

  // Sync image tag from version selector
  if (params.version && params.version.trim()) {
    const ver = params.version.trim();
    out = out.replace(/^(\s*image:\s*)([^\s:]+)(?::([^\s]+))?$/m, (_m, prefix, repo, curTag) => {
      if (params.isOpenResty) {
        const nextTag = ver.includes('alpine')
          ? ver
          : !ver || ver === 'latest'
          ? 'alpine'
          : `${ver}-0-alpine`;
        return `${prefix}${repo}:${nextTag}`;
      }
      if (curTag && curTag.endsWith('-alpine') && !ver.includes('alpine')) {
        return `${prefix}${repo}:${ver}-alpine`;
      }
      return `${prefix}${repo}:${ver}`;
    });
  }

  // Sync first host port mapping for bridge apps (OpenResty uses network_mode: host)
  if (!params.isOpenResty && params.port && /^\d+$/.test(params.port.trim())) {
    const p = params.port.trim();
    out = out.replace(
      /^(\s*-\s*["']?)(?:(127\.0\.0\.1|0\.0\.0\.0):)?\d+:(\d+(?:\/(?:tcp|udp))?["']?)$/m,
      (_m, prefix, bindIp, containerPort) => `${prefix}${bindIp ? `${bindIp}:` : ''}${p}:${containerPort}`
    );
  }

  // For OpenResty Host mode, update the explanatory comment header with live HTTP / HTTPS / SNI ports
  if (params.isOpenResty) {
    const hp = params.httpPort || 80;
    const sp = params.httpsPort || 443;
    const sniText = params.streamSni?.enabled
      ? `SNI 共用 :${params.streamSni.listenPort} → 内部 HTTPS :${params.streamSni.defaultPort}`
      : `HTTPS :${sp}`;
    const portLine = `# - 当前监听：HTTP :${hp} / ${sniText}（由站点配置动态控制）`;
    if (/^#\s*-\s*当前监听：.*$/m.test(out)) {
      out = out.replace(/^#\s*-\s*当前监听：.*$/m, portLine);
    } else if (/^#\s*-\s*实际站点监听端口.*$/m.test(out)) {
      out = out.replace(/^#\s*-\s*实际站点监听端口.*$/m, `${portLine}\n# - 实际站点监听端口由 conf/sites/*.conf 与 conf/stream.d/443-sni.conf 控制`);
    }
  }

  return out;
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
  const [openrestyStatus, setOpenrestyStatus] = useState<OpenRestyStatus | null>(null);
  const { confirm, confirmDialog } = useConfirm();
  const [streamSni, setStreamSni] = useState<StreamSniConfig | null>(null);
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
    siteGroupId: 'grp-default',
    siteSslCertId: '',
    siteWebsocket: true,
    composeYaml: '',
  });
  const [composeManuallyEdited, setComposeManuallyEdited] = useState(false);

  // Linked websites, website groups & SSL certs for deep AppStore <-> Website integration
  const [websites, setWebsites] = useState<PanelWebsite[]>([]);
  const [websiteGroups, setWebsiteGroups] = useState<WebsiteGroup[]>([]);
  const [sslCerts, setSslCerts] = useState<SslCertificateItem[]>([]);
  const [quickSiteApp, setQuickSiteApp] = useState<AppStoreTemplate | null>(null);
  const [quickSiteForm, setQuickSiteForm] = useState({
    domain: '',
    port: '',
    groupId: 'grp-default',
    sslCertId: '',
    websocket: true,
  });

  // Directory picker modal (reads accessible node/mounted filesystem)
  const [dirPickerOpen, setDirPickerOpen] = useState(false);
  const [dirPickerPath, setDirPickerPath] = useState('/opt/netpulse/data');
  const [dirPickerEntries, setDirPickerEntries] = useState<Array<{ name: string; path: string; isDir: boolean }>>([]);
  const [dirPickerLoading, setDirPickerLoading] = useState(false);

  // AI / MCP Prompt Modal
  const [aiModalOpen, setAiModalOpen] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [appRes, cfgRes, orRes, sniRes, siteRes, grpRes, certRes] = await Promise.all([
        apiRequest<{ templates?: AppStoreTemplate[] }>(`/api/panel/appstore?nodeId=${encodeURIComponent(nodeId)}`),
        apiRequest<{ settings?: AppStoreSettings }>('/api/panel/appstore/settings').catch(() => ({
          settings: undefined,
        })),
        apiRequest<{ status?: OpenRestyStatus }>(`/api/panel/openresty?nodeId=${encodeURIComponent(nodeId)}`).catch(() => ({
          status: undefined,
        })),
        apiRequest<{ config?: StreamSniConfig }>(`/api/panel/openresty/stream?nodeId=${encodeURIComponent(nodeId)}`).catch(() => ({
          config: undefined,
        })),
        apiRequest<{ websites?: PanelWebsite[] }>(`/api/panel/websites?nodeId=${encodeURIComponent(nodeId)}`).catch(() => ({
          websites: [],
        })),
        apiRequest<{ groups?: WebsiteGroup[] }>('/api/panel/website-groups').catch(() => ({
          groups: [],
        })),
        apiRequest<{ certificates?: SslCertificateItem[] }>('/api/panel/ssl/certificates').catch(() => ({
          certificates: [],
        })),
      ]);
      setApps(appRes.templates || []);
      if (cfgRes.settings) setSettings(cfgRes.settings);
      setOpenrestyStatus(orRes.status || null);
      setStreamSni(sniRes.config || null);
      setWebsites(siteRes.websites || []);
      setWebsiteGroups(grpRes.groups || []);
      setSslCerts(certRes.certificates || []);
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

  const openDirPicker = async (startPath: string) => {
    const target = startPath && startPath.startsWith('/') ? startPath : '/opt/netpulse/data';
    setDirPickerOpen(true);
    setDirPickerPath(target);
    setDirPickerLoading(true);
    try {
      const res = await apiRequest<{ path: string; entries: Array<{ name: string; path: string; isDir: boolean }> }>(
        `/api/panel/files?path=${encodeURIComponent(target)}`
      );
      setDirPickerPath(res.path || target);
      setDirPickerEntries((res.entries || []).filter((e) => e.isDir));
    } catch {
      setDirPickerEntries([]);
    } finally {
      setDirPickerLoading(false);
    }
  };

  const openInstall = (app: AppStoreTemplate) => {
    const isOr = app.id === 'openresty';
    const nextName = isOr
      ? openrestyStatus?.containerName || app.installedName || 'netpulse-openresty'
      : app.installedName || app.defaultName || app.id;
    const nextVer = app.installedVersion || app.latestVersion || app.version || 'latest';
    const nextPort = isOr
      ? ''
      : app.port
      ? String(app.port)
      : app.defaultPort.replace(/[^0-9].*/, '') || '';
    const nextWorkDir = isOr
      ? openrestyStatus?.baseDir || '/opt/netpulse/data/openresty'
      : `/opt/netpulse/data/apps/${app.defaultName || app.id}`;
    const syncedYaml = syncComposeParams(app.composeTemplate, {
      name: nextName,
      version: nextVer,
      port: nextPort,
      isOpenResty: isOr,
      httpPort: openrestyStatus?.httpPort || 80,
      httpsPort: openrestyStatus?.httpsPort || 443,
      streamSni,
    });
    setComposeManuallyEdited(false);
    setInstallApp(app);
    setInstallForm({
      name: nextName,
      version: nextVer,
      port: nextPort,
      workDir: nextWorkDir,
      autoCreateSite: false,
      siteDomain: '',
      siteGroupId: websiteGroups[0]?.id || 'grp-default',
      siteSslCertId: '',
      siteWebsocket: true,
      composeYaml: syncedYaml,
    });
  };

  const openQuickSiteBind = (app: AppStoreTemplate) => {
    const portStr = app.port
      ? String(app.port)
      : app.defaultPort.replace(/[^0-9].*/, '') || '8080';
    setQuickSiteApp(app);
    setQuickSiteForm({
      domain: '',
      port: portStr,
      groupId: websiteGroups[0]?.id || 'grp-default',
      sslCertId: '',
      websocket: true,
    });
  };

  const handleCreateQuickSite = async () => {
    if (!quickSiteApp) return;
    const domain = quickSiteForm.domain.trim().toLowerCase();
    if (!domain) {
      setFeedback({ type: 'error', msg: '请输入要绑定的域名' });
      return;
    }
    const targetPort = Number(quickSiteForm.port) || Number(quickSiteApp.port) || 8080;
    setBusy('quick-site');
    try {
      const grp = websiteGroups.find((g) => g.id === quickSiteForm.groupId);
      await apiRequest('/api/panel/websites', {
        method: 'POST',
        body: JSON.stringify({
          nodeId,
          name: `${quickSiteApp.name} 反代`,
          primaryDomain: domain,
          type: 'proxy',
          projectType: 'deployment',
          appId: quickSiteApp.id,
          appName: quickSiteApp.name,
          appSource: 'installed',
          groupId: quickSiteForm.groupId || 'grp-default',
          groupName: grp?.name || '默认分组',
          enabled: true,
          httpPort: 80,
          httpsEnabled: Boolean(quickSiteForm.sslCertId),
          sslCertId: quickSiteForm.sslCertId || '',
          http2: true,
          gzip: true,
          websocket: quickSiteForm.websocket,
          proxyPass: `http://127.0.0.1:${targetPort}`,
          remark: `由应用商店一键建站创建 (${quickSiteApp.installedName || quickSiteApp.name})`,
        }),
      });
      setFeedback({ type: 'success', msg: `已为「${quickSiteApp.name}」创建反向代理站点 ${domain}` });
      setQuickSiteApp(null);
      await loadData();
    } catch (err) {
      setFeedback({ type: 'error', msg: err instanceof Error ? err.message : '一键建站失败' });
    } finally {
      setBusy(null);
    }
  };

  const updateInstallField = (patch: Partial<typeof installForm>) => {
    setInstallForm((prev) => {
      const next = { ...prev, ...patch };
      if (!composeManuallyEdited && installApp) {
        next.composeYaml = syncComposeParams(prev.composeYaml, {
          name: next.name,
          version: next.version,
          port: next.port,
          isOpenResty: installApp.id === 'openresty',
          httpPort: openrestyStatus?.httpPort || 80,
          httpsPort: openrestyStatus?.httpsPort || 443,
          streamSni,
        });
      }
      return next;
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
          siteGroupId: installForm.siteGroupId,
          siteSslCertId: installForm.siteSslCertId,
          siteWebsocket: installForm.siteWebsocket,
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
    if (!(await confirm(`确认卸载已安装应用「${app.name}」？（将停止容器并移除纳管记录）`))) return;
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
            <HelpTip text="基于 Docker Compose 一键部署与持久化挂载，原生开放 MCP API 与 AI 提示词实现自动安装、升级及联动反代。" />
          </h1>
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
            onClick={() => onNavigate('mcp')}
            className="h-8 px-2.5 text-xs rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-300"
          >
            <Cpu className="w-3.5 h-3.5" />
            管理 MCP Token
          </button>
        </div>
      </div>

      <FloatingNotice
        message={feedback?.msg}
        type={feedback?.type || 'info'}
        onClose={() => setFeedback(null)}
      />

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

          {/* Last Sync Timestamp */}
          {settings.lastSyncAt && (
            <div className="text-[11px] text-slate-400 font-mono text-right">
              上次同步: {new Date(settings.lastSyncAt).toLocaleString()}
            </div>
          )}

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
                const linkedSites = websites.filter((w) => w.appId === app.id);
                const canQuickBindSite = app.installed && app.id !== 'openresty' && app.category !== 'database' && app.category !== 'cache';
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
                            <span className="text-[11px] font-medium text-emerald-600 dark:text-emerald-400">
                              · 已安装
                            </span>
                          )}
                          {app.installed && app.hasUpdate && (
                            <span className="text-[11px] font-medium text-amber-600 dark:text-amber-400">
                              · 可升级
                            </span>
                          )}
                        </div>
                        <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 line-clamp-2 leading-relaxed">
                          {app.description}
                        </p>
                        {linkedSites.length > 0 && (
                          <div className="mt-1.5 flex items-center gap-1.5 text-[11px] text-blue-600 dark:text-blue-400 truncate">
                            <Globe className="w-3 h-3 shrink-0" />
                            <button
                              type="button"
                              onClick={() => onNavigate('websites')}
                              className="hover:underline font-mono truncate"
                              title="已关联反代网站，点击前往网站管理"
                            >
                              {linkedSites.map((s) => s.primaryDomain).join(', ')}
                            </button>
                          </div>
                        )}
                      </div>

                      <div className="flex items-center justify-between gap-2 mt-3">
                        <div className="flex items-center gap-1.5 min-w-0 text-[11px] text-slate-500 dark:text-slate-400">
                          <span className="truncate">{app.category}</span>
                          {(app.installedVersion || app.version) && (
                            <span className="font-mono text-[10px] text-slate-400 truncate tabular-nums">
                              · v{app.installedVersion || app.version}
                            </span>
                          )}
                        </div>

                        <div className="flex items-center gap-1.5 shrink-0">
                          {app.installed && app.hasUpdate && (
                            <button
                              type="button"
                              onClick={() => void handleUpgrade(app)}
                              disabled={busy === `upgrade-${app.id}`}
                              className="h-7 px-2.5 rounded border border-amber-300 dark:border-amber-800 text-amber-700 dark:text-amber-300 hover:bg-amber-50 dark:hover:bg-amber-950/40 text-xs font-medium inline-flex items-center gap-1 whitespace-nowrap"
                            >
                              <ArrowUpCircle className="w-3.5 h-3.5" />
                              升级
                            </button>
                          )}
                          {canQuickBindSite && linkedSites.length === 0 && (
                            <button
                              type="button"
                              onClick={() => openQuickSiteBind(app)}
                              className="h-7 px-2.5 rounded border border-emerald-200 dark:border-emerald-800 text-emerald-700 dark:text-emerald-300 hover:bg-emerald-50 dark:hover:bg-emerald-950/40 text-xs font-medium inline-flex items-center gap-1 whitespace-nowrap"
                              title="基于当前应用端口快速创建 OpenResty 反向代理网站"
                            >
                              <Globe className="w-3 h-3" />
                              建站
                            </button>
                          )}
                          {app.installed ? (
                            <>
                              <button
                                type="button"
                                onClick={() => openInstall(app)}
                                className="h-7 px-2.5 rounded border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-medium whitespace-nowrap"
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
                              className="h-7 px-3 rounded border border-blue-200 dark:border-blue-800 text-blue-600 dark:text-blue-400 hover:bg-blue-50 dark:hover:bg-blue-950/50 text-xs font-medium inline-flex items-center gap-1 whitespace-nowrap"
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
                <label className="block text-slate-600 dark:text-slate-300 mb-1">远程应用库地址</label>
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
                <HelpTip text="将以下配置粘贴到 Claude Desktop / Cursor / Cline 的 MCP 设置中，即可用自然语言自动安装、升级、卸载应用并联动网站反代与 Stream 443 分流。" />
              </div>
              <button
                type="button"
                onClick={() => setAiModalOpen(true)}
                className="text-xs text-indigo-600 dark:text-indigo-400 hover:underline inline-flex items-center gap-1"
              >
                打开全部 AI 提示词 <ExternalLink className="w-3 h-3" />
              </button>
            </div>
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
                  挂载：{installApp.singleMountSummary} · 镜像：{installApp.image}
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
                    onChange={(e) => updateInstallField({ name: e.target.value })}
                    className="w-full h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-slate-600 dark:text-slate-300 mb-1">版本</label>
                  <select
                    value={installForm.version}
                    onChange={(e) => updateInstallField({ version: e.target.value })}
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
                  <label className="flex items-center gap-1 text-slate-600 dark:text-slate-300 mb-1">
                    <span>{installApp.id === 'openresty' ? '监听端口 (Host 网络)' : '宿主机端口'}</span>
                    {installApp.id === 'openresty' && (
                      <HelpTip
                        align="right"
                        text="OpenResty 使用 Host 网络模式，HTTP / HTTPS / 共用 443（SNI）端口由「网站」页面与各站点配置动态决定，无需在 Compose 中写 ports 映射。"
                      />
                    )}
                  </label>
                  {installApp.id === 'openresty' ? (
                    <div className="h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-slate-100 dark:bg-slate-950/70 font-mono flex items-center text-[11px] text-slate-700 dark:text-slate-200 truncate">
                      {streamSni?.enabled
                        ? `HTTP :${openrestyStatus?.httpPort || 80} / SNI :${streamSni.listenPort}→:${streamSni.defaultPort}`
                        : `HTTP :${openrestyStatus?.httpPort || 80} / HTTPS :${openrestyStatus?.httpsPort || 443}`}
                    </div>
                  ) : (
                    <input
                      value={installForm.port}
                      onChange={(e) => updateInstallField({ port: e.target.value })}
                      placeholder={installApp.defaultPort}
                      className="w-full h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
                    />
                  )}
                </div>
              </div>
              <div>
                <label className="flex items-center gap-1 text-slate-600 dark:text-slate-300 mb-1">
                  <span>数据存储目录</span>
                  <HelpTip text="存放应用配置、数据与 docker-compose.yml。容器化部署时仅显示 NetPulse 已挂载的目录；通常保持默认即可。" />
                </label>
                <div className="flex items-center gap-2">
                  <input
                    value={installForm.workDir}
                    onChange={(e) => setInstallForm({ ...installForm, workDir: e.target.value })}
                    className="flex-1 h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
                  />
                  <button
                    type="button"
                    onClick={() => void openDirPicker(installForm.workDir)}
                    className="h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 inline-flex items-center gap-1 shrink-0"
                    title="浏览并选择目录"
                  >
                    <FolderOpen className="w-3.5 h-3.5" />
                    选择
                  </button>
                </div>
              </div>
              {!installApp.installed && installApp.id !== 'openresty' && (
                <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 p-3 space-y-2.5">
                  <label className="inline-flex items-center gap-2 font-medium cursor-pointer">
                    <input
                      type="checkbox"
                      checked={installForm.autoCreateSite}
                      onChange={(e) => setInstallForm({ ...installForm, autoCreateSite: e.target.checked })}
                      className="accent-emerald-600"
                    />
                    同时在 OpenResty 中创建反向代理网站（自动关联端口与分组）
                  </label>
                  {installForm.autoCreateSite && (
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 pt-1">
                      <div>
                        <label className="block text-[11px] text-slate-500 mb-1">绑定域名</label>
                        <input
                          value={installForm.siteDomain}
                          onChange={(e) => setInstallForm({ ...installForm, siteDomain: e.target.value })}
                          placeholder="例如: app.example.com"
                          className="w-full h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 font-mono"
                        />
                      </div>
                      <div>
                        <label className="block text-[11px] text-slate-500 mb-1">网站分组</label>
                        <select
                          value={installForm.siteGroupId}
                          onChange={(e) => setInstallForm({ ...installForm, siteGroupId: e.target.value })}
                          className="w-full h-8 px-2 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
                        >
                          {websiteGroups.length === 0 ? (
                            <option value="grp-default">默认分组</option>
                          ) : (
                            websiteGroups.map((g) => (
                              <option key={g.id} value={g.id}>
                                {g.name}
                              </option>
                            ))
                          )}
                        </select>
                      </div>
                      <div>
                        <label className="block text-[11px] text-slate-500 mb-1">可选绑定已有 SSL 证书</label>
                        <select
                          value={installForm.siteSslCertId}
                          onChange={(e) => setInstallForm({ ...installForm, siteSslCertId: e.target.value })}
                          className="w-full h-8 px-2 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
                        >
                          <option value="">暂不部署 SSL（后续站点设置中配置）</option>
                          {sslCerts.map((c) => (
                            <option key={c.id} value={c.id}>
                              {c.primaryDomain || c.name} ({c.daysRemaining != null ? `剩 ${c.daysRemaining} 天` : '有效'})
                            </option>
                          ))}
                        </select>
                      </div>
                      <label className="sm:col-span-3 inline-flex items-center gap-1.5 text-[11px] text-slate-600 dark:text-slate-300 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={installForm.siteWebsocket}
                          onChange={(e) => setInstallForm({ ...installForm, siteWebsocket: e.target.checked })}
                          className="accent-emerald-600"
                        />
                        开启 WebSocket 转发与 HTTP/2 + Gzip 优化
                      </label>
                    </div>
                  )}
                </div>
              )}
              <div>
                <div className="flex flex-wrap items-center justify-between gap-2 mb-1">
                  <label className="flex items-center gap-1 text-slate-600 dark:text-slate-300">
                    <span>docker-compose.yml</span>
                    <HelpTip text="上方表单修改会自动同步到此文件；你也可以直接手动编辑 YAML。如需恢复表单自动同步，点击右侧「按参数重置」。" />
                    {composeManuallyEdited && (
                      <span className="ml-1 inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-amber-50 dark:bg-amber-950/60 text-amber-700 dark:text-amber-300 border border-amber-200 dark:border-amber-900 text-[10px]">
                        手动编辑中
                      </span>
                    )}
                  </label>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        setComposeManuallyEdited(false);
                        setInstallForm((prev) => ({
                          ...prev,
                          composeYaml: syncComposeParams(installApp.composeTemplate, {
                            name: prev.name,
                            version: prev.version,
                            port: prev.port,
                            isOpenResty: installApp.id === 'openresty',
                            httpPort: openrestyStatus?.httpPort || 80,
                            httpsPort: openrestyStatus?.httpsPort || 443,
                            streamSni,
                          }),
                        }));
                      }}
                      className="text-[11px] text-indigo-600 dark:text-indigo-400 hover:underline"
                    >
                      按参数重置
                    </button>
                    {onOpenFloatingFiles && (
                      <button
                        type="button"
                        onClick={() => onOpenFloatingFiles(installForm.workDir, `${installForm.workDir}/docker-compose.yml`)}
                        className="text-[11px] text-slate-500 hover:text-slate-700 dark:hover:text-slate-200 inline-flex items-center gap-1"
                      >
                        <FolderOpen className="w-3 h-3" /> 打开目录
                      </button>
                    )}
                  </div>
                </div>
                <textarea
                  value={installForm.composeYaml}
                  onChange={(e) => {
                    setComposeManuallyEdited(true);
                    setInstallForm({ ...installForm, composeYaml: e.target.value });
                  }}
                  rows={12}
                  spellCheck={false}
                  className="w-full p-3 rounded border border-slate-200 dark:border-slate-700 bg-slate-950 text-emerald-200 font-mono text-[11px] leading-relaxed focus:outline-none focus:border-blue-500"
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

      {/* Directory Picker Modal */}
      {dirPickerOpen && (
        <div className="fixed inset-0 z-[60] bg-slate-950/60 flex items-center justify-center p-4" onClick={() => setDirPickerOpen(false)}>
          <div
            className="w-full max-w-md rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xl overflow-hidden text-xs"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h4 className="font-semibold text-slate-900 dark:text-white">选择数据存储目录</h4>
              <button type="button" onClick={() => setDirPickerOpen(false)} className="text-slate-400 hover:text-slate-600">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-4 space-y-3">
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    const parent = dirPickerPath.split('/').slice(0, -1).join('/') || '/';
                    void openDirPicker(parent);
                  }}
                  className="px-2.5 py-1.5 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
                >
                  上级
                </button>
                <input
                  value={dirPickerPath}
                  onChange={(e) => setDirPickerPath(e.target.value)}
                  className="flex-1 px-2.5 py-1.5 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
                />
                <button
                  type="button"
                  onClick={() => void openDirPicker(dirPickerPath)}
                  className="px-2.5 py-1.5 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
                >
                  跳转
                </button>
              </div>
              <div className="border border-slate-200 dark:border-slate-800 rounded-lg max-h-60 overflow-y-auto divide-y divide-slate-100 dark:divide-slate-800">
                {dirPickerLoading ? (
                  <div className="p-6 text-center text-slate-400">正在读取目录...</div>
                ) : dirPickerEntries.length === 0 ? (
                  <div className="p-6 text-center text-slate-400">当前目录下无子文件夹</div>
                ) : (
                  dirPickerEntries.map((entry) => (
                    <button
                      key={entry.path}
                      type="button"
                      onClick={() => void openDirPicker(entry.path)}
                      className="w-full px-3 py-2 text-left flex items-center gap-2 hover:bg-slate-50 dark:hover:bg-slate-800 font-mono"
                    >
                      <FolderOpen className="w-3.5 h-3.5 text-amber-500 shrink-0" />
                      <span className="truncate">{entry.name}</span>
                    </button>
                  ))
                )}
              </div>
              <div className="flex justify-end gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => setDirPickerOpen(false)}
                  className="px-3 py-1.5 rounded border border-slate-200 dark:border-slate-700"
                >
                  取消
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setInstallForm((prev) => ({ ...prev, workDir: dirPickerPath }));
                    setDirPickerOpen(false);
                  }}
                  className="px-3.5 py-1.5 rounded bg-blue-600 text-white hover:bg-blue-500 font-medium"
                >
                  使用此目录
                </button>
              </div>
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
                  onNavigate('mcp');
                }}
                className="text-blue-600 dark:text-blue-400 hover:underline"
              >
                前往「系统与审计 → MCP / API」创建 Token →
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
      {/* Quick Bind Website Modal for Installed App */}
      {quickSiteApp && (
        <div
          className="fixed inset-0 z-50 bg-slate-950/60 flex items-center justify-center p-4"
          onClick={() => setQuickSiteApp(null)}
        >
          <div
            className="w-full max-w-md rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xl overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                  一键建站 · {quickSiteApp.name}
                </h3>
                <p className="text-[11px] text-slate-500 mt-0.5">
                  自动生成 OpenResty 反向代理配置并关联当前已安装应用实例。
                </p>
              </div>
              <button type="button" onClick={() => setQuickSiteApp(null)} className="text-slate-400 hover:text-slate-600">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-5 space-y-3 text-xs">
              <div>
                <label className="block text-slate-600 dark:text-slate-300 font-medium mb-1">绑定域名</label>
                <input
                  value={quickSiteForm.domain}
                  onChange={(e) => setQuickSiteForm({ ...quickSiteForm, domain: e.target.value })}
                  placeholder={`例如: ${quickSiteApp.id}.example.com`}
                  className="w-full h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-600 dark:text-slate-300 font-medium mb-1">应用反代端口</label>
                  <input
                    value={quickSiteForm.port}
                    onChange={(e) => setQuickSiteForm({ ...quickSiteForm, port: e.target.value })}
                    className="w-full h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono tabular-nums"
                  />
                </div>
                <div>
                  <label className="block text-slate-600 dark:text-slate-300 font-medium mb-1">网站分组</label>
                  <select
                    value={quickSiteForm.groupId}
                    onChange={(e) => setQuickSiteForm({ ...quickSiteForm, groupId: e.target.value })}
                    className="w-full h-8 px-2 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
                  >
                    {websiteGroups.length === 0 ? (
                      <option value="grp-default">默认分组</option>
                    ) : (
                      websiteGroups.map((g) => (
                        <option key={g.id} value={g.id}>
                          {g.name}
                        </option>
                      ))
                    )}
                  </select>
                </div>
              </div>
              <div>
                <label className="block text-slate-600 dark:text-slate-300 font-medium mb-1">SSL 证书（可选）</label>
                <select
                  value={quickSiteForm.sslCertId}
                  onChange={(e) => setQuickSiteForm({ ...quickSiteForm, sslCertId: e.target.value })}
                  className="w-full h-8 px-2 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
                >
                  <option value="">暂不部署 SSL（创建后在站点设置中随时申请或绑定）</option>
                  {sslCerts.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.primaryDomain || c.name} ({c.daysRemaining != null ? `剩 ${c.daysRemaining} 天` : '有效'})
                    </option>
                  ))}
                </select>
              </div>
              <label className="inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-300 cursor-pointer pt-0.5">
                <input
                  type="checkbox"
                  checked={quickSiteForm.websocket}
                  onChange={(e) => setQuickSiteForm({ ...quickSiteForm, websocket: e.target.checked })}
                  className="accent-emerald-600"
                />
                启用 WebSocket、HTTP/2 与 Gzip 转发
              </label>
              <div className="text-[11px] font-mono text-slate-400">
                上游代理：http://127.0.0.1:{quickSiteForm.port || quickSiteApp.port || '8080'}
              </div>
            </div>
            <div className="px-5 py-3 border-t border-slate-200 dark:border-slate-800 flex items-center justify-end gap-2 text-xs">
              <button
                type="button"
                onClick={() => setQuickSiteApp(null)}
                className="h-8 px-3 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
              >
                取消
              </button>
              <button
                type="button"
                disabled={busy === 'quick-site'}
                onClick={() => void handleCreateQuickSite()}
                className="h-8 px-4 rounded bg-emerald-600 hover:bg-emerald-500 text-white font-medium disabled:opacity-50"
              >
                {busy === 'quick-site' ? '创建中...' : '确认创建站点'}
              </button>
            </div>
          </div>
        </div>
      )}
      {confirmDialog}
    </div>
  );
};
