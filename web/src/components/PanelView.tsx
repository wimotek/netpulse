import React, { useEffect, useState, useCallback } from 'react';
import { useConfirm } from './ConfirmModal';
import {
  Server,
  Globe,
  Shield,
  Database,
  RefreshCw,
  Plus,
  Network,
  FolderOpen,
  RotateCw,
  Edit3,
  Trash2,
  KeyRound,
  Upload,
  Sparkles,
  Download,
  Search,
  Play,
  HardDrive,
  CheckCircle2,
  X,
  Copy,
  Layers,
  Terminal,
  Power,
  FileCode2,
  AlertTriangle,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import type {
  AcmeAccountItem,
  AppStoreTemplate,
  DnsProvider,
  NavSection,
  OpenRestyStatus,
  PanelDatabaseItem,
  PanelNode,
  PanelWebsite,
  RuntimeEnvironmentItem,
  SslCertificateItem,
  StreamSniConfig,
  WebsiteGroup,
} from '../types';
import { StreamSniPanel, NginxTunerPanel } from './StreamSniPanel';
import { FloatingNotice } from './FloatingNotice';
import { WebsitesView } from './WebsitesView';
import { HelpTip } from './HelpTip';
import { DirPickerModal } from './DirPickerModal';

type WebsiteTab = 'openresty' | 'ssl' | 'databases';

interface PanelViewProps {
  mode?: WebsiteTab;
  nodeId: string;
  nodes: PanelNode[];
  onChangeNode: (id: string) => void;
  onNavigate?: (section: NavSection) => void;
  onOpenPathInFiles: (dirPath: string) => void;
  onOpenFloatingFiles?: (dirPath: string, filePath?: string) => void;
}

interface DiscoveredDbContainer {
  containerId?: string;
  containerName: string;
  image: string;
  engine: string;
  port: number;
  state?: string;
  alreadyManaged?: boolean;
}

export const PanelView: React.FC<PanelViewProps> = ({
  mode,
  nodeId,
  nodes,
  onChangeNode,
  onNavigate,
  onOpenPathInFiles,
  onOpenFloatingFiles,
}) => {
  const { confirm, confirmDialog } = useConfirm();
  const [tab, setTab] = useState<WebsiteTab>(mode || 'openresty');
  const [nginxTunerModal, setNginxTunerModal] = useState(false);
  const [sharedPort443Modal, setSharedPort443Modal] = useState(false);

  useEffect(() => {
    if (mode) setTab(mode);
  }, [mode]);
  const [openresty, setOpenresty] = useState<OpenRestyStatus | null>(null);
  const [streamSni, setStreamSni] = useState<StreamSniConfig | null>(null);
  const [websites, setWebsites] = useState<PanelWebsite[]>([]);
  const [allWebsites, setAllWebsites] = useState<PanelWebsite[]>([]);
  const [certs, setCerts] = useState<SslCertificateItem[]>([]);
  const [acmeAccounts, setAcmeAccounts] = useState<AcmeAccountItem[]>([]);
  const [dnsProviders, setDnsProviders] = useState<DnsProvider[]>([]);
  const [databases, setDatabases] = useState<PanelDatabaseItem[]>([]);
  const [websiteGroups, setWebsiteGroups] = useState<WebsiteGroup[]>([
    { id: 'grp-default', name: '默认分组', color: '#6366f1' },
  ]);
  const [runtimes, setRuntimes] = useState<RuntimeEnvironmentItem[]>([]);
  const [appTemplates, setAppTemplates] = useState<AppStoreTemplate[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ type: 'success' | 'error' | 'info'; msg: string } | null>(null);

  // OpenResty init config & deploy progress/result modal
  const DEFAULT_OPENRESTY_DIR = '/opt/netpulse/data/openresty';
  const normalizeOpenRestyDir = (raw: string | undefined, installed: boolean): string => {
    const cleaned = (raw || '').trim().replace(/\/+$/, '');
    if (!cleaned) return DEFAULT_OPENRESTY_DIR;
    if (cleaned.startsWith('/opt/netpulse/opt/netpulse/')) {
      return cleaned.replace('/opt/netpulse/opt/netpulse/', '/opt/netpulse/');
    }
    if (!installed && (cleaned === '/data' || cleaned === '/data/openresty')) {
      return DEFAULT_OPENRESTY_DIR;
    }
    return cleaned;
  };
  const [initOpenRestyModal, setInitOpenRestyModal] = useState(false);
  const [orDirPickerField, setOrDirPickerField] = useState<null | 'baseDir' | 'hostMountDir'>(null);
  const [initOrForm, setInitOrForm] = useState({
    httpPort: 80,
    httpsPort: 443,
    baseDir: DEFAULT_OPENRESTY_DIR,
    hostMountDir: DEFAULT_OPENRESTY_DIR,
    image: 'openresty/openresty:alpine',
  });
  const [deployModal, setDeployModal] = useState<{
    open: boolean;
    title: string;
    phase: 'running' | 'success' | 'error';
    summary: string;
    rawOutput: string;
    showRaw: boolean;
  }>({ open: false, title: '', phase: 'running', summary: '', rawOutput: '', showRaw: false });

  // Website Create/Edit modal
  const [siteModalOpen, setSiteModalOpen] = useState(false);
  const [editingSitePaths, setEditingSitePaths] = useState<{ rootDir?: string; confPath?: string }>({});
  const [siteForm, setSiteForm] = useState({
    id: '',
    name: '',
    primaryDomain: '',
    aliasesRaw: '',
    type: 'proxy' as 'proxy' | 'static' | 'redirect',
    enabled: true,
    httpPort: 80,
    httpsEnabled: false,
    httpsPort: 443,
    forceHttps: false,
    http2: true,
    gzip: true,
    websocket: true,
    sslCertId: '',
    proxyPass: 'http://127.0.0.1:8080',
    redirectUrl: '',
    redirectCode: 301,
    indexFiles: 'index.html index.htm',
    remark: '',
  });

  // SSL Modals
  const [sslError, setSslError] = useState<string | null>(null);
  const [sslRefreshing, setSslRefreshing] = useState(false);
  const [acmeAcctModal, setAcmeAcctModal] = useState(false);
  const [acmeAcctNotice, setAcmeAcctNotice] = useState<{
    type: 'success' | 'error';
    msg: string;
    account?: AcmeAccountItem;
  } | null>(null);
  const [showAcmeCreateForm, setShowAcmeCreateForm] = useState(true);
  const [acmeAcctForm, setAcmeAcctForm] = useState({
    name: '',
    email: '',
    provider: 'letsencrypt',
    directoryUrl: '',
    keyAlgorithm: 'ec-384',
    eabKid: '',
    eabHmacKey: '',
    isDefault: true,
  });

  const [issueAcmeModal, setIssueAcmeModal] = useState(false);
  const [issueAcmeError, setIssueAcmeError] = useState('');
  const [issueAcmeLog, setIssueAcmeLog] = useState('');
  const [uploadCertError, setUploadCertError] = useState('');
  const [selfSignedError, setSelfSignedError] = useState('');
  const [issueAcmeForm, setIssueAcmeForm] = useState({
    name: '',
    domainsRaw: '',
    acmeAccountId: '',
    challengeType: 'dns' as 'dns' | 'http',
    dnsProviderId: '',
    webrootNodeId: nodeId,
    webrootPath: '/opt/netpulse/data/openresty/sites',
    keyAlgorithm: 'ec-384',
    renewBeforeDays: 30,
  });

  const [uploadCertModal, setUploadCertModal] = useState(false);
  const [uploadCertForm, setUploadCertForm] = useState({
    name: '',
    certPem: '',
    keyPem: '',
  });

  const [selfSignedModal, setSelfSignedModal] = useState(false);
  const [selfSignedForm, setSelfSignedForm] = useState({
    name: '',
    domainsRaw: '',
    keyAlgorithm: 'ec-384',
    days: 365,
  });

  const [exportPemModal, setExportPemModal] = useState<{
    primaryDomain: string;
    certPem: string;
    keyPem: string;
  } | null>(null);

  // Database Modals
  const [dbDiscoverModal, setDbDiscoverModal] = useState(false);
  const [discoveredDbs, setDiscoveredDbs] = useState<DiscoveredDbContainer[]>([]);
  const [dbModalOpen, setDbModalOpen] = useState(false);
  const [editingDb, setEditingDb] = useState<PanelDatabaseItem | null>(null);
  const [dbForm, setDbForm] = useState({
    name: '',
    engine: 'mysql',
    mode: 'docker',
    nodeId,
    containerName: '',
    host: '127.0.0.1',
    port: 3306,
    username: 'root',
    password: '',
    defaultDatabase: '',
    filePath: '',
    charset: 'utf8mb4',
    notes: '',
  });

  const [schemaDb, setSchemaDb] = useState<PanelDatabaseItem | null>(null);
  const [schemas, setSchemas] = useState<Array<{ name: string; size?: string; tables?: number }>>([]);
  const [newSchemaName, setNewSchemaName] = useState('');
  const [newSchemaCharset, setNewSchemaCharset] = useState('utf8mb4');

  const [queryDb, setQueryDb] = useState<PanelDatabaseItem | null>(null);
  const [queryDatabase, setQueryDatabase] = useState('');
  const [queryText, setQueryText] = useState('');
  const [queryResult, setQueryResult] = useState<{
    ok?: boolean;
    columns?: string[];
    rows?: string[][];
    output?: string;
    rowCount?: number;
    durationMs?: number;
    error?: string;
  } | null>(null);

  const notify = (type: 'success' | 'error' | 'info', msg: string) => {
    setFeedback({ type, msg });
  };

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [orRes, sniRes, siteRes, allSiteRes, grpRes, rtRes, appRes, certRes, acmeRes, dbRes, dnsRes] = await Promise.all([
        apiRequest<{ status: OpenRestyStatus }>(`/api/panel/openresty?nodeId=${encodeURIComponent(nodeId)}`).catch(() => ({
          status: null as unknown as OpenRestyStatus,
        })),
        apiRequest<{ config: StreamSniConfig }>(`/api/panel/openresty/stream?nodeId=${encodeURIComponent(nodeId)}`).catch(() => ({
          config: null as unknown as StreamSniConfig,
        })),
        apiRequest<{ websites: PanelWebsite[] }>(`/api/panel/websites?nodeId=${encodeURIComponent(nodeId)}`).catch(() => ({
          websites: [],
        })),
        apiRequest<{ websites: PanelWebsite[] }>('/api/panel/websites/all').catch(() => ({ websites: [] })),
        apiRequest<{ groups: WebsiteGroup[] }>('/api/panel/website-groups').catch(() => ({
          groups: [{ id: 'grp-default', name: '默认分组', color: '#6366f1' }],
        })),
        apiRequest<{ runtimes: RuntimeEnvironmentItem[] }>(`/api/panel/runtimes?nodeId=${encodeURIComponent(nodeId)}`).catch(() => ({
          runtimes: [],
        })),
        apiRequest<{ templates: AppStoreTemplate[] }>('/api/panel/appstore').catch(() => ({
          templates: [],
        })),
        apiRequest<{ certificates: SslCertificateItem[] }>('/api/panel/ssl/certificates').then((r) => ({
          ok: true as const,
          certificates: Array.isArray(r.certificates) ? r.certificates : [],
        })).catch((err) => ({
          ok: false as const,
          error: err instanceof Error ? err.message : '加载 SSL 证书列表失败',
          certificates: [] as SslCertificateItem[],
        })),
        apiRequest<{ accounts: AcmeAccountItem[] }>('/api/panel/ssl/accounts').then((r) => ({
          ok: true as const,
          accounts: Array.isArray(r.accounts) ? r.accounts : [],
        })).catch((err) => ({
          ok: false as const,
          error: err instanceof Error ? err.message : '加载 ACME 账号失败',
          accounts: [] as AcmeAccountItem[],
        })),
        apiRequest<{ databases: PanelDatabaseItem[] }>(`/api/panel/databases?nodeId=${encodeURIComponent(nodeId)}`).catch(() => ({
          databases: [],
        })),
        apiRequest<DnsProvider[]>('/api/dns/providers').catch(() => []),
      ]);
      setOpenresty(orRes.status || null);
      setStreamSni(sniRes.config || null);
      if (orRes.status) {
        const installed = Boolean(orRes.status.installed);
        const resolvedBase = normalizeOpenRestyDir(
          orRes.status.baseDir || orRes.status.suggestedBaseDir,
          installed
        );
        const rawHost =
          orRes.status.hostMountDir ||
          (orRes.status.hostDataDir ? `${orRes.status.hostDataDir.replace(/\/$/, '')}/openresty` : '');
        const resolvedHost = normalizeOpenRestyDir(rawHost || resolvedBase, installed);
        setInitOrForm((prev) => ({
          ...prev,
          httpPort: orRes.status.httpPort || prev.httpPort,
          httpsPort: orRes.status.httpsPort || prev.httpsPort,
          baseDir: resolvedBase,
          hostMountDir: resolvedHost,
          image: orRes.status.image || prev.image,
        }));
      }
      setWebsites(siteRes.websites || []);
      setAllWebsites(allSiteRes.websites || siteRes.websites || []);
      setWebsiteGroups(grpRes.groups?.length ? grpRes.groups : [{ id: 'grp-default', name: '默认分组', color: '#6366f1' }]);
      setRuntimes(rtRes.runtimes || []);
      setAppTemplates(appRes.templates || []);
      if (certRes.ok) {
        setCerts(certRes.certificates);
        setSslError(null);
      } else {
        setSslError(certRes.error);
      }
      if (acmeRes.ok) {
        setAcmeAccounts(acmeRes.accounts);
      }
      setDatabases(dbRes.databases || []);
      setDnsProviders(Array.isArray(dnsRes) ? dnsRes : []);
    } catch (e: any) {
      notify('error', e?.message || '加载面板数据失败');
    } finally {
      setLoading(false);
    }
  }, [nodeId]);

  const refreshSslData = useCallback(async (silent = false) => {
    if (!silent) setSslRefreshing(true);
    try {
      const [certRes, acmeRes] = await Promise.all([
        apiRequest<{ certificates: SslCertificateItem[] }>('/api/panel/ssl/certificates'),
        apiRequest<{ accounts: AcmeAccountItem[] }>('/api/panel/ssl/accounts'),
      ]);
      setCerts(Array.isArray(certRes.certificates) ? certRes.certificates : []);
      setAcmeAccounts(Array.isArray(acmeRes.accounts) ? acmeRes.accounts : []);
      setSslError(null);
    } catch (e: any) {
      setSslError(e?.message || '刷新 SSL 证书与 ACME 账号列表失败');
      if (!silent) {
        notify('error', e?.message || '刷新 SSL 列表失败');
      }
    } finally {
      if (!silent) setSslRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  useEffect(() => {
    if (tab === 'ssl') {
      void refreshSslData(true);
    }
  }, [tab, refreshSslData]);

  // ==================== OpenResty & Websites ====================

  const openInitOpenRestyModal = () => {
    const installed = Boolean(openresty?.installed);
    const base = normalizeOpenRestyDir(
      openresty?.baseDir || openresty?.suggestedBaseDir,
      installed
    );
    const rawHost =
      openresty?.hostMountDir ||
      (openresty?.hostDataDir && base.startsWith((openresty.dataDir || '/opt/netpulse/data').replace(/\/$/, '') + '/')
        ? `${openresty.hostDataDir.replace(/\/$/, '')}${base.slice((openresty.dataDir || '/opt/netpulse/data').replace(/\/$/, '').length)}`
        : base);
    const guessedHost = normalizeOpenRestyDir(rawHost, installed);
    setInitOrForm({
      httpPort: openresty?.httpPort || 80,
      httpsPort: openresty?.httpsPort || 443,
      baseDir: base,
      hostMountDir: guessedHost,
      image: openresty?.image || 'openresty/openresty:alpine',
    });
    setInitOpenRestyModal(true);
  };

  const formatDeployLog = (raw: string): string => {
    if (!raw) return '';
    // Strip ANSI escape codes and split on CR/LF
    const cleaned = raw.replace(/\x1b\[[0-9;]*[A-Za-z]/g, '');
    const tokens = cleaned
      .replace(/(\[=*>?\s*\]\s*[\d.]+[kMGT]?B\/[\d.]+[kMGT]?B\s+[a-f0-9]+\s+(?:Downloading|Extracting|Verifying Checksum))/g, '\n$1\n')
      .replace(/\s+(Container\s+\S+\s+(?:Creating|Created|Starting|Started|Stopping|Stopped|Removing|Removed|Recreate|Recreated|Healthy|Running))/g, '\n$1')
      .replace(/\s+([a-zA-Z0-9._-]+\s+(?:Pulling|Pulled))/g, '\n$1')
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);

    const out: string[] = [];
    const lastLayerIdx = new Map<string, number>();
    for (const line of tokens) {
      const layerMatch = line.match(/\b([a-f0-9]{10,12})\b\s+(Downloading|Extracting|Pull complete|Waiting|Verifying Checksum|Download complete)/i);
      const isBar = line.includes('[===') || /\[[=>\s]+\]/.test(line);
      if (layerMatch) {
        const layerId = layerMatch[1];
        const compact = `${layerId} ${layerMatch[2]}`;
        const prevIdx = lastLayerIdx.get(layerId);
        if (prevIdx !== undefined) {
          out[prevIdx] = compact;
        } else {
          lastLayerIdx.set(layerId, out.length);
          out.push(compact);
        }
        continue;
      }
      if (isBar) continue;
      if (out[out.length - 1] !== line) out.push(line);
    }
    return out.join('\n').trim() || cleaned.trim();
  };

  const handleInitOpenResty = async () => {
    const isRebuild = Boolean(openresty?.installed);
    const title = isRebuild ? '重建 / 调整 OpenResty' : '安装 OpenResty（Host 网络）';
    setInitOpenRestyModal(false);
    setDeployModal({
      open: true,
      title,
      phase: 'running',
      summary: '正在创建目录、生成配置并拉取启动容器，首次拉取镜像可能需要数十秒…',
      rawOutput: '',
      showRaw: false,
    });
    setBusy('init-or');
    try {
      const res = await apiRequest<{ output?: string; error?: string; message?: string }>('/api/panel/openresty/init', {
        method: 'POST',
        body: JSON.stringify({
          nodeId,
          httpPort: Number(initOrForm.httpPort) || 80,
          httpsPort: Number(initOrForm.httpsPort) || 443,
          baseDir: initOrForm.baseDir.trim(),
          hostMountDir: initOrForm.hostMountDir.trim(),
          image: initOrForm.image.trim(),
        }),
      });
      const rawOut = res.output || res.message || '';
      setDeployModal({
        open: true,
        title,
        phase: 'success',
        summary: isRebuild ? 'OpenResty 配置已重建并成功启动' : 'OpenResty 已成功安装并启动（Host 网络模式）',
        rawOutput: rawOut,
        showRaw: false,
      });
      notify('success', isRebuild ? 'OpenResty 已重建并启动' : 'OpenResty 安装并启动成功');
      await loadData();
    } catch (e: any) {
      const errMsg = e?.message || 'OpenResty 初始化失败';
      setDeployModal({
        open: true,
        title,
        phase: 'error',
        summary: errMsg,
        rawOutput: errMsg,
        showRaw: false,
      });
      notify('error', isRebuild ? 'OpenResty 重建失败，请查看弹窗详情' : 'OpenResty 安装失败，请查看弹窗详情');
    } finally {
      setBusy(null);
    }
  };

  const handleReloadOpenResty = async () => {
    setBusy('reload-or');
    try {
      const res = await apiRequest<{ output?: string }>(
        `/api/panel/openresty/reload?nodeId=${encodeURIComponent(nodeId)}`,
        { method: 'POST', body: JSON.stringify({ nodeId }) }
      );
      notify('success', res.output || 'OpenResty 配置已热重载');
    } catch (e: any) {
      notify('error', e?.message || '热重载失败');
    } finally {
      setBusy(null);
    }
  };

  const openSiteModal = (site?: PanelWebsite) => {
    const baseDir = openresty?.baseDir || openresty?.paths?.baseDir || '/opt/netpulse/data/openresty';
    if (site) {
      setEditingSitePaths({
        rootDir: site.rootDir || `${baseDir}/sites/${site.primaryDomain}`,
        confPath: site.confPath || `${baseDir}/conf/sites/${site.primaryDomain}.conf`,
      });
      setSiteForm({
        id: site.id,
        name: site.name,
        primaryDomain: site.primaryDomain,
        aliasesRaw: (site.aliases || []).join(', '),
        type: (site.type === 'static' || site.type === 'redirect' ? site.type : 'proxy'),
        enabled: site.enabled,
        httpPort: site.httpPort || 80,
        httpsEnabled: site.httpsEnabled,
        httpsPort: site.httpsPort || 443,
        forceHttps: site.forceHttps,
        http2: site.http2,
        gzip: site.gzip,
        websocket: site.websocket,
        sslCertId: site.sslCertId || '',
        proxyPass: site.proxyPass || 'http://127.0.0.1:8080',
        redirectUrl: site.redirectUrl || '',
        redirectCode: site.redirectCode || 301,
        indexFiles: site.indexFiles || 'index.html index.htm',
        remark: site.remark || '',
      });
    } else {
      setEditingSitePaths({});
      setSiteForm({
        id: '',
        name: '',
        primaryDomain: '',
        aliasesRaw: '',
        type: 'proxy',
        enabled: true,
        httpPort: 80,
        httpsEnabled: false,
        httpsPort: 443,
        forceHttps: false,
        http2: true,
        gzip: true,
        websocket: true,
        sslCertId: '',
        proxyPass: 'http://127.0.0.1:8080',
        redirectUrl: '',
        redirectCode: 301,
        indexFiles: 'index.html index.htm',
        remark: '',
      });
    }
    setSiteModalOpen(true);
  };

  const openPopupFiles = (dirPath: string, filePath?: string) => {
    if (onOpenFloatingFiles) {
      onOpenFloatingFiles(dirPath, filePath);
    } else {
      onOpenPathInFiles(dirPath);
    }
  };

  const handleSaveWebsite = async () => {
    setBusy('save-site');
    try {
      const aliases = siteForm.aliasesRaw
        .split(/[\s,;]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await apiRequest<{ output?: string }>('/api/panel/websites', {
        method: 'POST',
        body: JSON.stringify({
          id: siteForm.id || undefined,
          nodeId,
          name: siteForm.name.trim() || siteForm.primaryDomain.trim(),
          primaryDomain: siteForm.primaryDomain.trim(),
          aliases,
          type: siteForm.type,
          enabled: siteForm.enabled,
          httpPort: Number(siteForm.httpPort) || 80,
          httpsEnabled: siteForm.httpsEnabled,
          httpsPort: Number(siteForm.httpsPort) || 443,
          forceHttps: siteForm.forceHttps,
          http2: siteForm.http2,
          gzip: siteForm.gzip,
          websocket: siteForm.websocket,
          sslCertId: siteForm.sslCertId,
          proxyPass: siteForm.proxyPass.trim(),
          redirectUrl: siteForm.redirectUrl.trim(),
          redirectCode: Number(siteForm.redirectCode) || 301,
          indexFiles: siteForm.indexFiles.trim(),
          remark: siteForm.remark.trim(),
        }),
      });
      notify('success', res.output || '站点配置已写入并热重载 OpenResty');
      setSiteModalOpen(false);
      await loadData();
    } catch (e: any) {
      notify('error', e?.message || '保存站点失败');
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
      notify('success', site.enabled ? `已停用 ${site.primaryDomain}` : `已启用 ${site.primaryDomain}`);
      await loadData();
    } catch (e: any) {
      notify('error', e?.message || '切换站点状态失败');
    } finally {
      setBusy(null);
    }
  };

  const handleDeleteWebsite = async (site: PanelWebsite) => {
    if (!(await confirm(`确认删除站点「${site.primaryDomain}」及其 Nginx 配置文件？`))) return;
    setBusy(`del-site-${site.id}`);
    try {
      await apiRequest(`/api/panel/websites/${encodeURIComponent(site.id)}`, { method: 'DELETE' });
      notify('success', `已删除站点 ${site.primaryDomain}`);
      await loadData();
    } catch (e: any) {
      notify('error', e?.message || '删除站点失败');
    } finally {
      setBusy(null);
    }
  };

  // ==================== SSL & ACME ====================

  const upsertCertLocal = (cert?: SslCertificateItem | null) => {
    if (!cert || !cert.id) return;
    setCerts((prev) => {
      const idx = prev.findIndex((c) => c.id === cert.id);
      if (idx >= 0) {
        const next = [...prev];
        next[idx] = cert;
        return next;
      }
      return [cert, ...prev];
    });
    setSslError(null);
  };

  const closeAcmeAcctModal = () => {
    setAcmeAcctModal(false);
    setAcmeAcctNotice(null);
    setShowAcmeCreateForm(true);
  };

  const openAcmeAcctModal = () => {
    setAcmeAcctNotice(null);
    setShowAcmeCreateForm(true);
    setAcmeAcctModal(true);
  };

  const handleCreateAcmeAccount = async () => {
    const email = acmeAcctForm.email.trim();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      const msg = '请输入有效的 ACME 联系邮箱';
      setAcmeAcctNotice({ type: 'error', msg });
      notify('error', msg);
      return;
    }
    if (acmeAcctForm.provider === 'custom' && !acmeAcctForm.directoryUrl.trim().startsWith('https://')) {
      const msg = '自定义 ACME CA 必须提供有效的 https:// Directory URL';
      setAcmeAcctNotice({ type: 'error', msg });
      notify('error', msg);
      return;
    }

    setBusy('create-acme-acct');
    setAcmeAcctNotice(null);
    try {
      const res = await apiRequest<{ account?: AcmeAccountItem }>('/api/panel/ssl/accounts', {
        method: 'POST',
        body: JSON.stringify({
          ...acmeAcctForm,
          email,
          directoryUrl: acmeAcctForm.directoryUrl.trim(),
          eabKid: acmeAcctForm.eabKid.trim(),
          eabHmacKey: acmeAcctForm.eabHmacKey.trim(),
        }),
      });
      const created = res?.account;
      if (created) {
        setAcmeAccounts((prev) => {
          const base = created.isDefault ? prev.map((a) => ({ ...a, isDefault: false })) : prev;
          return [...base.filter((a) => a.id !== created.id), created];
        });
        setIssueAcmeForm((prev) => ({
          ...prev,
          acmeAccountId: created.isDefault || !prev.acmeAccountId ? created.id : prev.acmeAccountId,
        }));
      }
      const successMsg = created?.lastError
        ? `ACME 账号「${created.email}」已保存，但 acme.sh 注册提示异常：${created.lastError}`
        : `ACME 账号「${created?.email || email}」注册成功，已可关闭窗口或立即申请 SSL 证书`;
      notify('success', successMsg);
      setAcmeAcctNotice({ type: 'success', msg: successMsg, account: created });
      setShowAcmeCreateForm(false);
      setAcmeAcctForm({
        name: '',
        email: '',
        provider: 'letsencrypt',
        directoryUrl: '',
        keyAlgorithm: 'ec-384',
        eabKid: '',
        eabHmacKey: '',
        isDefault: false,
      });
      await refreshSslData(true);
    } catch (e: any) {
      const msg = e?.message || '创建 ACME 账号失败';
      setAcmeAcctNotice({ type: 'error', msg });
      notify('error', msg);
    } finally {
      setBusy(null);
    }
  };

  const handleDeleteAcmeAccount = async (acc: AcmeAccountItem) => {
    if (!(await confirm(`确认删除 ACME 账号「${acc.email}」？`))) return;
    setBusy(`del-acme-${acc.id}`);
    try {
      await apiRequest(`/api/panel/ssl/accounts/${encodeURIComponent(acc.id)}`, { method: 'DELETE' });
      setAcmeAccounts((prev) => prev.filter((a) => a.id !== acc.id));
      notify('success', '已删除 ACME 账号');
      await refreshSslData(true);
    } catch (e: any) {
      const msg = e?.message || '删除失败';
      setAcmeAcctNotice({ type: 'error', msg });
      notify('error', msg);
    } finally {
      setBusy(null);
    }
  };

  const handleIssueAcme = async () => {
    const domains = issueAcmeForm.domainsRaw
      .split(/[\n,\s;]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (domains.length === 0) {
      setIssueAcmeError('请填写至少一个有效域名（如 example.com）');
      return;
    }
    setBusy('issue-acme');
    setIssueAcmeError('');
    setIssueAcmeLog('');
    try {
      const res = await apiRequest<{ certificate?: SslCertificateItem }>('/api/panel/ssl/certificates/acme', {
        method: 'POST',
        body: JSON.stringify({
          name: issueAcmeForm.name.trim(),
          domains,
          acmeAccountId: issueAcmeForm.acmeAccountId,
          challengeType: issueAcmeForm.challengeType,
          dnsProviderId: issueAcmeForm.challengeType === 'dns' ? issueAcmeForm.dnsProviderId : '',
          webrootNodeId: issueAcmeForm.challengeType === 'http' ? issueAcmeForm.webrootNodeId : '',
          webrootPath: issueAcmeForm.challengeType === 'http' ? issueAcmeForm.webrootPath : '',
          keyAlgorithm: issueAcmeForm.keyAlgorithm,
          autoRenew: true,
          renewBeforeDays: Number(issueAcmeForm.renewBeforeDays) || 30,
          autoPushOnRenew: true,
        }),
      });
      upsertCertLocal(res?.certificate);
      notify('success', `ACME 证书 ${res?.certificate?.primaryDomain || domains[0]} 签发成功`);
      setIssueAcmeModal(false);
      setIssueAcmeForm((prev) => ({ ...prev, name: '', domainsRaw: '' }));
      await refreshSslData(true);
    } catch (e: any) {
      const msg = e?.message || 'ACME 签发失败';
      const detailLog = String(e?.payload?.lastLog || e?.payload?.certificate?.lastLog || '').trim();
      setIssueAcmeError(msg);
      setIssueAcmeLog(detailLog);
      notify('error', msg);
    } finally {
      setBusy(null);
    }
  };

  const handleUploadCert = async () => {
    if (!uploadCertForm.certPem.trim() || !uploadCertForm.keyPem.trim()) {
      setUploadCertError('请填写 Fullchain 证书 PEM 和私钥 PEM');
      return;
    }
    setBusy('upload-cert');
    setUploadCertError('');
    try {
      const res = await apiRequest<{ certificate?: SslCertificateItem }>('/api/panel/ssl/certificates/upload', {
        method: 'POST',
        body: JSON.stringify(uploadCertForm),
      });
      upsertCertLocal(res?.certificate);
      notify('success', '自定义 PEM 证书已上传并加密存储');
      setUploadCertModal(false);
      setUploadCertForm({ name: '', certPem: '', keyPem: '' });
      await refreshSslData(true);
    } catch (e: any) {
      const msg = e?.message || '上传证书失败';
      setUploadCertError(msg);
      notify('error', msg);
    } finally {
      setBusy(null);
    }
  };

  const handleCreateSelfSigned = async () => {
    const domains = selfSignedForm.domainsRaw
      .split(/[\n,\s;]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (domains.length === 0) {
      setSelfSignedError('请填写至少一个域名或 IP 地址');
      return;
    }
    setBusy('self-signed');
    setSelfSignedError('');
    try {
      const res = await apiRequest<{ certificate?: SslCertificateItem }>('/api/panel/ssl/certificates/self-signed', {
        method: 'POST',
        body: JSON.stringify({
          name: selfSignedForm.name.trim(),
          domains,
          keyAlgorithm: selfSignedForm.keyAlgorithm,
          days: Number(selfSignedForm.days) || 365,
        }),
      });
      upsertCertLocal(res?.certificate);
      notify('success', '自签名 X.509 证书生成成功');
      setSelfSignedModal(false);
      setSelfSignedForm((prev) => ({ ...prev, name: '', domainsRaw: '' }));
      await refreshSslData(true);
    } catch (e: any) {
      const msg = e?.message || '生成失败';
      setSelfSignedError(msg);
      notify('error', msg);
    } finally {
      setBusy(null);
    }
  };

  const handleRenewCert = async (cert: SslCertificateItem) => {
    setBusy(`renew-${cert.id}`);
    try {
      const res = await apiRequest<{ certificate?: SslCertificateItem }>(
        `/api/panel/ssl/certificates/${encodeURIComponent(cert.id)}/renew`,
        {
          method: 'POST',
          body: JSON.stringify({ force: true }),
        }
      );
      if (res?.certificate) upsertCertLocal(res.certificate);
      notify('success', `证书 ${cert.primaryDomain} 续签成功`);
      await refreshSslData(true);
    } catch (e: any) {
      notify('error', e?.message || '续签失败');
    } finally {
      setBusy(null);
    }
  };

  const handleExportPem = async (cert: SslCertificateItem) => {
    setBusy(`export-${cert.id}`);
    try {
      const res = await apiRequest<{ primaryDomain: string; certPem: string; keyPem: string }>(
        `/api/panel/ssl/certificates/${encodeURIComponent(cert.id)}/pem`
      );
      setExportPemModal(res);
    } catch (e: any) {
      notify('error', e?.message || '导出 PEM 失败');
    } finally {
      setBusy(null);
    }
  };

  const handleDeleteCert = async (cert: SslCertificateItem) => {
    if (!(await confirm(`确认删除托管证书「${cert.primaryDomain || cert.name}」？`))) return;
    setBusy(`del-cert-${cert.id}`);
    try {
      await apiRequest(`/api/panel/ssl/certificates/${encodeURIComponent(cert.id)}`, { method: 'DELETE' });
      setCerts((prev) => prev.filter((c) => c.id !== cert.id));
      notify('success', '证书已删除');
      await refreshSslData(true);
    } catch (e: any) {
      notify('error', e?.message || '删除失败');
    } finally {
      setBusy(null);
    }
  };

  const handleScanNodeCerts = async () => {
    setBusy('scan-ssl');
    try {
      const res = await apiRequest<{ found?: any[]; discovered?: any[]; importedCount?: number; message?: string }>('/api/panel/ssl/scan', {
        method: 'POST',
        body: JSON.stringify({ nodeId, autoImport: true }),
      });
      const count = res.found?.length ?? res.discovered?.length ?? 0;
      notify('success', res.message || `节点扫描完成：发现 ${count} 张证书，自动纳管 ${res.importedCount || 0} 张`);
      await refreshSslData(true);
    } catch (e: any) {
      notify('error', e?.message || '扫描节点证书失败');
    } finally {
      setBusy(null);
    }
  };

  // ==================== Databases ====================

  const handleDiscoverDbs = async () => {
    setBusy('discover-db');
    setDbDiscoverModal(true);
    try {
      const res = await apiRequest<{ containers: DiscoveredDbContainer[] }>(
        `/api/panel/databases/discover?nodeId=${encodeURIComponent(nodeId)}`
      );
      setDiscoveredDbs(res.containers || []);
    } catch (e: any) {
      notify('error', e?.message || '扫描数据库容器失败');
    } finally {
      setBusy(null);
    }
  };

  const openDbModal = (db?: PanelDatabaseItem, presetContainer?: DiscoveredDbContainer) => {
    if (db) {
      setEditingDb(db);
      setDbForm({
        name: db.name,
        engine: db.engine,
        mode: db.mode || 'docker',
        nodeId: db.nodeId || nodeId,
        containerName: db.containerName || '',
        host: db.host || '127.0.0.1',
        port: db.port || 3306,
        username: db.username || '',
        password: '',
        defaultDatabase: db.database || '',
        filePath: db.filePath || '',
        charset: 'utf8mb4',
        notes: db.remark || '',
      });
    } else if (presetContainer) {
      setEditingDb(null);
      setDbForm({
        name: presetContainer.containerName,
        engine: presetContainer.engine,
        mode: 'docker',
        nodeId,
        containerName: presetContainer.containerName,
        host: '127.0.0.1',
        port: presetContainer.port || 3306,
        username: presetContainer.engine === 'postgresql' ? 'postgres' : presetContainer.engine === 'redis' ? '' : 'root',
        password: '',
        defaultDatabase: '',
        filePath: '',
        charset: 'utf8mb4',
        notes: `Docker 镜像: ${presetContainer.image}`,
      });
      setDbDiscoverModal(false);
    } else {
      setEditingDb(null);
      setDbForm({
        name: '',
        engine: 'mysql',
        mode: 'docker',
        nodeId,
        containerName: '',
        host: '127.0.0.1',
        port: 3306,
        username: 'root',
        password: '',
        defaultDatabase: '',
        filePath: '',
        charset: 'utf8mb4',
        notes: '',
      });
    }
    setDbModalOpen(true);
  };

  const handleSaveDb = async () => {
    setBusy('save-db');
    try {
      const payload: Record<string, any> = {
        name: dbForm.name.trim(),
        engine: dbForm.engine,
        mode: dbForm.mode,
        nodeId: dbForm.nodeId || nodeId,
        containerName: dbForm.containerName.trim(),
        host: dbForm.host.trim(),
        port: Number(dbForm.port) || 3306,
        username: dbForm.username.trim(),
        defaultDatabase: dbForm.defaultDatabase.trim(),
        filePath: dbForm.filePath.trim(),
        charset: dbForm.charset.trim(),
        notes: dbForm.notes.trim(),
      };
      if (dbForm.password) payload.password = dbForm.password;
      if (editingDb) {
        await apiRequest(`/api/panel/databases/${encodeURIComponent(editingDb.id)}`, {
          method: 'PUT',
          body: JSON.stringify(payload),
        });
        notify('success', '数据库实例已更新');
      } else {
        await apiRequest('/api/panel/databases', {
          method: 'POST',
          body: JSON.stringify(payload),
        });
        notify('success', '数据库实例已创建');
      }
      setDbModalOpen(false);
      await loadData();
    } catch (e: any) {
      notify('error', e?.message || '保存数据库失败');
    } finally {
      setBusy(null);
    }
  };

  const handleDeleteDb = async (db: PanelDatabaseItem) => {
    if (!(await confirm(`确认移除数据库纳管记录「${db.name}」？（不会删除实际数据）`))) return;
    setBusy(`del-db-${db.id}`);
    try {
      await apiRequest(`/api/panel/databases/${encodeURIComponent(db.id)}`, { method: 'DELETE' });
      notify('success', '已移除数据库记录');
      await loadData();
    } catch (e: any) {
      notify('error', e?.message || '删除失败');
    } finally {
      setBusy(null);
    }
  };

  const handleTestDb = async (db: PanelDatabaseItem) => {
    setBusy(`test-db-${db.id}`);
    try {
      const res = await apiRequest<{ ok?: boolean; version?: string; latencyMs?: number; message?: string }>(
        `/api/panel/databases/${encodeURIComponent(db.id)}/test`,
        { method: 'POST' }
      );
      notify(
        res.ok ? 'success' : 'error',
        res.ok
          ? `${db.name} 连接正常 (${res.version || db.engine} · ${res.latencyMs ?? 0}ms)`
          : res.message || '连接失败'
      );
      await loadData();
    } catch (e: any) {
      notify('error', e?.message || '连接测试失败');
    } finally {
      setBusy(null);
    }
  };

  const handleOpenSchemas = async (db: PanelDatabaseItem) => {
    setSchemaDb(db);
    setSchemas([]);
    setNewSchemaName('');
    setBusy(`schemas-${db.id}`);
    try {
      const res = await apiRequest<{ schemas?: Array<{ name: string; size?: string; tables?: number }> }>(
        `/api/panel/databases/${encodeURIComponent(db.id)}/schemas`
      );
      setSchemas(res.schemas || []);
    } catch (e: any) {
      notify('error', e?.message || '获取库列表失败');
    } finally {
      setBusy(null);
    }
  };

  const handleCreateSchema = async () => {
    if (!schemaDb || !newSchemaName.trim()) return;
    setBusy('create-schema');
    try {
      await apiRequest(`/api/panel/databases/${encodeURIComponent(schemaDb.id)}/schemas`, {
        method: 'POST',
        body: JSON.stringify({ name: newSchemaName.trim(), charset: newSchemaCharset }),
      });
      notify('success', `已创建数据库 ${newSchemaName.trim()}`);
      setNewSchemaName('');
      await handleOpenSchemas(schemaDb);
    } catch (e: any) {
      notify('error', e?.message || '创建库失败');
    } finally {
      setBusy(null);
    }
  };

  const handleOpenQuery = (db: PanelDatabaseItem) => {
    setQueryDb(db);
    setQueryDatabase(db.database || '');
    setQueryText(
      db.engine === 'redis'
        ? 'INFO server'
        : db.engine === 'postgresql'
        ? 'SELECT version(), current_database();'
        : db.engine === 'mongodb'
        ? 'db.runCommand({ ping: 1 })'
        : 'SHOW DATABASES;'
    );
    setQueryResult(null);
  };

  const handleRunQuery = async () => {
    if (!queryDb || !queryText.trim()) return;
    setBusy('run-query');
    try {
      const res = await apiRequest<any>(`/api/panel/databases/${encodeURIComponent(queryDb.id)}/query`, {
        method: 'POST',
        body: JSON.stringify({ query: queryText, database: queryDatabase.trim() }),
      });
      setQueryResult(res);
    } catch (e: any) {
      setQueryResult({ ok: false, error: e?.message || '查询失败' });
    } finally {
      setBusy(null);
    }
  };

  const handleBackupDb = async (db: PanelDatabaseItem) => {
    setBusy(`backup-db-${db.id}`);
    try {
      const res = await apiRequest<{ archive?: { filename?: string; sizeBytes?: number } }>(
        `/api/panel/databases/${encodeURIComponent(db.id)}/backup`,
        {
          method: 'POST',
          body: JSON.stringify({ targetDatabase: db.database || '' }),
        }
      );
      notify('success', `备份完成：${res.archive?.filename || '已归档至备份中心'}`);
    } catch (e: any) {
      notify('error', e?.message || '备份失败');
    } finally {
      setBusy(null);
    }
  };

  const copyText = (text: string, label: string) => {
    navigator.clipboard?.writeText(text);
    notify('success', `已复制${label}`);
  };

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-900 dark:text-white tracking-tight">
            {tab === 'openresty'
              ? '网站与 OpenResty 网关'
              : tab === 'databases'
              ? '数据库管理与 SQL 控制台'
              : 'SSL / ACME 证书中心'}
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400 mt-0.5">
            {tab === 'openresty'
              ? 'Host 网络单目录 OpenResty 反代、静态站点与 301/302 重定向管理，支持弹出窗口直接编辑 Nginx 配置'
              : tab === 'databases'
              ? '自动发现宿主机 Docker 数据库容器，支持 MySQL / PostgreSQL / Redis / MongoDB 纳管、库表查询与一键备份'
              : '支持复用 DNS 凭据自动完成 ACME DNS-01 / HTTP-01 泛域名签发续签、自签名证书与一键推送部署'}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select
            value={nodeId}
            onChange={(e) => onChangeNode(e.target.value)}
            className="px-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-200"
          >
            {nodes.map((n) => (
              <option key={n.id} value={n.id}>
                节点: {n.name}
              </option>
            ))}
          </select>
          <button
            onClick={() => void loadData()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            刷新
          </button>
        </div>
      </div>

      <FloatingNotice
        message={feedback?.msg}
        type={feedback?.type || 'info'}
        onClose={() => setFeedback(null)}
        onViewDetail={
          feedback
            ? () =>
                setDeployModal({
                  open: true,
                  title: '执行输出详情',
                  phase: feedback.type === 'error' ? 'error' : 'success',
                  summary: feedback.type === 'error' ? '操作返回错误' : '操作已完成',
                  rawOutput: feedback.msg,
                  showRaw: false,
                })
            : undefined
        }
      />

      {/* Tabs (shown only when PanelView is not pinned to a dedicated top-level mode) */}
      {!mode && (
        <div className="flex flex-wrap items-center gap-1 border-b border-slate-200 dark:border-slate-800">
          {[
            { id: 'openresty' as const, label: `OpenResty 网站 (${websites.length})`, icon: Globe },
            { id: 'databases' as const, label: `数据库管理 (${databases.length})`, icon: Database },
            { id: 'ssl' as const, label: `SSL / ACME 证书 (${certs.length})`, icon: Shield },
          ].map((item) => {
            const Icon = item.icon;
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setTab(item.id)}
                className={`inline-flex items-center gap-1.5 px-3.5 py-2.5 text-sm font-medium border-b-2 transition-colors ${
                  active
                    ? 'border-indigo-600 text-indigo-600 dark:text-indigo-400 dark:border-indigo-400'
                    : 'border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                <Icon className="w-4 h-4" />
                {item.label}
              </button>
            );
          })}
        </div>
      )}

      {/* ==================== TAB 1: OPENRESTY & WEBSITES ==================== */}
      {tab === 'openresty' && (
        <WebsitesView
          nodeId={nodeId}
          loading={loading}
          openresty={openresty}
          streamSni={streamSni}
          websites={websites}
          groups={websiteGroups}
          certs={certs}
          acmeAccounts={acmeAccounts}
          dnsProviders={dnsProviders}
          databases={databases}
          runtimes={runtimes}
          appTemplates={appTemplates}
          busy={busy}
          setBusy={setBusy}
          onReloadData={loadData}
          onNotify={notify}
          onOpenPopupFiles={openPopupFiles}
          onOpenInitOpenResty={openInitOpenRestyModal}
          onOpenNginxTuner={() => setNginxTunerModal(true)}
          onOpenSharedPort443={() => setSharedPort443Modal(true)}
          onReloadOpenResty={handleReloadOpenResty}
          onNavigate={onNavigate}
        />
      )}

      {/* ==================== TAB 2: SSL / ACME CERTIFICATES ==================== */}
      {tab === 'ssl' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <button
                onClick={openAcmeAcctModal}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800"
              >
                <KeyRound className="w-3.5 h-3.5" />
                ACME 账号 ({acmeAccounts.length})
              </button>
              <button
                onClick={() => void refreshSslData(false)}
                disabled={sslRefreshing || loading}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${sslRefreshing || loading ? 'animate-spin' : ''}`} />
                刷新列表
              </button>
              <button
                onClick={handleScanNodeCerts}
                disabled={busy === 'scan-ssl'}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800"
              >
                <Search className="w-3.5 h-3.5" />
                扫描并纳管节点证书
              </button>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                onClick={() => {
                  setSelfSignedError('');
                  setSelfSignedModal(true);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800"
              >
                <Sparkles className="w-3.5 h-3.5" /> 自签名证书
              </button>
              <button
                onClick={() => {
                  setUploadCertError('');
                  setUploadCertModal(true);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800"
              >
                <Upload className="w-3.5 h-3.5" /> 上传 PEM
              </button>
              <button
                onClick={() => {
                  setIssueAcmeError('');
                  setIssueAcmeLog('');
                  setIssueAcmeForm((prev) => ({
                    ...prev,
                    acmeAccountId: prev.acmeAccountId || acmeAccounts.find((a) => a.isDefault)?.id || acmeAccounts[0]?.id || '',
                    dnsProviderId: prev.dnsProviderId || dnsProviders[0]?.id || '',
                    webrootNodeId: nodeId,
                  }));
                  setIssueAcmeModal(true);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500"
              >
                <Plus className="w-3.5 h-3.5" /> 申请 ACME 证书
              </button>
            </div>
          </div>

          {sslError && (
            <div className="rounded-lg border border-rose-200 dark:border-rose-900/70 bg-rose-50 dark:bg-rose-950/30 px-4 py-3 flex flex-wrap items-center justify-between gap-2 text-xs text-rose-700 dark:text-rose-300">
              <span>{sslError}</span>
              <button
                onClick={() => void refreshSslData(false)}
                className="px-2.5 py-1 rounded-md border border-rose-300 dark:border-rose-800 bg-white dark:bg-slate-900 hover:bg-rose-50 dark:hover:bg-rose-950/50 font-medium"
              >
                重试刷新
              </button>
            </div>
          )}

          {certs.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-300 dark:border-slate-700 p-10 sm:p-12 text-center space-y-3">
              <Shield className="w-8 h-8 text-slate-400 mx-auto" />
              <p className="text-sm font-medium text-slate-700 dark:text-slate-300">
                {sslError ? '暂无法获取托管 SSL 证书列表' : '暂无托管 SSL 证书'}
              </p>
              <p className="text-xs text-slate-500 max-w-xl mx-auto leading-relaxed">
                {acmeAccounts.length > 0
                  ? `已注册 ${acmeAccounts.length} 个 ACME 账号（账号本身不会自动生成证书）。请点击「申请 ACME 证书」开始签发，或通过自签名 / 上传 PEM 添加证书。`
                  : '支持复用 DNS 服务商凭据自动完成 ACME DNS-01 泛域名签发、纯 Go 自签名或上传 PEM，并一键部署到 OpenResty / 面板 HTTPS'}
              </p>
              <div className="pt-1 flex flex-wrap items-center justify-center gap-2">
                {acmeAccounts.length === 0 ? (
                  <button
                    onClick={openAcmeAcctModal}
                    className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800"
                  >
                    <KeyRound className="w-3.5 h-3.5" /> 先注册 ACME 账号
                  </button>
                ) : (
                  <button
                    onClick={() => {
                      setIssueAcmeError('');
                      setIssueAcmeLog('');
                      setIssueAcmeForm((prev) => ({
                        ...prev,
                        acmeAccountId: prev.acmeAccountId || acmeAccounts.find((a) => a.isDefault)?.id || acmeAccounts[0]?.id || '',
                        dnsProviderId: prev.dnsProviderId || dnsProviders[0]?.id || '',
                        webrootNodeId: nodeId,
                      }));
                      setIssueAcmeModal(true);
                    }}
                    className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500"
                  >
                    <Plus className="w-3.5 h-3.5" /> 立即申请 ACME 证书
                  </button>
                )}
                <button
                  onClick={() => void refreshSslData(false)}
                  disabled={sslRefreshing}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${sslRefreshing ? 'animate-spin' : ''}`} /> 刷新列表
                </button>
              </div>
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-3">
              {certs.map((cert) => (
                <div
                  key={cert.id}
                  className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-4 space-y-2.5"
                >
                  <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono font-semibold text-sm text-slate-900 dark:text-white">
                          {cert.primaryDomain || cert.name}
                        </span>
                        <span className="text-xs font-mono text-slate-500">
                          [{cert.source || 'acme'} · {cert.keyAlgorithm || 'EC-256'}]
                        </span>
                        <span
                          className={`text-xs font-medium ${
                            (cert.daysRemaining ?? 99) <= 7
                              ? 'text-rose-600 dark:text-rose-400'
                              : (cert.daysRemaining ?? 99) <= 30
                              ? 'text-amber-600 dark:text-amber-400'
                              : 'text-emerald-600 dark:text-emerald-400'
                          }`}
                        >
                          ● {cert.status || 'valid'}
                          {typeof cert.daysRemaining === 'number' ? ` · 剩余 ${cert.daysRemaining} 天` : ''}
                        </span>
                      </div>
                      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-500 dark:text-slate-400 mt-1 font-mono">
                        <span>覆盖域名: {(cert.domains || []).join(', ')}</span>
                        <span>签发者: {cert.issuer || '-'}</span>
                        <span>到期: {cert.validTo || cert.notAfter || '-'}</span>
                      </div>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <button
                        onClick={() => handleRenewCert(cert)}
                        disabled={busy === `renew-${cert.id}`}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
                      >
                        <RefreshCw className={`w-3 h-3 ${busy === `renew-${cert.id}` ? 'animate-spin' : ''}`} />
                        续签
                      </button>
                      <button
                        onClick={() => handleExportPem(cert)}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
                      >
                        <Download className="w-3 h-3" /> PEM
                      </button>
                      <button
                        onClick={() => handleDeleteCert(cert)}
                        className="p-1.5 rounded-md border border-slate-200 dark:border-slate-700 text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/30"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                  {cert.lastError && (
                    <div className="text-xs font-mono text-rose-600 dark:text-rose-400 bg-rose-50 dark:bg-rose-950/30 rounded px-2.5 py-1.5 space-y-1.5">
                      <div>{cert.lastError}</div>
                      {cert.status === 'failed' && cert.lastLog && (
                        <details className="pt-1 border-t border-rose-200/70 dark:border-rose-900/60">
                          <summary className="cursor-pointer select-none text-[11px] font-sans text-rose-700 dark:text-rose-300 hover:underline">
                            查看失败日志
                          </summary>
                          <pre className="mt-1.5 max-h-48 overflow-auto whitespace-pre-wrap break-all text-[11px] leading-relaxed text-rose-800 dark:text-rose-200 bg-white/70 dark:bg-slate-950/50 rounded p-2">
                            {cert.lastLog}
                          </pre>
                        </details>
                      )}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* ==================== TAB 3: DATABASES ==================== */}
      {tab === 'databases' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-xs text-slate-500 dark:text-slate-400">
              支持 MySQL / MariaDB / PostgreSQL / Redis / SQLite / MongoDB（Docker 容器直连、远程实例或本地文件），支持在线 Schema、SQL 执行与一键逻辑备份。
            </p>
            <div className="flex items-center gap-2">
              <button
                onClick={handleDiscoverDbs}
                disabled={busy === 'discover-db'}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800"
              >
                <Search className="w-3.5 h-3.5" /> 自动发现容器数据库
              </button>
              <button
                onClick={() => openDbModal()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500"
              >
                <Plus className="w-3.5 h-3.5" /> 新增数据库
              </button>
            </div>
          </div>

          {databases.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-300 dark:border-slate-700 p-12 text-center">
              <Database className="w-8 h-8 text-slate-400 mx-auto mb-2" />
              <p className="text-sm font-medium text-slate-700 dark:text-slate-300">尚未纳管数据库实例</p>
              <p className="text-xs text-slate-500 mt-1">点击「自动发现容器数据库」扫描宿主机运行中的数据库容器，或手动添加连接</p>
            </div>
          ) : (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              {databases.map((db) => (
                <div
                  key={db.id}
                  className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-4 space-y-3"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-semibold text-sm text-slate-900 dark:text-white">{db.name}</span>
                        <span className="text-xs font-mono uppercase text-indigo-600 dark:text-indigo-400">
                          {db.engine}
                        </span>
                        <span className="text-xs font-mono text-slate-500">({db.mode || 'docker'})</span>
                        <span
                          className={`text-xs ${
                            db.status === 'online'
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : db.status === 'error'
                              ? 'text-rose-600 dark:text-rose-400'
                              : 'text-slate-400'
                          }`}
                        >
                          ● {db.status || 'untested'}
                        </span>
                      </div>
                      <div className="text-xs font-mono text-slate-500 mt-1">
                        {db.mode === 'docker'
                          ? `容器: ${db.containerName} · 端口: ${db.port}`
                          : db.mode === 'local_file'
                          ? `文件: ${db.filePath}`
                          : `${db.host}:${db.port}`}
                        {db.version ? ` · v${db.version}` : ''}
                      </div>
                    </div>
                    <div className="flex items-center gap-1">
                      <button
                        onClick={() => openDbModal(db)}
                        className="p-1.5 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
                      >
                        <Edit3 className="w-3.5 h-3.5" />
                      </button>
                      <button
                        onClick={() => handleDeleteDb(db)}
                        className="p-1.5 rounded border border-slate-200 dark:border-slate-700 text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/30"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                  {db.lastError && (
                    <div className="text-xs font-mono text-rose-600 dark:text-rose-400 bg-rose-50 dark:bg-rose-950/30 rounded px-2.5 py-1.5">
                      {db.lastError}
                    </div>
                  )}
                  <div className="flex flex-wrap items-center gap-1.5 pt-2 border-t border-slate-100 dark:border-slate-800">
                    <button
                      onClick={() => handleTestDb(db)}
                      disabled={busy === `test-db-${db.id}`}
                      className="inline-flex items-center gap-1 px-2.5 py-1 text-xs rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
                    >
                      <CheckCircle2 className="w-3.5 h-3.5" /> 测试连接
                    </button>
                    <button
                      onClick={() => handleOpenSchemas(db)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 text-xs rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
                    >
                      <Layers className="w-3.5 h-3.5" /> 库 / Schema
                    </button>
                    <button
                      onClick={() => handleOpenQuery(db)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 text-xs rounded border border-indigo-200 dark:border-indigo-800 text-indigo-600 dark:text-indigo-400 hover:bg-indigo-50 dark:hover:bg-indigo-950/40"
                    >
                      <Terminal className="w-3.5 h-3.5" /> 查询台
                    </button>
                    <button
                      onClick={() => handleBackupDb(db)}
                      disabled={busy === `backup-db-${db.id}`}
                      className="inline-flex items-center gap-1 px-2.5 py-1 text-xs rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
                    >
                      <HardDrive className="w-3.5 h-3.5" /> 立即备份
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* ==================== MODAL: INIT OPENRESTY ==================== */}
      {initOpenRestyModal && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 w-full max-w-lg p-5 space-y-4 text-xs">
            <div className="flex items-center justify-between">
              <h3 className="font-semibold text-sm text-slate-900 dark:text-white flex items-center gap-1.5">
                <span>{openresty?.installed ? '重建 / 调整 OpenResty（Host 网络）' : '安装 OpenResty（Host 网络模式）'}</span>
                <HelpTip text="OpenResty 将以 Host 网络模式运行并自动生成 docker-compose.yml 与 nginx.conf，统一将配置、证书、网站与日志存放在 /opt/netpulse/data/openresty 目录下。" />
              </h3>
              <button onClick={() => setInitOpenRestyModal(false)} className="text-slate-400 hover:text-slate-600 dark:hover:text-slate-200">
                <X className="w-4 h-4" />
              </button>
            </div>

            <div
              className={`rounded-lg border px-3 py-2.5 space-y-1.5 ${
                openresty?.dockerPermissionOk === false
                  ? 'border-amber-300 dark:border-amber-900 bg-amber-50/70 dark:bg-amber-950/30 text-amber-800 dark:text-amber-200'
                  : 'border-emerald-200 dark:border-emerald-900 bg-emerald-50/70 dark:bg-emerald-950/20 text-emerald-800 dark:text-emerald-200'
              }`}
            >
              <div className="flex items-center justify-between gap-2 font-medium">
                <span className="inline-flex items-center gap-1.5">
                  {openresty?.dockerPermissionOk === false ? (
                    <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                  ) : (
                    <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                  )}
                  {openresty?.dockerPermissionOk === false
                    ? '宿主机 Docker 权限检测未通过'
                    : `宿主机 Docker 权限正常${openresty?.dockerVersion ? `（v${openresty.dockerVersion}）` : ''}`}
                </span>
                <button
                  type="button"
                  onClick={() => void loadData()}
                  className="text-[11px] underline shrink-0"
                >
                  重新检测
                </button>
              </div>
              {openresty?.dockerPermissionOk === false && (
                <ol className="list-decimal list-inside space-y-0.5 text-[11px] text-slate-700 dark:text-slate-200">
                  {(openresty.dockerFixSteps || []).map((step, idx) => (
                    <li key={idx}>{step}</li>
                  ))}
                </ol>
              )}
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="flex items-center gap-1 text-slate-500 mb-1">
                  <span>HTTP 端口</span>
                  <HelpTip text="默认 80。Host 网络模式下直接监听宿主机该端口，请确保未被其他服务占用且防火墙已放行。" />
                </label>
                <input
                  type="number"
                  value={initOrForm.httpPort}
                  onChange={(e) => setInitOrForm({ ...initOrForm, httpPort: Number(e.target.value) })}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
              <div>
                <label className="flex items-center gap-1 text-slate-500 mb-1">
                  <span>HTTPS 端口</span>
                  <HelpTip align="right" text="默认 443。若启用共用 443（SNI）分流，OpenResty 会在 443 统一接收并分发 TLS 流量。" />
                </label>
                <input
                  type="number"
                  value={initOrForm.httpsPort}
                  onChange={(e) => setInitOrForm({ ...initOrForm, httpsPort: Number(e.target.value) })}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
            </div>
            <div>
              <div className="flex items-center justify-between gap-2 mb-1">
                <label className="flex items-center gap-1 text-slate-500">
                  <span>OpenResty 统一目录</span>
                  <HelpTip text="推荐统一使用 /opt/netpulse/data/openresty，内部会自动创建 conf、certs、sites、logs 子目录与 docker-compose.yml；通常无需修改。" />
                </label>
                {initOrForm.baseDir.trim() !== DEFAULT_OPENRESTY_DIR && (
                  <button
                    type="button"
                    onClick={() =>
                      setInitOrForm((prev) => ({
                        ...prev,
                        baseDir: DEFAULT_OPENRESTY_DIR,
                        hostMountDir: DEFAULT_OPENRESTY_DIR,
                      }))
                    }
                    className="text-[11px] text-blue-600 dark:text-blue-400 hover:underline shrink-0"
                  >
                    恢复默认
                  </button>
                )}
              </div>
              <div className="flex items-center gap-2">
                <input
                  value={initOrForm.baseDir}
                  onChange={(e) => setInitOrForm({ ...initOrForm, baseDir: e.target.value })}
                  placeholder={DEFAULT_OPENRESTY_DIR}
                  className="flex-1 min-w-0 px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
                <button
                  type="button"
                  onClick={() => setOrDirPickerField('baseDir')}
                  className="h-[34px] px-2.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 inline-flex items-center gap-1 shrink-0"
                  title="浏览并选择目录"
                >
                  <FolderOpen className="w-3.5 h-3.5" />
                  选择
                </button>
              </div>
              <p className="text-[11px] text-slate-400 mt-1">
                默认值：<span className="font-mono">{DEFAULT_OPENRESTY_DIR}</span>（存放 conf/、certs/、sites/、logs/ 与 docker-compose.yml）。
              </p>
            </div>
            <div>
              <div className="flex items-center justify-between gap-2 mb-1">
                <label className="flex items-center gap-1 text-slate-500">
                  <span>宿主机真实挂载路径</span>
                  <HelpTip text="标准 1:1 挂载（如 - /opt/netpulse:/opt/netpulse）时与上方统一目录完全一致，保持默认 /opt/netpulse/data/openresty 即可；仅当 NetPulse 容器内路径与宿主机路径不同（非 1:1 挂载）时才需要改成宿主机上的真实路径。" />
                </label>
                {initOrForm.hostMountDir.trim() !== initOrForm.baseDir.trim() && (
                  <button
                    type="button"
                    onClick={() => setInitOrForm((prev) => ({ ...prev, hostMountDir: prev.baseDir }))}
                    className="text-[11px] text-blue-600 dark:text-blue-400 hover:underline shrink-0"
                  >
                    与上方一致
                  </button>
                )}
              </div>
              <div className="flex items-center gap-2">
                <input
                  value={initOrForm.hostMountDir}
                  onChange={(e) => setInitOrForm({ ...initOrForm, hostMountDir: e.target.value })}
                  placeholder={DEFAULT_OPENRESTY_DIR}
                  className="flex-1 min-w-0 px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
                <button
                  type="button"
                  onClick={() => setOrDirPickerField('hostMountDir')}
                  className="h-[34px] px-2.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 inline-flex items-center gap-1 shrink-0"
                  title="浏览并选择宿主机挂载目录"
                >
                  <FolderOpen className="w-3.5 h-3.5" />
                  选择
                </button>
              </div>
              <p className="text-[11px] text-slate-400 mt-1">
                默认与上方一致（<span className="font-mono">{DEFAULT_OPENRESTY_DIR}</span>）；仅非 1:1 目录挂载时需更改，Compose 会把该宿主机路径分卷挂载至容器内 <span className="font-mono">{DEFAULT_OPENRESTY_DIR}</span>（conf/certs 只读）。
              </p>
            </div>
            <div>
              <label className="flex items-center gap-1 text-slate-500 mb-1">
                <span>容器镜像</span>
                <HelpTip text="默认使用官方 openresty/openresty:alpine；如需国内镜像加速或固定版本，可在此填写完整镜像标签。" />
              </label>
              <input
                value={initOrForm.image}
                onChange={(e) => setInitOrForm({ ...initOrForm, image: e.target.value })}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
              />
            </div>
            <div className="flex justify-end gap-2">
              <button
                onClick={() => setInitOpenRestyModal(false)}
                className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700"
              >
                取消
              </button>
              <button
                onClick={handleInitOpenResty}
                disabled={busy === 'init-or' || openresty?.dockerPermissionOk === false}
                className="px-4 py-1.5 font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500 disabled:opacity-50 disabled:cursor-not-allowed"
              >
                {busy === 'init-or' ? '部署中...' : openresty?.installed ? '确认重建' : '确认安装并启动'}
              </button>
            </div>
          </div>
        </div>
      )}

      <DirPickerModal
        open={orDirPickerField !== null}
        nodeId={nodeId}
        mode="dir"
        title={orDirPickerField === 'hostMountDir' ? '选择宿主机真实挂载路径' : '选择 OpenResty 统一目录'}
        initialPath={
          orDirPickerField === 'hostMountDir'
            ? initOrForm.hostMountDir || DEFAULT_OPENRESTY_DIR
            : initOrForm.baseDir || DEFAULT_OPENRESTY_DIR
        }
        onClose={() => setOrDirPickerField(null)}
        onSelectDir={(dirPath) => {
          if (orDirPickerField === 'baseDir') {
            setInitOrForm((prev) => ({
              ...prev,
              baseDir: dirPath,
              hostMountDir: prev.hostMountDir === prev.baseDir || !prev.hostMountDir ? dirPath : prev.hostMountDir,
            }));
          } else if (orDirPickerField === 'hostMountDir') {
            setInitOrForm((prev) => ({ ...prev, hostMountDir: dirPath }));
          }
        }}
      />

      {/* ==================== MODAL: OPENRESTY DEPLOY PROGRESS / RESULT ==================== */}
      {deployModal.open && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 w-full max-w-2xl shadow-2xl overflow-hidden text-xs">
            <div className="flex items-center justify-between px-5 py-3.5 border-b border-slate-200 dark:border-slate-800">
              <div className="flex items-center gap-2 font-semibold text-sm text-slate-900 dark:text-white">
                {deployModal.phase === 'running' && (
                  <RefreshCw className="w-4 h-4 text-indigo-500 animate-spin shrink-0" />
                )}
                {deployModal.phase === 'success' && (
                  <CheckCircle2 className="w-4 h-4 text-emerald-500 shrink-0" />
                )}
                {deployModal.phase === 'error' && (
                  <AlertTriangle className="w-4 h-4 text-rose-500 shrink-0" />
                )}
                <span>{deployModal.title}</span>
              </div>
              {deployModal.phase !== 'running' && (
                <button
                  type="button"
                  onClick={() => setDeployModal((prev) => ({ ...prev, open: false }))}
                  className="text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
                  aria-label="关闭弹窗"
                >
                  <X className="w-4 h-4" />
                </button>
              )}
            </div>

            <div className="p-5 space-y-3">
              <div
                className={`rounded-lg border px-3.5 py-2.5 text-xs ${
                  deployModal.phase === 'success'
                    ? 'border-emerald-200 dark:border-emerald-900/70 bg-emerald-50/70 dark:bg-emerald-950/30 text-emerald-800 dark:text-emerald-200'
                    : deployModal.phase === 'error'
                    ? 'border-rose-200 dark:border-rose-900/70 bg-rose-50/70 dark:bg-rose-950/30 text-rose-800 dark:text-rose-200'
                    : 'border-indigo-200 dark:border-indigo-900/70 bg-indigo-50/60 dark:bg-indigo-950/25 text-indigo-800 dark:text-indigo-200'
                }`}
              >
                {deployModal.summary}
              </div>

              {deployModal.phase === 'running' ? (
                <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 px-4 py-8 text-center space-y-2">
                  <RefreshCw className="w-5 h-5 text-indigo-500 animate-spin mx-auto" />
                  <p className="text-slate-600 dark:text-slate-300 font-medium">正在执行 Docker Compose 部署…</p>
                  <p className="text-[11px] text-slate-400">
                    正在创建 <span className="font-mono">{initOrForm.baseDir}</span> 目录结构、写入 nginx.conf 并启动容器，请勿关闭页面。
                  </p>
                </div>
              ) : deployModal.rawOutput ? (
                <div className="space-y-2">
                  <div className="flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
                    <span>{deployModal.showRaw ? '原始部署日志' : '精简部署摘要'}</span>
                    <div className="flex items-center gap-3">
                      <button
                        type="button"
                        onClick={() => setDeployModal((prev) => ({ ...prev, showRaw: !prev.showRaw }))}
                        className="hover:text-slate-800 dark:hover:text-slate-200 underline"
                      >
                        {deployModal.showRaw ? '显示精简摘要' : '查看原始日志'}
                      </button>
                      <button
                        type="button"
                        onClick={() => copyText(deployModal.rawOutput, '部署日志')}
                        className="inline-flex items-center gap-1 hover:text-slate-800 dark:hover:text-slate-200"
                      >
                        <Copy className="w-3 h-3" /> 复制
                      </button>
                    </div>
                  </div>
                  <pre className="rounded-lg border border-slate-800 bg-slate-950 text-slate-100 p-3.5 text-[11px] leading-relaxed font-mono max-h-72 overflow-y-auto overflow-x-auto whitespace-pre-wrap break-all">
                    {deployModal.showRaw ? deployModal.rawOutput : formatDeployLog(deployModal.rawOutput)}
                  </pre>
                </div>
              ) : null}
            </div>

            <div className="flex items-center justify-end gap-2 px-5 py-3 border-t border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/40">
              {deployModal.phase === 'error' && (
                <button
                  type="button"
                  onClick={() => {
                    setDeployModal((prev) => ({ ...prev, open: false }));
                    setInitOpenRestyModal(true);
                  }}
                  className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-white dark:hover:bg-slate-800"
                >
                  返回修改配置
                </button>
              )}
              <button
                type="button"
                disabled={deployModal.phase === 'running'}
                onClick={() => setDeployModal((prev) => ({ ...prev, open: false }))}
                className="px-4 py-1.5 font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500 disabled:opacity-50"
              >
                {deployModal.phase === 'running' ? '部署中…' : '完成'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ==================== MODAL: WEBSITE CREATE / EDIT ==================== */}
      {siteModalOpen && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 w-full max-w-xl max-h-[90vh] flex flex-col text-xs">
            <div className="flex items-center justify-between px-5 py-3.5 border-b border-slate-200 dark:border-slate-800">
              <h3 className="font-semibold text-sm text-slate-900 dark:text-white">
                {siteForm.id ? '编辑网站配置' : '新建 OpenResty 网站'}
              </h3>
              <button onClick={() => setSiteModalOpen(false)} className="text-slate-400">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-5 space-y-3 overflow-y-auto flex-1">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-500 mb-1">主域名</label>
                  <input
                    value={siteForm.primaryDomain}
                    onChange={(e) => setSiteForm({ ...siteForm, primaryDomain: e.target.value })}
                    placeholder="app.example.com"
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-slate-500 mb-1">站点类型</label>
                  <select
                    value={siteForm.type}
                    onChange={(e) =>
                      setSiteForm({ ...siteForm, type: e.target.value as 'proxy' | 'static' | 'redirect' })
                    }
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  >
                    <option value="proxy">反向代理 (Reverse Proxy)</option>
                    <option value="static">静态站点 (Static Files)</option>
                    <option value="redirect">域名重定向 (301 / 302)</option>
                  </select>
                </div>
              </div>
              <div>
                <label className="block text-slate-500 mb-1">附加域名 / 别名 (空格或逗号分隔)</label>
                <input
                  value={siteForm.aliasesRaw}
                  onChange={(e) => setSiteForm({ ...siteForm, aliasesRaw: e.target.value })}
                  placeholder="www.example.com"
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>

              {siteForm.type === 'proxy' && (
                <div>
                  <label className="block text-slate-500 mb-1">反代上游地址 (proxy_pass)</label>
                  <input
                    value={siteForm.proxyPass}
                    onChange={(e) => setSiteForm({ ...siteForm, proxyPass: e.target.value })}
                    placeholder="http://127.0.0.1:8080"
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
              )}
              {siteForm.type === 'redirect' && (
                <div className="grid grid-cols-3 gap-3">
                  <div className="col-span-2">
                    <label className="block text-slate-500 mb-1">目标跳转 URL</label>
                    <input
                      value={siteForm.redirectUrl}
                      onChange={(e) => setSiteForm({ ...siteForm, redirectUrl: e.target.value })}
                      placeholder="https://target.example.com"
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    />
                  </div>
                  <div>
                    <label className="block text-slate-500 mb-1">状态码</label>
                    <select
                      value={siteForm.redirectCode}
                      onChange={(e) => setSiteForm({ ...siteForm, redirectCode: Number(e.target.value) })}
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                    >
                      <option value={301}>301 永久</option>
                      <option value={302}>302 临时</option>
                    </select>
                  </div>
                </div>
              )}
              {siteForm.type === 'static' && (
                <div>
                  <label className="block text-slate-500 mb-1">默认索引文件</label>
                  <input
                    value={siteForm.indexFiles}
                    onChange={(e) => setSiteForm({ ...siteForm, indexFiles: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
              )}

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-500 mb-1">关联托管 SSL 证书</label>
                  <select
                    value={siteForm.sslCertId}
                    onChange={(e) =>
                      setSiteForm({
                        ...siteForm,
                        sslCertId: e.target.value,
                        httpsEnabled: e.target.value ? true : siteForm.httpsEnabled,
                      })
                    }
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  >
                    <option value="">不绑定证书</option>
                    {certs.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.primaryDomain || c.name} ({c.daysRemaining ?? '?'}天)
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-slate-500 mb-1">备注</label>
                  <input
                    value={siteForm.remark}
                    onChange={(e) => setSiteForm({ ...siteForm, remark: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  />
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-4 pt-1">
                <label className="inline-flex items-center gap-1.5">
                  <input
                    type="checkbox"
                    checked={siteForm.httpsEnabled}
                    onChange={(e) => setSiteForm({ ...siteForm, httpsEnabled: e.target.checked })}
                  />
                  启用 HTTPS
                </label>
                <label className="inline-flex items-center gap-1.5">
                  <input
                    type="checkbox"
                    checked={siteForm.forceHttps}
                    onChange={(e) => setSiteForm({ ...siteForm, forceHttps: e.target.checked })}
                  />
                  HTTP 强制跳转 HTTPS
                </label>
                <label className="inline-flex items-center gap-1.5">
                  <input
                    type="checkbox"
                    checked={siteForm.http2}
                    onChange={(e) => setSiteForm({ ...siteForm, http2: e.target.checked })}
                  />
                  HTTP/2
                </label>
                <label className="inline-flex items-center gap-1.5">
                  <input
                    type="checkbox"
                    checked={siteForm.gzip}
                    onChange={(e) => setSiteForm({ ...siteForm, gzip: e.target.checked })}
                  />
                  Gzip
                </label>
                <label className="inline-flex items-center gap-1.5">
                  <input
                    type="checkbox"
                    checked={siteForm.websocket}
                    onChange={(e) => setSiteForm({ ...siteForm, websocket: e.target.checked })}
                  />
                  WebSocket 透传
                </label>
              </div>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2 px-5 py-3 border-t border-slate-200 dark:border-slate-800">
              <div className="flex flex-wrap items-center gap-1.5">
                {(() => {
                  const base = openresty?.baseDir || openresty?.paths?.baseDir || '/opt/netpulse/data/openresty';
                  const domain = siteForm.primaryDomain.trim();
                  const targetRoot = editingSitePaths.rootDir || (domain ? `${base}/sites/${domain}` : `${base}/sites`);
                  const targetConf = editingSitePaths.confPath || (domain ? `${base}/conf/sites/${domain}.conf` : `${base}/conf/nginx.conf`);
                  const confDir = targetConf.slice(0, targetConf.lastIndexOf('/')) || `${base}/conf`;
                  return (
                    <>
                      <button
                        type="button"
                        onClick={() => openPopupFiles(targetRoot)}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200"
                        title="在独立悬浮窗口中操作站点目录"
                      >
                        <FolderOpen className="w-3.5 h-3.5" />
                        弹出目录
                      </button>
                      <button
                        type="button"
                        onClick={() => openPopupFiles(confDir, targetConf)}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200"
                        title="在独立悬浮窗口中直接编辑 Nginx 配置文件"
                      >
                        <FileCode2 className="w-3.5 h-3.5" />
                        弹出编辑 Nginx 配置
                      </button>
                    </>
                  );
                })()}
              </div>
              <div className="flex items-center gap-2">
                <button
                  onClick={() => setSiteModalOpen(false)}
                  className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700"
                >
                  取消
                </button>
                <button
                  onClick={handleSaveWebsite}
                  disabled={busy === 'save-site'}
                  className="px-4 py-1.5 font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500"
                >
                  保存并重载
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* ==================== MODAL: ACME ACCOUNTS ==================== */}
      {acmeAcctModal && (
        <div
          className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4"
          onClick={closeAcmeAcctModal}
        >
          <div
            className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 w-full max-w-2xl max-h-[85vh] flex flex-col text-xs"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between px-5 py-3.5 border-b border-slate-200 dark:border-slate-800">
              <h3 className="font-semibold text-sm text-slate-900 dark:text-white">
                ACME CA 账号管理 ({acmeAccounts.length})
              </h3>
              <button
                onClick={closeAcmeAcctModal}
                aria-label="关闭窗口"
                className="p-1 rounded text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-5 space-y-4 overflow-y-auto flex-1">
              {acmeAcctNotice && acmeAcctNotice.type === 'success' && (
                <div className="rounded-lg border border-emerald-200 dark:border-emerald-900/70 bg-emerald-50 dark:bg-emerald-950/30 p-4 space-y-3">
                  <div className="flex items-start gap-2.5 text-emerald-800 dark:text-emerald-200">
                    <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
                    <div className="space-y-1 min-w-0">
                      <div className="font-semibold text-xs">ACME 账号注册成功</div>
                      <p className="text-xs leading-relaxed break-words">{acmeAcctNotice.msg}</p>
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center justify-end gap-2 pt-1">
                    <button
                      onClick={() => {
                        setAcmeAcctNotice(null);
                        setShowAcmeCreateForm(true);
                      }}
                      className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
                    >
                      继续新增账号
                    </button>
                    <button
                      onClick={closeAcmeAcctModal}
                      className="px-3 py-1.5 rounded-lg border border-emerald-300 dark:border-emerald-800 bg-white dark:bg-slate-900 text-emerald-700 dark:text-emerald-300 hover:bg-emerald-50 dark:hover:bg-emerald-950/40 font-medium"
                    >
                      关闭窗口
                    </button>
                    <button
                      onClick={() => {
                        const targetId = acmeAcctNotice.account?.id || acmeAccounts.find((a) => a.isDefault)?.id || acmeAccounts[0]?.id || '';
                        closeAcmeAcctModal();
                        setIssueAcmeError('');
                        setIssueAcmeLog('');
                        setIssueAcmeForm((prev) => ({
                          ...prev,
                          acmeAccountId: targetId,
                          dnsProviderId: prev.dnsProviderId || dnsProviders[0]?.id || '',
                          webrootNodeId: nodeId,
                        }));
                        setIssueAcmeModal(true);
                      }}
                      className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-indigo-600 text-white hover:bg-indigo-500 font-medium"
                    >
                      <Plus className="w-3.5 h-3.5" /> 立即申请 ACME 证书
                    </button>
                  </div>
                </div>
              )}

              {acmeAcctNotice && acmeAcctNotice.type === 'error' && (
                <div className="rounded-lg border border-rose-200 dark:border-rose-900/70 bg-rose-50 dark:bg-rose-950/30 px-3.5 py-2.5 flex items-start gap-2 text-rose-700 dark:text-rose-300">
                  <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                  <span className="leading-relaxed">{acmeAcctNotice.msg}</span>
                </div>
              )}

              {acmeAccounts.length > 0 && (
                <div className="border border-slate-200 dark:border-slate-800 rounded-lg divide-y divide-slate-200 dark:divide-slate-800">
                  {acmeAccounts.map((acc) => {
                    const legacyAcc = acc as AcmeAccountItem & { ca?: string; keyType?: string };
                    return (
                      <div key={acc.id} className="flex items-start justify-between gap-3 px-3.5 py-2.5">
                        <div className="min-w-0">
                          <div className="font-medium text-slate-900 dark:text-white flex flex-wrap items-center gap-2">
                            <span>{acc.name || `${acc.provider || legacyAcc.ca || 'acme'} (${acc.email})`}</span>
                            {acc.isDefault && <span className="text-indigo-600 dark:text-indigo-400">(默认)</span>}
                            <span
                              className={`text-[11px] font-mono ${
                                acc.status === 'pending' || acc.lastError
                                  ? 'text-amber-600 dark:text-amber-400'
                                  : 'text-emerald-600 dark:text-emerald-400'
                              }`}
                            >
                              ● {acc.status || 'active'}
                            </span>
                          </div>
                          <div className="font-mono text-slate-500 mt-0.5 break-all">
                            {acc.provider || legacyAcc.ca || 'letsencrypt'} · {acc.email} · {acc.keyAlgorithm || legacyAcc.keyType || 'ec-256'}
                          </div>
                          {acc.lastError && (
                            <div className="mt-1 text-[11px] font-mono text-amber-600 dark:text-amber-400 break-words">
                              {acc.lastError}
                            </div>
                          )}
                        </div>
                        <button
                          onClick={() => handleDeleteAcmeAccount(acc)}
                          disabled={busy === `del-acme-${acc.id}`}
                          className="text-rose-600 dark:text-rose-400 hover:underline shrink-0 disabled:opacity-50"
                        >
                          删除
                        </button>
                      </div>
                    );
                  })}
                </div>
              )}

              {showAcmeCreateForm ? (
                <div className="border-t border-slate-200 dark:border-slate-800 pt-4 space-y-3">
                  <div className="font-semibold text-slate-900 dark:text-white">新增 ACME 账号</div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label className="block text-slate-500 mb-1">联系邮箱</label>
                      <input
                        value={acmeAcctForm.email}
                        onChange={(e) => setAcmeAcctForm({ ...acmeAcctForm, email: e.target.value })}
                        placeholder="admin@example.com"
                        className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                      />
                    </div>
                    <div>
                      <label className="block text-slate-500 mb-1">CA 服务商</label>
                      <select
                        value={acmeAcctForm.provider}
                        onChange={(e) => setAcmeAcctForm({ ...acmeAcctForm, provider: e.target.value })}
                        className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                      >
                        <option value="letsencrypt">Let&apos;s Encrypt</option>
                        <option value="zerossl">ZeroSSL (自动获取 EAB 或手动填写)</option>
                        <option value="google">Google Trust Services (需 EAB)</option>
                        <option value="buypass">Buypass</option>
                        <option value="letsencrypt_staging">Let&apos;s Encrypt Staging</option>
                        <option value="custom">自定义 ACME Directory</option>
                      </select>
                    </div>
                  </div>
                  {acmeAcctForm.provider === 'zerossl' && (
                    <div className="rounded-lg border border-blue-200 dark:border-blue-900/70 bg-blue-50/70 dark:bg-blue-950/30 px-3 py-2 text-[11px] text-blue-800 dark:text-blue-200 leading-relaxed">
                      ZeroSSL 支持仅填邮箱自动获取免费 EAB 凭据（留空下方 EAB 字段即可）；如已在 ZeroSSL 控制台生成了专用 EAB，也可手动填入。
                    </div>
                  )}
                  {acmeAcctForm.provider === 'custom' && (
                    <div>
                      <label className="block text-slate-500 mb-1">Directory URL</label>
                      <input
                        value={acmeAcctForm.directoryUrl}
                        onChange={(e) => setAcmeAcctForm({ ...acmeAcctForm, directoryUrl: e.target.value })}
                        placeholder="https://..."
                        className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                      />
                    </div>
                  )}
                  {(acmeAcctForm.provider === 'zerossl' || acmeAcctForm.provider === 'google') && (
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div>
                        <label className="block text-slate-500 mb-1">
                          EAB KID {acmeAcctForm.provider === 'zerossl' ? '(选填，留空自动获取)' : ''}
                        </label>
                        <input
                          value={acmeAcctForm.eabKid}
                          onChange={(e) => setAcmeAcctForm({ ...acmeAcctForm, eabKid: e.target.value })}
                          placeholder={acmeAcctForm.provider === 'zerossl' ? '留空自动申请 ZeroSSL EAB' : ''}
                          className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                        />
                      </div>
                      <div>
                        <label className="block text-slate-500 mb-1">
                          EAB HMAC Key {acmeAcctForm.provider === 'zerossl' ? '(选填，留空自动获取)' : ''}
                        </label>
                        <input
                          type="password"
                          value={acmeAcctForm.eabHmacKey}
                          onChange={(e) => setAcmeAcctForm({ ...acmeAcctForm, eabHmacKey: e.target.value })}
                          placeholder={acmeAcctForm.provider === 'zerossl' ? '留空自动申请 ZeroSSL EAB' : ''}
                          className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                        />
                      </div>
                    </div>
                  )}
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <label className="inline-flex items-center gap-1.5">
                      <input
                        type="checkbox"
                        checked={acmeAcctForm.isDefault}
                        onChange={(e) => setAcmeAcctForm({ ...acmeAcctForm, isDefault: e.target.checked })}
                      />
                      设为默认 ACME 账号
                    </label>
                    <button
                      onClick={handleCreateAcmeAccount}
                      disabled={busy === 'create-acme-acct'}
                      className="inline-flex items-center gap-1.5 px-4 py-1.5 font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500 disabled:opacity-60"
                    >
                      {busy === 'create-acme-acct' && <RefreshCw className="w-3.5 h-3.5 animate-spin" />}
                      {busy === 'create-acme-acct' ? '正在注册...' : '注册并保存'}
                    </button>
                  </div>
                </div>
              ) : null}
            </div>
            <div className="flex items-center justify-end gap-2 px-5 py-3 border-t border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 rounded-b-xl">
              <button
                onClick={closeAcmeAcctModal}
                className="px-4 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 font-medium"
              >
                关闭
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ==================== MODAL: ISSUE ACME CERT ==================== */}
      {issueAcmeModal && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 w-full max-w-lg p-5 space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <h3 className="font-semibold text-sm text-slate-900 dark:text-white">申请 ACME 免费证书</h3>
              <button onClick={() => setIssueAcmeModal(false)} className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200">
                <X className="w-4 h-4" />
              </button>
            </div>
            {issueAcmeError && (
              <div className="rounded-lg border border-rose-200 dark:border-rose-900/70 bg-rose-50 dark:bg-rose-950/30 px-3 py-2 text-rose-700 dark:text-rose-300 space-y-1.5">
                <div className="whitespace-pre-wrap break-words">{issueAcmeError}</div>
                {issueAcmeLog && (
                  <details>
                    <summary className="cursor-pointer select-none text-[11px] font-medium hover:underline">
                      查看 acme.sh 详细日志
                    </summary>
                    <pre className="mt-1.5 max-h-40 overflow-auto rounded bg-slate-950/90 text-slate-200 p-2 text-[10px] font-mono whitespace-pre-wrap break-all">
                      {issueAcmeLog}
                    </pre>
                  </details>
                )}
              </div>
            )}
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-950/50 px-3 py-2 text-[11px] text-slate-600 dark:text-slate-400 leading-relaxed">
              签发后的证书会统一保存在「证书夹」中，不绑定死单个网站。在网站 SSL 设置或 NetPulse HTTPS 设置中选择该证书时，将自动关联并同步，续签后也会自动更新。
            </div>
            <div>
              <label className="block text-slate-500 mb-1">域名列表（支持 *.example.com 泛域名，每行或逗号分隔）</label>
              <textarea
                rows={2}
                value={issueAcmeForm.domainsRaw}
                onChange={(e) => setIssueAcmeForm({ ...issueAcmeForm, domainsRaw: e.target.value })}
                placeholder="example.com, *.example.com"
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
              />
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="text-slate-500">ACME 账号（CA 服务商）</label>
                  <button
                    type="button"
                    onClick={() => {
                      setIssueAcmeModal(false);
                      setAcmeAcctForm((prev) => ({ ...prev, provider: 'zerossl' }));
                      openAcmeAcctModal();
                    }}
                    className="text-[11px] text-indigo-600 dark:text-indigo-400 hover:underline"
                  >
                    + 添加 ZeroSSL
                  </button>
                </div>
                <select
                  value={issueAcmeForm.acmeAccountId}
                  onChange={(e) => setIssueAcmeForm({ ...issueAcmeForm, acmeAccountId: e.target.value })}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                >
                  <option value="">使用默认账号</option>
                  {acmeAccounts.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name || a.email} ({a.provider || 'letsencrypt'})
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-slate-500 mb-1">所有权验证方式</label>
                <select
                  value={issueAcmeForm.challengeType}
                  onChange={(e) =>
                    setIssueAcmeForm({ ...issueAcmeForm, challengeType: e.target.value as 'dns' | 'http' })
                  }
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                >
                  <option value="dns">DNS-01 API 自动验证 (推荐，支持泛域名)</option>
                  <option value="http">HTTP-01 文件验证 (需开放 80 端口)</option>
                </select>
              </div>
            </div>
            {issueAcmeForm.challengeType === 'dns' ? (
              <div>
                <label className="block text-slate-500 mb-1">关联 DNS 服务商凭据</label>
                <select
                  value={issueAcmeForm.dnsProviderId}
                  onChange={(e) => setIssueAcmeForm({ ...issueAcmeForm, dnsProviderId: e.target.value })}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                >
                  <option value="">请选择 DNS 服务商...</option>
                  {dnsProviders.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name} ({p.type})
                    </option>
                  ))}
                </select>
              </div>
            ) : (
              <div className="space-y-2 rounded-lg border border-amber-200/80 dark:border-amber-900/60 bg-amber-50/50 dark:bg-amber-950/20 p-3">
                <div className="text-[11px] text-amber-900 dark:text-amber-200 leading-relaxed">
                  <strong>什么是 HTTP-01 验证目录 (Webroot)？</strong> 仅用于在签发/续签时临时写入{' '}
                  <code className="font-mono">/.well-known/acme-challenge/</code> 验证文件，<strong>不是证书存放路径</strong>。保持默认路径时会自动匹配本机同域名 OpenResty 站点根目录（或使用共享 ACME 目录）；如需签发泛域名或远程服务器证书，请改用 DNS-01。
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  <div>
                    <label className="block text-slate-500 mb-1">验证所在节点</label>
                    <select
                      value={issueAcmeForm.webrootNodeId}
                      onChange={(e) => setIssueAcmeForm({ ...issueAcmeForm, webrootNodeId: e.target.value })}
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                    >
                      {nodes.map((n) => (
                        <option key={n.id} value={n.id}>
                          {n.name}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label className="block text-slate-500 mb-1">快速填入网站目录（可选）</label>
                    <select
                      value=""
                      onChange={(e) => {
                        const site = allWebsites.find((w) => w.id === e.target.value);
                        if (site) {
                          setIssueAcmeForm((prev) => ({
                            ...prev,
                            webrootNodeId: site.nodeId || prev.webrootNodeId,
                            webrootPath: site.rootDir || `/opt/netpulse/data/openresty/sites/${site.primaryDomain}`,
                          }));
                        }
                      }}
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                    >
                      <option value="">自动匹配站点 / 手动填写路径</option>
                      {allWebsites.map((w) => (
                        <option key={w.id} value={w.id}>
                          {w.primaryDomain} ({w.nodeId})
                        </option>
                      ))}
                    </select>
                  </div>
                </div>
                <div>
                  <label className="block text-slate-500 mb-1">验证文件目录路径 (Webroot)</label>
                  <input
                    value={issueAcmeForm.webrootPath}
                    onChange={(e) => setIssueAcmeForm({ ...issueAcmeForm, webrootPath: e.target.value })}
                    placeholder="/opt/netpulse/data/openresty/sites"
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
              </div>
            )}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-slate-500 mb-1">密钥算法</label>
                <select
                  value={issueAcmeForm.keyAlgorithm}
                  onChange={(e) => setIssueAcmeForm({ ...issueAcmeForm, keyAlgorithm: e.target.value })}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                >
                  <option value="ec-384">ECC P-384 (推荐)</option>
                  <option value="ec-256">ECC P-256</option>
                  <option value="rsa-2048">RSA 2048</option>
                  <option value="rsa-4096">RSA 4096</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-500 mb-1">提前续签天数</label>
                <input
                  type="number"
                  value={issueAcmeForm.renewBeforeDays}
                  onChange={(e) => setIssueAcmeForm({ ...issueAcmeForm, renewBeforeDays: Number(e.target.value) })}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                onClick={() => setIssueAcmeModal(false)}
                className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700"
              >
                取消
              </button>
              <button
                onClick={handleIssueAcme}
                disabled={busy === 'issue-acme'}
                className="inline-flex items-center gap-1.5 px-4 py-1.5 font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500 disabled:opacity-60"
              >
                {busy === 'issue-acme' && <RefreshCw className="w-3.5 h-3.5 animate-spin" />}
                {busy === 'issue-acme' ? '正在签发...' : '立即签发'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ==================== MODAL: UPLOAD PEM / SELF SIGNED / DEPLOY / EXPORT ==================== */}
      {uploadCertModal && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 w-full max-w-lg p-5 space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <h3 className="font-semibold text-sm text-slate-900 dark:text-white">上传自定义 PEM 证书</h3>
              <button onClick={() => setUploadCertModal(false)} className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200">
                <X className="w-4 h-4" />
              </button>
            </div>
            {uploadCertError && (
              <div className="rounded-lg border border-rose-200 dark:border-rose-900/70 bg-rose-50 dark:bg-rose-950/30 px-3 py-2 text-rose-700 dark:text-rose-300">
                {uploadCertError}
              </div>
            )}
            <div>
              <label className="block text-slate-500 mb-1">显示名称 (可选)</label>
              <input
                value={uploadCertForm.name}
                onChange={(e) => setUploadCertForm({ ...uploadCertForm, name: e.target.value })}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
              />
            </div>
            <div>
              <label className="block text-slate-500 mb-1">Fullchain 证书 PEM</label>
              <textarea
                rows={4}
                value={uploadCertForm.certPem}
                onChange={(e) => setUploadCertForm({ ...uploadCertForm, certPem: e.target.value })}
                placeholder="-----BEGIN CERTIFICATE-----"
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
              />
            </div>
            <div>
              <label className="block text-slate-500 mb-1">私钥 PEM</label>
              <textarea
                rows={4}
                value={uploadCertForm.keyPem}
                onChange={(e) => setUploadCertForm({ ...uploadCertForm, keyPem: e.target.value })}
                placeholder="-----BEGIN PRIVATE KEY-----"
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
              />
            </div>
            <div className="flex justify-end gap-2">
              <button
                onClick={() => setUploadCertModal(false)}
                className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700"
              >
                取消
              </button>
              <button
                onClick={handleUploadCert}
                disabled={busy === 'upload-cert'}
                className="inline-flex items-center gap-1.5 px-4 py-1.5 font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500 disabled:opacity-60"
              >
                {busy === 'upload-cert' && <RefreshCw className="w-3.5 h-3.5 animate-spin" />}
                {busy === 'upload-cert' ? '正在保存...' : '校验并保存'}
              </button>
            </div>
          </div>
        </div>
      )}

      {selfSignedModal && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 w-full max-w-md p-5 space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <h3 className="font-semibold text-sm text-slate-900 dark:text-white">生成纯 Go 自签名证书</h3>
              <button onClick={() => setSelfSignedModal(false)} className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200">
                <X className="w-4 h-4" />
              </button>
            </div>
            {selfSignedError && (
              <div className="rounded-lg border border-rose-200 dark:border-rose-900/70 bg-rose-50 dark:bg-rose-950/30 px-3 py-2 text-rose-700 dark:text-rose-300">
                {selfSignedError}
              </div>
            )}
            <div>
              <label className="block text-slate-500 mb-1">域名或 IP 列表 (逗号分隔)</label>
              <input
                value={selfSignedForm.domainsRaw}
                onChange={(e) => setSelfSignedForm({ ...selfSignedForm, domainsRaw: e.target.value })}
                placeholder="127.0.0.1, local.netpulse.lan"
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
              />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-slate-500 mb-1">算法</label>
                <select
                  value={selfSignedForm.keyAlgorithm}
                  onChange={(e) => setSelfSignedForm({ ...selfSignedForm, keyAlgorithm: e.target.value })}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                >
                  <option value="ec-384">EC-384 (推荐)</option>
                  <option value="ec-256">EC-256</option>
                  <option value="rsa-2048">RSA-2048</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-500 mb-1">有效天数</label>
                <input
                  type="number"
                  value={selfSignedForm.days}
                  onChange={(e) => setSelfSignedForm({ ...selfSignedForm, days: Number(e.target.value) })}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
            </div>
            <div className="flex justify-end gap-2">
              <button
                onClick={() => setSelfSignedModal(false)}
                className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700"
              >
                取消
              </button>
              <button
                onClick={handleCreateSelfSigned}
                disabled={busy === 'self-signed'}
                className="px-4 py-1.5 font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500"
              >
                生成证书
              </button>
            </div>
          </div>
        </div>
      )}

      {exportPemModal && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 w-full max-w-2xl p-5 space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <h3 className="font-semibold text-sm text-slate-900 dark:text-white">
                导出 PEM · {exportPemModal.primaryDomain}
              </h3>
              <button onClick={() => setExportPemModal(null)} className="text-slate-400">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div>
              <div className="flex justify-between mb-1">
                <span className="text-slate-500">Fullchain Certificate (PEM)</span>
                <button
                  onClick={() => copyText(exportPemModal.certPem, '证书 PEM')}
                  className="text-indigo-600 dark:text-indigo-400 inline-flex items-center gap-1"
                >
                  <Copy className="w-3 h-3" /> 复制
                </button>
              </div>
              <textarea
                readOnly
                rows={5}
                value={exportPemModal.certPem}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
              />
            </div>
            <div>
              <div className="flex justify-between mb-1">
                <span className="text-slate-500">Private Key (PEM)</span>
                <button
                  onClick={() => copyText(exportPemModal.keyPem, '私钥 PEM')}
                  className="text-indigo-600 dark:text-indigo-400 inline-flex items-center gap-1"
                >
                  <Copy className="w-3 h-3" /> 复制
                </button>
              </div>
              <textarea
                readOnly
                rows={5}
                value={exportPemModal.keyPem}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
              />
            </div>
          </div>
        </div>
      )}

      {/* ==================== MODAL: DISCOVER DB / CREATE DB / SCHEMAS / QUERY ==================== */}
      {dbDiscoverModal && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 w-full max-w-xl p-5 space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <h3 className="font-semibold text-sm text-slate-900 dark:text-white">
                自动发现节点数据库容器 ({nodeId})
              </h3>
              <button onClick={() => setDbDiscoverModal(false)} className="text-slate-400">
                <X className="w-4 h-4" />
              </button>
            </div>
            {discoveredDbs.length === 0 ? (
              <p className="text-slate-500 py-8 text-center">未扫描到 MySQL / PostgreSQL / Redis / MongoDB 容器</p>
            ) : (
              <div className="border border-slate-200 dark:border-slate-800 rounded-lg divide-y divide-slate-200 dark:divide-slate-800">
                {discoveredDbs.map((c) => (
                  <div key={c.containerName} className="flex items-center justify-between px-3.5 py-2.5">
                    <div>
                      <div className="font-mono font-semibold text-slate-900 dark:text-white">
                        {c.containerName} ({c.engine.toUpperCase()})
                      </div>
                      <div className="font-mono text-slate-500">
                        {c.image} · 端口 {c.port}
                      </div>
                    </div>
                    <button
                      onClick={() => openDbModal(undefined, c)}
                      className="px-3 py-1 rounded bg-indigo-600 text-white hover:bg-indigo-500"
                    >
                      纳管此容器
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {dbModalOpen && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 w-full max-w-lg p-5 space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <h3 className="font-semibold text-sm text-slate-900 dark:text-white">
                {editingDb ? '编辑数据库实例' : '新增数据库实例'}
              </h3>
              <button onClick={() => setDbModalOpen(false)} className="text-slate-400">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-slate-500 mb-1">实例名称</label>
                <input
                  value={dbForm.name}
                  onChange={(e) => setDbForm({ ...dbForm, name: e.target.value })}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">数据库引擎</label>
                <select
                  value={dbForm.engine}
                  onChange={(e) => {
                    const eng = e.target.value;
                    const portMap: Record<string, number> = {
                      mysql: 3306,
                      mariadb: 3306,
                      postgresql: 5432,
                      redis: 6379,
                      mongodb: 27017,
                      sqlite: 0,
                    };
                    setDbForm({
                      ...dbForm,
                      engine: eng,
                      port: portMap[eng] ?? 3306,
                      mode: eng === 'sqlite' ? 'local_file' : dbForm.mode === 'local_file' ? 'docker' : dbForm.mode,
                    });
                  }}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                >
                  <option value="mysql">MySQL</option>
                  <option value="mariadb">MariaDB</option>
                  <option value="postgresql">PostgreSQL</option>
                  <option value="redis">Redis</option>
                  <option value="mongodb">MongoDB</option>
                  <option value="sqlite">SQLite</option>
                </select>
              </div>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-slate-500 mb-1">连接模式</label>
                <select
                  value={dbForm.mode}
                  onChange={(e) => setDbForm({ ...dbForm, mode: e.target.value })}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                >
                  <option value="docker">Docker 容器直连</option>
                  <option value="remote">远程主机 (TCP)</option>
                  <option value="local_file">本地文件 (SQLite)</option>
                </select>
              </div>
              {dbForm.mode === 'docker' ? (
                <div>
                  <label className="block text-slate-500 mb-1">容器名称</label>
                  <input
                    value={dbForm.containerName}
                    onChange={(e) => setDbForm({ ...dbForm, containerName: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
              ) : dbForm.mode === 'local_file' ? (
                <div>
                  <label className="block text-slate-500 mb-1">SQLite 文件路径</label>
                  <input
                    value={dbForm.filePath}
                    onChange={(e) => setDbForm({ ...dbForm, filePath: e.target.value })}
                    placeholder="/opt/data/app.db"
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
              ) : (
                <div>
                  <label className="block text-slate-500 mb-1">主机地址</label>
                  <input
                    value={dbForm.host}
                    onChange={(e) => setDbForm({ ...dbForm, host: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
              )}
            </div>
            {dbForm.mode !== 'local_file' && (
              <div className="grid grid-cols-3 gap-3">
                <div>
                  <label className="block text-slate-500 mb-1">端口</label>
                  <input
                    type="number"
                    value={dbForm.port}
                    onChange={(e) => setDbForm({ ...dbForm, port: Number(e.target.value) })}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-slate-500 mb-1">用户名</label>
                  <input
                    value={dbForm.username}
                    onChange={(e) => setDbForm({ ...dbForm, username: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-slate-500 mb-1">密码 {editingDb ? '(留空不变)' : ''}</label>
                  <input
                    type="password"
                    value={dbForm.password}
                    onChange={(e) => setDbForm({ ...dbForm, password: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
              </div>
            )}
            <div>
              <label className="block text-slate-500 mb-1">默认库名 (可选)</label>
              <input
                value={dbForm.defaultDatabase}
                onChange={(e) => setDbForm({ ...dbForm, defaultDatabase: e.target.value })}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
              />
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                onClick={() => setDbModalOpen(false)}
                className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700"
              >
                取消
              </button>
              <button
                onClick={handleSaveDb}
                disabled={busy === 'save-db'}
                className="px-4 py-1.5 font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500"
              >
                保存
              </button>
            </div>
          </div>
        </div>
      )}

      {schemaDb && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 w-full max-w-lg p-5 space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <h3 className="font-semibold text-sm text-slate-900 dark:text-white">
                库 / Schema 管理 · {schemaDb.name}
              </h3>
              <button onClick={() => setSchemaDb(null)} className="text-slate-400">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="flex gap-2">
              <input
                value={newSchemaName}
                onChange={(e) => setNewSchemaName(e.target.value)}
                placeholder="新库名称 (仅字母数字下划线)"
                className="flex-1 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
              />
              <input
                value={newSchemaCharset}
                onChange={(e) => setNewSchemaCharset(e.target.value)}
                className="w-24 px-2 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
              />
              <button
                onClick={handleCreateSchema}
                disabled={busy === 'create-schema'}
                className="px-3 py-1.5 font-medium rounded-lg bg-indigo-600 text-white"
              >
                建库
              </button>
            </div>
            <div className="max-h-64 overflow-y-auto border border-slate-200 dark:border-slate-800 rounded-lg divide-y divide-slate-200 dark:divide-slate-800">
              {schemas.length === 0 ? (
                <div className="p-6 text-center text-slate-500">暂无库信息</div>
              ) : (
                schemas.map((s) => (
                  <div key={s.name} className="flex items-center justify-between px-3 py-2 font-mono">
                    <span className="text-slate-900 dark:text-white">{s.name}</span>
                    <span className="text-slate-500">
                      {s.tables !== undefined ? `${s.tables} 表` : ''} {s.size || ''}
                    </span>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}

      {queryDb && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 w-full max-w-3xl max-h-[85vh] flex flex-col text-xs">
            <div className="flex items-center justify-between px-5 py-3.5 border-b border-slate-200 dark:border-slate-800">
              <h3 className="font-semibold text-sm text-slate-900 dark:text-white">
                在线查询台 · {queryDb.name} ({queryDb.engine.toUpperCase()})
              </h3>
              <button onClick={() => setQueryDb(null)} className="text-slate-400">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-5 space-y-3 overflow-y-auto flex-1">
              <div className="flex gap-2 items-center">
                <input
                  value={queryDatabase}
                  onChange={(e) => setQueryDatabase(e.target.value)}
                  placeholder="目标数据库名 (可选)"
                  className="w-52 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
                <button
                  onClick={handleRunQuery}
                  disabled={busy === 'run-query'}
                  className="inline-flex items-center gap-1 px-4 py-1.5 font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500"
                >
                  <Play className="w-3.5 h-3.5" /> 执行查询
                </button>
              </div>
              <textarea
                rows={4}
                value={queryText}
                onChange={(e) => setQueryText(e.target.value)}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-950 text-slate-100 font-mono"
              />
              {queryResult && (
                <div className="space-y-2">
                  <div className="text-slate-500 font-mono">
                    耗时: {queryResult.durationMs ?? 0}ms · 行数: {queryResult.rowCount ?? 0}
                  </div>
                  {queryResult.error && (
                    <div className="text-rose-600 dark:text-rose-400 bg-rose-50 dark:bg-rose-950/30 p-3 rounded font-mono">
                      {queryResult.error}
                    </div>
                  )}
                  {queryResult.columns && queryResult.columns.length > 0 ? (
                    <div className="overflow-x-auto border border-slate-200 dark:border-slate-800 rounded-lg">
                      <table className="w-full text-left font-mono">
                        <thead className="bg-slate-50 dark:bg-slate-950 border-b border-slate-200 dark:border-slate-800">
                          <tr>
                            {queryResult.columns.map((c, idx) => (
                              <th key={idx} className="px-3 py-1.5 font-medium">
                                {c}
                              </th>
                            ))}
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                          {(queryResult.rows || []).map((row, rIdx) => (
                            <tr key={rIdx}>
                              {row.map((cell, cIdx) => (
                                <td key={cIdx} className="px-3 py-1.5 whitespace-nowrap">
                                  {cell}
                                </td>
                              ))}
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : (
                    queryResult.output && (
                      <pre className="p-3 rounded-lg bg-slate-950 text-slate-100 font-mono overflow-auto max-h-60">
                        {queryResult.output}
                      </pre>
                    )
                  )}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Modal: 共用443端口 */}
      {sharedPort443Modal && (
        <div className="fixed inset-0 z-50 bg-slate-950/60 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="w-full max-w-5xl max-h-[90vh] flex flex-col rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 shadow-2xl overflow-hidden">
            <div className="px-5 py-3.5 bg-white dark:bg-slate-900 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between shrink-0">
              <div className="flex items-center gap-2">
                <Layers className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white">共用443端口</h3>
              </div>
              <button
                type="button"
                onClick={() => setSharedPort443Modal(false)}
                className="p-1 rounded-md text-slate-400 hover:text-slate-600 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-4 overflow-y-auto flex-1">
              <StreamSniPanel
                nodeId={nodeId}
                websites={websites}
                openresty={openresty}
                onChanged={loadData}
                onOpenFloatingFiles={onOpenFloatingFiles}
                onNotify={notify}
              />
            </div>
          </div>
        </div>
      )}

      {/* Modal: 优化 nginx.conf */}
      {nginxTunerModal && (
        <div className="fixed inset-0 z-50 bg-slate-950/60 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="w-full max-w-5xl max-h-[90vh] flex flex-col rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 shadow-2xl overflow-hidden">
            <div className="px-5 py-3.5 bg-white dark:bg-slate-900 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between shrink-0">
              <div className="flex items-center gap-2">
                <FileCode2 className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white">优化 nginx.conf</h3>
              </div>
              <button
                type="button"
                onClick={() => setNginxTunerModal(false)}
                className="p-1 rounded-md text-slate-400 hover:text-slate-600 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-4 overflow-y-auto flex-1">
              <NginxTunerPanel
                nodeId={nodeId}
                openresty={openresty}
                onNotify={notify}
                onChanged={loadData}
              />
            </div>
          </div>
        </div>
      )}
      {confirmDialog}
    </div>
  );
};
