import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { useConfirm } from './ConfirmModal';
import {
  X,
  Globe,
  ShieldCheck,
  ShieldAlert,
  Wand2,
  FileCode2,
  ScrollText,
  FolderOpen,
  RotateCw,
  Save,
  Trash2,
  RefreshCw,
  AlertTriangle,
  CheckCircle2,
  Layers,
  Lock,
  Plus,
  Download,
  Search,
  Sparkles,
  ExternalLink,
  Archive,
  History,
  RotateCcw,
  Bell,
  Activity,
  Send,
  BarChart3,
  ArrowRightLeft,
  Server,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import { generateWebsiteNginxConf, REWRITE_SNIPPETS } from '../lib/nginxConfig';
import type {
  AcmeAccountItem,
  DnsProvider,
  NotificationChannel,
  OpenRestyStatus,
  PanelWebsite,
  RuntimeEnvironmentItem,
  SslCertificateItem,
  StreamSniConfig,
  WebsiteAccessAnalytics,
  WebsiteAlertCheckResult,
  WebsiteBackupItem,
  WebsiteConfigSnapshot,
  WebsiteGroup,
  WebsiteNodeSyncResult,
  WebsiteProxyRule,
  WebsiteRuntimeLanguage,
} from '../types';

export type WebsiteSettingsTab =
  | 'basic'
  | 'directory'
  | 'ssl'
  | 'runtime'
  | 'rewrite'
  | 'security'
  | 'alerts'
  | 'config'
  | 'logs'
  | 'relations';

type SslSubTab = 'current' | 'commercial' | 'selfsigned' | 'letsencrypt' | 'folder';

interface WebsiteSettingsModalProps {
  open: boolean;
  site: PanelWebsite | null;
  initialTab?: WebsiteSettingsTab;
  openresty: OpenRestyStatus | null;
  streamSni?: StreamSniConfig | null;
  groups: WebsiteGroup[];
  certs: SslCertificateItem[];
  runtimes?: RuntimeEnvironmentItem[];
  acmeAccounts?: AcmeAccountItem[];
  dnsProviders?: DnsProvider[];
  onClose: () => void;
  onUpdated: () => Promise<void>;
  onDeleted?: (siteId: string) => void;
  onNotify: (type: 'success' | 'error' | 'info', msg: string) => void;
  onOpenPopupFiles: (dirPath: string, filePath?: string) => void;
  onNavigate?: (section: 'runtimes' | 'ssl' | 'appstore' | 'ops') => void;
}

const RUNTIME_MODE_LABEL: Record<string, string> = {
  traditional: 'PHP-FPM (FastCGI)',
  swoole: 'Swoole 常驻反代',
  thinkphp: 'ThinkPHP 常驻反代',
  async: '常驻进程反代',
};

function certMatchesDomain(cert: SslCertificateItem, domain: string): boolean {
  const target = (domain || '').trim().toLowerCase();
  if (!target) return false;
  const list = [cert.primaryDomain, ...(cert.domains || [])]
    .filter((d): d is string => Boolean(d))
    .map((d) => d.trim().toLowerCase());
  for (const d of list) {
    if (d === target) return true;
    if (d.startsWith('*.')) {
      const suffix = d.slice(1); // ".example.com"
      if (target.endsWith(suffix) && target.length > suffix.length && !target.slice(0, -suffix.length).includes('.')) {
        return true;
      }
    }
  }
  return false;
}

function getCertSourceLabel(source?: string): string {
  switch (source) {
    case 'acme_dns':
      return 'DNS验证';
    case 'acme_http':
      return '文件验证';
    case 'self_signed':
      return '自签测试';
    case 'manual_upload':
      return '手动上传';
    case 'node_import':
      return '节点导入';
    default:
      return source || 'ACME';
  }
}

function getRuntimeUpstream(rt: RuntimeEnvironmentItem): string {
  if (rt.upstreamAddress?.trim()) return rt.upstreamAddress.trim();
  const port = (rt.port || (rt.language === 'php' ? '9000' : '8080')).trim();
  const mode = rt.runtimeMode || (rt.language === 'php' ? 'traditional' : 'async');
  return rt.language === 'php' && mode === 'traditional' ? `127.0.0.1:${port}` : `http://127.0.0.1:${port}`;
}

function formatByteSize(bytes?: number): string {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatShortTime(iso?: string): string {
  if (!iso) return '-';
  return iso.replace('T', ' ').slice(0, 19);
}

export const WebsiteSettingsModal: React.FC<WebsiteSettingsModalProps> = ({
  open,
  site,
  initialTab = 'basic',
  openresty,
  streamSni,
  groups,
  certs,
  runtimes = [],
  acmeAccounts = [],
  dnsProviders = [],
  onClose,
  onUpdated,
  onDeleted,
  onNotify,
  onOpenPopupFiles,
  onNavigate,
}) => {
  const { confirm, confirmDialog } = useConfirm();
  const [tab, setTab] = useState<WebsiteSettingsTab>(initialTab);
  const [saving, setSaving] = useState(false);

  // Basic & Directory & Runtime & Security form state
  const [name, setName] = useState('');
  const [primaryDomain, setPrimaryDomain] = useState('');
  const [aliasesText, setAliasesText] = useState('');
  const [groupId, setGroupId] = useState('grp-default');
  const [httpPort, setHttpPort] = useState(80);
  const [listenIpv6, setListenIpv6] = useState(true);
  const [gzip, setGzip] = useState(true);
  const [websocket, setWebsocket] = useState(true);
  const [clientMaxBodySize, setClientMaxBodySize] = useState('50m');
  const [remark, setRemark] = useState('');

  // Directory
  const [rootDir, setRootDir] = useState('');
  const [runSubDir, setRunSubDir] = useState('');
  const [indexFiles, setIndexFiles] = useState('index.html index.htm');

  // Runtime / Proxy / Redirect / TCP
  const [runtimeLanguage, setRuntimeLanguage] = useState<WebsiteRuntimeLanguage>('php');
  const [runtimeId, setRuntimeId] = useState('');
  const [runtimeMode, setRuntimeMode] = useState<'traditional' | 'swoole' | 'thinkphp' | 'async'>('traditional');
  const [fastcgiPass, setFastcgiPass] = useState('');
  const [proxyPass, setProxyPass] = useState('');
  const [runCommand, setRunCommand] = useState('');
  const [subsitePath, setSubsitePath] = useState('/app/');
  const [redirectUrl, setRedirectUrl] = useState('');
  const [redirectCode, setRedirectCode] = useState<301 | 302>(301);
  const [tcpProtocol, setTcpProtocol] = useState<'tcp' | 'udp' | 'tcp_udp'>('tcp');
  const [tcpListenPort, setTcpListenPort] = useState(3306);
  const [tcpTarget, setTcpTarget] = useState('');

  // SSL Workbench state (BT Panel style)
  const [sslSubTab, setSslSubTab] = useState<SslSubTab>('current');
  const [httpsEnabled, setHttpsEnabled] = useState(false);
  const [httpsPort, setHttpsPort] = useState(443);
  const [forceHttps, setForceHttps] = useState(false);
  const [http2, setHttp2] = useState(true);
  const [hsts, setHsts] = useState(false);
  const [sslCertId, setSslCertId] = useState('');
  const [sslBusy, setSslBusy] = useState<string | null>(null);
  const [certSearch, setCertSearch] = useState('');

  // Let's Encrypt inline apply panel
  const [acmeApplyOpen, setAcmeApplyOpen] = useState(false);
  const [acmeDomainsText, setAcmeDomainsText] = useState('');
  const [acmeChallenge, setAcmeChallenge] = useState<'dns' | 'http'>('dns');
  const [acmeAccountId, setAcmeAccountId] = useState('');
  const [acmeDnsProviderId, setAcmeDnsProviderId] = useState('');
  const [acmeKeyAlg, setAcmeKeyAlg] = useState('EC-384');
  const [acmeAutoDeploy, setAcmeAutoDeploy] = useState(true);

  // Commercial / Custom PEM upload
  const [customCertName, setCustomCertName] = useState('');
  const [customKeyPem, setCustomKeyPem] = useState('');
  const [customCertPem, setCustomCertPem] = useState('');

  // Self-signed test cert
  const [selfSignedDays, setSelfSignedDays] = useState(365);
  const [selfSignedAlg, setSelfSignedAlg] = useState('EC-384');

  // Rewrite state
  const [rewritePreset, setRewritePreset] = useState('default');
  const [rewriteConf, setRewriteConf] = useState('');

  // Security, WAF & Access state
  const [wafEnabled, setWafEnabled] = useState(false);
  const [wafMode, setWafMode] = useState<'block' | 'log'>('block');
  const [wafSqlInjection, setWafSqlInjection] = useState(true);
  const [wafXss, setWafXss] = useState(true);
  const [wafPathTraversal, setWafPathTraversal] = useState(true);
  const [wafScannerBlock, setWafScannerBlock] = useState(true);
  const [wafCcEnabled, setWafCcEnabled] = useState(false);
  const [wafCcRate, setWafCcRate] = useState(20);
  const [wafCcBurst, setWafCcBurst] = useState(40);
  const [wafCcStatus, setWafCcStatus] = useState<429 | 503 | 444>(429);
  const [wafIpWhitelist, setWafIpWhitelist] = useState('');
  const [wafCustomRules, setWafCustomRules] = useState('');
  const [wafLogs, setWafLogs] = useState<string[]>([]);
  const [wafLogsLoading, setWafLogsLoading] = useState(false);

  const [rateLimitEnabled, setRateLimitEnabled] = useState(false);
  const [rateLimitConn, setRateLimitConn] = useState(30);
  const [rateLimitRate, setRateLimitRate] = useState('512k');
  const [antiHotlinkEnabled, setAntiHotlinkEnabled] = useState(false);
  const [antiHotlinkExts, setAntiHotlinkExts] = useState('jpg|jpeg|gif|png|webp|svg|bmp|flv|mp4|mp3');
  const [antiHotlinkDomains, setAntiHotlinkDomains] = useState('');
  const [ipAccessMode, setIpAccessMode] = useState<'' | 'allow' | 'deny'>('');
  const [ipAccessList, setIpAccessList] = useState('');

  // Raw Nginx conf editor & history snapshots state
  const [confText, setConfText] = useState('');
  const [confLoading, setConfLoading] = useState(false);
  const [confError, setConfError] = useState('');
  const [snapshots, setSnapshots] = useState<WebsiteConfigSnapshot[]>([]);
  const [snapshotsLoading, setSnapshotsLoading] = useState(false);
  const [previewSnapId, setPreviewSnapId] = useState<string | null>(null);
  const [snapBusyId, setSnapBusyId] = useState<string | null>(null);

  // Website Backups state
  const [backups, setBackups] = useState<WebsiteBackupItem[]>([]);
  const [backupsLoading, setBackupsLoading] = useState(false);
  const [backupBusy, setBackupBusy] = useState<string | null>(null);
  const [bkIncludeFiles, setBkIncludeFiles] = useState(true);
  const [bkIncludeConf, setBkIncludeConf] = useState(true);
  const [bkMaxKeep, setBkMaxKeep] = useState(5);
  const [bkRemark, setBkRemark] = useState('');

  // Advanced multi-path reverse proxy rules state
  const [proxyRules, setProxyRules] = useState<WebsiteProxyRule[]>([]);
  const [expandedProxyId, setExpandedProxyId] = useState<string | null>(null);

  // Website SSL & Health Alerting state
  const [alertEnabled, setAlertEnabled] = useState(false);
  const [alertSslExpireDays, setAlertSslExpireDays] = useState(14);
  const [alertOnSiteDown, setAlertOnSiteDown] = useState(true);
  const [alertHealthPath, setAlertHealthPath] = useState('/');
  const [alertExpectedStatus, setAlertExpectedStatus] = useState(200);
  const [alertChannelIds, setAlertChannelIds] = useState<string[]>([]);
  const [notifyChannels, setNotifyChannels] = useState<NotificationChannel[]>([]);
  const [notifyChannelsLoading, setNotifyChannelsLoading] = useState(false);
  const [alertCheckBusy, setAlertCheckBusy] = useState<'check' | 'test' | null>(null);
  const [alertResult, setAlertResult] = useState<WebsiteAlertCheckResult | null>(null);

  // Logs & Traffic Analytics state
  const [logView, setLogView] = useState<'analytics' | 'access' | 'error'>('analytics');
  const [logContent, setLogContent] = useState('');
  const [logPath, setLogPath] = useState('');
  const [logFilter, setLogFilter] = useState('');
  const [logLoading, setLogLoading] = useState(false);
  const [analytics, setAnalytics] = useState<WebsiteAccessAnalytics | null>(null);
  const [analyticsLoading, setAnalyticsLoading] = useState(false);
  const [analyticsLines, setAnalyticsLines] = useState(1000);

  // Cross-node website sync & migration state
  const [clusterNodes, setClusterNodes] = useState<Array<{ id: string; name: string; host?: string; online?: boolean }>>([]);
  const [syncTargetNodeId, setSyncTargetNodeId] = useState('');
  const [syncMode, setSyncMode] = useState<'sync' | 'migrate'>('sync');
  const [syncIncludeSsl, setSyncIncludeSsl] = useState(true);
  const [syncDisableSource, setSyncDisableSource] = useState(false);
  const [syncTargetGroupId, setSyncTargetGroupId] = useState('');
  const [syncBusy, setSyncBusy] = useState(false);
  const [syncResult, setSyncResult] = useState<WebsiteNodeSyncResult | null>(null);

  const baseDir = openresty?.baseDir || '/opt/netpulse/data/openresty';

  useEffect(() => {
    if (!open || !site) return;
    setTab(initialTab);
    setName(site.name || site.primaryDomain);
    setPrimaryDomain(site.primaryDomain || '');
    setAliasesText((site.aliases || []).join('\n'));
    setGroupId(site.groupId || 'grp-default');
    setHttpPort(site.httpPort || 80);
    setListenIpv6(site.listenIpv6 !== false);
    setGzip(site.gzip !== false);
    setWebsocket(site.websocket !== false);
    setClientMaxBodySize(site.clientMaxBodySize || '50m');
    setRemark(site.remark || '');

    setRootDir(site.rootDir || `${baseDir}/sites/${site.alias || site.primaryDomain}`);
    setRunSubDir(site.runSubDir || '');
    setIndexFiles(site.indexFiles || (site.runtimeLanguage === 'php' ? 'index.php index.html index.htm' : 'index.html index.htm'));

    setRuntimeLanguage((site.runtimeLanguage || 'php') as WebsiteRuntimeLanguage);
    setRuntimeId(site.runtimeId || '');
    setRuntimeMode((site.runtimeMode || (site.runtimeLanguage === 'php' ? 'traditional' : 'async')) as 'traditional' | 'swoole' | 'thinkphp' | 'async');
    setFastcgiPass(site.fastcgiPass || '127.0.0.1:9000');
    setProxyPass(site.proxyPass || 'http://127.0.0.1:8080');
    setRunCommand(site.runCommand || '');
    setSubsitePath(site.subsitePath || '/app/');
    setRedirectUrl(site.redirectUrl || '');
    setRedirectCode(site.redirectCode === 302 ? 302 : 301);
    setTcpProtocol(site.tcpProtocol || 'tcp');
    setTcpListenPort(site.tcpListenPort || 3306);
    setTcpTarget(site.tcpTarget || '');

    setHttpsEnabled(Boolean(site.httpsEnabled));
    setHttpsPort(site.httpsPort || (streamSni?.enabled ? streamSni.defaultPort : 443));
    setForceHttps(Boolean(site.forceHttps));
    setHttp2(site.http2 !== false);
    setHsts(Boolean(site.hsts));
    setSslCertId(site.sslCertId || '');
    setSslSubTab(site.httpsEnabled && site.sslCertId ? 'current' : 'letsencrypt');
    setAcmeApplyOpen(false);
    setAcmeDomainsText([site.primaryDomain, ...(site.aliases || [])].filter(Boolean).join('\n'));
    setAcmeChallenge(dnsProviders.length > 0 ? 'dns' : 'http');
    setAcmeAccountId(acmeAccounts.find((a) => a.isDefault)?.id || acmeAccounts[0]?.id || '');
    setAcmeDnsProviderId(dnsProviders[0]?.id || '');
    setCustomCertName(site.primaryDomain || '');
    setCustomCertPem('');
    setCustomKeyPem('');

    setRewritePreset(site.rewritePreset || 'default');
    setRewriteConf(
      site.rewriteConf || (REWRITE_SNIPPETS[site.rewritePreset || 'default'] || REWRITE_SNIPPETS.default).snippet
    );

    setWafEnabled(Boolean(site.wafEnabled));
    setWafMode(site.wafMode === 'log' ? 'log' : 'block');
    setWafSqlInjection(site.wafEnabled ? Boolean(site.wafSqlInjection) : true);
    setWafXss(site.wafEnabled ? Boolean(site.wafXss) : true);
    setWafPathTraversal(site.wafEnabled ? Boolean(site.wafPathTraversal) : true);
    setWafScannerBlock(site.wafEnabled ? Boolean(site.wafScannerBlock) : true);
    setWafCcEnabled(Boolean(site.wafCcEnabled));
    setWafCcRate(site.wafCcRate || 20);
    setWafCcBurst(site.wafCcBurst || 40);
    setWafCcStatus(([429, 503, 444].includes(Number(site.wafCcStatus)) ? Number(site.wafCcStatus) : 429) as 429 | 503 | 444);
    setWafIpWhitelist(site.wafIpWhitelist || '');
    setWafCustomRules(site.wafCustomRules || '');

    setRateLimitEnabled(Boolean(site.rateLimitEnabled));
    setRateLimitConn(site.rateLimitConn || 30);
    setRateLimitRate(site.rateLimitRate || '512k');
    setAntiHotlinkEnabled(Boolean(site.antiHotlinkEnabled));
    setAntiHotlinkExts(site.antiHotlinkExts || 'jpg|jpeg|gif|png|webp|svg|bmp|flv|mp4|mp3');
    setAntiHotlinkDomains(site.antiHotlinkDomains || '');
    setIpAccessMode((site.ipAccessMode as '' | 'allow' | 'deny') || '');
    setIpAccessList(site.ipAccessList || '');

    setProxyRules(
      Array.isArray(site.proxyRules)
        ? site.proxyRules.map((r) => ({
            ...r,
            requestHeaders: Array.isArray(r.requestHeaders) ? [...r.requestHeaders] : [],
            responseHeaders: Array.isArray(r.responseHeaders) ? [...r.responseHeaders] : [],
          }))
        : []
    );
    setExpandedProxyId(null);

    setAlertEnabled(Boolean(site.alertEnabled));
    setAlertSslExpireDays(site.alertSslExpireDays || 14);
    setAlertOnSiteDown(site.alertEnabled ? Boolean(site.alertOnSiteDown) : true);
    setAlertHealthPath(site.alertHealthPath || '/');
    setAlertExpectedStatus(site.alertExpectedStatus ?? 200);
    setAlertChannelIds(Array.isArray(site.alertChannelIds) ? [...site.alertChannelIds] : []);
    setAlertResult(
      site.alertLastCheckAt
        ? {
            websiteId: site.id,
            primaryDomain: site.primaryDomain,
            status: site.alertLastStatus || 'healthy',
            message: site.alertLastMessage || '站点状态正常',
            checkedAt: site.alertLastCheckAt,
          }
        : null
    );

    setConfError('');
    setPreviewSnapId(null);
    setBkRemark('');
    setLogFilter('');
  }, [open, site, initialTab, baseDir, streamSni, acmeAccounts, dnsProviders]);

  const loadRawConf = useCallback(async () => {
    if (!site) return;
    setConfLoading(true);
    setConfError('');
    try {
      const confPath =
        site.confPath ||
        (site.type === 'tcp_udp'
          ? `${baseDir}/conf/stream.d/${site.alias || `tcp_${site.tcpListenPort}`}.conf`
          : `${baseDir}/conf/sites/${site.alias || site.primaryDomain}.conf`);
      const res = await apiRequest<{ content?: string }>(
        `/api/panel/files/content?nodeId=${encodeURIComponent(site.nodeId || 'local')}&path=${encodeURIComponent(confPath)}`
      );
      setConfText(res.content || generateWebsiteNginxConf(site, baseDir));
    } catch {
      setConfText(generateWebsiteNginxConf(site, baseDir));
    } finally {
      setConfLoading(false);
    }
  }, [site, baseDir]);

  const loadLogs = useCallback(async () => {
    if (!site) return;
    const kind = logView === 'error' ? 'error' : 'access';
    setLogLoading(true);
    try {
      const res = await apiRequest<{ path?: string; content?: string }>(
        `/api/panel/websites/${encodeURIComponent(site.id)}/logs?kind=${kind}&tail=200`
      );
      setLogPath(res.path || '');
      setLogContent(res.content || '');
    } catch (e: unknown) {
      setLogContent(e instanceof Error ? `读取日志失败：${e.message}` : '读取日志失败');
    } finally {
      setLogLoading(false);
    }
  }, [site, logView]);

  const loadAnalytics = useCallback(async () => {
    if (!site) return;
    setAnalyticsLoading(true);
    try {
      const res = await apiRequest<{ analytics?: WebsiteAccessAnalytics }>(
        `/api/panel/websites/${encodeURIComponent(site.id)}/analytics?lines=${analyticsLines}`
      );
      setAnalytics(res.analytics || null);
    } catch {
      setAnalytics(null);
    } finally {
      setAnalyticsLoading(false);
    }
  }, [site, analyticsLines]);

  const loadClusterNodes = useCallback(async () => {
    try {
      const res = await apiRequest<{ nodes?: Array<{ id: string; name: string; host?: string; online?: boolean }> }>(
        '/api/panel/nodes'
      );
      const list = res.nodes || [];
      setClusterNodes(list);
      if (site) {
        const other = list.find((n) => n.id !== (site.nodeId || 'local'));
        setSyncTargetNodeId((prev) =>
          prev && prev !== (site.nodeId || 'local') && list.some((n) => n.id === prev) ? prev : other?.id || ''
        );
        setSyncTargetGroupId((prev) => prev || site.groupId || 'grp-default');
      }
    } catch {
      setClusterNodes([]);
    }
  }, [site]);

  const handleSyncToNode = async () => {
    if (!site || !syncTargetNodeId) {
      onNotify('error', '请先选择目标节点');
      return;
    }
    setSyncBusy(true);
    setSyncResult(null);
    try {
      const res = await apiRequest<WebsiteNodeSyncResult>(
        `/api/panel/websites/${encodeURIComponent(site.id)}/sync-node`,
        {
          method: 'POST',
          body: JSON.stringify({
            targetNodeId: syncTargetNodeId,
            mode: syncMode,
            includeSsl: syncIncludeSsl,
            disableSource: syncMode === 'migrate' && syncDisableSource,
            targetGroupId: syncTargetGroupId || site.groupId || 'grp-default',
          }),
        }
      );
      setSyncResult(res);
      onNotify('success', res.message || '跨节点同步完成');
      await onUpdated();
    } catch (e: unknown) {
      onNotify('error', e instanceof Error ? e.message : '跨节点同步失败');
    } finally {
      setSyncBusy(false);
    }
  };

  const loadSnapshots = useCallback(async () => {
    if (!site) return;
    setSnapshotsLoading(true);
    try {
      const res = await apiRequest<{ snapshots?: WebsiteConfigSnapshot[] }>(
        `/api/panel/websites/${encodeURIComponent(site.id)}/snapshots`
      );
      setSnapshots(res.snapshots || []);
    } catch {
      setSnapshots([]);
    } finally {
      setSnapshotsLoading(false);
    }
  }, [site]);

  const loadBackups = useCallback(async () => {
    if (!site) return;
    setBackupsLoading(true);
    try {
      const res = await apiRequest<{ backups?: WebsiteBackupItem[] }>(
        `/api/panel/websites/${encodeURIComponent(site.id)}/backups`
      );
      setBackups(res.backups || []);
    } catch {
      setBackups([]);
    } finally {
      setBackupsLoading(false);
    }
  }, [site]);

  const loadWafLogs = useCallback(async () => {
    if (!site) return;
    setWafLogsLoading(true);
    try {
      const res = await apiRequest<{ events?: string[] }>(
        `/api/panel/websites/${encodeURIComponent(site.id)}/waf-logs`
      );
      setWafLogs(res.events || []);
    } catch {
      setWafLogs([]);
    } finally {
      setWafLogsLoading(false);
    }
  }, [site]);

  const loadNotifyChannels = useCallback(async () => {
    setNotifyChannelsLoading(true);
    try {
      const res = await apiRequest<{ channels?: NotificationChannel[] }>('/api/notifications/channels');
      setNotifyChannels(res.channels || []);
    } catch {
      setNotifyChannels([]);
    } finally {
      setNotifyChannelsLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!open || !site) return;
    if (tab === 'config') {
      void loadRawConf();
      void loadSnapshots();
    }
    if (tab === 'logs') {
      if (logView === 'analytics') void loadAnalytics();
      else void loadLogs();
    }
    if (tab === 'security') void loadWafLogs();
    if (tab === 'alerts') void loadNotifyChannels();
    if (tab === 'relations') {
      void loadBackups();
      void loadClusterNodes();
    }
  }, [
    open,
    site,
    tab,
    logView,
    loadRawConf,
    loadSnapshots,
    loadLogs,
    loadAnalytics,
    loadWafLogs,
    loadNotifyChannels,
    loadBackups,
    loadClusterNodes,
  ]);

  // Derived SSL data
  const currentCert = useMemo(
    () => certs.find((c) => c.id === (sslCertId || site?.sslCertId)),
    [certs, sslCertId, site?.sslCertId]
  );

  const acmeCerts = useMemo(() => {
    const list = certs.filter((c) => c.source === 'acme_dns' || c.source === 'acme_http' || (c.issuer || '').toLowerCase().includes("let's encrypt") || (c.issuer || '').toLowerCase().includes('zerossl'));
    return [...list].sort((a, b) => {
      const am = site ? Number(certMatchesDomain(a, site.primaryDomain)) : 0;
      const bm = site ? Number(certMatchesDomain(b, site.primaryDomain)) : 0;
      return bm - am;
    });
  }, [certs, site]);

  const folderCerts = useMemo(() => {
    const q = certSearch.trim().toLowerCase();
    const filtered = q
      ? certs.filter((c) =>
          [c.name, c.primaryDomain, ...(c.domains || []), c.issuer, c.remark]
            .filter(Boolean)
            .join(' ')
            .toLowerCase()
            .includes(q)
        )
      : certs;
    return [...filtered].sort((a, b) => {
      const am = site ? Number(certMatchesDomain(a, site.primaryDomain)) : 0;
      const bm = site ? Number(certMatchesDomain(b, site.primaryDomain)) : 0;
      return bm - am;
    });
  }, [certs, certSearch, site]);

  const filteredLogLines = useMemo(() => {
    if (!logFilter.trim()) return logContent;
    const kw = logFilter.trim().toLowerCase();
    return logContent
      .split('\n')
      .filter((l) => l.toLowerCase().includes(kw))
      .join('\n');
  }, [logContent, logFilter]);

  if (!open || !site) return null;

  const isTcp = site.type === 'tcp_udp' || site.projectType === 'tcp_udp';
  const isRedirect = site.type === 'redirect';
  const sniConflict =
    Boolean(streamSni?.enabled) &&
    !isTcp &&
    httpsEnabled &&
    Number(httpsPort) === Number(streamSni?.listenPort || 443);

  const savePatch = async (patch: Record<string, unknown>, successMsg: string) => {
    setSaving(true);
    try {
      const res = await apiRequest<{ output?: string }>(`/api/panel/websites/${encodeURIComponent(site.id)}`, {
        method: 'PUT',
        body: JSON.stringify(patch),
      });
      onNotify('success', res.output || successMsg);
      await onUpdated();
    } catch (e: unknown) {
      onNotify('error', e instanceof Error ? e.message : '保存失败');
    } finally {
      setSaving(false);
    }
  };

  // === SSL Workbench Actions ===
  const handleDeployCertToSite = async (cert: SslCertificateItem) => {
    setSslBusy(`deploy-${cert.id}`);
    try {
      const targetHttpsPort =
        streamSni?.enabled && Number(httpsPort) === Number(streamSni.listenPort)
          ? streamSni.defaultPort
          : httpsPort || 443;
      const res = await apiRequest<{ message?: string }>(
        `/api/panel/ssl/certificates/${encodeURIComponent(cert.id)}/deploy`,
        {
          method: 'POST',
          body: JSON.stringify({
            kind: 'website',
            nodeId: site.nodeId || 'local',
            websiteId: site.id,
          }),
        }
      );
      // Sync website https settings cleanly (especially if SNI default port needed)
      await apiRequest(`/api/panel/websites/${encodeURIComponent(site.id)}`, {
        method: 'PUT',
        body: JSON.stringify({
          httpsEnabled: true,
          httpsPort: targetHttpsPort,
          sslCertId: cert.id,
          http2,
          hsts,
          forceHttps,
        }),
      });
      setHttpsEnabled(true);
      setHttpsPort(targetHttpsPort);
      setSslCertId(cert.id);
      setSslSubTab('current');
      onNotify('success', res.message || `已部署证书 ${cert.primaryDomain || cert.name} 并开启 HTTPS`);
      await onUpdated();
    } catch (e: unknown) {
      onNotify('error', e instanceof Error ? e.message : '部署证书失败');
    } finally {
      setSslBusy(null);
    }
  };

  const handleDisableSsl = async () => {
    if (!(await confirm(`确认关闭站点 ${site.primaryDomain} 的 HTTPS 并解绑当前证书？`))) return;
    setHttpsEnabled(false);
    setForceHttps(false);
    setSslCertId('');
    await savePatch(
      { httpsEnabled: false, forceHttps: false, sslCertId: '' },
      '已关闭 HTTPS 并重载 OpenResty'
    );
  };

  const handleDownloadCertPem = async (cert: SslCertificateItem) => {
    setSslBusy(`dl-${cert.id}`);
    try {
      const res = await apiRequest<{ primaryDomain?: string; certPem?: string; keyPem?: string }>(
        `/api/panel/ssl/certificates/${encodeURIComponent(cert.id)}/pem`
      );
      const bundle = `${res.certPem || ''}\n\n${res.keyPem || ''}\n`;
      const blob = new Blob([bundle], { type: 'application/x-pem-file' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${(res.primaryDomain || cert.primaryDomain || cert.id).replace(/[^a-zA-Z0-9._-]/g, '_')}.pem`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      onNotify('info', `已导出 ${cert.primaryDomain || cert.name} 证书与私钥 PEM`);
    } catch (e: unknown) {
      onNotify('error', e instanceof Error ? e.message : '下载证书失败');
    } finally {
      setSslBusy(null);
    }
  };

  const handleRenewCert = async (cert: SslCertificateItem) => {
    setSslBusy(`renew-${cert.id}`);
    try {
      const res = await apiRequest<{ message?: string }>(
        `/api/panel/ssl/certificates/${encodeURIComponent(cert.id)}/renew`,
        { method: 'POST', body: JSON.stringify({}) }
      );
      onNotify('success', res.message || `证书 ${cert.primaryDomain || cert.name} 续签完成`);
      await onUpdated();
    } catch (e: unknown) {
      onNotify('error', e instanceof Error ? e.message : '续签失败');
    } finally {
      setSslBusy(null);
    }
  };

  const handleDeleteCert = async (cert: SslCertificateItem) => {
    if (!(await confirm(`确认删除证书「${cert.primaryDomain || cert.name}」？`))) return;
    setSslBusy(`del-${cert.id}`);
    try {
      await apiRequest(`/api/panel/ssl/certificates/${encodeURIComponent(cert.id)}`, { method: 'DELETE' });
      if (sslCertId === cert.id) setSslCertId('');
      onNotify('success', '证书已删除');
      await onUpdated();
    } catch (e: unknown) {
      onNotify('error', e instanceof Error ? e.message : '删除证书失败');
    } finally {
      setSslBusy(null);
    }
  };

  const handleApplyLetsEncrypt = async () => {
    const domains = acmeDomainsText
      .split(/[\r\n,\s]+/)
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    if (domains.length === 0) {
      onNotify('error', '请至少填写一个申请域名');
      return;
    }
    if (acmeChallenge === 'dns' && !acmeDnsProviderId) {
      onNotify('error', 'DNS 验证请先选择 DNS 服务商（或切换为 HTTP 文件验证）');
      return;
    }
    setSslBusy('apply-acme');
    try {
      const res = await apiRequest<{ certificate?: SslCertificateItem }>('/api/panel/ssl/certificates/acme', {
        method: 'POST',
        body: JSON.stringify({
          name: domains[0],
          domains,
          challengeType: acmeChallenge,
          acmeAccountId,
          dnsProviderId: acmeChallenge === 'dns' ? acmeDnsProviderId : '',
          webrootNodeId: site.nodeId || 'local',
          webrootPath: site.rootDir || `${baseDir}/sites/${site.alias || site.primaryDomain}`,
          keyAlgorithm: acmeKeyAlg,
          autoRenew: true,
          autoPushOnRenew: true,
        }),
      });
      setAcmeApplyOpen(false);
      await onUpdated();
      if (acmeAutoDeploy && res.certificate) {
        await handleDeployCertToSite(res.certificate);
      } else {
        onNotify('success', `Let's Encrypt 证书申请成功（${domains.join(', ')}）`);
      }
    } catch (e: unknown) {
      onNotify('error', e instanceof Error ? e.message : '申请 Let’s Encrypt 证书失败');
    } finally {
      setSslBusy(null);
    }
  };

  const handleUploadCommercialCert = async () => {
    if (!customCertPem.trim() || !customKeyPem.trim()) {
      onNotify('error', '请完整粘贴证书 (PEM) 和私钥 (KEY)');
      return;
    }
    setSslBusy('upload-commercial');
    try {
      const res = await apiRequest<{ certificate?: SslCertificateItem }>('/api/panel/ssl/certificates/upload', {
        method: 'POST',
        body: JSON.stringify({
          name: customCertName.trim() || site.primaryDomain,
          primaryDomain: site.primaryDomain,
          domains: [site.primaryDomain, ...(site.aliases || [])].filter(Boolean),
          certPem: customCertPem.trim(),
          keyPem: customKeyPem.trim(),
          remark: `站点 ${site.primaryDomain} 上传`,
        }),
      });
      setCustomCertPem('');
      setCustomKeyPem('');
      await onUpdated();
      if (res.certificate) {
        await handleDeployCertToSite(res.certificate);
      }
    } catch (e: unknown) {
      onNotify('error', e instanceof Error ? e.message : '上传并部署证书失败');
    } finally {
      setSslBusy(null);
    }
  };

  const handleGenerateSelfSigned = async () => {
    setSslBusy('self-signed');
    try {
      const domains = [site.primaryDomain, ...(site.aliases || [])].filter(Boolean);
      const res = await apiRequest<{ certificate?: SslCertificateItem }>('/api/panel/ssl/certificates/self-signed', {
        method: 'POST',
        body: JSON.stringify({
          name: `${site.primaryDomain} (测试证书)`,
          domains,
          days: selfSignedDays,
          keyAlgorithm: selfSignedAlg,
          remark: '测试自签证书',
        }),
      });
      await onUpdated();
      if (res.certificate) {
        await handleDeployCertToSite(res.certificate);
      }
    } catch (e: unknown) {
      onNotify('error', e instanceof Error ? e.message : '生成测试证书失败');
    } finally {
      setSslBusy(null);
    }
  };

  // === Save Handlers for Other Tabs ===
  const handleSaveBasic = async () => {
    const grp = groups.find((g) => g.id === groupId);
    const aliases = aliasesText
      .split(/[\r\n,\s]+/)
      .map((s) => s.trim().toLowerCase())
      .filter((s) => s && s !== primaryDomain.trim().toLowerCase());
    await savePatch(
      {
        name: name.trim() || primaryDomain.trim(),
        primaryDomain: primaryDomain.trim().toLowerCase(),
        aliases,
        groupId: grp?.id || 'grp-default',
        groupName: grp?.name || '默认分组',
        httpPort: Number(httpPort) || 80,
        listenIpv6,
        gzip,
        websocket,
        clientMaxBodySize: clientMaxBodySize.trim() || '50m',
        remark: remark.trim(),
      },
      '域名与基本设置已保存并重载 OpenResty'
    );
  };

  const handleSaveDirectory = async () => {
    await savePatch(
      {
        rootDir: rootDir.trim(),
        runSubDir: runSubDir.trim(),
        indexFiles: indexFiles.trim() || 'index.html index.htm',
      },
      '网站目录与运行目录已更新并重载 OpenResty'
    );
  };

  const handleSaveRuntimeOrTarget = async () => {
    if (isTcp) {
      await savePatch(
        { tcpProtocol, tcpListenPort: Number(tcpListenPort) || 3306, tcpTarget: tcpTarget.trim() },
        'TCP/UDP 代理目标已更新'
      );
      return;
    }
    if (isRedirect) {
      await savePatch(
        { redirectUrl: redirectUrl.trim(), redirectCode },
        '重定向规则已更新'
      );
      return;
    }
    if (site.projectType === 'runtime') {
      const selectedRt = runtimes.find((r) => r.id === runtimeId);
      const isPhpTrad = runtimeLanguage === 'php' && runtimeMode === 'traditional';
      await savePatch(
        {
          projectType: 'runtime',
          runtimeLanguage,
          runtimeId: selectedRt?.id || runtimeId,
          runtimeName: selectedRt?.name || site.runtimeName || '',
          runtimeMode,
          fastcgiPass: isPhpTrad ? fastcgiPass.trim() : '',
          proxyPass: !isPhpTrad ? proxyPass.trim() : '',
          runCommand: runCommand.trim(),
          proxyRules,
        },
        `运行环境与反代规则已更新并重载 OpenResty`
      );
      return;
    }
    if (site.type === 'static') {
      await savePatch({ proxyRules }, '高级反向代理规则已生效并重载 OpenResty');
      return;
    }
    await savePatch(
      {
        proxyPass: proxyPass.trim(),
        subsitePath: site.type === 'subsite' ? subsitePath.trim() : undefined,
        proxyRules,
      },
      '代理目标与高级反代规则已更新并重载 OpenResty'
    );
  };

  const addPresetProxyRule = (preset: 'api' | 'ws' | 'cache' | 'custom') => {
    const id = `pr-${Date.now()}-${Math.floor(Math.random() * 1000)}`;
    const rule: WebsiteProxyRule =
      preset === 'api'
        ? {
            id,
            name: '后端 API 转发',
            path: '/api/',
            target: 'http://127.0.0.1:8080',
            host: '$host',
            stripPrefix: false,
            websocket: false,
            cacheEnabled: false,
            cacheTtl: '10m',
            connectTimeout: 10,
            readTimeout: 60,
            requestHeaders: [{ name: 'X-Forwarded-Host', value: '$host' }],
            responseHeaders: [],
            enabled: true,
          }
        : preset === 'ws'
          ? {
              id,
              name: 'WebSocket 实时通道',
              path: '/ws/',
              target: 'http://127.0.0.1:8080',
              host: '$host',
              stripPrefix: false,
              websocket: true,
              cacheEnabled: false,
              cacheTtl: '10m',
              connectTimeout: 15,
              readTimeout: 300,
              requestHeaders: [],
              responseHeaders: [],
              enabled: true,
            }
          : preset === 'cache'
            ? {
                id,
                name: '静态资源代理缓存',
                path: '^~ /assets/',
                target: 'http://127.0.0.1:8080',
                host: '$host',
                stripPrefix: false,
                websocket: false,
                cacheEnabled: true,
                cacheTtl: '1h',
                connectTimeout: 10,
                readTimeout: 30,
                requestHeaders: [],
                responseHeaders: [{ name: 'Cache-Control', value: 'public, max-age=3600' }],
                enabled: true,
              }
            : {
                id,
                name: '自定义代理规则',
                path: '/service/',
                target: 'http://127.0.0.1:9000',
                host: '$host',
                stripPrefix: false,
                websocket: true,
                cacheEnabled: false,
                cacheTtl: '10m',
                connectTimeout: 15,
                readTimeout: 60,
                requestHeaders: [],
                responseHeaders: [],
                enabled: true,
              };
    setProxyRules((prev) => [...prev, rule]);
    setExpandedProxyId(id);
  };

  const updateProxyRule = (id: string, patch: Partial<WebsiteProxyRule>) => {
    setProxyRules((prev) => prev.map((r) => (r.id === id ? { ...r, ...patch } : r)));
  };

  const removeProxyRule = (id: string) => {
    setProxyRules((prev) => prev.filter((r) => r.id !== id));
    setExpandedProxyId((prev) => (prev === id ? null : prev));
  };

  const handleSaveAlerts = async () => {
    await savePatch(
      {
        alertEnabled,
        alertSslExpireDays: Math.max(1, Math.min(90, Number(alertSslExpireDays) || 14)),
        alertOnSiteDown,
        alertHealthPath: alertHealthPath.trim() || '/',
        alertExpectedStatus: Math.max(0, Number(alertExpectedStatus) || 0),
        alertChannelIds,
      },
      '站点 SSL 到期与健康告警策略已保存'
    );
  };

  const handleRunAlertCheck = async (forceTest: boolean) => {
    setAlertCheckBusy(forceTest ? 'test' : 'check');
    try {
      const res = await apiRequest<{
        result: WebsiteAlertCheckResult;
        notified?: boolean;
        deliverySummary?: string;
      }>(`/api/panel/websites/${encodeURIComponent(site.id)}/alerts/check`, {
        method: 'POST',
        body: JSON.stringify({ triggerNotify: true, forceTest }),
      });
      setAlertResult({
        ...res.result,
        notified: res.notified,
        deliverySummary: res.deliverySummary,
      });
      if (forceTest) {
        onNotify(
          res.notified ? 'success' : 'info',
          res.notified
            ? `测试告警已推送：${res.deliverySummary || '成功'}`
            : `已生成测试事件记录（${res.deliverySummary || '尚未配置启用的通知渠道'}）`
        );
      } else {
        onNotify(
          res.result.status === 'critical' ? 'error' : res.result.status === 'warning' ? 'info' : 'success',
          `巡检完成：${res.result.message}`
        );
      }
      await onUpdated();
    } catch (e: unknown) {
      onNotify('error', e instanceof Error ? e.message : '执行站点巡检失败');
    } finally {
      setAlertCheckBusy(null);
    }
  };

  const handleSaveRewrite = async () => {
    await savePatch(
      { rewritePreset, rewriteConf },
      '伪静态规则已更新并重载 OpenResty'
    );
  };

  const handleSaveSecurity = async () => {
    await savePatch(
      {
        wafEnabled,
        wafMode,
        wafSqlInjection,
        wafXss,
        wafPathTraversal,
        wafScannerBlock,
        wafCcEnabled,
        wafCcRate: Number(wafCcRate) || 20,
        wafCcBurst: Number(wafCcBurst) || 40,
        wafCcStatus,
        wafIpWhitelist: wafIpWhitelist.trim(),
        wafCustomRules: wafCustomRules.trim(),
        rateLimitEnabled,
        rateLimitConn: Number(rateLimitConn) || 0,
        rateLimitRate: rateLimitRate.trim(),
        antiHotlinkEnabled,
        antiHotlinkExts: antiHotlinkExts.trim(),
        antiHotlinkDomains: antiHotlinkDomains.trim(),
        ipAccessMode,
        ipAccessList: ipAccessList.trim(),
      },
      'WAF 与安全策略已生效并重载 OpenResty'
    );
    void loadWafLogs();
  };

  const handleSaveRawConf = async () => {
    setSaving(true);
    setConfError('');
    try {
      const res = await apiRequest<{ output?: string }>(
        `/api/panel/websites/${encodeURIComponent(site.id)}/config`,
        {
          method: 'PUT',
          body: JSON.stringify({ content: confText }),
        }
      );
      onNotify('success', res.output || '配置已保存、校验通过并热重载（已自动留存历史快照）');
      await Promise.all([onUpdated(), loadSnapshots()]);
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : '保存配置文件失败';
      setConfError(msg);
      onNotify('error', msg);
    } finally {
      setSaving(false);
    }
  };

  const handleRestoreSnapshot = async (snap: WebsiteConfigSnapshot) => {
    if (!(await confirm(`确认将 ${site.primaryDomain} 的 Nginx 配置回滚至 ${formatShortTime(snap.createdAt)} 的快照？当前配置将自动留存备份。`))) {
      return;
    }
    setSnapBusyId(snap.id);
    setConfError('');
    try {
      const res = await apiRequest<{ output?: string }>(
        `/api/panel/websites/${encodeURIComponent(site.id)}/snapshots/${encodeURIComponent(snap.id)}/restore`,
        { method: 'POST', body: JSON.stringify({}) }
      );
      onNotify('success', res.output || '已回滚至选定历史配置并热重载');
      await Promise.all([loadRawConf(), loadSnapshots(), onUpdated()]);
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : '回滚历史快照失败';
      setConfError(msg);
      onNotify('error', msg);
    } finally {
      setSnapBusyId(null);
    }
  };

  const handleDeleteSnapshot = async (snap: WebsiteConfigSnapshot) => {
    setSnapBusyId(snap.id);
    try {
      await apiRequest(
        `/api/panel/websites/${encodeURIComponent(site.id)}/snapshots/${encodeURIComponent(snap.id)}`,
        { method: 'DELETE' }
      );
      if (previewSnapId === snap.id) setPreviewSnapId(null);
      await loadSnapshots();
    } catch (e: unknown) {
      onNotify('error', e instanceof Error ? e.message : '删除快照失败');
    } finally {
      setSnapBusyId(null);
    }
  };

  const handleCreateBackup = async () => {
    if (!bkIncludeFiles && !bkIncludeConf) {
      onNotify('error', '请至少选择备份站点目录文件或 Nginx 配置');
      return;
    }
    setBackupBusy('create');
    try {
      const res = await apiRequest<{ message?: string }>(
        `/api/panel/websites/${encodeURIComponent(site.id)}/backups`,
        {
          method: 'POST',
          body: JSON.stringify({
            includeFiles: bkIncludeFiles,
            includeConf: bkIncludeConf,
            maxKeep: Number(bkMaxKeep) || 0,
            remark: bkRemark.trim(),
          }),
        }
      );
      setBkRemark('');
      onNotify('success', res.message || '站点备份已创建');
      await loadBackups();
    } catch (e: unknown) {
      onNotify('error', e instanceof Error ? e.message : '创建站点备份失败');
    } finally {
      setBackupBusy(null);
    }
  };

  const handleRestoreBackup = async (bk: WebsiteBackupItem) => {
    if (!(await confirm(`确认从备份「${bk.filename}」还原站点 ${site.primaryDomain}？将覆盖所选的站点文件/配置并热重载 OpenResty。`))) {
      return;
    }
    setBackupBusy(`restore-${bk.id}`);
    try {
      const res = await apiRequest<{ output?: string }>(
        `/api/panel/websites/${encodeURIComponent(site.id)}/backups/${encodeURIComponent(bk.id)}/restore`,
        { method: 'POST', body: JSON.stringify({}) }
      );
      onNotify('success', res.output || '站点还原完成');
      await Promise.all([onUpdated(), loadSnapshots()]);
    } catch (e: unknown) {
      onNotify('error', e instanceof Error ? e.message : '还原站点备份失败');
    } finally {
      setBackupBusy(null);
    }
  };

  const handleDeleteBackup = async (bk: WebsiteBackupItem) => {
    if (!(await confirm(`确认删除备份文件「${bk.filename}」？`))) return;
    setBackupBusy(`del-${bk.id}`);
    try {
      await apiRequest(
        `/api/panel/websites/${encodeURIComponent(site.id)}/backups/${encodeURIComponent(bk.id)}`,
        { method: 'DELETE' }
      );
      onNotify('success', '备份已删除');
      await loadBackups();
    } catch (e: unknown) {
      onNotify('error', e instanceof Error ? e.message : '删除备份失败');
    } finally {
      setBackupBusy(null);
    }
  };

  const handleClearLogs = async () => {
    const kind = logView === 'error' ? 'error' : 'access';
    if (!(await confirm(`确认清空 ${site.primaryDomain} 的 ${kind}.log？`))) return;
    try {
      await apiRequest(`/api/panel/websites/${encodeURIComponent(site.id)}/logs?kind=${kind}`, {
        method: 'DELETE',
      });
      setLogContent('');
      onNotify('success', `已清空 ${kind}.log`);
    } catch (e: unknown) {
      onNotify('error', e instanceof Error ? e.message : '清空日志失败');
    }
  };

  const handleDeleteSite = async () => {
    if (!(await confirm(`确定删除站点「${site.primaryDomain}」？将移除 Nginx 配置文件并重载 OpenResty（站点目录文件不会被删除）。`))) return;
    setSaving(true);
    try {
      await apiRequest(`/api/panel/websites/${encodeURIComponent(site.id)}`, { method: 'DELETE' });
      onNotify('success', `已删除站点 ${site.primaryDomain}`);
      onDeleted?.(site.id);
      await onUpdated();
      onClose();
    } catch (e: unknown) {
      onNotify('error', e instanceof Error ? e.message : '删除站点失败');
    } finally {
      setSaving(false);
    }
  };

  const navItems: Array<{ id: WebsiteSettingsTab; label: string; icon: React.ComponentType<{ className?: string }>; hidden?: boolean }> = [
    { id: 'basic', label: '域名与基本', icon: Globe },
    { id: 'directory', label: '网站目录', icon: FolderOpen, hidden: isTcp || isRedirect },
    { id: 'ssl', label: 'SSL', icon: ShieldCheck, hidden: isTcp },
    { id: 'runtime', label: site.projectType === 'runtime' ? '运行环境与反代' : isTcp ? 'TCP/UDP 转发' : isRedirect ? '重定向' : '反向代理', icon: Layers },
    { id: 'rewrite', label: '伪静态', icon: Wand2, hidden: isTcp || isRedirect },
    { id: 'security', label: 'WAF 与安全', icon: Lock, hidden: isTcp },
    { id: 'alerts', label: '网站告警', icon: Bell, hidden: isTcp },
    { id: 'config', label: '配置文件', icon: FileCode2 },
    { id: 'logs', label: '流量与日志', icon: ScrollText, hidden: isTcp },
    { id: 'relations', label: '备份与同步', icon: Archive },
  ];

  const langRuntimesForSwitch = runtimes.filter((r) => r.language === runtimeLanguage);

  return (
    <div className="fixed inset-0 z-50 bg-slate-950/60 backdrop-blur-[1px] flex items-center justify-center p-3 sm:p-5" onClick={onClose}>
      <div
        className="w-full max-w-5xl h-[86vh] max-h-[780px] rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xl flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Top Modal Header (BT Panel clean titlebar style) */}
        <div className="px-5 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between bg-slate-50/70 dark:bg-slate-950/50 shrink-0">
          <div className="flex flex-wrap items-center gap-2 text-sm min-w-0">
            <span className="font-semibold text-slate-900 dark:text-white truncate">
              站点设置 [{site.primaryDomain}]
            </span>
            {site.createdAt && (
              <span className="text-[11px] text-slate-400 font-mono hidden sm:inline">
                创建于 {new Date(site.createdAt).toLocaleString()}
              </span>
            )}
            <span
              className={`text-[11px] font-medium ${
                site.enabled ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-400'
              }`}
            >
              · {site.enabled ? '运行中' : '已停用'}
            </span>
            {!isTcp && (
              <span
                className={`text-[11px] font-medium ${
                  httpsEnabled ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-400'
                }`}
              >
                · {httpsEnabled ? `HTTPS :${httpsPort}` : 'HTTP 未部署SSL'}
              </span>
            )}
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Left Sidebar + Right Content */}
        <div className="flex-1 flex min-h-0 overflow-hidden">
          {/* Left Navigation (BT Panel vertical menu) */}
          <aside className="w-40 sm:w-44 shrink-0 border-r border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 py-2 overflow-y-auto">
            {navItems
              .filter((n) => !n.hidden)
              .map((item) => {
                const Icon = item.icon;
                const active = tab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setTab(item.id)}
                    className={`w-full px-4 py-2.5 text-left text-xs flex items-center justify-between gap-2 transition-colors border-l-2 ${
                      active
                        ? 'bg-white dark:bg-slate-900 border-emerald-600 text-emerald-700 dark:text-emerald-400 font-semibold'
                        : 'border-transparent text-slate-600 dark:text-slate-400 hover:bg-slate-100/80 dark:hover:bg-slate-800/50 hover:text-slate-900 dark:hover:text-white'
                    }`}
                  >
                    <span className="inline-flex items-center gap-2 truncate">
                      <Icon className="w-3.5 h-3.5 shrink-0" />
                      <span className="truncate">{item.label}</span>
                    </span>
                    {item.id === 'ssl' && httpsEnabled && (
                      <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 shrink-0" />
                    )}
                  </button>
                );
              })}
          </aside>

          {/* Right Workspace */}
          <main className="flex-1 overflow-y-auto p-5 text-xs">
            {/* ==================== 1. BASIC & DOMAINS ==================== */}
            {tab === 'basic' && (
              <div className="space-y-4 max-w-2xl">
                <div>
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-white">域名与基本配置</h3>
                  <p className="text-[11px] text-slate-500 mt-0.5">管理主域名、附加域名、监听端口与性能开关。</p>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                  <div>
                    <label className="block text-slate-600 dark:text-slate-300 font-medium mb-1">主域名</label>
                    <input
                      value={primaryDomain}
                      onChange={(e) => setPrimaryDomain(e.target.value)}
                      className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    />
                  </div>
                  <div>
                    <label className="block text-slate-600 dark:text-slate-300 font-medium mb-1">站点分组</label>
                    <select
                      value={groupId}
                      onChange={(e) => setGroupId(e.target.value)}
                      className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950"
                    >
                      {groups.map((g) => (
                        <option key={g.id} value={g.id}>
                          {g.name}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>

                {!isTcp && (
                  <div>
                    <label className="block text-slate-600 dark:text-slate-300 font-medium mb-1">
                      附加域名（每行一个，支持 *.domain.com）
                    </label>
                    <textarea
                      rows={3}
                      value={aliasesText}
                      onChange={(e) => setAliasesText(e.target.value)}
                      placeholder={'www.example.com\nm.example.com'}
                      className="w-full p-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    />
                  </div>
                )}

                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3.5">
                  <div>
                    <label className="block text-slate-600 dark:text-slate-300 font-medium mb-1">站点别名</label>
                    <input
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                      className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950"
                    />
                  </div>
                  {!isTcp && (
                    <>
                      <div>
                        <label className="block text-slate-600 dark:text-slate-300 font-medium mb-1">HTTP 监听端口</label>
                        <input
                          type="number"
                          value={httpPort}
                          onChange={(e) => setHttpPort(Number(e.target.value) || 80)}
                          className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                        />
                      </div>
                      <div>
                        <label className="block text-slate-600 dark:text-slate-300 font-medium mb-1">最大上传 (client_max_body_size)</label>
                        <input
                          value={clientMaxBodySize}
                          onChange={(e) => setClientMaxBodySize(e.target.value)}
                          placeholder="50m"
                          className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                        />
                      </div>
                    </>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-5 pt-1">
                  <label className="inline-flex items-center gap-2 cursor-pointer">
                    <input type="checkbox" checked={listenIpv6} onChange={(e) => setListenIpv6(e.target.checked)} />
                    监听 IPv6
                  </label>
                  {!isTcp && (
                    <>
                      <label className="inline-flex items-center gap-2 cursor-pointer">
                        <input type="checkbox" checked={gzip} onChange={(e) => setGzip(e.target.checked)} />
                        开启 Gzip 压缩
                      </label>
                      <label className="inline-flex items-center gap-2 cursor-pointer">
                        <input type="checkbox" checked={websocket} onChange={(e) => setWebsocket(e.target.checked)} />
                        允许 WebSocket 透传
                      </label>
                    </>
                  )}
                </div>

                <div>
                  <label className="block text-slate-600 dark:text-slate-300 font-medium mb-1">备注</label>
                  <input
                    value={remark}
                    onChange={(e) => setRemark(e.target.value)}
                    placeholder="站点用途说明"
                    className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950"
                  />
                </div>

                <div className="pt-2">
                  <button
                    type="button"
                    disabled={saving}
                    onClick={() => void handleSaveBasic()}
                    className="h-8 px-4 rounded-md bg-emerald-600 hover:bg-emerald-500 text-white font-medium inline-flex items-center gap-1.5 disabled:opacity-50"
                  >
                    <Save className="w-3.5 h-3.5" />
                    {saving ? '保存中...' : '保存并重载'}
                  </button>
                </div>
              </div>
            )}

            {/* ==================== 2. DIRECTORY ==================== */}
            {tab === 'directory' && (
              <div className="space-y-4 max-w-2xl">
                <div>
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-white">网站目录与默认文档</h3>
                  <p className="text-[11px] text-slate-500 mt-0.5">
                    设置站点根目录及运行子目录（如 Laravel / ThinkPHP 的 <code className="font-mono">/public</code> 或前端 <code className="font-mono">/dist</code>）。
                  </p>
                </div>

                <div>
                  <label className="block text-slate-600 dark:text-slate-300 font-medium mb-1">网站根目录</label>
                  <div className="flex gap-2">
                    <input
                      value={rootDir}
                      onChange={(e) => setRootDir(e.target.value)}
                      className="flex-1 h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    />
                    <button
                      type="button"
                      onClick={() => onOpenPopupFiles(rootDir)}
                      className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 inline-flex items-center gap-1.5 shrink-0"
                    >
                      <FolderOpen className="w-3.5 h-3.5 text-blue-500" />
                      打开目录
                    </button>
                  </div>
                </div>

                <div>
                  <label className="block text-slate-600 dark:text-slate-300 font-medium mb-1">运行目录 (root 子路径)</label>
                  <input
                    value={runSubDir}
                    onChange={(e) => setRunSubDir(e.target.value)}
                    placeholder="留空或 / 表示根目录；例如 /public 或 /dist"
                    className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                  <div className="flex flex-wrap items-center gap-1.5 mt-2">
                    {['', '/public', '/dist', '/web', '/build'].map((preset) => (
                      <button
                        key={preset || 'root'}
                        type="button"
                        onClick={() => setRunSubDir(preset)}
                        className={`h-6 px-2 rounded border font-mono text-[11px] ${
                          runSubDir === preset
                            ? 'border-emerald-500 bg-emerald-50 dark:bg-emerald-950/30 text-emerald-700 dark:text-emerald-300'
                            : 'border-slate-200 dark:border-slate-700 text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
                        }`}
                      >
                        {preset || '/ (根目录)'}
                      </button>
                    ))}
                  </div>
                  <p className="text-[11px] text-slate-400 mt-1.5 font-mono">
                    实际 Nginx root：{runSubDir && runSubDir !== '/' ? `${rootDir.replace(/\/+$/, '')}/${runSubDir.replace(/^\/+/, '')}` : rootDir}
                  </p>
                </div>

                <div>
                  <label className="block text-slate-600 dark:text-slate-300 font-medium mb-1">默认文档 (index)</label>
                  <input
                    value={indexFiles}
                    onChange={(e) => setIndexFiles(e.target.value)}
                    placeholder="index.php index.html index.htm"
                    className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>

                <div className="pt-2">
                  <button
                    type="button"
                    disabled={saving}
                    onClick={() => void handleSaveDirectory()}
                    className="h-8 px-4 rounded-md bg-emerald-600 hover:bg-emerald-500 text-white font-medium inline-flex items-center gap-1.5 disabled:opacity-50"
                  >
                    <Save className="w-3.5 h-3.5" />
                    {saving ? '保存中...' : '保存目录配置'}
                  </button>
                </div>
              </div>
            )}

            {/* ==================== 3. BT-STYLE SSL WORKBENCH ==================== */}
            {tab === 'ssl' && (
              <div className="space-y-4">
                {/* Top BT-style 5 Sub-tabs */}
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 dark:border-slate-800">
                  <div className="flex flex-wrap items-center -mb-px">
                    {(
                      [
                        {
                          id: 'current',
                          label: httpsEnabled ? '当前证书 -[已部署SSL]' : '当前证书 -[未部署]',
                          accent: httpsEnabled,
                        },
                        { id: 'commercial', label: '商用 / 自定义证书' },
                        { id: 'selfsigned', label: '测试证书' },
                        { id: 'letsencrypt', label: "Let's Encrypt" },
                        { id: 'folder', label: `证书夹 (${certs.length})` },
                      ] as Array<{ id: SslSubTab; label: string; accent?: boolean }>
                    ).map((st) => {
                      const active = sslSubTab === st.id;
                      return (
                        <button
                          key={st.id}
                          type="button"
                          onClick={() => setSslSubTab(st.id)}
                          className={`px-3.5 py-2.5 text-xs font-medium border-t border-l border-r rounded-t-md transition-colors whitespace-nowrap -mr-px ${
                            active
                              ? 'bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-700 text-emerald-600 dark:text-emerald-400 relative z-10'
                              : 'bg-slate-50/70 dark:bg-slate-950/40 border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                          }`}
                        >
                          {st.id === 'current' ? (
                            <>
                              当前证书 -
                              <span className={httpsEnabled ? 'text-emerald-600 dark:text-emerald-400 font-semibold' : 'text-slate-400'}>
                                {httpsEnabled ? '[已部署SSL]' : '[未部署]'}
                              </span>
                            </>
                          ) : (
                            st.label
                          )}
                        </button>
                      );
                    })}
                  </div>
                  {onNavigate && (
                    <button
                      type="button"
                      onClick={() => {
                        onClose();
                        onNavigate('ssl');
                      }}
                      className="text-[11px] text-slate-500 hover:text-emerald-600 dark:hover:text-emerald-400 inline-flex items-center gap-1 pb-2"
                    >
                      全局证书中心
                      <ExternalLink className="w-3 h-3" />
                    </button>
                  )}
                </div>

                {/* SNI 443 Conflict Warning */}
                {sniConflict && streamSni && (
                  <div className="rounded-lg border border-amber-300 dark:border-amber-800 bg-amber-50/80 dark:bg-amber-950/30 p-3 flex flex-wrap items-center justify-between gap-2 text-amber-800 dark:text-amber-200">
                    <div className="flex items-center gap-2">
                      <AlertTriangle className="w-4 h-4 shrink-0" />
                      <span>
                        当前节点已开启共用 :{streamSni.listenPort} SNI 分流，站点 HTTPS 端口不应与 :{streamSni.listenPort} 冲突，建议改为内部端口 :{streamSni.defaultPort}。
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => setHttpsPort(streamSni.defaultPort)}
                      className="h-7 px-2.5 rounded bg-amber-600 text-white hover:bg-amber-500 text-[11px] font-medium"
                    >
                      一键改为 :{streamSni.defaultPort}
                    </button>
                  </div>
                )}

                {/* --- Sub-tab A: 当前证书 --- */}
                {sslSubTab === 'current' && (
                  <div className="space-y-4">
                    {httpsEnabled ? (
                      <div className="rounded-lg border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50/40 dark:bg-emerald-950/20 p-4 space-y-3">
                        <div className="flex flex-wrap items-start justify-between gap-3">
                          <div className="flex items-start gap-2.5">
                            <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 mt-0.5 shrink-0" />
                            <div>
                              <div className="text-sm font-semibold text-slate-900 dark:text-white">
                                {currentCert?.primaryDomain || site.primaryDomain}
                                <span className="ml-2 text-xs font-normal text-emerald-600 dark:text-emerald-400">
                                  已部署 SSL
                                </span>
                              </div>
                              <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-1 space-y-0.5">
                                <div>
                                  签发机构：{currentCert?.issuer || '已同步至站点证书目录'} · 密钥算法：{currentCert?.keyAlgorithm || 'ECDSA / RSA'}
                                </div>
                                {currentCert && (
                                  <div className="font-mono tabular-nums">
                                    覆盖域名：{(currentCert.domains || [currentCert.primaryDomain]).filter(Boolean).join(', ')}
                                  </div>
                                )}
                                <div className="font-mono text-slate-400">
                                  证书目录：{site.certDir || `${baseDir}/certs/${site.alias || site.primaryDomain}`}
                                </div>
                              </div>
                            </div>
                          </div>
                          {currentCert && (
                            <div className="text-right shrink-0">
                              <div
                                className={`text-sm font-semibold font-mono tabular-nums ${
                                  (currentCert.daysRemaining ?? 90) <= 15
                                    ? 'text-rose-600 dark:text-rose-400'
                                    : (currentCert.daysRemaining ?? 90) <= 30
                                    ? 'text-amber-600 dark:text-amber-400'
                                    : 'text-emerald-600 dark:text-emerald-400'
                                }`}
                              >
                                剩余 {currentCert.daysRemaining ?? '?'} 天
                              </div>
                              {currentCert.validTo && (
                                <div className="text-[11px] text-slate-400 font-mono">
                                  到期 {new Date(currentCert.validTo).toLocaleDateString()}
                                </div>
                              )}
                            </div>
                          )}
                        </div>
                        <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-emerald-200/70 dark:border-emerald-900/50">
                          {currentCert && (
                            <>
                              <button
                                type="button"
                                onClick={() => void handleDownloadCertPem(currentCert)}
                                className="h-7 px-3 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 inline-flex items-center gap-1"
                              >
                                <Download className="w-3 h-3" />
                                下载 PEM
                              </button>
                              {(currentCert.source === 'acme_dns' || currentCert.source === 'acme_http') && (
                                <button
                                  type="button"
                                  disabled={sslBusy === `renew-${currentCert.id}`}
                                  onClick={() => void handleRenewCert(currentCert)}
                                  className="h-7 px-3 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 inline-flex items-center gap-1"
                                >
                                  <RotateCw className={`w-3 h-3 ${sslBusy === `renew-${currentCert.id}` ? 'animate-spin' : ''}`} />
                                  立即续签
                                </button>
                              )}
                            </>
                          )}
                          <button
                            type="button"
                            onClick={() => setSslSubTab('letsencrypt')}
                            className="h-7 px-3 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800"
                          >
                            更换证书
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleDisableSsl()}
                            className="h-7 px-3 rounded-md border border-rose-200 dark:border-rose-800 text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/30 ml-auto"
                          >
                            关闭 SSL
                          </button>
                        </div>
                      </div>
                    ) : (
                      <div className="rounded-lg border border-dashed border-slate-300 dark:border-slate-700 p-6 text-center space-y-2.5">
                        <ShieldAlert className="w-7 h-7 text-slate-400 mx-auto" />
                        <div className="text-sm font-medium text-slate-700 dark:text-slate-200">
                          当前站点尚未部署 SSL 证书
                        </div>
                        <p className="text-[11px] text-slate-500 max-w-md mx-auto">
                          建议前往「Let&apos;s Encrypt」免费一键签发并自动部署，或从「证书夹」选用已有泛域名证书，也可在「商用 / 自定义证书」直接粘贴 PEM 与私钥。
                        </p>
                        <div className="flex flex-wrap items-center justify-center gap-2 pt-1">
                          <button
                            type="button"
                            onClick={() => {
                              setSslSubTab('letsencrypt');
                              setAcmeApplyOpen(true);
                            }}
                            className="h-8 px-4 rounded-md bg-emerald-600 hover:bg-emerald-500 text-white font-medium"
                          >
                            申请 Let&apos;s Encrypt 免费证书
                          </button>
                          <button
                            type="button"
                            onClick={() => setSslSubTab('folder')}
                            className="h-8 px-3.5 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
                          >
                            从证书夹部署
                          </button>
                          <button
                            type="button"
                            onClick={() => setSslSubTab('commercial')}
                            className="h-8 px-3.5 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
                          >
                            粘贴商用证书
                          </button>
                        </div>
                      </div>
                    )}

                    {/* HTTPS Strategy Switches */}
                    <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-4 space-y-3">
                      <div className="font-semibold text-slate-800 dark:text-slate-200">HTTPS 传输策略</div>
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                        <div>
                          <label className="block text-slate-600 dark:text-slate-300 mb-1">HTTPS 监听端口</label>
                          <input
                            type="number"
                            value={httpsPort}
                            onChange={(e) => setHttpsPort(Number(e.target.value) || 443)}
                            className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                          />
                        </div>
                        <div>
                          <label className="block text-slate-600 dark:text-slate-300 mb-1">绑定证书记录</label>
                          <select
                            value={sslCertId}
                            onChange={(e) => setSslCertId(e.target.value)}
                            className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950"
                          >
                            <option value="">（手动目录 / 未绑定）</option>
                            {certs.map((c) => (
                              <option key={c.id} value={c.id}>
                                {c.primaryDomain || c.name} ({c.daysRemaining ?? '?'}天)
                                {certMatchesDomain(c, site.primaryDomain) ? ' ★匹配' : ''}
                              </option>
                            ))}
                          </select>
                        </div>
                      </div>
                      <div className="flex flex-wrap items-center gap-5 pt-1">
                        <label className="inline-flex items-center gap-2 cursor-pointer">
                          <input
                            type="checkbox"
                            checked={httpsEnabled}
                            onChange={(e) => setHttpsEnabled(e.target.checked)}
                          />
                          启用 HTTPS
                        </label>
                        <label className="inline-flex items-center gap-2 cursor-pointer">
                          <input
                            type="checkbox"
                            disabled={!httpsEnabled}
                            checked={forceHttps}
                            onChange={(e) => setForceHttps(e.target.checked)}
                          />
                          强制 HTTPS（HTTP 301 跳转）
                        </label>
                        <label className="inline-flex items-center gap-2 cursor-pointer">
                          <input
                            type="checkbox"
                            disabled={!httpsEnabled}
                            checked={http2}
                            onChange={(e) => setHttp2(e.target.checked)}
                          />
                          HTTP/2
                        </label>
                        <label className="inline-flex items-center gap-2 cursor-pointer">
                          <input
                            type="checkbox"
                            disabled={!httpsEnabled}
                            checked={hsts}
                            onChange={(e) => setHsts(e.target.checked)}
                          />
                          开启 HSTS
                        </label>
                      </div>
                      <div className="pt-1">
                        <button
                          type="button"
                          disabled={saving}
                          onClick={() =>
                            void savePatch(
                              {
                                httpsEnabled,
                                httpsPort: Number(httpsPort) || 443,
                                forceHttps: httpsEnabled && forceHttps,
                                http2,
                                hsts: httpsEnabled && hsts,
                                sslCertId,
                              },
                              'HTTPS 策略已保存并热重载 OpenResty'
                            )
                          }
                          className="h-8 px-4 rounded-md bg-emerald-600 hover:bg-emerald-500 text-white font-medium inline-flex items-center gap-1.5 disabled:opacity-50"
                        >
                          <Save className="w-3.5 h-3.5" />
                          保存 HTTPS 设置
                        </button>
                      </div>
                    </div>
                  </div>
                )}

                {/* --- Sub-tab B: Let's Encrypt (matching Screenshot 1 closely!) --- */}
                {sslSubTab === 'letsencrypt' && (
                  <div className="space-y-3.5">
                    {/* Top Action Row: green 申请证书 button + refresh */}
                    <div className="flex items-center justify-between gap-2">
                      <button
                        type="button"
                        onClick={() => setAcmeApplyOpen((v) => !v)}
                        className="h-8 px-4 rounded-md bg-emerald-600 hover:bg-emerald-500 text-white font-medium inline-flex items-center gap-1.5"
                      >
                        <Plus className="w-3.5 h-3.5" />
                        {acmeApplyOpen ? '收起申请表单' : '申请证书'}
                      </button>
                      <button
                        type="button"
                        onClick={() => void onUpdated()}
                        title="刷新证书订单列表"
                        className="h-8 w-8 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 inline-flex items-center justify-center text-slate-600 dark:text-slate-300"
                      >
                        <RefreshCw className="w-3.5 h-3.5" />
                      </button>
                    </div>

                    {/* Inline Apply Form */}
                    {acmeApplyOpen && (
                      <div className="rounded-lg border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50/30 dark:bg-emerald-950/20 p-4 space-y-3">
                        <div className="font-semibold text-slate-900 dark:text-white">
                          申请免费 ACME / Let&apos;s Encrypt 证书
                        </div>
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                          <div>
                            <label className="block text-slate-600 dark:text-slate-300 mb-1">
                              申请域名（每行一个，DNS 验证支持 *.domain.com）
                            </label>
                            <textarea
                              rows={3}
                              value={acmeDomainsText}
                              onChange={(e) => setAcmeDomainsText(e.target.value)}
                              className="w-full p-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                            />
                          </div>
                          <div className="space-y-2.5">
                            <div>
                              <label className="block text-slate-600 dark:text-slate-300 mb-1">验证方式</label>
                              <div className="flex items-center gap-4">
                                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                                  <input
                                    type="radio"
                                    checked={acmeChallenge === 'dns'}
                                    onChange={() => setAcmeChallenge('dns')}
                                  />
                                  DNS 验证 (支持泛域名)
                                </label>
                                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                                  <input
                                    type="radio"
                                    checked={acmeChallenge === 'http'}
                                    onChange={() => setAcmeChallenge('http')}
                                  />
                                  文件验证 (HTTP-01)
                                </label>
                              </div>
                            </div>
                            {acmeChallenge === 'dns' && (
                              <div>
                                <label className="block text-slate-600 dark:text-slate-300 mb-1">DNS 服务商</label>
                                <select
                                  value={acmeDnsProviderId}
                                  onChange={(e) => setAcmeDnsProviderId(e.target.value)}
                                  className="w-full h-8 px-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950"
                                >
                                  {dnsProviders.length === 0 ? (
                                    <option value="">尚未配置 DNS 服务商（请先在域名 DNS 模块添加）</option>
                                  ) : (
                                    dnsProviders.map((p) => (
                                      <option key={p.id} value={p.id}>
                                        {p.name} ({p.type})
                                      </option>
                                    ))
                                  )}
                                </select>
                              </div>
                            )}
                            <div className="grid grid-cols-2 gap-2">
                              <div>
                                <label className="block text-slate-600 dark:text-slate-300 mb-1">ACME 账号</label>
                                <select
                                  value={acmeAccountId}
                                  onChange={(e) => setAcmeAccountId(e.target.value)}
                                  className="w-full h-8 px-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950"
                                >
                                  {acmeAccounts.length === 0 ? (
                                    <option value="">默认自动注册</option>
                                  ) : (
                                    acmeAccounts.map((a) => (
                                      <option key={a.id} value={a.id}>
                                        {a.name || a.email}
                                      </option>
                                    ))
                                  )}
                                </select>
                              </div>
                              <div>
                                <label className="block text-slate-600 dark:text-slate-300 mb-1">密钥算法</label>
                                <select
                                  value={acmeKeyAlg}
                                  onChange={(e) => setAcmeKeyAlg(e.target.value)}
                                  className="w-full h-8 px-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                                >
                                  <option value="EC-384">EC-384</option>
                                  <option value="EC-256">EC-256</option>
                                  <option value="RSA-2048">RSA-2048</option>
                                </select>
                              </div>
                            </div>
                          </div>
                        </div>
                        <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                          <label className="inline-flex items-center gap-2 cursor-pointer text-slate-700 dark:text-slate-200">
                            <input
                              type="checkbox"
                              checked={acmeAutoDeploy}
                              onChange={(e) => setAcmeAutoDeploy(e.target.checked)}
                            />
                            签发完成后自动部署到当前站点 ({site.primaryDomain}) 并开启 HTTPS
                          </label>
                          <button
                            type="button"
                            disabled={sslBusy === 'apply-acme'}
                            onClick={() => void handleApplyLetsEncrypt()}
                            className="h-8 px-4 rounded-md bg-emerald-600 hover:bg-emerald-500 text-white font-medium disabled:opacity-50"
                          >
                            {sslBusy === 'apply-acme' ? '签发中...' : '立即申请'}
                          </button>
                        </div>
                      </div>
                    )}

                    {/* BT Panel style Certificate Orders Table */}
                    <div className="rounded-lg border border-slate-200 dark:border-slate-800 overflow-hidden">
                      <div className="overflow-x-auto">
                        <table className="w-full text-left text-xs">
                          <thead className="bg-slate-50 dark:bg-slate-950/60 border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                            <tr>
                              <th className="py-2.5 px-3.5 font-medium">域名</th>
                              <th className="py-2.5 px-3 font-medium">到期时间</th>
                              <th className="py-2.5 px-3 font-medium">订单状态</th>
                              <th className="py-2.5 px-3 font-medium">验证方式</th>
                              <th className="py-2.5 px-3.5 font-medium text-right">操作</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                            {acmeCerts.length === 0 ? (
                              <tr>
                                <td colSpan={5} className="py-10 text-center text-slate-400">
                                  暂无 Let&apos;s Encrypt 证书订单，点击左上角「申请证书」一键签发
                                </td>
                              </tr>
                            ) : (
                              acmeCerts.map((c) => {
                                const matched = certMatchesDomain(c, site.primaryDomain);
                                const isDeployedHere = httpsEnabled && sslCertId === c.id;
                                const days = c.daysRemaining ?? 0;
                                return (
                                  <tr
                                    key={c.id}
                                    className={`hover:bg-slate-50/70 dark:hover:bg-slate-800/40 ${
                                      isDeployedHere ? 'bg-emerald-50/40 dark:bg-emerald-950/20' : ''
                                    }`}
                                  >
                                    <td className="py-2.5 px-3.5 font-mono">
                                      <div className="space-y-0.5">
                                        {(c.domains && c.domains.length > 0 ? c.domains : [c.primaryDomain || c.name || c.id]).map((d) => (
                                          <div key={d} className="text-slate-800 dark:text-slate-200">
                                            {d}
                                          </div>
                                        ))}
                                      </div>
                                      <div className="flex items-center gap-2 mt-0.5 font-sans text-[10px]">
                                        {isDeployedHere && (
                                          <span className="text-emerald-600 dark:text-emerald-400 font-medium">
                                            ● 当前站点已部署
                                          </span>
                                        )}
                                        {!isDeployedHere && matched && (
                                          <span className="text-blue-600 dark:text-blue-400">★ 匹配当前域名</span>
                                        )}
                                      </div>
                                    </td>
                                    <td className="py-2.5 px-3 font-mono tabular-nums whitespace-nowrap">
                                      <span
                                        className={
                                          days <= 7
                                            ? 'text-rose-600 dark:text-rose-400 font-medium'
                                            : days <= 30
                                            ? 'text-amber-600 dark:text-amber-400 font-medium'
                                            : 'text-emerald-600 dark:text-emerald-400'
                                        }
                                      >
                                        剩余{days}天
                                      </span>
                                    </td>
                                    <td className="py-2.5 px-3 whitespace-nowrap">
                                      <span
                                        className={
                                          c.status === 'error'
                                            ? 'text-rose-600 dark:text-rose-400'
                                            : 'text-emerald-600 dark:text-emerald-400'
                                        }
                                      >
                                        {c.status === 'error' ? '申请失败' : '订单完成'}
                                      </span>
                                    </td>
                                    <td className="py-2.5 px-3 text-slate-600 dark:text-slate-300 whitespace-nowrap">
                                      {getCertSourceLabel(c.source)}
                                    </td>
                                    <td className="py-2.5 px-3.5 text-right whitespace-nowrap">
                                      <div className="inline-flex items-center gap-1.5 text-emerald-600 dark:text-emerald-400">
                                        <button
                                          type="button"
                                          disabled={sslBusy === `deploy-${c.id}`}
                                          onClick={() => void handleDeployCertToSite(c)}
                                          className="hover:underline font-medium disabled:opacity-50"
                                        >
                                          {sslBusy === `deploy-${c.id}` ? '部署中' : isDeployedHere ? '重部署' : '部署'}
                                        </button>
                                        <span className="text-slate-300 dark:text-slate-700">|</span>
                                        <button
                                          type="button"
                                          disabled={sslBusy === `dl-${c.id}`}
                                          onClick={() => void handleDownloadCertPem(c)}
                                          className="hover:underline disabled:opacity-50"
                                        >
                                          下载
                                        </button>
                                        <span className="text-slate-300 dark:text-slate-700">|</span>
                                        <button
                                          type="button"
                                          disabled={sslBusy === `renew-${c.id}`}
                                          onClick={() => void handleRenewCert(c)}
                                          className="hover:underline disabled:opacity-50"
                                        >
                                          续签
                                        </button>
                                        <span className="text-slate-300 dark:text-slate-700">|</span>
                                        <button
                                          type="button"
                                          disabled={sslBusy === `del-${c.id}`}
                                          onClick={() => void handleDeleteCert(c)}
                                          className="text-rose-600 dark:text-rose-400 hover:underline disabled:opacity-50"
                                        >
                                          删除
                                        </button>
                                      </div>
                                    </td>
                                  </tr>
                                );
                              })
                            )}
                          </tbody>
                        </table>
                      </div>
                    </div>

                    {/* Practical operational tips (matching Screenshot 1) */}
                    <ul className="text-[11px] text-slate-500 dark:text-slate-400 space-y-1 pl-4 list-disc">
                      <li>申请之前，请确保域名已正确解析到本机（使用 DNS 验证可无需 80 端口，并支持 *.泛域名）。</li>
                      <li>Let&apos;s Encrypt 免费证书有效期 90 天，支持多域名；开启自动续签后到期前自动续期并热重载 OpenResty。</li>
                      <li>若站点前置了 CDN 或强 301 重定向，HTTP 文件验证可能失败，推荐改用 DNS 验证。</li>
                      <li>部署后若无法访问 HTTPS，请检查云服务器安全组与本机防火墙是否已放行 {httpsPort} 端口。</li>
                    </ul>
                  </div>
                )}

                {/* --- Sub-tab C: 商用 / 自定义证书 --- */}
                {sslSubTab === 'commercial' && (
                  <div className="space-y-3.5">
                    <p className="text-[11px] text-slate-500">
                      将云厂商或商用 CA 颁发的 Nginx 格式私钥 (KEY) 与证书链 (PEM / CRT) 粘贴到下方，点击即可入库并立即部署到当前站点。
                    </p>
                    <div>
                      <label className="block text-slate-600 dark:text-slate-300 font-medium mb-1">证书名称 / 备注</label>
                      <input
                        value={customCertName}
                        onChange={(e) => setCustomCertName(e.target.value)}
                        placeholder={site.primaryDomain}
                        className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                      />
                    </div>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
                      <div>
                        <label className="block text-slate-600 dark:text-slate-300 font-medium mb-1">
                          密钥 (KEY)
                        </label>
                        <textarea
                          rows={9}
                          value={customKeyPem}
                          onChange={(e) => setCustomKeyPem(e.target.value)}
                          placeholder={'-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----'}
                          className="w-full p-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono text-[11px]"
                        />
                      </div>
                      <div>
                        <label className="block text-slate-600 dark:text-slate-300 font-medium mb-1">
                          证书 (PEM 格式 / 含中间证书链)
                        </label>
                        <textarea
                          rows={9}
                          value={customCertPem}
                          onChange={(e) => setCustomCertPem(e.target.value)}
                          placeholder={'-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----'}
                          className="w-full p-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono text-[11px]"
                        />
                      </div>
                    </div>
                    <div>
                      <button
                        type="button"
                        disabled={sslBusy === 'upload-commercial'}
                        onClick={() => void handleUploadCommercialCert()}
                        className="h-8 px-4 rounded-md bg-emerald-600 hover:bg-emerald-500 text-white font-medium disabled:opacity-50"
                      >
                        {sslBusy === 'upload-commercial' ? '上传并部署中...' : '保存并立即部署 SSL'}
                      </button>
                    </div>
                  </div>
                )}

                {/* --- Sub-tab D: 证书夹 --- */}
                {sslSubTab === 'folder' && (
                  <div className="space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="relative flex-1 max-w-xs">
                        <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                        <input
                          value={certSearch}
                          onChange={(e) => setCertSearch(e.target.value)}
                          placeholder="搜索域名、签发机构或备注..."
                          className="w-full h-8 pl-8 pr-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
                        />
                      </div>
                      <span className="text-[11px] text-slate-400">匹配当前域名的证书已优先置顶</span>
                    </div>

                    <div className="rounded-lg border border-slate-200 dark:border-slate-800 overflow-hidden">
                      <div className="overflow-x-auto">
                        <table className="w-full text-left text-xs">
                          <thead className="bg-slate-50 dark:bg-slate-950/60 border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                            <tr>
                              <th className="py-2.5 px-3.5 font-medium">证书域名</th>
                              <th className="py-2.5 px-3 font-medium">签发机构 / 来源</th>
                              <th className="py-2.5 px-3 font-medium">有效期</th>
                              <th className="py-2.5 px-3.5 font-medium text-right">操作</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                            {folderCerts.length === 0 ? (
                              <tr>
                                <td colSpan={4} className="py-10 text-center text-slate-400">
                                  证书夹暂无证书
                                </td>
                              </tr>
                            ) : (
                              folderCerts.map((c) => {
                                const matched = certMatchesDomain(c, site.primaryDomain);
                                const isDeployedHere = httpsEnabled && sslCertId === c.id;
                                return (
                                  <tr
                                    key={c.id}
                                    className={`hover:bg-slate-50/70 dark:hover:bg-slate-800/40 ${
                                      isDeployedHere ? 'bg-emerald-50/40 dark:bg-emerald-950/20' : ''
                                    }`}
                                  >
                                    <td className="py-2.5 px-3.5 font-mono">
                                      <div className="text-slate-900 dark:text-white font-medium">
                                        {c.primaryDomain || c.name}
                                      </div>
                                      {c.domains && c.domains.length > 1 && (
                                        <div className="text-[10px] text-slate-400 truncate max-w-[260px]">
                                          {c.domains.join(', ')}
                                        </div>
                                      )}
                                      {isDeployedHere ? (
                                        <div className="font-sans text-[10px] text-emerald-600 dark:text-emerald-400 font-medium">
                                          ● 当前站点已部署
                                        </div>
                                      ) : matched ? (
                                        <div className="font-sans text-[10px] text-blue-600 dark:text-blue-400">
                                          ★ 匹配当前域名
                                        </div>
                                      ) : null}
                                    </td>
                                    <td className="py-2.5 px-3 text-slate-600 dark:text-slate-300">
                                      <div>{c.issuer || '-'}</div>
                                      <div className="text-[10px] text-slate-400">{getCertSourceLabel(c.source)}</div>
                                    </td>
                                    <td className="py-2.5 px-3 font-mono tabular-nums whitespace-nowrap">
                                      <span
                                        className={
                                          (c.daysRemaining ?? 0) <= 15
                                            ? 'text-rose-600 dark:text-rose-400'
                                            : 'text-emerald-600 dark:text-emerald-400'
                                        }
                                      >
                                        剩余{c.daysRemaining ?? '?'}天
                                      </span>
                                    </td>
                                    <td className="py-2.5 px-3.5 text-right whitespace-nowrap">
                                      <div className="inline-flex items-center gap-1.5 text-emerald-600 dark:text-emerald-400">
                                        <button
                                          type="button"
                                          disabled={sslBusy === `deploy-${c.id}`}
                                          onClick={() => void handleDeployCertToSite(c)}
                                          className="hover:underline font-medium"
                                        >
                                          {isDeployedHere ? '重部署' : '部署'}
                                        </button>
                                        <span className="text-slate-300 dark:text-slate-700">|</span>
                                        <button
                                          type="button"
                                          onClick={() => void handleDownloadCertPem(c)}
                                          className="hover:underline"
                                        >
                                          下载
                                        </button>
                                        <span className="text-slate-300 dark:text-slate-700">|</span>
                                        <button
                                          type="button"
                                          onClick={() => void handleDeleteCert(c)}
                                          className="text-rose-600 dark:text-rose-400 hover:underline"
                                        >
                                          删除
                                        </button>
                                      </div>
                                    </td>
                                  </tr>
                                );
                              })
                            )}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  </div>
                )}

                {/* --- Sub-tab E: 测试证书 (Self-signed) --- */}
                {sslSubTab === 'selfsigned' && (
                  <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-4 space-y-3.5 max-w-xl">
                    <div className="flex items-center gap-2">
                      <Sparkles className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                      <h4 className="text-sm font-semibold text-slate-900 dark:text-white">一键生成自签测试证书</h4>
                    </div>
                    <p className="text-[11px] text-slate-500">
                      适用于内网服务、开发调试或 Cloudflare Origin 源站加密（浏览器直接访问会提示不受信任，生产公网站点请使用 Let&apos;s Encrypt 或商用证书）。
                    </p>
                    <div className="grid grid-cols-2 gap-3">
                      <div>
                        <label className="block text-slate-600 dark:text-slate-300 mb-1">有效期（天）</label>
                        <select
                          value={selfSignedDays}
                          onChange={(e) => setSelfSignedDays(Number(e.target.value))}
                          className="w-full h-8 px-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                        >
                          <option value={90}>90 天</option>
                          <option value={365}>365 天（1 年）</option>
                          <option value={3650}>3650 天（10 年）</option>
                        </select>
                      </div>
                      <div>
                        <label className="block text-slate-600 dark:text-slate-300 mb-1">密钥算法</label>
                        <select
                          value={selfSignedAlg}
                          onChange={(e) => setSelfSignedAlg(e.target.value)}
                          className="w-full h-8 px-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                        >
                          <option value="EC-384">ECDSA P-384</option>
                          <option value="EC-256">ECDSA P-256</option>
                          <option value="RSA-2048">RSA 2048</option>
                        </select>
                      </div>
                    </div>
                    <button
                      type="button"
                      disabled={sslBusy === 'self-signed'}
                      onClick={() => void handleGenerateSelfSigned()}
                      className="h-8 px-4 rounded-md bg-emerald-600 hover:bg-emerald-500 text-white font-medium disabled:opacity-50"
                    >
                      {sslBusy === 'self-signed' ? '生成并部署中...' : `一键生成并部署至 ${site.primaryDomain}`}
                    </button>
                  </div>
                )}
              </div>
            )}

            {/* ==================== 4. RUNTIME / PROXY / REDIRECT / TCP ==================== */}
            {tab === 'runtime' && (
              <div className="space-y-4 max-w-2xl">
                {site.projectType === 'runtime' ? (
                  <>
                    <div className="flex items-center justify-between gap-2">
                      <div>
                        <h3 className="text-sm font-semibold text-slate-900 dark:text-white">运行环境切换与上游配置</h3>
                        <p className="text-[11px] text-slate-500 mt-0.5">
                          可一键切换该站点绑定的运行环境版本（例如 PHP 8.2 → PHP 8.3），自动更新 FastCGI / 反代上游并热重载。
                        </p>
                      </div>
                      {onNavigate && (
                        <button
                          type="button"
                          onClick={() => {
                            onClose();
                            onNavigate('runtimes');
                          }}
                          className="text-[11px] text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-1 shrink-0"
                        >
                          管理运行环境
                          <ExternalLink className="w-3 h-3" />
                        </button>
                      )}
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                      <div>
                        <label className="block text-slate-600 dark:text-slate-300 font-medium mb-1">语言类型</label>
                        <select
                          value={runtimeLanguage}
                          onChange={(e) => {
                            const nextLang = e.target.value as WebsiteRuntimeLanguage;
                            setRuntimeLanguage(nextLang);
                            const match = runtimes.find((r) => r.language === nextLang);
                            if (match) {
                              const mode = (match.runtimeMode || (nextLang === 'php' ? 'traditional' : 'async')) as
                                | 'traditional'
                                | 'swoole'
                                | 'thinkphp'
                                | 'async';
                              setRuntimeId(match.id);
                              setRuntimeMode(mode);
                              const up = getRuntimeUpstream(match);
                              if (nextLang === 'php' && mode === 'traditional') setFastcgiPass(up);
                              else setProxyPass(up);
                            }
                          }}
                          className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950"
                        >
                          <option value="php">PHP</option>
                          <option value="node">Node.js</option>
                          <option value="java">Java</option>
                          <option value="go">Go</option>
                          <option value="python">Python</option>
                          <option value="dotnet">.NET</option>
                        </select>
                      </div>
                      <div>
                        <label className="block text-slate-600 dark:text-slate-300 font-medium mb-1">绑定运行环境</label>
                        <select
                          value={runtimeId}
                          onChange={(e) => {
                            const nextId = e.target.value;
                            setRuntimeId(nextId);
                            const found = runtimes.find((r) => r.id === nextId);
                            if (found) {
                              const mode = (found.runtimeMode || (found.language === 'php' ? 'traditional' : 'async')) as
                                | 'traditional'
                                | 'swoole'
                                | 'thinkphp'
                                | 'async';
                              setRuntimeMode(mode);
                              const up = getRuntimeUpstream(found);
                              if (found.language === 'php' && mode === 'traditional') setFastcgiPass(up);
                              else setProxyPass(up);
                              if (found.runCommand) setRunCommand(found.runCommand);
                            }
                          }}
                          className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950"
                        >
                          <option value="">（手动自定义上游）</option>
                          {langRuntimesForSwitch.map((rt) => (
                            <option key={rt.id} value={rt.id}>
                              {rt.name} · v{rt.version} · {RUNTIME_MODE_LABEL[rt.runtimeMode || (rt.language === 'php' ? 'traditional' : 'async')]} ({rt.status === 'running' ? '运行中' : '已停止'})
                            </option>
                          ))}
                        </select>
                      </div>
                    </div>

                    {runtimeLanguage === 'php' && runtimeMode === 'traditional' ? (
                      <div>
                        <label className="block text-slate-600 dark:text-slate-300 font-medium mb-1">FastCGI 地址 (fastcgi_pass)</label>
                        <input
                          value={fastcgiPass}
                          onChange={(e) => setFastcgiPass(e.target.value)}
                          placeholder="127.0.0.1:9000"
                          className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                        />
                      </div>
                    ) : (
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                        <div>
                          <label className="block text-slate-600 dark:text-slate-300 font-medium mb-1">上游反代地址 (proxy_pass)</label>
                          <input
                            value={proxyPass}
                            onChange={(e) => setProxyPass(e.target.value)}
                            placeholder="http://127.0.0.1:3000"
                            className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                          />
                        </div>
                        <div>
                          <label className="block text-slate-600 dark:text-slate-300 font-medium mb-1">启动命令备注</label>
                          <input
                            value={runCommand}
                            onChange={(e) => setRunCommand(e.target.value)}
                            className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                          />
                        </div>
                      </div>
                    )}
                  </>
                ) : isTcp ? (
                  <>
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-white">TCP / UDP 四层转发配置</h3>
                    <div className="grid grid-cols-3 gap-3">
                      <div>
                        <label className="block text-slate-600 dark:text-slate-300 mb-1">协议</label>
                        <select
                          value={tcpProtocol}
                          onChange={(e) => setTcpProtocol(e.target.value as 'tcp' | 'udp' | 'tcp_udp')}
                          className="w-full h-8 px-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950"
                        >
                          <option value="tcp">TCP</option>
                          <option value="udp">UDP</option>
                          <option value="tcp_udp">TCP + UDP</option>
                        </select>
                      </div>
                      <div>
                        <label className="block text-slate-600 dark:text-slate-300 mb-1">监听端口</label>
                        <input
                          type="number"
                          value={tcpListenPort}
                          onChange={(e) => setTcpListenPort(Number(e.target.value))}
                          className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                        />
                      </div>
                      <div>
                        <label className="block text-slate-600 dark:text-slate-300 mb-1">目标地址</label>
                        <input
                          value={tcpTarget}
                          onChange={(e) => setTcpTarget(e.target.value)}
                          className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                        />
                      </div>
                    </div>
                  </>
                ) : isRedirect ? (
                  <>
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-white">域名重定向设置</h3>
                    <div className="grid grid-cols-3 gap-3">
                      <div className="col-span-2">
                        <label className="block text-slate-600 dark:text-slate-300 mb-1">目标 URL</label>
                        <input
                          value={redirectUrl}
                          onChange={(e) => setRedirectUrl(e.target.value)}
                          className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                        />
                      </div>
                      <div>
                        <label className="block text-slate-600 dark:text-slate-300 mb-1">状态码</label>
                        <select
                          value={redirectCode}
                          onChange={(e) => setRedirectCode(Number(e.target.value) as 301 | 302)}
                          className="w-full h-8 px-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950"
                        >
                          <option value={301}>301 永久</option>
                          <option value={302}>302 临时</option>
                        </select>
                      </div>
                    </div>
                  </>
                ) : site.type === 'static' ? (
                  <div>
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-white">静态站点路径级反向代理</h3>
                    <p className="text-[11px] text-slate-500 mt-0.5">
                      静态/SPA 站点可直接挂载后端 API、WebSocket 或 CDN 缓存路径（如 <code className="font-mono">/api/</code> → 本地后端服务），无需手改配置文件。
                    </p>
                  </div>
                ) : (
                  <>
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-white">反向代理目标配置</h3>
                    {site.type === 'subsite' && (
                      <div>
                        <label className="block text-slate-600 dark:text-slate-300 mb-1">子站点路径前缀</label>
                        <input
                          value={subsitePath}
                          onChange={(e) => setSubsitePath(e.target.value)}
                          className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                        />
                      </div>
                    )}
                    <div>
                      <label className="block text-slate-600 dark:text-slate-300 mb-1">默认根路径上游 (location / proxy_pass)</label>
                      <input
                        value={proxyPass}
                        onChange={(e) => setProxyPass(e.target.value)}
                        className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                      />
                    </div>
                  </>
                )}

                {/* Advanced Multi-Path Reverse Proxy Rules (available for all HTTP sites) */}
                {!isTcp && !isRedirect && (
                  <div className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <h4 className="text-xs font-semibold text-slate-900 dark:text-white">
                          多路径反向代理规则 ({proxyRules.length})
                        </h4>
                        <p className="text-[11px] text-slate-500 mt-0.5">
                          支持多路径 location 分流、上游代理缓存、超时调优及自定义请求/响应头。
                        </p>
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => addPresetProxyRule('api')}
                          className="h-7 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-[11px] inline-flex items-center gap-1 whitespace-nowrap"
                        >
                          <Plus className="w-3 h-3" /> API /api/
                        </button>
                        <button
                          type="button"
                          onClick={() => addPresetProxyRule('ws')}
                          className="h-7 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-[11px] inline-flex items-center gap-1 whitespace-nowrap"
                        >
                          <Plus className="w-3 h-3" /> WebSocket /ws/
                        </button>
                        <button
                          type="button"
                          onClick={() => addPresetProxyRule('cache')}
                          className="h-7 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-[11px] inline-flex items-center gap-1 whitespace-nowrap"
                        >
                          <Plus className="w-3 h-3" /> 缓存加速
                        </button>
                        <button
                          type="button"
                          onClick={() => addPresetProxyRule('custom')}
                          className="h-7 px-2.5 rounded-md bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 hover:opacity-90 text-[11px] font-medium inline-flex items-center gap-1 whitespace-nowrap"
                        >
                          <Plus className="w-3 h-3" /> 新增规则
                        </button>
                      </div>
                    </div>

                    {proxyRules.length === 0 ? (
                      <div className="rounded-lg border border-dashed border-slate-200 dark:border-slate-800 px-4 py-6 text-center text-[11px] text-slate-400">
                        暂无多路径反向代理规则。点击上方模板按钮即可添加 <code className="font-mono">/api/</code>、WebSocket 或代理缓存路径。
                      </div>
                    ) : (
                      <div className="space-y-2.5">
                        {proxyRules.map((rule) => {
                          const isExpanded = expandedProxyId === rule.id;
                          return (
                            <div
                              key={rule.id}
                              className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-950/40 overflow-hidden"
                            >
                              <div className="px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 bg-slate-50/70 dark:bg-slate-900/60">
                                <div className="flex items-center gap-2.5 min-w-0">
                                  <input
                                    type="checkbox"
                                    checked={rule.enabled}
                                    onChange={(e) => updateProxyRule(rule.id, { enabled: e.target.checked })}
                                    className="accent-emerald-600"
                                    title="启用/停用该规则"
                                  />
                                  <button
                                    type="button"
                                    onClick={() => setExpandedProxyId(isExpanded ? null : rule.id)}
                                    className="text-left min-w-0"
                                  >
                                    <div className="text-xs font-medium text-slate-900 dark:text-white flex items-center gap-1.5 flex-wrap">
                                      <span className="font-mono text-blue-600 dark:text-blue-400">{rule.path || '/'}</span>
                                      <span className="text-slate-400">→</span>
                                      <span className="font-mono text-slate-700 dark:text-slate-300 truncate max-w-[220px]">{rule.target}</span>
                                    </div>
                                    <div className="text-[11px] text-slate-500 flex items-center gap-1.5 mt-0.5">
                                      <span>{rule.name || '未命名规则'}</span>
                                      {rule.websocket && <span>· WebSocket</span>}
                                      {rule.cacheEnabled && <span>· 缓存 {rule.cacheTtl || '10m'}</span>}
                                      {(rule.requestHeaders?.length || 0) + (rule.responseHeaders?.length || 0) > 0 && (
                                        <span>
                                          · 自定义头 {(rule.requestHeaders?.length || 0) + (rule.responseHeaders?.length || 0)} 项
                                        </span>
                                      )}
                                    </div>
                                  </button>
                                </div>
                                <div className="flex items-center gap-2 shrink-0">
                                  <button
                                    type="button"
                                    onClick={() => setExpandedProxyId(isExpanded ? null : rule.id)}
                                    className="text-[11px] text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap"
                                  >
                                    {isExpanded ? '收起' : '编辑'}
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => removeProxyRule(rule.id)}
                                    className="text-slate-400 hover:text-rose-600 p-1"
                                    title="删除规则"
                                  >
                                    <Trash2 className="w-3.5 h-3.5" />
                                  </button>
                                </div>
                              </div>

                              {isExpanded && (
                                <div className="p-3.5 border-t border-slate-200 dark:border-slate-800 space-y-3 text-xs">
                                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                                    <div>
                                      <label className="block text-[11px] text-slate-500 mb-1">规则名称</label>
                                      <input
                                        value={rule.name || ''}
                                        onChange={(e) => updateProxyRule(rule.id, { name: e.target.value })}
                                        placeholder="如：后端 API"
                                        className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950"
                                      />
                                    </div>
                                    <div>
                                      <label className="block text-[11px] text-slate-500 mb-1">匹配路径 (location)</label>
                                      <input
                                        value={rule.path}
                                        onChange={(e) => updateProxyRule(rule.id, { path: e.target.value })}
                                        placeholder="/api/ 或 ^~ /assets/"
                                        className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                                      />
                                    </div>
                                    <div>
                                      <label className="block text-[11px] text-slate-500 mb-1">上游目标 (proxy_pass)</label>
                                      <input
                                        value={rule.target}
                                        onChange={(e) => updateProxyRule(rule.id, { target: e.target.value })}
                                        placeholder="http://127.0.0.1:8080"
                                        className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                                      />
                                    </div>
                                  </div>

                                  <div className="grid grid-cols-1 sm:grid-cols-4 gap-2.5">
                                    <div>
                                      <label className="block text-[11px] text-slate-500 mb-1">转发 Host 头</label>
                                      <input
                                        value={rule.host || ''}
                                        onChange={(e) => updateProxyRule(rule.id, { host: e.target.value })}
                                        placeholder="$host"
                                        className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                                      />
                                    </div>
                                    <div>
                                      <label className="block text-[11px] text-slate-500 mb-1">连接超时 (秒)</label>
                                      <input
                                        type="number"
                                        min={0}
                                        max={300}
                                        value={rule.connectTimeout || 0}
                                        onChange={(e) => updateProxyRule(rule.id, { connectTimeout: Math.max(0, Number(e.target.value) || 0) })}
                                        className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono tabular-nums"
                                      />
                                    </div>
                                    <div>
                                      <label className="block text-[11px] text-slate-500 mb-1">读取超时 (秒)</label>
                                      <input
                                        type="number"
                                        min={0}
                                        max={3600}
                                        value={rule.readTimeout || 0}
                                        onChange={(e) => updateProxyRule(rule.id, { readTimeout: Math.max(0, Number(e.target.value) || 0) })}
                                        className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono tabular-nums"
                                      />
                                    </div>
                                    <div>
                                      <label className="block text-[11px] text-slate-500 mb-1">缓存时长</label>
                                      <select
                                        disabled={!rule.cacheEnabled}
                                        value={rule.cacheTtl || '10m'}
                                        onChange={(e) => updateProxyRule(rule.id, { cacheTtl: e.target.value })}
                                        className="w-full h-8 px-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono disabled:opacity-50"
                                      >
                                        <option value="1m">1 分钟 (1m)</option>
                                        <option value="10m">10 分钟 (10m)</option>
                                        <option value="1h">1 小时 (1h)</option>
                                        <option value="24h">24 小时 (24h)</option>
                                        <option value="7d">7 天 (7d)</option>
                                      </select>
                                    </div>
                                  </div>

                                  <div className="flex flex-wrap items-center gap-4">
                                    <label className="inline-flex items-center gap-1.5 cursor-pointer">
                                      <input
                                        type="checkbox"
                                        checked={Boolean(rule.stripPrefix)}
                                        onChange={(e) => updateProxyRule(rule.id, { stripPrefix: e.target.checked })}
                                        className="accent-emerald-600"
                                      />
                                      去除匹配前缀（proxy_pass 补齐尾部 /）
                                    </label>
                                    <label className="inline-flex items-center gap-1.5 cursor-pointer">
                                      <input
                                        type="checkbox"
                                        checked={Boolean(rule.websocket)}
                                        onChange={(e) => updateProxyRule(rule.id, { websocket: e.target.checked })}
                                        className="accent-emerald-600"
                                      />
                                      支持 WebSocket
                                    </label>
                                    <label className="inline-flex items-center gap-1.5 cursor-pointer">
                                      <input
                                        type="checkbox"
                                        checked={Boolean(rule.cacheEnabled)}
                                        onChange={(e) => updateProxyRule(rule.id, { cacheEnabled: e.target.checked })}
                                        className="accent-emerald-600"
                                      />
                                      开启代理缓存 (np_proxy_cache)
                                    </label>
                                  </div>

                                  {/* Custom Request & Response Headers */}
                                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-2 border-t border-slate-100 dark:border-slate-800">
                                    <div className="space-y-1.5">
                                      <div className="flex items-center justify-between">
                                        <span className="text-[11px] font-medium text-slate-600 dark:text-slate-300">
                                          自定义请求头 (proxy_set_header)
                                        </span>
                                        <button
                                          type="button"
                                          onClick={() =>
                                            updateProxyRule(rule.id, {
                                              requestHeaders: [...(rule.requestHeaders || []), { name: '', value: '' }],
                                            })
                                          }
                                          className="text-[11px] text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-0.5"
                                        >
                                          <Plus className="w-3 h-3" /> 添加
                                        </button>
                                      </div>
                                      {(rule.requestHeaders || []).map((hdr, idx) => (
                                        <div key={idx} className="flex items-center gap-1.5">
                                          <input
                                            value={hdr.name}
                                            onChange={(e) => {
                                              const next = [...(rule.requestHeaders || [])];
                                              next[idx] = { ...next[idx], name: e.target.value };
                                              updateProxyRule(rule.id, { requestHeaders: next });
                                            }}
                                            placeholder="Header-Name"
                                            className="w-2/5 h-7 px-2 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-[11px]"
                                          />
                                          <input
                                            value={hdr.value}
                                            onChange={(e) => {
                                              const next = [...(rule.requestHeaders || [])];
                                              next[idx] = { ...next[idx], value: e.target.value };
                                              updateProxyRule(rule.id, { requestHeaders: next });
                                            }}
                                            placeholder="Value"
                                            className="flex-1 h-7 px-2 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-[11px]"
                                          />
                                          <button
                                            type="button"
                                            onClick={() => {
                                              const next = (rule.requestHeaders || []).filter((_, j) => j !== idx);
                                              updateProxyRule(rule.id, { requestHeaders: next });
                                            }}
                                            className="text-slate-400 hover:text-rose-500 p-0.5"
                                          >
                                            <X className="w-3 h-3" />
                                          </button>
                                        </div>
                                      ))}
                                    </div>

                                    <div className="space-y-1.5">
                                      <div className="flex items-center justify-between">
                                        <span className="text-[11px] font-medium text-slate-600 dark:text-slate-300">
                                          自定义响应头 (add_header)
                                        </span>
                                        <button
                                          type="button"
                                          onClick={() =>
                                            updateProxyRule(rule.id, {
                                              responseHeaders: [...(rule.responseHeaders || []), { name: '', value: '' }],
                                            })
                                          }
                                          className="text-[11px] text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-0.5"
                                        >
                                          <Plus className="w-3 h-3" /> 添加
                                        </button>
                                      </div>
                                      {(rule.responseHeaders || []).map((hdr, idx) => (
                                        <div key={idx} className="flex items-center gap-1.5">
                                          <input
                                            value={hdr.name}
                                            onChange={(e) => {
                                              const next = [...(rule.responseHeaders || [])];
                                              next[idx] = { ...next[idx], name: e.target.value };
                                              updateProxyRule(rule.id, { responseHeaders: next });
                                            }}
                                            placeholder="Header-Name"
                                            className="w-2/5 h-7 px-2 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-[11px]"
                                          />
                                          <input
                                            value={hdr.value}
                                            onChange={(e) => {
                                              const next = [...(rule.responseHeaders || [])];
                                              next[idx] = { ...next[idx], value: e.target.value };
                                              updateProxyRule(rule.id, { responseHeaders: next });
                                            }}
                                            placeholder="Value"
                                            className="flex-1 h-7 px-2 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-[11px]"
                                          />
                                          <button
                                            type="button"
                                            onClick={() => {
                                              const next = (rule.responseHeaders || []).filter((_, j) => j !== idx);
                                              updateProxyRule(rule.id, { responseHeaders: next });
                                            }}
                                            className="text-slate-400 hover:text-rose-500 p-0.5"
                                          >
                                            <X className="w-3 h-3" />
                                          </button>
                                        </div>
                                      ))}
                                    </div>
                                  </div>
                                </div>
                              )}
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </div>
                )}

                <div className="pt-2">
                  <button
                    type="button"
                    disabled={saving}
                    onClick={() => void handleSaveRuntimeOrTarget()}
                    className="h-8 px-4 rounded-md bg-emerald-600 hover:bg-emerald-500 text-white font-medium inline-flex items-center gap-1.5 disabled:opacity-50"
                  >
                    <Save className="w-3.5 h-3.5" />
                    {saving ? '保存中...' : '保存并热重载'}
                  </button>
                </div>
              </div>
            )}

            {/* ==================== 5. REWRITE ==================== */}
            {tab === 'rewrite' && (
              <div className="space-y-4">
                <div>
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-white">伪静态规则 (URL Rewrite)</h3>
                  <p className="text-[11px] text-slate-500 mt-0.5">
                    选择常用框架模板或自定义 Nginx <code className="font-mono">location / rewrite</code> 片段。
                  </p>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {Object.entries(REWRITE_SNIPPETS).map(([key, item]) => (
                    <button
                      key={key}
                      type="button"
                      onClick={() => {
                        setRewritePreset(key);
                        setRewriteConf(item.snippet);
                      }}
                      className={`h-7 px-3 rounded-md border text-xs transition-colors ${
                        rewritePreset === key
                          ? 'border-emerald-500 bg-emerald-50 dark:bg-emerald-950/30 text-emerald-700 dark:text-emerald-300 font-medium'
                          : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
                      }`}
                    >
                      {item.label}
                    </button>
                  ))}
                </div>
                <textarea
                  rows={12}
                  value={rewriteConf}
                  onChange={(e) => setRewriteConf(e.target.value)}
                  className="w-full p-3 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-950 text-emerald-300 font-mono text-xs leading-relaxed"
                />
                <button
                  type="button"
                  disabled={saving}
                  onClick={() => void handleSaveRewrite()}
                  className="h-8 px-4 rounded-md bg-emerald-600 hover:bg-emerald-500 text-white font-medium inline-flex items-center gap-1.5 disabled:opacity-50"
                >
                  <Save className="w-3.5 h-3.5" />
                  保存伪静态并重载
                </button>
              </div>
            )}

            {/* ==================== 6. WAF & ACCESS SECURITY ==================== */}
            {tab === 'security' && (
              <div className="space-y-5 max-w-3xl">
                <div>
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-white">OpenResty WAF 防护与访问控制</h3>
                  <p className="text-[11px] text-slate-500 mt-0.5">
                    基于 OpenResty 原生 Lua 引擎实时拦截 SQL 注入、XSS、敏感路径扫描与 CC 刷量，所有策略直接写入站点配置并热重载。
                  </p>
                </div>

                {/* OpenResty WAF & CC Protection */}
                <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-4 space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <ShieldCheck className={`w-4 h-4 ${wafEnabled ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-400'}`} />
                      <span className="font-semibold text-slate-900 dark:text-white">站点 WAF 与 CC 防护</span>
                      <span className="text-[11px] text-slate-400">
                        · {wafEnabled ? (wafMode === 'log' ? '观察记录模式' : '实时拦截模式') : '未开启'}
                      </span>
                    </div>
                    <div className="flex items-center gap-3">
                      {wafEnabled && (
                        <div className="inline-flex rounded-md border border-slate-200 dark:border-slate-700 p-0.5 bg-slate-50 dark:bg-slate-950">
                          <button
                            type="button"
                            onClick={() => setWafMode('block')}
                            className={`h-6 px-2.5 rounded text-[11px] font-medium transition-colors whitespace-nowrap ${
                              wafMode === 'block'
                                ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-sm'
                                : 'text-slate-500 hover:text-slate-700 dark:hover:text-slate-300'
                            }`}
                          >
                            拦截 (403)
                          </button>
                          <button
                            type="button"
                            onClick={() => setWafMode('log')}
                            className={`h-6 px-2.5 rounded text-[11px] font-medium transition-colors whitespace-nowrap ${
                              wafMode === 'log'
                                ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-sm'
                                : 'text-slate-500 hover:text-slate-700 dark:hover:text-slate-300'
                            }`}
                          >
                            仅记录日志
                          </button>
                        </div>
                      )}
                      <label className="inline-flex items-center gap-2 cursor-pointer font-medium text-slate-800 dark:text-slate-200">
                        <input
                          type="checkbox"
                          checked={wafEnabled}
                          onChange={(e) => setWafEnabled(e.target.checked)}
                          className="accent-emerald-600"
                        />
                        启用 WAF
                      </label>
                    </div>
                  </div>

                  {wafEnabled && (
                    <div className="space-y-4 pt-3 border-t border-slate-100 dark:border-slate-800">
                      {/* Core Rule Checkboxes */}
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                        {[
                          { label: 'SQL 注入防护', desc: '拦截 union select、sleep()、information_schema 等特征', checked: wafSqlInjection, set: setWafSqlInjection },
                          { label: 'XSS 跨站脚本防护', desc: '拦截 <script>、javascript:、onerror/onload 注入', checked: wafXss, set: setWafXss },
                          { label: '路径穿越与敏感文件', desc: '拦截 ../、/.env、/.git/、wp-config.php、/etc/passwd', checked: wafPathTraversal, set: setWafPathTraversal },
                          { label: '恶意扫描器 / 坏 UA 拦截', desc: '拦截 sqlmap、nikto、acunetix、masscan、nmap 等扫描特征', checked: wafScannerBlock, set: setWafScannerBlock },
                        ].map((item) => (
                          <label
                            key={item.label}
                            className="flex items-start gap-2.5 p-2.5 rounded-md border border-slate-200/80 dark:border-slate-800 hover:bg-slate-50/70 dark:hover:bg-slate-800/40 cursor-pointer"
                          >
                            <input
                              type="checkbox"
                              checked={item.checked}
                              onChange={(e) => item.set(e.target.checked)}
                              className="mt-0.5 accent-emerald-600"
                            />
                            <div className="min-w-0">
                              <div className="font-medium text-slate-800 dark:text-slate-200">{item.label}</div>
                              <div className="text-[11px] text-slate-500 mt-0.5">{item.desc}</div>
                            </div>
                          </label>
                        ))}
                      </div>

                      {/* CC Frequency Defense */}
                      <div className="pt-3 border-t border-slate-100 dark:border-slate-800 space-y-2.5">
                        <div className="flex items-center justify-between">
                          <div>
                            <div className="font-medium text-slate-800 dark:text-slate-200">CC 频率攻击防护</div>
                            <div className="text-[11px] text-slate-500">
                              基于 OpenResty 共享内存字典 <code className="font-mono">np_waf_cc</code> 按单 IP 每秒请求数实时限频
                            </div>
                          </div>
                          <label className="inline-flex items-center gap-2 cursor-pointer">
                            <input
                              type="checkbox"
                              checked={wafCcEnabled}
                              onChange={(e) => setWafCcEnabled(e.target.checked)}
                              className="accent-emerald-600"
                            />
                            开启 CC 防护
                          </label>
                        </div>
                        {wafCcEnabled && (
                          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                            <div>
                              <label className="block text-slate-600 dark:text-slate-300 mb-1">单 IP 基准速率 (req/s)</label>
                              <input
                                type="number"
                                min={1}
                                max={10000}
                                value={wafCcRate}
                                onChange={(e) => setWafCcRate(Math.max(1, Number(e.target.value) || 20))}
                                className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono tabular-nums"
                              />
                            </div>
                            <div>
                              <label className="block text-slate-600 dark:text-slate-300 mb-1">突发容忍上限 (burst)</label>
                              <input
                                type="number"
                                min={0}
                                max={20000}
                                value={wafCcBurst}
                                onChange={(e) => setWafCcBurst(Math.max(0, Number(e.target.value) || 0))}
                                className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono tabular-nums"
                              />
                            </div>
                            <div>
                              <label className="block text-slate-600 dark:text-slate-300 mb-1">超限响应状态码</label>
                              <select
                                value={wafCcStatus}
                                onChange={(e) => setWafCcStatus(Number(e.target.value) as 429 | 503 | 444)}
                                className="w-full h-8 px-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono tabular-nums"
                              >
                                <option value={429}>429 Too Many Requests</option>
                                <option value={503}>503 Service Unavailable</option>
                                <option value={444}>444 直接断开连接</option>
                              </select>
                            </div>
                          </div>
                        )}
                      </div>

                      {/* Whitelist & Custom Rules */}
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-2">
                        <div>
                          <label className="block text-slate-600 dark:text-slate-300 mb-1">
                            WAF 白名单 IP（默认已放行本机 127.0.0.1 / ::1）
                          </label>
                          <textarea
                            rows={3}
                            value={wafIpWhitelist}
                            onChange={(e) => setWafIpWhitelist(e.target.value)}
                            placeholder={'10.0.0.5\n192.168.1.100'}
                            className="w-full p-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-[11px]"
                          />
                        </div>
                        <div>
                          <label className="block text-slate-600 dark:text-slate-300 mb-1">
                            自定义拦截 URI 正则（每行一条，安全沙箱编译）
                          </label>
                          <textarea
                            rows={3}
                            value={wafCustomRules}
                            onChange={(e) => setWafCustomRules(e.target.value)}
                            placeholder={'/xmlrpc\\.php\n/phpmyadmin'}
                            className="w-full p-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-[11px]"
                          />
                        </div>
                      </div>

                      {/* Live WAF Interception Log Viewer */}
                      <div className="pt-3 border-t border-slate-100 dark:border-slate-800 space-y-2">
                        <div className="flex items-center justify-between">
                          <div className="text-[11px] font-medium text-slate-700 dark:text-slate-300 tabular-nums">
                            近期 WAF 命中记录 ({wafLogs.length})
                          </div>
                          <button
                            type="button"
                            disabled={wafLogsLoading}
                            onClick={() => void loadWafLogs()}
                            className="h-6 px-2 rounded border border-slate-200 dark:border-slate-700 text-[11px] hover:bg-slate-50 dark:hover:bg-slate-800 inline-flex items-center gap-1"
                          >
                            <RefreshCw className={`w-3 h-3 ${wafLogsLoading ? 'animate-spin' : ''}`} />
                            刷新记录
                          </button>
                        </div>
                        {wafLogs.length === 0 ? (
                          <div className="text-[11px] text-slate-400 py-2">
                            暂无 <code className="font-mono">[NP-WAF]</code> 命中日志（保存并启用 WAF 后将实时从站点 error.log 解析命中事件）。
                          </div>
                        ) : (
                          <pre className="max-h-36 overflow-auto p-2.5 rounded-md bg-slate-950 text-amber-300 font-mono text-[11px] leading-relaxed whitespace-pre-wrap">
                            {wafLogs.join('\n')}
                          </pre>
                        )}
                      </div>
                    </div>
                  )}
                </div>

                {/* Rate & Concurrency Limit */}
                <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-4 space-y-3">
                  <div className="flex items-center justify-between">
                    <div className="font-semibold text-slate-900 dark:text-white">流量与并发限制</div>
                    <label className="inline-flex items-center gap-2 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={rateLimitEnabled}
                        onChange={(e) => setRateLimitEnabled(e.target.checked)}
                      />
                      启用限流
                    </label>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label className="block text-slate-600 dark:text-slate-300 mb-1">
                        单 IP 最大并发连接数 (<code className="font-mono">limit_conn perip</code>)
                      </label>
                      <input
                        type="number"
                        min={1}
                        disabled={!rateLimitEnabled}
                        value={rateLimitConn}
                        onChange={(e) => setRateLimitConn(Number(e.target.value) || 0)}
                        className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono tabular-nums disabled:opacity-50"
                      />
                    </div>
                    <div>
                      <label className="block text-slate-600 dark:text-slate-300 mb-1">
                        单连接带宽限速 (<code className="font-mono">limit_rate</code>，如 512k / 2m)
                      </label>
                      <input
                        disabled={!rateLimitEnabled}
                        value={rateLimitRate}
                        onChange={(e) => setRateLimitRate(e.target.value)}
                        placeholder="512k"
                        className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono disabled:opacity-50"
                      />
                    </div>
                  </div>
                </div>

                {/* Anti-Hotlink */}
                <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-4 space-y-3">
                  <div className="flex items-center justify-between">
                    <div className="font-semibold text-slate-900 dark:text-white">防盗链 (Hotlink Protection)</div>
                    <label className="inline-flex items-center gap-2 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={antiHotlinkEnabled}
                        onChange={(e) => setAntiHotlinkEnabled(e.target.checked)}
                      />
                      启用防盗链
                    </label>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label className="block text-slate-600 dark:text-slate-300 mb-1">受保护文件后缀（| 分隔）</label>
                      <input
                        disabled={!antiHotlinkEnabled}
                        value={antiHotlinkExts}
                        onChange={(e) => setAntiHotlinkExts(e.target.value)}
                        className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono disabled:opacity-50"
                      />
                    </div>
                    <div>
                      <label className="block text-slate-600 dark:text-slate-300 mb-1">额外允许的来源域名（空格分隔）</label>
                      <input
                        disabled={!antiHotlinkEnabled}
                        value={antiHotlinkDomains}
                        onChange={(e) => setAntiHotlinkDomains(e.target.value)}
                        placeholder="*.trusted.com partner.com"
                        className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono disabled:opacity-50"
                      />
                    </div>
                  </div>
                </div>

                {/* IP Allow / Deny */}
                <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-4 space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <div className="font-semibold text-slate-900 dark:text-white">IP 访问控制</div>
                    <select
                      value={ipAccessMode}
                      onChange={(e) => setIpAccessMode(e.target.value as '' | 'allow' | 'deny')}
                      className="h-7 px-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
                    >
                      <option value="">不限制</option>
                      <option value="deny">黑名单（禁止以下 IP）</option>
                      <option value="allow">白名单（仅允许以下 IP）</option>
                    </select>
                  </div>
                  {ipAccessMode && (
                    <div>
                      <label className="block text-slate-600 dark:text-slate-300 mb-1">
                        IP 或 CIDR 网段列表（每行或空格分隔）
                      </label>
                      <textarea
                        rows={4}
                        value={ipAccessList}
                        onChange={(e) => setIpAccessList(e.target.value)}
                        placeholder={'192.168.1.0/24\n10.0.0.10'}
                        className="w-full p-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                      />
                    </div>
                  )}
                </div>

                <button
                  type="button"
                  disabled={saving}
                  onClick={() => void handleSaveSecurity()}
                  className="h-8 px-4 rounded-md bg-emerald-600 hover:bg-emerald-500 text-white font-medium inline-flex items-center gap-1.5 disabled:opacity-50"
                >
                  <Save className="w-3.5 h-3.5" />
                  {saving ? '应用中...' : '应用 WAF 与安全策略并重载'}
                </button>
              </div>
            )}

            {/* ==================== 7. RAW NGINX CONFIG + SNAPSHOTS ==================== */}
            {tab === 'config' && (
              <div className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-white">站点 Nginx 配置文件</h3>
                    <div className="font-mono text-[11px] text-slate-400 mt-0.5">
                      {site.confPath} · 保存前自动留存快照，语法校验失败将自动回滚
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setConfText(generateWebsiteNginxConf(site, baseDir))}
                      className="h-7 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
                    >
                      重新生成标准配置
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        void loadRawConf();
                        void loadSnapshots();
                      }}
                      disabled={confLoading}
                      className="h-7 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 inline-flex items-center gap-1 whitespace-nowrap"
                    >
                      <RefreshCw className={`w-3 h-3 ${confLoading ? 'animate-spin' : ''}`} />
                      重载文件
                    </button>
                  </div>
                </div>
                {confError && (
                  <div className="rounded-md border border-rose-200 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/40 px-3 py-2 text-rose-700 dark:text-rose-300 font-mono text-[11px]">
                    {confError}
                  </div>
                )}
                <textarea
                  value={confText}
                  onChange={(e) => setConfText(e.target.value)}
                  className="min-h-[300px] w-full p-3 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-950 text-emerald-300 font-mono text-xs leading-relaxed"
                />
                <div className="flex justify-end">
                  <button
                    type="button"
                    disabled={saving}
                    onClick={() => void handleSaveRawConf()}
                    className="h-8 px-4 rounded-md bg-emerald-600 hover:bg-emerald-500 text-white font-medium inline-flex items-center gap-1.5 disabled:opacity-50"
                  >
                    <Save className="w-3.5 h-3.5" />
                    {saving ? '校验并保存中...' : '保存并执行 openresty -t 重载'}
                  </button>
                </div>

                {/* Config History Snapshots */}
                <div className="rounded-lg border border-slate-200 dark:border-slate-800 overflow-hidden">
                  <div className="px-4 py-2.5 bg-slate-50 dark:bg-slate-950/60 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
                    <div className="flex items-center gap-2 font-semibold text-slate-900 dark:text-white">
                      <History className="w-3.5 h-3.5 text-slate-500" />
                      <span>配置历史快照</span>
                      <span className="text-[11px] font-mono tabular-nums font-normal text-slate-400">
                        ({snapshots.length} / 最多保留 20 份)
                      </span>
                    </div>
                    <button
                      type="button"
                      disabled={snapshotsLoading}
                      onClick={() => void loadSnapshots()}
                      className="text-[11px] text-slate-500 hover:text-slate-800 dark:hover:text-slate-200 inline-flex items-center gap-1"
                    >
                      <RefreshCw className={`w-3 h-3 ${snapshotsLoading ? 'animate-spin' : ''}`} />
                      刷新
                    </button>
                  </div>
                  {snapshots.length === 0 ? (
                    <div className="px-4 py-6 text-center text-[11px] text-slate-400">
                      暂无历史配置快照。每次修改站点设置或手工编辑配置时都会自动留存上一版本。
                    </div>
                  ) : (
                    <div className="divide-y divide-slate-100 dark:divide-slate-800 max-h-64 overflow-y-auto">
                      {snapshots.map((snap) => {
                        const expanded = previewSnapId === snap.id;
                        return (
                          <div key={snap.id} className="px-4 py-2.5 space-y-2">
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div className="flex flex-wrap items-center gap-2 text-xs min-w-0">
                                <span className="font-mono tabular-nums text-slate-700 dark:text-slate-200 font-medium">
                                  {formatShortTime(snap.createdAt)}
                                </span>
                                <span className="text-slate-300 dark:text-slate-700">·</span>
                                <span className="text-slate-600 dark:text-slate-300">{snap.reason}</span>
                                {snap.actor && (
                                  <>
                                    <span className="text-slate-300 dark:text-slate-700">·</span>
                                    <span className="font-mono text-[11px] text-slate-400">{snap.actor}</span>
                                  </>
                                )}
                                <span className="text-slate-300 dark:text-slate-700">·</span>
                                <span className="font-mono tabular-nums text-[11px] text-slate-400">
                                  {formatByteSize(snap.content.length)}
                                </span>
                              </div>
                              <div className="inline-flex items-center gap-2 shrink-0">
                                <button
                                  type="button"
                                  onClick={() => setPreviewSnapId(expanded ? null : snap.id)}
                                  className="text-slate-600 dark:text-slate-300 hover:underline text-[11px]"
                                >
                                  {expanded ? '收起' : '查看'}
                                </button>
                                <span className="text-slate-300 dark:text-slate-700">|</span>
                                <button
                                  type="button"
                                  disabled={snapBusyId === snap.id}
                                  onClick={() => void handleRestoreSnapshot(snap)}
                                  className="text-emerald-600 dark:text-emerald-400 hover:underline text-[11px] font-medium inline-flex items-center gap-1 disabled:opacity-50"
                                >
                                  <RotateCcw className="w-3 h-3" />
                                  {snapBusyId === snap.id ? '回滚中...' : '一键回滚'}
                                </button>
                                <span className="text-slate-300 dark:text-slate-700">|</span>
                                <button
                                  type="button"
                                  disabled={snapBusyId === snap.id}
                                  onClick={() => void handleDeleteSnapshot(snap)}
                                  className="text-rose-600 dark:text-rose-400 hover:underline text-[11px] disabled:opacity-50"
                                >
                                  删除
                                </button>
                              </div>
                            </div>
                            {expanded && (
                              <pre className="p-2.5 rounded-md bg-slate-950 text-slate-200 font-mono text-[11px] max-h-48 overflow-auto whitespace-pre-wrap">
                                {snap.content}
                              </pre>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* ==================== 8. WEBSITE TRAFFIC ANALYTICS & LOGS ==================== */}
            {tab === 'logs' && (
              <div className="space-y-4 h-full flex flex-col">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="inline-flex rounded-md border border-slate-200 dark:border-slate-700 p-0.5 bg-slate-50 dark:bg-slate-950">
                    <button
                      type="button"
                      onClick={() => setLogView('analytics')}
                      className={`h-7 px-3 rounded text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap ${
                        logView === 'analytics'
                          ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-sm'
                          : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
                      }`}
                    >
                      <BarChart3 className="w-3.5 h-3.5" />
                      流量分析
                    </button>
                    <button
                      type="button"
                      onClick={() => setLogView('access')}
                      className={`h-7 px-3 rounded text-xs font-medium whitespace-nowrap ${
                        logView === 'access'
                          ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-sm'
                          : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
                      }`}
                    >
                      访问日志 (access.log)
                    </button>
                    <button
                      type="button"
                      onClick={() => setLogView('error')}
                      className={`h-7 px-3 rounded text-xs font-medium whitespace-nowrap ${
                        logView === 'error'
                          ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-sm'
                          : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
                      }`}
                    >
                      错误日志 (error.log)
                    </button>
                  </div>

                  {logView === 'analytics' ? (
                    <div className="flex items-center gap-2">
                      <select
                        value={analyticsLines}
                        onChange={(e) => setAnalyticsLines(Number(e.target.value))}
                        className="h-7 px-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono tabular-nums"
                      >
                        <option value={500}>近 500 行日志</option>
                        <option value={1000}>近 1000 行日志</option>
                        <option value={3000}>近 3000 行日志</option>
                      </select>
                      <button
                        type="button"
                        onClick={() => void loadAnalytics()}
                        disabled={analyticsLoading}
                        className="h-7 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 inline-flex items-center gap-1 text-xs"
                      >
                        <RefreshCw className={`w-3 h-3 ${analyticsLoading ? 'animate-spin' : ''}`} />
                        刷新分析
                      </button>
                    </div>
                  ) : (
                    <div className="flex items-center gap-2">
                      <div className="relative">
                        <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2 top-1/2 -translate-y-1/2" />
                        <input
                          value={logFilter}
                          onChange={(e) => setLogFilter(e.target.value)}
                          placeholder="关键词过滤..."
                          className="h-7 pl-7 pr-2.5 w-44 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
                        />
                      </div>
                      <button
                        type="button"
                        onClick={() => void loadLogs()}
                        disabled={logLoading}
                        className="h-7 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 inline-flex items-center gap-1"
                      >
                        <RefreshCw className={`w-3 h-3 ${logLoading ? 'animate-spin' : ''}`} />
                        刷新
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleClearLogs()}
                        className="h-7 px-2.5 rounded-md border border-rose-200 dark:border-rose-800 text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/30"
                      >
                        清空日志
                      </button>
                    </div>
                  )}
                </div>

                {logView === 'analytics' ? (
                  analyticsLoading && !analytics ? (
                    <div className="py-16 text-center text-xs text-slate-400">正在解析 OpenResty 访问日志...</div>
                  ) : !analytics || analytics.totalRequests === 0 ? (
                    <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-8 text-center space-y-2">
                      <div className="text-sm font-medium text-slate-700 dark:text-slate-300">暂无可解析的访问流量记录</div>
                      <div className="text-[11px] text-slate-400 font-mono">{analytics?.logPath || `${baseDir}/logs/`}</div>
                      <p className="text-xs text-slate-500">站点收到 HTTP 请求并写入 access.log 后，此处将展示请求趋势、状态码分布与 Top URL/IP。</p>
                    </div>
                  ) : (
                    <div className="space-y-4">
                      {/* 4-KPI Strip */}
                      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
                        <div className="rounded-lg border border-slate-200 dark:border-slate-800 px-3.5 py-2.5">
                          <div className="text-[11px] text-slate-500">采样请求总数</div>
                          <div className="text-lg font-semibold font-mono tabular-nums text-slate-900 dark:text-white mt-0.5">
                            {analytics.totalRequests.toLocaleString()}
                          </div>
                          <div className="text-[11px] text-slate-400 font-mono tabular-nums">
                            峰值 {analytics.peakRpm} req/min
                          </div>
                        </div>
                        <div className="rounded-lg border border-slate-200 dark:border-slate-800 px-3.5 py-2.5">
                          <div className="text-[11px] text-slate-500">独立来源 IP</div>
                          <div className="text-lg font-semibold font-mono tabular-nums text-slate-900 dark:text-white mt-0.5">
                            {analytics.uniqueIps.toLocaleString()}
                          </div>
                          <div className="text-[11px] text-slate-400 font-mono">
                            {analytics.topMethods.map((m) => `${m.key} ${m.hits}`).slice(0, 3).join(' · ') || '—'}
                          </div>
                        </div>
                        <div className="rounded-lg border border-slate-200 dark:border-slate-800 px-3.5 py-2.5">
                          <div className="text-[11px] text-slate-500">4xx / 5xx 错误率</div>
                          <div
                            className={`text-lg font-semibold font-mono tabular-nums mt-0.5 ${
                              analytics.errorRate >= 5
                                ? 'text-rose-600 dark:text-rose-400'
                                : analytics.errorRate > 0
                                  ? 'text-amber-600 dark:text-amber-400'
                                  : 'text-emerald-600 dark:text-emerald-400'
                            }`}
                          >
                            {analytics.errorRate.toFixed(2)}%
                          </div>
                          <div className="text-[11px] text-slate-400 font-mono tabular-nums">
                            4xx {analytics.statusCodes.s4xx} · 5xx {analytics.statusCodes.s5xx}
                          </div>
                        </div>
                        <div className="rounded-lg border border-slate-200 dark:border-slate-800 px-3.5 py-2.5">
                          <div className="text-[11px] text-slate-500">累计响应流量</div>
                          <div className="text-lg font-semibold font-mono tabular-nums text-slate-900 dark:text-white mt-0.5">
                            {formatByteSize(analytics.totalBytes)}
                          </div>
                          <div className="text-[11px] text-slate-400 font-mono tabular-nums">
                            均包 {formatByteSize(analytics.avgBytes)}
                          </div>
                        </div>
                      </div>

                      {/* HTTP Status Distribution Bar */}
                      {(() => {
                        const tot = Math.max(1, analytics.totalRequests);
                        const segs = [
                          { label: '2xx 成功', count: analytics.statusCodes.s2xx, color: 'bg-emerald-500', text: 'text-emerald-600 dark:text-emerald-400' },
                          { label: '3xx 重定向', count: analytics.statusCodes.s3xx, color: 'bg-blue-500', text: 'text-blue-600 dark:text-blue-400' },
                          { label: '4xx 客户端错误', count: analytics.statusCodes.s4xx, color: 'bg-amber-500', text: 'text-amber-600 dark:text-amber-400' },
                          { label: '5xx 服务端异常', count: analytics.statusCodes.s5xx, color: 'bg-rose-500', text: 'text-rose-600 dark:text-rose-400' },
                        ];
                        return (
                          <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-3.5 space-y-2.5">
                            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                              <span className="font-medium text-slate-800 dark:text-slate-200">HTTP 状态码分布</span>
                              <div className="flex flex-wrap items-center gap-3 text-[11px] font-mono tabular-nums">
                                {segs.map((s) => (
                                  <span key={s.label} className="inline-flex items-center gap-1.5">
                                    <span className={`w-2 h-2 rounded-sm ${s.color}`} />
                                    <span className="text-slate-500 dark:text-slate-400">{s.label}</span>
                                    <span className={`font-semibold ${s.text}`}>
                                      {s.count} ({((s.count * 100) / tot).toFixed(1)}%)
                                    </span>
                                  </span>
                                ))}
                              </div>
                            </div>
                            <div className="h-2.5 w-full rounded-full overflow-hidden bg-slate-100 dark:bg-slate-800 flex">
                              {segs.map((s) =>
                                s.count > 0 ? (
                                  <div
                                    key={s.label}
                                    className={s.color}
                                    style={{ width: `${(s.count * 100) / tot}%` }}
                                    title={`${s.label}: ${s.count}`}
                                  />
                                ) : null
                              )}
                            </div>
                          </div>
                        );
                      })()}

                      {/* Request Timeline Bar Chart */}
                      {analytics.timeline.length > 0 && (() => {
                        const maxReq = Math.max(1, ...analytics.timeline.map((b) => b.requests));
                        return (
                          <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-3.5 space-y-2.5">
                            <div className="flex items-center justify-between text-xs">
                              <span className="font-medium text-slate-800 dark:text-slate-200">时段请求趋势</span>
                              <span className="text-[11px] text-slate-400 font-mono">
                                蓝条：正常请求 · 红顶：4xx/5xx 异常
                              </span>
                            </div>
                            <div className="h-32 flex items-end gap-1.5 pt-2">
                              {analytics.timeline.map((b) => {
                                const hPct = Math.max(8, Math.round((b.requests / maxReq) * 100));
                                const errPct = b.requests > 0 ? Math.round((b.errors / b.requests) * 100) : 0;
                                return (
                                  <div
                                    key={b.label}
                                    className="flex-1 min-w-0 flex flex-col items-center justify-end h-full gap-1"
                                    title={`${b.label} · 请求 ${b.requests} 次 · 异常 ${b.errors} 次 · 流量 ${formatByteSize(b.bytes)}`}
                                  >
                                    <span className="text-[10px] font-mono tabular-nums text-slate-400">
                                      {b.requests}
                                    </span>
                                    <div
                                      className="w-full max-w-[36px] rounded-t bg-blue-500/85 dark:bg-blue-500/80 overflow-hidden flex flex-col justify-start"
                                      style={{ height: `${hPct}%` }}
                                    >
                                      {errPct > 0 && (
                                        <div
                                          className="w-full bg-rose-500 shrink-0"
                                          style={{ height: `${Math.max(14, errPct)}%` }}
                                        />
                                      )}
                                    </div>
                                    <span className="text-[10px] font-mono tabular-nums text-slate-500 truncate w-full text-center">
                                      {b.label}
                                    </span>
                                  </div>
                                );
                              })}
                            </div>
                          </div>
                        );
                      })()}

                      {/* Side-by-side Top URLs & Top Client IPs */}
                      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3.5">
                        <div className="rounded-lg border border-slate-200 dark:border-slate-800 overflow-hidden">
                          <div className="px-3.5 py-2 bg-slate-50 dark:bg-slate-950/60 border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-700 dark:text-slate-200">
                            Top 访问路径 (URL)
                          </div>
                          <div className="overflow-x-auto">
                            <table className="w-full text-left text-[11px]">
                              <thead className="text-slate-400 border-b border-slate-100 dark:border-slate-800">
                                <tr>
                                  <th className="py-1.5 px-3 font-medium">路径</th>
                                  <th className="py-1.5 px-2 font-medium text-right">请求</th>
                                  <th className="py-1.5 px-2 font-medium text-right">异常</th>
                                  <th className="py-1.5 px-3 font-medium text-right">流量</th>
                                </tr>
                              </thead>
                              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70 font-mono tabular-nums">
                                {analytics.topUrls.map((u) => (
                                  <tr key={u.key} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30">
                                    <td className="py-1.5 px-3 text-slate-800 dark:text-slate-200 truncate max-w-[200px]" title={u.key}>
                                      {u.key}
                                    </td>
                                    <td className="py-1.5 px-2 text-right text-slate-700 dark:text-slate-300">{u.hits}</td>
                                    <td className={`py-1.5 px-2 text-right ${u.errors > 0 ? 'text-rose-600 dark:text-rose-400' : 'text-slate-400'}`}>
                                      {u.errors}
                                    </td>
                                    <td className="py-1.5 px-3 text-right text-slate-500">{formatByteSize(u.bytes)}</td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                        </div>

                        <div className="rounded-lg border border-slate-200 dark:border-slate-800 overflow-hidden">
                          <div className="px-3.5 py-2 bg-slate-50 dark:bg-slate-950/60 border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-700 dark:text-slate-200">
                            Top 客户端来源 IP
                          </div>
                          <div className="overflow-x-auto">
                            <table className="w-full text-left text-[11px]">
                              <thead className="text-slate-400 border-b border-slate-100 dark:border-slate-800">
                                <tr>
                                  <th className="py-1.5 px-3 font-medium">客户端 IP</th>
                                  <th className="py-1.5 px-2 font-medium text-right">请求</th>
                                  <th className="py-1.5 px-2 font-medium text-right">异常</th>
                                  <th className="py-1.5 px-3 font-medium text-right">流量</th>
                                </tr>
                              </thead>
                              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70 font-mono tabular-nums">
                                {analytics.topIps.map((item) => (
                                  <tr key={item.key} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30">
                                    <td className="py-1.5 px-3 text-slate-800 dark:text-slate-200">{item.key}</td>
                                    <td className="py-1.5 px-2 text-right text-slate-700 dark:text-slate-300">{item.hits}</td>
                                    <td className={`py-1.5 px-2 text-right ${item.errors > 0 ? 'text-rose-600 dark:text-rose-400' : 'text-slate-400'}`}>
                                      {item.errors}
                                    </td>
                                    <td className="py-1.5 px-3 text-right text-slate-500">{formatByteSize(item.bytes)}</td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                        </div>
                      </div>
                    </div>
                  )
                ) : (
                  <>
                    {logPath && <div className="font-mono text-[11px] text-slate-400">{logPath}</div>}
                    <pre className="flex-1 min-h-[380px] p-3.5 rounded-lg bg-slate-950 text-slate-200 font-mono text-[11px] leading-relaxed overflow-auto whitespace-pre-wrap">
                      {filteredLogLines || (logLoading ? '正在加载日志...' : '暂无日志记录')}
                    </pre>
                  </>
                )}
              </div>
            )}

            {/* ==================== WEBSITE ALERTS (SSL EXPIRY & HEALTH PROBE) ==================== */}
            {tab === 'alerts' && !isTcp && (
              <div className="space-y-5 max-w-3xl">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-white">SSL 到期与站点异常告警联动</h3>
                    <p className="text-[11px] text-slate-500 mt-0.5">
                      对接系统通知渠道与事件中心，在证书临近到期或本机 OpenResty 探活异常时自动推送告警。
                    </p>
                  </div>
                  {onNavigate && (
                    <button
                      type="button"
                      onClick={() => {
                        onClose();
                        onNavigate('ops');
                      }}
                      className="text-[11px] text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-1 shrink-0"
                    >
                      管理通知渠道与事件中心
                      <ExternalLink className="w-3 h-3" />
                    </button>
                  )}
                </div>

                {/* Live Alert Check Status Banner */}
                <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-4 bg-slate-50/70 dark:bg-slate-950/50 space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2 text-xs">
                      <span className="text-slate-500">最近巡检状态：</span>
                      {alertResult ? (
                        <span
                          className={`font-semibold ${
                            alertResult.status === 'critical'
                              ? 'text-rose-600 dark:text-rose-400'
                              : alertResult.status === 'warning'
                                ? 'text-amber-600 dark:text-amber-400'
                                : 'text-emerald-600 dark:text-emerald-400'
                          }`}
                        >
                          {alertResult.status === 'critical'
                            ? '严重异常'
                            : alertResult.status === 'warning'
                              ? '证书预警'
                              : '运行正常'}
                        </span>
                      ) : (
                        <span className="text-slate-400">尚未巡检</span>
                      )}
                      {alertResult?.checkedAt && (
                        <span className="text-[11px] font-mono tabular-nums text-slate-400">
                          · {formatShortTime(alertResult.checkedAt)}
                        </span>
                      )}
                    </div>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        disabled={alertCheckBusy !== null}
                        onClick={() => void handleRunAlertCheck(false)}
                        className="h-7 px-3 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 text-[11px] font-medium inline-flex items-center gap-1.5 whitespace-nowrap disabled:opacity-50"
                      >
                        <Activity className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                        {alertCheckBusy === 'check' ? '巡检中...' : '立即执行巡检'}
                      </button>
                      <button
                        type="button"
                        disabled={alertCheckBusy !== null}
                        onClick={() => void handleRunAlertCheck(true)}
                        className="h-7 px-3 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 text-[11px] font-medium inline-flex items-center gap-1.5 whitespace-nowrap disabled:opacity-50"
                      >
                        <Send className="w-3 h-3 text-blue-600 dark:text-blue-400" />
                        {alertCheckBusy === 'test' ? '发送中...' : '发送测试告警'}
                      </button>
                    </div>
                  </div>
                  {alertResult?.message && (
                    <div className="text-xs text-slate-700 dark:text-slate-300 font-mono tabular-nums">
                      {alertResult.message}
                    </div>
                  )}
                  {alertResult?.deliverySummary && (
                    <div className="text-[11px] text-slate-500">
                      通知回执：{alertResult.deliverySummary}
                    </div>
                  )}
                </div>

                {/* Alert Policy Form */}
                <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-4 space-y-4">
                  <label className="inline-flex items-center gap-2 font-semibold text-slate-900 dark:text-white cursor-pointer">
                    <input
                      type="checkbox"
                      checked={alertEnabled}
                      onChange={(e) => setAlertEnabled(e.target.checked)}
                      className="accent-emerald-600"
                    />
                    启用该站点的定时巡检与告警推送
                  </label>

                  <div className={`space-y-4 ${alertEnabled ? '' : 'opacity-60'}`}>
                    {/* SSL Expiry Rule */}
                    <div className="pt-3 border-t border-slate-100 dark:border-slate-800 space-y-2">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-medium text-slate-800 dark:text-slate-200">SSL 证书到期预警</span>
                        <span className="text-[11px] font-mono tabular-nums text-slate-500">
                          {httpsEnabled
                            ? currentCert?.daysRemaining != null
                              ? `当前绑定证书剩余 ${currentCert.daysRemaining} 天`
                              : '已开启 HTTPS'
                            : '未开启 HTTPS'}
                        </span>
                      </div>
                      <div className="flex flex-wrap items-center gap-2 text-xs">
                        <span className="text-slate-500">证书剩余天数 ≤</span>
                        <input
                          type="number"
                          min={1}
                          max={90}
                          value={alertSslExpireDays}
                          onChange={(e) => setAlertSslExpireDays(Math.max(1, Math.min(90, Number(e.target.value) || 14)))}
                          className="w-20 h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono tabular-nums"
                        />
                        <span className="text-slate-500">天时触发</span>
                        <div className="inline-flex items-center gap-1 ml-1">
                          {[7, 14, 30].map((d) => (
                            <button
                              key={d}
                              type="button"
                              onClick={() => setAlertSslExpireDays(d)}
                              className={`h-7 px-2 rounded border text-[11px] font-mono tabular-nums ${
                                alertSslExpireDays === d
                                  ? 'border-emerald-500 text-emerald-700 dark:text-emerald-300 bg-emerald-50/60 dark:bg-emerald-950/30'
                                  : 'border-slate-200 dark:border-slate-700 text-slate-500 hover:bg-slate-50 dark:hover:bg-slate-800'
                              }`}
                            >
                              {d}天
                            </button>
                          ))}
                        </div>
                      </div>
                    </div>

                    {/* Site Availability Health Check */}
                    <div className="pt-3 border-t border-slate-100 dark:border-slate-800 space-y-2.5">
                      <label className="inline-flex items-center gap-2 font-medium text-slate-800 dark:text-slate-200 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={alertOnSiteDown}
                          onChange={(e) => setAlertOnSiteDown(e.target.checked)}
                          className="accent-emerald-600"
                        />
                        开启站点 HTTP 可用性异常检测（本机 OpenResty 回环探活）
                      </label>
                      {alertOnSiteDown && (
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pl-5">
                          <div>
                            <label className="block text-[11px] text-slate-500 mb-1">探活路径 (Path)</label>
                            <input
                              value={alertHealthPath}
                              onChange={(e) => setAlertHealthPath(e.target.value)}
                              placeholder="/ 或 /health"
                              className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                            />
                          </div>
                          <div>
                            <label className="block text-[11px] text-slate-500 mb-1">期望 HTTP 状态码</label>
                            <select
                              value={alertExpectedStatus}
                              onChange={(e) => setAlertExpectedStatus(Number(e.target.value))}
                              className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono tabular-nums"
                            >
                              <option value={200}>200 OK（严格匹配）</option>
                              <option value={0}>任意 2xx / 3xx 响应</option>
                              <option value={204}>204 No Content</option>
                              <option value={301}>301 Moved Permanently</option>
                              <option value={302}>302 Found</option>
                            </select>
                          </div>
                        </div>
                      )}
                    </div>

                    {/* Notification Channels Binding */}
                    <div className="pt-3 border-t border-slate-100 dark:border-slate-800 space-y-2">
                      <div className="flex items-center justify-between">
                        <span className="font-medium text-slate-800 dark:text-slate-200">通知渠道绑定</span>
                        <span className="text-[11px] text-slate-400">
                          {alertChannelIds.length === 0 ? '未指定时自动跟随事件中心订阅规则' : `已指定 ${alertChannelIds.length} 个渠道`}
                        </span>
                      </div>
                      {notifyChannelsLoading ? (
                        <div className="text-xs text-slate-400 py-2">正在加载通知渠道...</div>
                      ) : notifyChannels.length === 0 ? (
                        <div className="rounded-md border border-dashed border-slate-200 dark:border-slate-800 px-3 py-3 text-[11px] text-slate-500 flex items-center justify-between gap-2">
                          <span>尚未配置通知渠道（Telegram / 钉钉 / 企业微信 / 飞书 / 邮件 / Webhook）。</span>
                          {onNavigate && (
                            <button
                              type="button"
                              onClick={() => {
                                onClose();
                                onNavigate('ops');
                              }}
                              className="text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap"
                            >
                              去配置
                            </button>
                          )}
                        </div>
                      ) : (
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                          {notifyChannels.map((ch) => {
                            const checked = alertChannelIds.includes(ch.id);
                            return (
                              <label
                                key={ch.id}
                                className={`flex items-center justify-between gap-2 px-3 py-2 rounded-md border cursor-pointer text-xs ${
                                  checked
                                    ? 'border-emerald-500/70 bg-emerald-50/40 dark:bg-emerald-950/20'
                                    : 'border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/40'
                                }`}
                              >
                                <span className="inline-flex items-center gap-2 min-w-0">
                                  <input
                                    type="checkbox"
                                    checked={checked}
                                    onChange={(e) =>
                                      setAlertChannelIds((prev) =>
                                        e.target.checked ? [...prev, ch.id] : prev.filter((id) => id !== ch.id)
                                      )
                                    }
                                    className="accent-emerald-600"
                                  />
                                  <span className="truncate font-medium text-slate-800 dark:text-slate-200">{ch.name}</span>
                                </span>
                                <span className="text-[11px] text-slate-400 font-mono shrink-0">
                                  {ch.type} {!ch.enabled && '· 已停用'}
                                </span>
                              </label>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  </div>
                </div>

                <div className="pt-1">
                  <button
                    type="button"
                    disabled={saving}
                    onClick={() => void handleSaveAlerts()}
                    className="h-8 px-4 rounded-md bg-emerald-600 hover:bg-emerald-500 text-white font-medium inline-flex items-center gap-1.5 disabled:opacity-50"
                  >
                    <Save className="w-3.5 h-3.5" />
                    {saving ? '保存中...' : '保存告警策略'}
                  </button>
                </div>
              </div>
            )}

            {/* ==================== 9. BACKUPS, RELATIONS & MAINTENANCE ==================== */}
            {tab === 'relations' && (
              <div className="space-y-5 max-w-3xl">
                {/* Website Backup & One-Click Restore */}
                <div className="rounded-lg border border-slate-200 dark:border-slate-800 overflow-hidden">
                  <div className="px-4 py-3 bg-slate-50 dark:bg-slate-950/60 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <h3 className="text-sm font-semibold text-slate-900 dark:text-white">站点备份与一键还原</h3>
                      <div className="text-[11px] text-slate-500 mt-0.5 font-mono">
                        归档目录：{baseDir}/backups/{site.alias || site.primaryDomain}/
                      </div>
                    </div>
                    <button
                      type="button"
                      disabled={backupsLoading}
                      onClick={() => void loadBackups()}
                      className="h-7 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-[11px] inline-flex items-center gap-1"
                    >
                      <RefreshCw className={`w-3 h-3 ${backupsLoading ? 'animate-spin' : ''}`} />
                      刷新列表
                    </button>
                  </div>

                  {/* Create Backup Bar */}
                  <div className="p-4 border-b border-slate-100 dark:border-slate-800 space-y-3">
                    <div className="flex flex-wrap items-center gap-4 text-xs">
                      {!isTcp && (
                        <label className="inline-flex items-center gap-1.5 cursor-pointer">
                          <input
                            type="checkbox"
                            checked={bkIncludeFiles}
                            onChange={(e) => setBkIncludeFiles(e.target.checked)}
                            className="accent-emerald-600"
                          />
                          包含站点目录文件
                        </label>
                      )}
                      <label className="inline-flex items-center gap-1.5 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={bkIncludeConf}
                          onChange={(e) => setBkIncludeConf(e.target.checked)}
                          className="accent-emerald-600"
                        />
                        包含 Nginx 配置文件
                      </label>
                      <label className="inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-300">
                        <span>保留份数</span>
                        <input
                          type="number"
                          min={0}
                          max={50}
                          value={bkMaxKeep}
                          onChange={(e) => setBkMaxKeep(Math.max(0, Number(e.target.value) || 0))}
                          className="w-16 h-7 px-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono tabular-nums"
                          title="0 表示不自动清理旧备份"
                        />
                      </label>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <input
                        value={bkRemark}
                        onChange={(e) => setBkRemark(e.target.value)}
                        placeholder="备份备注（如：升级主题前、上线 v2.1 前）"
                        className="flex-1 min-w-[200px] h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
                      />
                      <button
                        type="button"
                        disabled={backupBusy === 'create'}
                        onClick={() => void handleCreateBackup()}
                        className="h-8 px-3.5 rounded-md bg-emerald-600 hover:bg-emerald-500 text-white font-medium inline-flex items-center gap-1.5 whitespace-nowrap disabled:opacity-50"
                      >
                        <Archive className="w-3.5 h-3.5" />
                        {backupBusy === 'create' ? '正在打包备份...' : '立即创建备份'}
                      </button>
                    </div>
                  </div>

                  {/* Backups Table */}
                  {backups.length === 0 ? (
                    <div className="px-4 py-8 text-center text-xs text-slate-400">
                      当前站点尚无备份归档。点击上方「立即创建备份」打包站点目录与 Nginx 配置。
                    </div>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-xs">
                        <thead className="bg-slate-50/70 dark:bg-slate-950/40 border-b border-slate-200 dark:border-slate-800 text-slate-500">
                          <tr>
                            <th className="py-2 px-3.5 font-medium">归档文件名 / 备注</th>
                            <th className="py-2 px-3 font-medium">备份范围</th>
                            <th className="py-2 px-3 font-medium text-right">大小</th>
                            <th className="py-2 px-3 font-medium">创建时间</th>
                            <th className="py-2 px-3.5 font-medium text-right">操作</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                          {backups.map((bk) => (
                            <tr key={bk.id} className="hover:bg-slate-50/60 dark:hover:bg-slate-800/30">
                              <td className="py-2.5 px-3.5">
                                <div className="font-mono text-slate-800 dark:text-slate-200 truncate max-w-[260px]" title={bk.filePath}>
                                  {bk.filename}
                                </div>
                                {bk.remark && <div className="text-[11px] text-slate-400 mt-0.5">{bk.remark}</div>}
                              </td>
                              <td className="py-2.5 px-3 text-slate-600 dark:text-slate-300 whitespace-nowrap">
                                {[bk.includeFiles && '文件', bk.includeConf && '配置'].filter(Boolean).join(' + ')}
                              </td>
                              <td className="py-2.5 px-3 font-mono tabular-nums text-right text-slate-600 dark:text-slate-300 whitespace-nowrap">
                                {formatByteSize(bk.sizeBytes)}
                              </td>
                              <td className="py-2.5 px-3 font-mono tabular-nums text-slate-500 whitespace-nowrap">
                                {formatShortTime(bk.createdAt)}
                              </td>
                              <td className="py-2.5 px-3.5 text-right whitespace-nowrap">
                                <div className="inline-flex items-center gap-2">
                                  <button
                                    type="button"
                                    disabled={backupBusy === `restore-${bk.id}`}
                                    onClick={() => void handleRestoreBackup(bk)}
                                    className="text-emerald-600 dark:text-emerald-400 hover:underline font-medium disabled:opacity-50"
                                  >
                                    {backupBusy === `restore-${bk.id}` ? '还原中...' : '一键还原'}
                                  </button>
                                  <span className="text-slate-300 dark:text-slate-700">|</span>
                                  <button
                                    type="button"
                                    disabled={backupBusy === `del-${bk.id}`}
                                    onClick={() => void handleDeleteBackup(bk)}
                                    className="text-rose-600 dark:text-rose-400 hover:underline disabled:opacity-50"
                                  >
                                    删除
                                  </button>
                                </div>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>

                {/* Cross-Node Website & SSL Sync / Migration */}
                <div className="rounded-lg border border-slate-200 dark:border-slate-800 overflow-hidden">
                  <div className="px-4 py-3 bg-slate-50 dark:bg-slate-950/60 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <h3 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-1.5">
                        <ArrowRightLeft className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                        跨节点网站 / 证书同步与主备迁移
                      </h3>
                      <div className="text-[11px] text-slate-500 mt-0.5">
                        将当前站点配置（域名、反代规则、WAF、告警策略及绑定 SSL 证书）一键分发至其他受管节点，全程记录操作审计。
                      </div>
                    </div>
                    <span className="text-[11px] font-mono text-slate-500">
                      当前节点：{site.nodeId || 'local'}
                    </span>
                  </div>

                  <div className="p-4 space-y-3.5 text-xs">
                    {clusterNodes.filter((n) => n.id !== (site.nodeId || 'local')).length === 0 ? (
                      <div className="text-slate-500 py-2">
                        当前仅检测到本机节点。添加 SSH 远程节点后，即可跨节点同步或迁移站点配置与证书。
                      </div>
                    ) : (
                      <>
                        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                          <div>
                            <label className="block text-slate-600 dark:text-slate-300 font-medium mb-1">目标节点</label>
                            <select
                              value={syncTargetNodeId}
                              onChange={(e) => setSyncTargetNodeId(e.target.value)}
                              className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-xs"
                            >
                              {clusterNodes
                                .filter((n) => n.id !== (site.nodeId || 'local'))
                                .map((n) => (
                                  <option key={n.id} value={n.id}>
                                    {n.name} ({n.host || n.id})
                                  </option>
                                ))}
                            </select>
                          </div>
                          <div>
                            <label className="block text-slate-600 dark:text-slate-300 font-medium mb-1">执行模式</label>
                            <select
                              value={syncMode}
                              onChange={(e) => setSyncMode(e.target.value as 'sync' | 'migrate')}
                              className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
                            >
                              <option value="sync">主备同步（保留源站运行）</option>
                              <option value="migrate">平滑迁移（切换至目标节点）</option>
                            </select>
                          </div>
                          <div>
                            <label className="block text-slate-600 dark:text-slate-300 font-medium mb-1">目标站点分组</label>
                            <select
                              value={syncTargetGroupId}
                              onChange={(e) => setSyncTargetGroupId(e.target.value)}
                              className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
                            >
                              {groups.map((g) => (
                                <option key={g.id} value={g.id}>
                                  {g.name}
                                </option>
                              ))}
                            </select>
                          </div>
                        </div>

                        <div className="flex flex-wrap items-center gap-4">
                          <label className="inline-flex items-center gap-1.5 cursor-pointer text-slate-700 dark:text-slate-200">
                            <input
                              type="checkbox"
                              checked={syncIncludeSsl}
                              onChange={(e) => setSyncIncludeSsl(e.target.checked)}
                              className="accent-blue-600"
                            />
                            同步分发关联 SSL 证书与 HTTPS 策略（私钥仅在服务端下发）
                          </label>
                          {syncMode === 'migrate' && (
                            <label className="inline-flex items-center gap-1.5 cursor-pointer text-amber-700 dark:text-amber-300">
                              <input
                                type="checkbox"
                                checked={syncDisableSource}
                                onChange={(e) => setSyncDisableSource(e.target.checked)}
                                className="accent-amber-600"
                              />
                              迁移完成后自动停用源节点站点
                            </label>
                          )}
                        </div>

                        <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                          <span className="text-[11px] text-slate-400">
                            若目标节点已存在同主域名站点，将自动覆盖更新配置并保留原快照。
                          </span>
                          <button
                            type="button"
                            disabled={syncBusy || !syncTargetNodeId}
                            onClick={() => void handleSyncToNode()}
                            className="h-8 px-3.5 rounded-md bg-blue-600 hover:bg-blue-500 text-white font-medium inline-flex items-center gap-1.5 whitespace-nowrap disabled:opacity-50"
                          >
                            <Server className="w-3.5 h-3.5" />
                            {syncBusy ? '正在同步配置...' : syncMode === 'migrate' ? '执行跨节点迁移' : '立即同步至目标节点'}
                          </button>
                        </div>

                        {syncResult && (
                          <div className="rounded-md border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50/50 dark:bg-emerald-950/20 px-3 py-2 text-[11px] text-emerald-800 dark:text-emerald-300 space-y-0.5">
                            <div className="font-medium">{syncResult.message}</div>
                            <div className="font-mono text-emerald-700/80 dark:text-emerald-400/80">
                              SSL 同步：{syncResult.sslSynced ? '已同步部署' : '未同步'} · 源站状态：{syncResult.sourceDisabled ? '已停用' : '保持运行'}
                            </div>
                          </div>
                        )}
                      </>
                    )}
                  </div>
                </div>

                {/* Linked Resources Summary */}
                <div className="rounded-lg border border-slate-200 dark:border-slate-800 divide-y divide-slate-100 dark:divide-slate-800">
                  <div className="px-4 py-3 flex items-center justify-between">
                    <span className="text-slate-500">站点根目录</span>
                    <button
                      type="button"
                      onClick={() => onOpenPopupFiles(site.rootDir || `${baseDir}/sites/${site.alias || site.primaryDomain}`)}
                      className="font-mono text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-1"
                    >
                      <FolderOpen className="w-3.5 h-3.5" />
                      {site.rootDir || '-'}
                    </button>
                  </div>
                  <div className="px-4 py-3 flex items-center justify-between">
                    <span className="text-slate-500">配置文件路径</span>
                    <span className="font-mono text-slate-700 dark:text-slate-200">{site.confPath || '-'}</span>
                  </div>
                  <div className="px-4 py-3 flex items-center justify-between">
                    <span className="text-slate-500">绑定运行环境</span>
                    <span className="font-mono text-slate-700 dark:text-slate-200">{site.runtimeName || '无'}</span>
                  </div>
                  {site.appId && (
                    <div className="px-4 py-3 flex items-center justify-between">
                      <span className="text-slate-500">关联应用商店服务</span>
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-slate-700 dark:text-slate-200">
                          {site.appName || site.appId}
                        </span>
                        {onNavigate && (
                          <button
                            type="button"
                            onClick={() => {
                              onClose();
                              onNavigate('appstore');
                            }}
                            className="text-[11px] text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-0.5"
                          >
                            管理应用 <ExternalLink className="w-3 h-3" />
                          </button>
                        )}
                      </div>
                    </div>
                  )}
                  <div className="px-4 py-3 flex items-center justify-between">
                    <span className="text-slate-500">关联数据库</span>
                    <span className="font-mono text-slate-700 dark:text-slate-200">{site.databaseName || '未关联'}</span>
                  </div>
                  <div className="px-4 py-3 flex items-center justify-between">
                    <span className="text-slate-500">关联 FTP 账号</span>
                    <span className="font-mono text-slate-700 dark:text-slate-200">{site.ftpAccount || '未创建'}</span>
                  </div>
                </div>

                <div className="rounded-lg border border-rose-200 dark:border-rose-900/60 bg-rose-50/40 dark:bg-rose-950/20 p-4 flex items-center justify-between gap-3">
                  <div>
                    <div className="font-semibold text-rose-700 dark:text-rose-300">删除该站点</div>
                    <div className="text-[11px] text-rose-600/80 dark:text-rose-400/80 mt-0.5">
                      将删除 OpenResty 站点配置文件并热重载，站点目录下的业务文件与历史备份将被保留。
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={saving}
                    onClick={() => void handleDeleteSite()}
                    className="h-8 px-3.5 rounded-md bg-rose-600 hover:bg-rose-500 text-white font-medium inline-flex items-center gap-1.5 shrink-0"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                    删除站点
                  </button>
                </div>
              </div>
            )}
          </main>
        </div>
      </div>
      {confirmDialog}
    </div>
  );
};
