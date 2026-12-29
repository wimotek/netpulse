import React, { useEffect, useMemo, useState } from 'react';
import {
  X,
  ArrowLeft,
  Plus,
  Trash2,
  Eye,
  Code2,
  CheckCircle2,
  AlertTriangle,
  Database,
  ShieldCheck,
  Layers,
  ChevronDown,
  ChevronRight,
  ExternalLink,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import {
  deriveSiteAlias,
  generateWebsiteNginxConf,
  isValidDomainOrIp,
  parseDomainLine,
  REWRITE_SNIPPETS,
} from '../lib/nginxConfig';
import type {
  AppStoreTemplate,
  PanelWebsite,
  RuntimeEnvironmentItem,
  SslCertificateItem,
  WebsiteDomainEntry,
  WebsiteGroup,
  WebsiteProjectType,
  WebsiteRuntimeLanguage,
} from '../types';

interface WebsiteCreateDrawerProps {
  open: boolean;
  nodeId: string;
  baseDir: string;
  groups: WebsiteGroup[];
  runtimes: RuntimeEnvironmentItem[];
  certs: SslCertificateItem[];
  apps: AppStoreTemplate[];
  existingWebsites: PanelWebsite[];
  initialProjectType?: WebsiteProjectType;
  initialRuntimeLang?: WebsiteRuntimeLanguage;
  onClose: () => void;
  onCreated: (site: PanelWebsite, message?: string) => void;
  onRuntimeCreated?: () => Promise<void> | void;
  onNavigate?: (section: 'runtimes' | 'ssl' | 'appstore') => void;
}

const PROJECT_TABS: Array<{ id: WebsiteProjectType; label: string; desc: string }> = [
  { id: 'runtime', label: '运行环境', desc: '直接选用已定义的多语言运行环境（PHP / Node.js / Java / Go / Python / .NET），自动继承连接参数' },
  { id: 'static', label: '静态网站', desc: '托管纯静态 HTML/CSS/JS 或 Vue/React/Vite 单页应用，内置伪静态预设' },
  { id: 'proxy', label: '反向代理', desc: '将域名流量转发至本机或内网后端 HTTP/HTTPS/WebSocket 服务' },
  { id: 'deployment', label: '一键部署', desc: '关联已安装的应用商店容器服务，自动配置反向代理与域名入口' },
  { id: 'subsite', label: '子站点', desc: '在同一域名下按路径前缀挂载独立子应用（如 /api/、/docs/）' },
  { id: 'redirect', label: '重定向', desc: '301 永久或 302 临时跳转至指定目标 URL' },
  { id: 'tcp_udp', label: 'TCP/UDP 代理', desc: 'OpenResty Stream 四层流量转发，适用于数据库、游戏与自定义 TCP/UDP 协议' },
];

const RUNTIME_LANGUAGES: Array<{
  id: WebsiteRuntimeLanguage;
  label: string;
  defaultPort: string;
  defaultVersion: string;
  defaultImage: string;
}> = [
  { id: 'php', label: 'PHP', defaultPort: '9000', defaultVersion: '8.3', defaultImage: 'php:8.3-fpm-alpine' },
  { id: 'node', label: 'Node.js', defaultPort: '3000', defaultVersion: '22', defaultImage: 'node:22-alpine' },
  { id: 'java', label: 'Java', defaultPort: '8080', defaultVersion: '21', defaultImage: 'eclipse-temurin:21-jre-alpine' },
  { id: 'go', label: 'Go', defaultPort: '8080', defaultVersion: '1.23', defaultImage: 'golang:1.23-alpine' },
  { id: 'python', label: 'Python', defaultPort: '8000', defaultVersion: '3.12', defaultImage: 'python:3.12-alpine' },
  { id: 'dotnet', label: '.NET', defaultPort: '5000', defaultVersion: '8.0', defaultImage: 'mcr.microsoft.com/dotnet/aspnet:8.0' },
];

const MODE_LABELS: Record<string, string> = {
  traditional: 'PHP-FPM (FastCGI)',
  swoole: 'Swoole 常驻反代',
  thinkphp: 'ThinkPHP 常驻反代',
  async: '常驻进程反代',
};

function runtimeUpstream(rt: RuntimeEnvironmentItem): string {
  if (rt.upstreamAddress && rt.upstreamAddress.trim()) return rt.upstreamAddress.trim();
  const port = (rt.port || (rt.language === 'php' ? '9000' : '8080')).trim();
  const mode = rt.runtimeMode || (rt.language === 'php' ? 'traditional' : 'async');
  if (rt.language === 'php' && mode === 'traditional') {
    return `127.0.0.1:${port}`;
  }
  return `http://127.0.0.1:${port}`;
}

export const WebsiteCreateDrawer: React.FC<WebsiteCreateDrawerProps> = ({
  open,
  nodeId,
  baseDir,
  groups,
  runtimes,
  apps,
  existingWebsites,
  initialProjectType,
  initialRuntimeLang,
  onClose,
  onCreated,
  onRuntimeCreated,
  onNavigate,
}) => {
  const [projectType, setProjectType] = useState<WebsiteProjectType>('runtime');
  const [groupId, setGroupId] = useState<string>('grp-default');
  const [domainRows, setDomainRows] = useState<WebsiteDomainEntry[]>([
    { domain: '', hostname: '', port: 80, allowFirewall: false, ssl: false },
  ]);
  const [batchOpen, setBatchOpen] = useState(false);
  const [batchText, setBatchText] = useState('');

  // Alias & paths
  const [alias, setAlias] = useState('');
  const [aliasTouched, setAliasTouched] = useState(false);
  const [customRootDir, setCustomRootDir] = useState('');
  const [runSubDir, setRunSubDir] = useState('');
  const [remark, setRemark] = useState('');

  // Runtime selection (1Panel style: choose language -> pick defined runtime)
  const [runtimeLanguage, setRuntimeLanguage] = useState<WebsiteRuntimeLanguage>('php');
  const [runtimeId, setRuntimeId] = useState('');
  const [localRuntimes, setLocalRuntimes] = useState<RuntimeEnvironmentItem[]>(runtimes);
  const [showAdvancedOverride, setShowAdvancedOverride] = useState(false);
  const [overrideFastcgi, setOverrideFastcgi] = useState('');
  const [overrideProxyPass, setOverrideProxyPass] = useState('');
  const [overrideRunCmd, setOverrideRunCmd] = useState('');

  // Inline quick-create runtime modal
  const [quickRtOpen, setQuickRtOpen] = useState(false);
  const [quickRtBusy, setQuickRtBusy] = useState(false);
  const [quickRtErr, setQuickRtErr] = useState('');
  const [quickRtForm, setQuickRtForm] = useState({
    name: '',
    version: '8.3',
    image: 'php:8.3-fpm-alpine',
    port: '9000',
    runtimeMode: 'traditional' as 'traditional' | 'swoole' | 'thinkphp' | 'async',
    remark: '',
  });

  // Deployment tab
  const [appSource, setAppSource] = useState<'installed' | 'new'>('installed');
  const [selectedAppId, setSelectedAppId] = useState('');

  // Proxy / Redirect / Subsite / Static / TCP
  const [proxyPass, setProxyPass] = useState('http://127.0.0.1:8080');
  const [redirectUrl, setRedirectUrl] = useState('https://target.example.com');
  const [redirectCode, setRedirectCode] = useState<301 | 302>(301);
  const [parentSiteId, setParentSiteId] = useState('');
  const [subsitePath, setSubsitePath] = useState('/app/');
  const [rewritePreset, setRewritePreset] = useState('default');
  const [indexFiles, setIndexFiles] = useState('index.html index.htm');
  const [tcpProtocol, setTcpProtocol] = useState<'tcp' | 'udp' | 'tcp_udp'>('tcp');
  const [tcpListenPort, setTcpListenPort] = useState(3306);
  const [tcpTarget, setTcpTarget] = useState('127.0.0.1:3306');
  const [tcpName, setTcpName] = useState('mysql-proxy');

  // General toggles (no SSL clutter at creation — managed in Website Settings -> SSL)
  const [listenIpv6, setListenIpv6] = useState(true);
  const [enabled, setEnabled] = useState(true);
  const [gzip, setGzip] = useState(true);
  const [websocket, setWebsocket] = useState(true);
  const [createFtp, setCreateFtp] = useState(false);
  const [ftpAccount, setFtpAccount] = useState('');
  const [createDbEngine, setCreateDbEngine] = useState<'none' | 'mysql' | 'postgresql' | 'redis'>('none');
  const [createDbName, setCreateDbName] = useState('');

  // UI state
  const [previewOpen, setPreviewOpen] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    setLocalRuntimes(runtimes);
  }, [runtimes]);

  // Reset form cleanly on open
  useEffect(() => {
    if (!open) return;
    setProjectType(initialProjectType || 'runtime');
    if (initialRuntimeLang) {
      setRuntimeLanguage(initialRuntimeLang);
    }
    setError('');
    setSubmitting(false);
    setBatchOpen(false);
    setBatchText('');
    setAliasTouched(false);
    setAlias('');
    setCustomRootDir('');
    setRunSubDir('');
    setRemark('');
    setShowAdvancedOverride(false);
    setOverrideFastcgi('');
    setOverrideProxyPass('');
    setOverrideRunCmd('');
    setDomainRows([{ domain: '', hostname: '', port: 80, allowFirewall: false, ssl: false }]);
    setGroupId(groups[0]?.id || 'grp-default');
    const installedApp = apps.find((a) => a.installed);
    setSelectedAppId(installedApp?.id || apps[0]?.id || '');
    setParentSiteId(existingWebsites.find((w) => w.type !== 'tcp_udp')?.id || '');
  }, [open, initialProjectType, initialRuntimeLang, groups, apps, existingWebsites]);

  const langRuntimes = useMemo(
    () => localRuntimes.filter((r) => r.language === runtimeLanguage),
    [localRuntimes, runtimeLanguage]
  );

  // Auto-select first running runtime (or first available) when language or runtime list changes
  useEffect(() => {
    if (langRuntimes.length === 0) {
      setRuntimeId('');
      return;
    }
    if (!langRuntimes.some((r) => r.id === runtimeId)) {
      const preferred = langRuntimes.find((r) => r.status === 'running') || langRuntimes[0];
      setRuntimeId(preferred.id);
    }
  }, [langRuntimes, runtimeId]);

  const selectedRuntime = useMemo(
    () => langRuntimes.find((r) => r.id === runtimeId),
    [langRuntimes, runtimeId]
  );

  // Auto-derive alias from first domain
  const primaryDomain = domainRows[0]?.domain?.trim().toLowerCase() || '';
  useEffect(() => {
    if (aliasTouched) return;
    if (projectType === 'tcp_udp') {
      setAlias(deriveSiteAlias(tcpName || `tcp_${tcpListenPort}`));
    } else if (primaryDomain) {
      setAlias(deriveSiteAlias(primaryDomain));
    } else {
      setAlias('');
    }
  }, [primaryDomain, projectType, tcpName, tcpListenPort, aliasTouched]);

  // Auto-fill proxyPass when selecting installed app in Deployment tab
  useEffect(() => {
    if (projectType !== 'deployment' || !selectedAppId) return;
    const app = apps.find((a) => a.id === selectedAppId);
    if (app) {
      const port = app.port || Number(app.defaultPort) || 8080;
      setProxyPass(`http://127.0.0.1:${port}`);
    }
  }, [projectType, selectedAppId, apps]);

  // Derived runtime config from the chosen runtime definition
  const resolvedRuntimeMode = useMemo(() => {
    if (projectType !== 'runtime') return undefined;
    if (selectedRuntime?.runtimeMode) {
      return selectedRuntime.runtimeMode as 'traditional' | 'swoole' | 'thinkphp' | 'async';
    }
    return runtimeLanguage === 'php' ? 'traditional' : 'async';
  }, [projectType, selectedRuntime, runtimeLanguage]);

  const resolvedIsPhpTraditional =
    projectType === 'runtime' &&
    runtimeLanguage === 'php' &&
    (!resolvedRuntimeMode || resolvedRuntimeMode === 'traditional');

  const resolvedFastcgi = useMemo(() => {
    if (!resolvedIsPhpTraditional) return '';
    if (overrideFastcgi.trim()) return overrideFastcgi.trim();
    if (selectedRuntime) return runtimeUpstream(selectedRuntime);
    return '127.0.0.1:9000';
  }, [resolvedIsPhpTraditional, overrideFastcgi, selectedRuntime]);

  const resolvedUpstreamProxy = useMemo(() => {
    if (projectType === 'runtime') {
      if (resolvedIsPhpTraditional) return '';
      if (overrideProxyPass.trim()) return overrideProxyPass.trim();
      if (selectedRuntime) return runtimeUpstream(selectedRuntime);
      const langMeta = RUNTIME_LANGUAGES.find((l) => l.id === runtimeLanguage);
      return `http://127.0.0.1:${langMeta?.defaultPort || '8080'}`;
    }
    return proxyPass.trim();
  }, [projectType, resolvedIsPhpTraditional, overrideProxyPass, selectedRuntime, runtimeLanguage, proxyPass]);

  const resolvedRunCommand = useMemo(() => {
    if (projectType !== 'runtime') return '';
    return overrideRunCmd.trim() || selectedRuntime?.runCommand || '';
  }, [projectType, overrideRunCmd, selectedRuntime]);

  const resolvedIndexFiles = useMemo(() => {
    if (projectType === 'runtime' && resolvedIsPhpTraditional) {
      return 'index.php index.html index.htm';
    }
    return indexFiles.trim() || 'index.html index.htm';
  }, [projectType, resolvedIsPhpTraditional, indexFiles]);

  // Batch parse preview
  const batchParsed = useMemo(() => {
    const lines = batchText
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith('#'));
    return lines.map((l) => parseDomainLine(l, 80));
  }, [batchText]);

  const handleApplyBatch = () => {
    const validEntries = batchParsed.filter((p) => p.valid && p.entry).map((p) => ({
      ...p.entry!,
      ssl: false,
    }));
    if (validEntries.length === 0) return;
    setDomainRows((prev) => {
      const nonEmpty = prev.filter((r) => r.domain.trim() !== '');
      const merged = [...nonEmpty];
      for (const e of validEntries) {
        if (!merged.some((m) => m.domain === e.domain && m.port === e.port)) {
          merged.push(e);
        }
      }
      return merged.length > 0 ? merged : validEntries;
    });
    setBatchText('');
    setBatchOpen(false);
  };

  const updateRow = (idx: number, patch: Partial<WebsiteDomainEntry>) => {
    setDomainRows((prev) =>
      prev.map((row, i) => {
        if (i !== idx) return row;
        const next = { ...row, ...patch };
        if (patch.domain !== undefined && (!row.hostname || row.hostname === row.domain)) {
          next.hostname = patch.domain;
        }
        return next;
      })
    );
  };

  const addDomainRow = () => {
    setDomainRows((prev) => [
      ...prev,
      { domain: '', hostname: '', port: 80, allowFirewall: false, ssl: false },
    ]);
  };

  const removeDomainRow = (idx: number) => {
    setDomainRows((prev) => (prev.length <= 1 ? prev : prev.filter((_, i) => i !== idx)));
  };

  // Quick-create runtime right inside drawer
  const openQuickRuntimeModal = () => {
    const meta = RUNTIME_LANGUAGES.find((l) => l.id === runtimeLanguage) || RUNTIME_LANGUAGES[0];
    const seq = langRuntimes.length + 1;
    setQuickRtErr('');
    setQuickRtForm({
      name: `${runtimeLanguage}-${meta.defaultVersion.replace(/[^a-z0-9]/gi, '')}-${seq}`,
      version: meta.defaultVersion,
      image: meta.defaultImage,
      port: meta.defaultPort,
      runtimeMode: runtimeLanguage === 'php' ? 'traditional' : 'async',
      remark: '',
    });
    setQuickRtOpen(true);
  };

  const handleQuickCreateRuntime = async () => {
    if (!quickRtForm.name.trim()) {
      setQuickRtErr('请填写运行环境名称');
      return;
    }
    setQuickRtBusy(true);
    setQuickRtErr('');
    try {
      const upstream =
        runtimeLanguage === 'php' && quickRtForm.runtimeMode === 'traditional'
          ? `127.0.0.1:${quickRtForm.port.trim() || '9000'}`
          : `http://127.0.0.1:${quickRtForm.port.trim() || '8080'}`;
      const res = await apiRequest<{ runtime?: RuntimeEnvironmentItem }>('/api/panel/runtimes', {
        method: 'POST',
        body: JSON.stringify({
          nodeId,
          language: runtimeLanguage,
          name: quickRtForm.name.trim(),
          source: 'appstore',
          version: quickRtForm.version.trim(),
          image: quickRtForm.image.trim(),
          port: quickRtForm.port.trim(),
          runtimeMode: quickRtForm.runtimeMode,
          upstreamAddress: upstream,
          extensions: runtimeLanguage === 'php' ? ['bcmath', 'gd', 'pdo_mysql', 'redis', 'opcache'] : [],
          remark: quickRtForm.remark.trim(),
        }),
      });
      if (res.runtime) {
        setLocalRuntimes((prev) => [res.runtime!, ...prev]);
        setRuntimeId(res.runtime.id);
      }
      setQuickRtOpen(false);
      await onRuntimeCreated?.();
    } catch (err) {
      setQuickRtErr(err instanceof Error ? err.message : '创建运行环境失败');
    } finally {
      setQuickRtBusy(false);
    }
  };

  // Build preview draft
  const draftWebsite = useMemo<Partial<PanelWebsite>>(() => {
    const cleanRows = domainRows.filter((r) => r.domain.trim());
    const primary =
      projectType === 'tcp_udp'
        ? tcpName.trim() || `tcp-${tcpListenPort}`
        : cleanRows[0]?.domain.trim().toLowerCase() || 'example.com';
    const aliases = cleanRows
      .slice(1)
      .map((r) => r.domain.trim().toLowerCase())
      .filter((d) => d && d !== primary);

    const mappedType: PanelWebsite['type'] =
      projectType === 'static'
        ? 'static'
        : projectType === 'redirect'
        ? 'redirect'
        : projectType === 'tcp_udp'
        ? 'tcp_udp'
        : projectType === 'subsite'
        ? 'subsite'
        : 'proxy';

    const grp = groups.find((g) => g.id === groupId);
    const chosenApp = apps.find((a) => a.id === selectedAppId);

    return {
      nodeId,
      name: primary,
      primaryDomain: primary,
      aliases,
      domainEntries: cleanRows,
      type: mappedType,
      projectType,
      runtimeLanguage: projectType === 'runtime' ? runtimeLanguage : undefined,
      runtimeMode: resolvedRuntimeMode,
      runtimeId: projectType === 'runtime' ? selectedRuntime?.id || undefined : undefined,
      runtimeName: projectType === 'runtime' ? selectedRuntime?.name || undefined : undefined,
      appId: projectType === 'deployment' ? chosenApp?.id : undefined,
      appName: projectType === 'deployment' ? chosenApp?.name : undefined,
      appSource: projectType === 'deployment' ? appSource : undefined,
      groupId: grp?.id || 'grp-default',
      groupName: grp?.name || '默认分组',
      alias: alias.trim() || deriveSiteAlias(primary),
      enabled,
      listenIpv6,
      allowFirewall: cleanRows.some((r) => r.allowFirewall),
      httpPort: Number(cleanRows[0]?.port) || 80,
      httpsEnabled: false,
      httpsPort: 443,
      forceHttps: false,
      http2: true,
      hsts: false,
      gzip,
      websocket,
      sslCertId: '',
      proxyPass: resolvedUpstreamProxy || undefined,
      fastcgiPass: resolvedFastcgi || undefined,
      runCommand: resolvedRunCommand || undefined,
      redirectUrl: projectType === 'redirect' ? redirectUrl.trim() : undefined,
      redirectCode: projectType === 'redirect' ? redirectCode : undefined,
      subsitePath: projectType === 'subsite' ? subsitePath.trim() : undefined,
      parentSiteId: projectType === 'subsite' ? parentSiteId : undefined,
      tcpProtocol: projectType === 'tcp_udp' ? tcpProtocol : undefined,
      tcpListenPort: projectType === 'tcp_udp' ? tcpListenPort : undefined,
      tcpTarget: projectType === 'tcp_udp' ? tcpTarget.trim() : undefined,
      rootDir: customRootDir.trim() || `${baseDir}/sites/${alias.trim() || deriveSiteAlias(primary)}`,
      runSubDir: runSubDir.trim() || undefined,
      indexFiles: resolvedIndexFiles,
      rewritePreset: projectType === 'static' || resolvedIsPhpTraditional ? rewritePreset : undefined,
      ftpAccount: createFtp ? ftpAccount.trim() || alias.trim() || deriveSiteAlias(primary) : undefined,
      remark: remark.trim(),
    };
  }, [
    domainRows,
    projectType,
    tcpName,
    tcpListenPort,
    groups,
    groupId,
    apps,
    selectedAppId,
    nodeId,
    runtimeLanguage,
    resolvedRuntimeMode,
    selectedRuntime,
    appSource,
    alias,
    enabled,
    listenIpv6,
    gzip,
    websocket,
    resolvedUpstreamProxy,
    resolvedFastcgi,
    resolvedRunCommand,
    redirectUrl,
    redirectCode,
    subsitePath,
    parentSiteId,
    tcpProtocol,
    tcpTarget,
    customRootDir,
    baseDir,
    runSubDir,
    resolvedIndexFiles,
    resolvedIsPhpTraditional,
    rewritePreset,
    createFtp,
    ftpAccount,
    remark,
  ]);

  const previewConf = useMemo(
    () => generateWebsiteNginxConf(draftWebsite, baseDir),
    [draftWebsite, baseDir]
  );

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');

    if (projectType === 'runtime' && !selectedRuntime) {
      setError(`当前尚未选择 ${RUNTIME_LANGUAGES.find((l) => l.id === runtimeLanguage)?.label} 运行环境，请先选择或点击「+ 快捷新建」`);
      return;
    }

    if (projectType === 'tcp_udp') {
      if (!tcpListenPort || tcpListenPort < 1 || tcpListenPort > 65535) {
        setError('请填写合法的监听端口 (1-65535)');
        return;
      }
      if (!tcpTarget.trim() || !tcpTarget.includes(':')) {
        setError('请填写合法的上游目标地址，例如 127.0.0.1:3306');
        return;
      }
    } else {
      const cleanRows = domainRows.filter((r) => r.domain.trim());
      if (cleanRows.length === 0) {
        setError('请至少填写一个域名或 IP 地址');
        return;
      }
      for (const r of cleanRows) {
        if (!isValidDomainOrIp(r.domain)) {
          setError(`域名格式无效：${r.domain}（支持标准域名、IPv4 或 *.domain.com）`);
          return;
        }
        if (!r.port || r.port < 1 || r.port > 65535) {
          setError(`端口超出范围 (1-65535)：${r.port}`);
          return;
        }
      }
      if (
        (projectType === 'proxy' || projectType === 'deployment' || projectType === 'subsite' || (projectType === 'runtime' && !resolvedIsPhpTraditional)) &&
        !/^https?:\/\/.+/i.test(resolvedUpstreamProxy)
      ) {
        setError('上游代理地址必须以 http:// 或 https:// 开头');
        return;
      }
      if (projectType === 'redirect' && !/^https?:\/\/.+/i.test(redirectUrl.trim())) {
        setError('重定向目标地址必须以 http:// 或 https:// 开头');
        return;
      }
    }

    setSubmitting(true);
    try {
      const payload = {
        ...draftWebsite,
        createDatabaseEngine: createDbEngine !== 'none' ? createDbEngine : undefined,
        createDatabaseName: createDbEngine !== 'none' ? createDbName.trim() || alias.trim() : undefined,
      };
      const res = await apiRequest<{ website: PanelWebsite; output?: string }>('/api/panel/websites', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      onCreated(res.website, res.output);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : '创建网站失败');
    } finally {
      setSubmitting(false);
    }
  };

  if (!open) return null;

  const activeTabMeta = PROJECT_TABS.find((t) => t.id === projectType)!;
  const installedApps = apps.filter((a) => a.installed);
  const effectiveAlias = alias.trim() || deriveSiteAlias(primaryDomain || 'example.com');
  const currentLangLabel = RUNTIME_LANGUAGES.find((l) => l.id === runtimeLanguage)?.label || runtimeLanguage;

  return (
    <div className="fixed inset-0 z-50 bg-slate-950/60 backdrop-blur-[1px] flex justify-end" onClick={onClose}>
      <div
        className="w-full max-w-3xl h-full bg-white dark:bg-slate-900 border-l border-slate-200 dark:border-slate-800 shadow-2xl flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Top Drawer Bar */}
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between shrink-0 bg-white dark:bg-slate-900">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={onClose}
              className="inline-flex items-center gap-1 text-xs text-slate-500 hover:text-slate-800 dark:hover:text-slate-200"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              返回
            </button>
            <span className="h-4 w-px bg-slate-200 dark:bg-slate-700" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">新增网站</h2>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setPreviewOpen((v) => !v)}
              className={`h-7 px-2.5 rounded-md border text-[11px] font-medium inline-flex items-center gap-1 transition-colors ${
                previewOpen
                  ? 'border-blue-500 bg-blue-50 dark:bg-blue-950/40 text-blue-600 dark:text-blue-400'
                  : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
              }`}
            >
              <Code2 className="w-3.5 h-3.5" />
              {previewOpen ? '收起配置预览' : '预览 Nginx 配置'}
            </button>
            <button
              type="button"
              onClick={onClose}
              className="p-1 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Scrollable Body */}
        <form onSubmit={(e) => void handleSubmit(e)} className="flex-1 overflow-y-auto px-6 py-5 space-y-5 text-xs">
          {/* 1Panel-style Segmented Project Tabs */}
          <div>
            <div className="inline-flex flex-wrap rounded-lg border border-slate-200 dark:border-slate-700 overflow-hidden bg-slate-50 dark:bg-slate-950 p-0.5 gap-0.5">
              {PROJECT_TABS.map((t) => {
                const active = projectType === t.id;
                return (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => setProjectType(t.id)}
                    className={`h-8 px-3 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
                      active
                        ? 'bg-blue-600 text-white shadow-sm'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                    }`}
                  >
                    {t.label}
                  </button>
                );
              })}
            </div>
            <div className="mt-2.5 px-3 py-2 rounded-md bg-slate-100/80 dark:bg-slate-800/60 text-slate-600 dark:text-slate-300 text-[11px]">
              {activeTabMeta.desc}
            </div>
          </div>

          {error && (
            <div className="rounded-md border border-rose-200 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/40 px-3 py-2 text-rose-700 dark:text-rose-300 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {/* Group Selector */}
          <div>
            <label className="block text-slate-700 dark:text-slate-200 font-medium mb-1.5">
              <span className="text-rose-500 mr-0.5">*</span>分组
            </label>
            <select
              value={groupId}
              onChange={(e) => setGroupId(e.target.value)}
              className="w-full h-9 px-3 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
            >
              {groups.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}
                </option>
              ))}
            </select>
          </div>

          {/* === Tab-specific configuration === */}
          {projectType === 'runtime' && (
            <div className="space-y-3">
              {/* Clean 1Panel 2-column Type + Runtime selector */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-700 dark:text-slate-200 font-medium mb-1.5">
                    <span className="text-rose-500 mr-0.5">*</span>类型
                  </label>
                  <select
                    value={runtimeLanguage}
                    onChange={(e) => {
                      setRuntimeLanguage(e.target.value as WebsiteRuntimeLanguage);
                      setOverrideFastcgi('');
                      setOverrideProxyPass('');
                      setOverrideRunCmd('');
                    }}
                    className="w-full h-9 px-3 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
                  >
                    {RUNTIME_LANGUAGES.map((l) => {
                      const cnt = localRuntimes.filter((r) => r.language === l.id).length;
                      return (
                        <option key={l.id} value={l.id}>
                          {l.label}{cnt > 0 ? ` (${cnt} 个可用)` : ' (未定义)'}
                        </option>
                      );
                    })}
                  </select>
                </div>
                <div>
                  <div className="flex items-center justify-between mb-1.5">
                    <label className="text-slate-700 dark:text-slate-200 font-medium">
                      <span className="text-rose-500 mr-0.5">*</span>运行环境
                    </label>
                    <div className="inline-flex items-center gap-2 text-[11px]">
                      <button
                        type="button"
                        onClick={openQuickRuntimeModal}
                        className="text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-0.5 font-medium"
                      >
                        <Plus className="w-3 h-3" />
                        快捷新建
                      </button>
                      {onNavigate && (
                        <button
                          type="button"
                          onClick={() => {
                            onClose();
                            onNavigate('runtimes');
                          }}
                          className="text-slate-500 hover:text-slate-800 dark:hover:text-slate-200 inline-flex items-center gap-0.5"
                        >
                          管理
                          <ExternalLink className="w-2.5 h-2.5" />
                        </button>
                      )}
                    </div>
                  </div>
                  <select
                    value={runtimeId}
                    onChange={(e) => {
                      setRuntimeId(e.target.value);
                      setOverrideFastcgi('');
                      setOverrideProxyPass('');
                      setOverrideRunCmd('');
                    }}
                    disabled={langRuntimes.length === 0}
                    className="w-full h-9 px-3 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs disabled:opacity-60"
                  >
                    {langRuntimes.length === 0 ? (
                      <option value="">暂无已定义的 {currentLangLabel} 运行环境</option>
                    ) : (
                      langRuntimes.map((rt) => (
                        <option key={rt.id} value={rt.id}>
                          {rt.name} · v{rt.version} · {MODE_LABELS[rt.runtimeMode || (rt.language === 'php' ? 'traditional' : 'async')] || rt.runtimeMode} ({rt.status === 'running' ? '运行中' : '已停止'})
                        </option>
                      ))
                    )}
                  </select>
                </div>
              </div>

              {/* Selected Runtime Bound Summary OR Empty State */}
              {selectedRuntime ? (
                <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 p-3 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Layers className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400" />
                      <span className="font-semibold text-slate-900 dark:text-white">{selectedRuntime.name}</span>
                      <span className="text-[11px] font-mono text-slate-500">v{selectedRuntime.version}</span>
                      <span className="text-[11px] text-slate-500">
                        · {MODE_LABELS[resolvedRuntimeMode || 'async']}
                      </span>
                    </div>
                    <span
                      className={`text-[11px] font-medium ${
                        selectedRuntime.status === 'running'
                          ? 'text-emerald-600 dark:text-emerald-400'
                          : 'text-amber-600 dark:text-amber-400'
                      }`}
                    >
                      ● {selectedRuntime.status === 'running' ? '运行中' : '未启动（创建后请启动环境）'}
                    </span>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 text-[11px] text-slate-500 dark:text-slate-400">
                    <div className="font-mono truncate">
                      上游地址：<span className="text-slate-800 dark:text-slate-200">{resolvedIsPhpTraditional ? resolvedFastcgi : resolvedUpstreamProxy}</span>
                    </div>
                    <div className="font-mono truncate">
                      容器镜像：<span className="text-slate-700 dark:text-slate-300">{selectedRuntime.image}</span>
                    </div>
                  </div>
                  {selectedRuntime.extensions && selectedRuntime.extensions.length > 0 && (
                    <div className="text-[11px] text-slate-500 font-mono truncate">
                      已配扩展：{selectedRuntime.extensions.join(', ')}
                    </div>
                  )}

                  {/* Optional collapsed advanced override */}
                  <div className="pt-1 border-t border-slate-200/80 dark:border-slate-800">
                    <button
                      type="button"
                      onClick={() => setShowAdvancedOverride((v) => !v)}
                      className="inline-flex items-center gap-1 text-[11px] text-slate-500 hover:text-slate-800 dark:hover:text-slate-200"
                    >
                      {showAdvancedOverride ? <ChevronDown className="w-3 h-3" /> : <ChevronRight className="w-3 h-3" />}
                      高级覆盖参数（运行子目录 / 伪静态 / 自定义上游，可选）
                    </button>
                    {showAdvancedOverride && (
                      <div className="mt-2.5 grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                        {resolvedIsPhpTraditional ? (
                          <>
                            <div>
                              <label className="block text-slate-600 dark:text-slate-300 mb-1">覆盖 FastCGI 地址</label>
                              <input
                                value={overrideFastcgi}
                                onChange={(e) => setOverrideFastcgi(e.target.value)}
                                placeholder={runtimeUpstream(selectedRuntime)}
                                className="w-full h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 font-mono"
                              />
                            </div>
                            <div>
                              <label className="block text-slate-600 dark:text-slate-300 mb-1">伪静态预设</label>
                              <select
                                value={rewritePreset}
                                onChange={(e) => setRewritePreset(e.target.value)}
                                className="w-full h-8 px-2 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
                              >
                                {Object.entries(REWRITE_SNIPPETS).map(([k, v]) => (
                                  <option key={k} value={k}>
                                    {v.label}
                                  </option>
                                ))}
                              </select>
                            </div>
                          </>
                        ) : (
                          <>
                            <div>
                              <label className="block text-slate-600 dark:text-slate-300 mb-1">覆盖反代上游地址</label>
                              <input
                                value={overrideProxyPass}
                                onChange={(e) => setOverrideProxyPass(e.target.value)}
                                placeholder={runtimeUpstream(selectedRuntime)}
                                className="w-full h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 font-mono"
                              />
                            </div>
                            <div>
                              <label className="block text-slate-600 dark:text-slate-300 mb-1">覆盖启动命令</label>
                              <input
                                value={overrideRunCmd}
                                onChange={(e) => setOverrideRunCmd(e.target.value)}
                                placeholder={selectedRuntime.runCommand || '例如 npm run start'}
                                className="w-full h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 font-mono"
                              />
                            </div>
                          </>
                        )}
                        <div>
                          <label className="block text-slate-600 dark:text-slate-300 mb-1">运行子目录（如 /public）</label>
                          <input
                            value={runSubDir}
                            onChange={(e) => setRunSubDir(e.target.value)}
                            placeholder="留空为站点根目录，Laravel/ThinkPHP 可填 /public"
                            className="w-full h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 font-mono"
                          />
                        </div>
                      </div>
                    )}
                  </div>
                </div>
              ) : (
                <div className="rounded-lg border border-amber-200 dark:border-amber-800/70 bg-amber-50/70 dark:bg-amber-950/20 p-3.5 flex flex-wrap items-center justify-between gap-3">
                  <div className="text-[11px] text-amber-800 dark:text-amber-300">
                    尚未定义 <span className="font-semibold">{currentLangLabel}</span> 运行环境。先定义一次运行环境，之后所有同语言网站都可直接勾选复用。
                  </div>
                  <button
                    type="button"
                    onClick={openQuickRuntimeModal}
                    className="h-7 px-3 rounded-md bg-blue-600 hover:bg-blue-500 text-white text-[11px] font-medium inline-flex items-center gap-1 shrink-0"
                  >
                    <Plus className="w-3 h-3" />
                    立即新建 {currentLangLabel} 环境
                  </button>
                </div>
              )}
            </div>
          )}

          {projectType === 'deployment' && (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40 p-3.5 space-y-3">
              <div className="flex items-center gap-3">
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="radio"
                    checked={appSource === 'installed'}
                    onChange={() => setAppSource('installed')}
                  />
                  选择已安装应用（{installedApps.length}）
                </label>
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="radio"
                    checked={appSource === 'new'}
                    onChange={() => setAppSource('new')}
                  />
                  选择应用商店模板
                </label>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-600 dark:text-slate-300 mb-1">
                    <span className="text-rose-500 mr-0.5">*</span>目标应用
                  </label>
                  <select
                    value={selectedAppId}
                    onChange={(e) => setSelectedAppId(e.target.value)}
                    className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
                  >
                    {(appSource === 'installed' ? installedApps : apps).map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.name} ({a.installedVersion || a.version || 'latest'} · 端口 {a.port || a.defaultPort})
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-slate-600 dark:text-slate-300 mb-1">上游反代地址</label>
                  <input
                    value={proxyPass}
                    onChange={(e) => setProxyPass(e.target.value)}
                    className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 font-mono"
                  />
                </div>
              </div>
            </div>
          )}

          {projectType === 'proxy' && (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40 p-3.5 space-y-2">
              <label className="block text-slate-700 dark:text-slate-200 font-medium">
                <span className="text-rose-500 mr-0.5">*</span>代理目标地址 (proxy_pass)
              </label>
              <input
                value={proxyPass}
                onChange={(e) => setProxyPass(e.target.value)}
                placeholder="http://127.0.0.1:8080"
                className="w-full h-9 px-3 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 font-mono"
              />
            </div>
          )}

          {projectType === 'static' && (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40 p-3.5 grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div>
                <label className="block text-slate-600 dark:text-slate-300 mb-1">伪静态规则预设</label>
                <select
                  value={rewritePreset}
                  onChange={(e) => setRewritePreset(e.target.value)}
                  className="w-full h-8 px-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
                >
                  {Object.entries(REWRITE_SNIPPETS).map(([k, v]) => (
                    <option key={k} value={k}>
                      {v.label}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-slate-600 dark:text-slate-300 mb-1">默认索引文件</label>
                <input
                  value={indexFiles}
                  onChange={(e) => setIndexFiles(e.target.value)}
                  className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-600 dark:text-slate-300 mb-1">运行子目录（如 /dist）</label>
                <input
                  value={runSubDir}
                  onChange={(e) => setRunSubDir(e.target.value)}
                  placeholder="留空为根目录"
                  className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 font-mono"
                />
              </div>
            </div>
          )}

          {projectType === 'subsite' && (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40 p-3.5 grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div>
                <label className="block text-slate-600 dark:text-slate-300 mb-1">父站点（可选关联）</label>
                <select
                  value={parentSiteId}
                  onChange={(e) => setParentSiteId(e.target.value)}
                  className="w-full h-8 px-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
                >
                  <option value="">独立子站点配置</option>
                  {existingWebsites
                    .filter((w) => w.type !== 'tcp_udp')
                    .map((w) => (
                      <option key={w.id} value={w.id}>
                        {w.primaryDomain}
                      </option>
                    ))}
                </select>
              </div>
              <div>
                <label className="block text-slate-600 dark:text-slate-300 mb-1">
                  <span className="text-rose-500 mr-0.5">*</span>挂载路径前缀
                </label>
                <input
                  value={subsitePath}
                  onChange={(e) => setSubsitePath(e.target.value)}
                  placeholder="/api/"
                  className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-600 dark:text-slate-300 mb-1">
                  <span className="text-rose-500 mr-0.5">*</span>上游地址
                </label>
                <input
                  value={proxyPass}
                  onChange={(e) => setProxyPass(e.target.value)}
                  placeholder="http://127.0.0.1:8080"
                  className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 font-mono"
                />
              </div>
            </div>
          )}

          {projectType === 'redirect' && (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40 p-3.5 grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="sm:col-span-2">
                <label className="block text-slate-600 dark:text-slate-300 mb-1">
                  <span className="text-rose-500 mr-0.5">*</span>重定向目标 URL
                </label>
                <input
                  value={redirectUrl}
                  onChange={(e) => setRedirectUrl(e.target.value)}
                  placeholder="https://new.example.com"
                  className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-600 dark:text-slate-300 mb-1">HTTP 状态码</label>
                <select
                  value={redirectCode}
                  onChange={(e) => setRedirectCode(Number(e.target.value) as 301 | 302)}
                  className="w-full h-8 px-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
                >
                  <option value={301}>301 永久重定向</option>
                  <option value={302}>302 临时重定向</option>
                </select>
              </div>
            </div>
          )}

          {projectType === 'tcp_udp' ? (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40 p-3.5 space-y-3">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div>
                  <label className="block text-slate-600 dark:text-slate-300 mb-1">
                    <span className="text-rose-500 mr-0.5">*</span>代理标识名
                  </label>
                  <input
                    value={tcpName}
                    onChange={(e) => setTcpName(e.target.value)}
                    placeholder="mysql-proxy"
                    className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-slate-600 dark:text-slate-300 mb-1">协议</label>
                  <select
                    value={tcpProtocol}
                    onChange={(e) => setTcpProtocol(e.target.value as 'tcp' | 'udp' | 'tcp_udp')}
                    className="w-full h-8 px-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
                  >
                    <option value="tcp">TCP</option>
                    <option value="udp">UDP</option>
                    <option value="tcp_udp">TCP + UDP</option>
                  </select>
                </div>
                <div>
                  <label className="block text-slate-600 dark:text-slate-300 mb-1">
                    <span className="text-rose-500 mr-0.5">*</span>监听端口
                  </label>
                  <input
                    type="number"
                    min={1}
                    max={65535}
                    value={tcpListenPort}
                    onChange={(e) => setTcpListenPort(Number(e.target.value))}
                    className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 font-mono"
                  />
                </div>
              </div>
              <div>
                <label className="block text-slate-600 dark:text-slate-300 mb-1">
                  <span className="text-rose-500 mr-0.5">*</span>上游目标地址 (Host:Port)
                </label>
                <input
                  value={tcpTarget}
                  onChange={(e) => setTcpTarget(e.target.value)}
                  placeholder="127.0.0.1:3306"
                  className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 font-mono"
                />
              </div>
            </div>
          ) : (
            /* === Multi-row Domain Input (Clean 1Panel style, SSL deferred to Settings) === */
            <div className="space-y-2.5">
              <div className="flex items-center gap-2 text-slate-500 dark:text-slate-400">
                <span className="h-px flex-1 bg-slate-200 dark:bg-slate-800" />
                <span className="text-[11px] font-medium">域名与监听端口</span>
                <span className="h-px flex-1 bg-slate-200 dark:bg-slate-800" />
              </div>

              <div className="grid grid-cols-[1fr_1fr_84px_76px_54px] gap-2 items-center text-[11px] font-medium text-slate-500 dark:text-slate-400 px-0.5">
                <span><span className="text-rose-500 mr-0.5">*</span>域名</span>
                <span>Hostname</span>
                <span><span className="text-rose-500 mr-0.5">*</span>端口</span>
                <span className="text-center">防火墙放行</span>
                <span className="text-center">操作</span>
              </div>

              <div className="space-y-2">
                {domainRows.map((row, idx) => (
                  <div
                    key={idx}
                    className="grid grid-cols-[1fr_1fr_84px_76px_54px] gap-2 items-center"
                  >
                    <input
                      value={row.domain}
                      onChange={(e) => updateRow(idx, { domain: e.target.value })}
                      placeholder={idx === 0 ? 'app.example.com' : 'www.example.com'}
                      className="h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-xs"
                    />
                    <input
                      value={row.hostname || ''}
                      onChange={(e) => updateRow(idx, { hostname: e.target.value })}
                      placeholder="自动同步主域名"
                      className="h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono text-xs text-slate-500"
                    />
                    <input
                      type="number"
                      min={1}
                      max={65535}
                      value={row.port}
                      onChange={(e) => updateRow(idx, { port: Number(e.target.value) || 80 })}
                      className="h-8 px-2 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-xs"
                    />
                    <div className="flex justify-center">
                      <input
                        type="checkbox"
                        checked={Boolean(row.allowFirewall)}
                        onChange={(e) => updateRow(idx, { allowFirewall: e.target.checked })}
                        title="创建后自动放行该端口的防火墙规则"
                        className="rounded"
                      />
                    </div>
                    <div className="flex items-center justify-center gap-1">
                      {idx === domainRows.length - 1 ? (
                        <button
                          type="button"
                          onClick={addDomainRow}
                          title="添加一行域名"
                          className="h-7 w-7 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center justify-center text-slate-600 dark:text-slate-300"
                        >
                          <Plus className="w-3.5 h-3.5" />
                        </button>
                      ) : (
                        <button
                          type="button"
                          onClick={() => removeDomainRow(idx)}
                          title="移除该行"
                          className="h-7 w-7 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-rose-50 dark:hover:bg-rose-950/30 inline-flex items-center justify-center text-rose-500"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>

              <div className="flex items-center gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => setBatchOpen((v) => !v)}
                  className="h-7 px-3 rounded-md border border-blue-200 dark:border-blue-800 bg-blue-50/70 dark:bg-blue-950/40 text-blue-600 dark:text-blue-400 hover:bg-blue-100 dark:hover:bg-blue-900/40 text-[11px] font-medium"
                >
                  {batchOpen ? '收起批量添加' : '批量添加'}
                </button>
                <span className="text-[11px] text-slate-400">
                  支持泛域名 (*.example.com) 或指定端口 (api.example.com:8080)
                </span>
              </div>

              {batchOpen && (
                <div className="rounded-lg border border-blue-200 dark:border-blue-800 bg-blue-50/30 dark:bg-blue-950/20 p-3 space-y-2">
                  <textarea
                    rows={4}
                    value={batchText}
                    onChange={(e) => setBatchText(e.target.value)}
                    placeholder={'每行输入一个域名，支持带端口，例如：\nexample.com\nwww.example.com:80\napi.example.com:8080'}
                    className="w-full p-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-xs"
                  />
                  {batchParsed.length > 0 && (
                    <div className="space-y-1 max-h-24 overflow-y-auto text-[11px]">
                      {batchParsed.map((p, i) => (
                        <div key={i} className="flex items-center gap-1.5">
                          {p.valid ? (
                            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
                          ) : (
                            <AlertTriangle className="w-3.5 h-3.5 text-rose-500 shrink-0" />
                          )}
                          <span className="font-mono">{p.raw}</span>
                          {p.error && <span className="text-rose-500">— {p.error}</span>}
                        </div>
                      ))}
                    </div>
                  )}
                  <div className="flex justify-end gap-2">
                    <button
                      type="button"
                      onClick={() => setBatchOpen(false)}
                      className="h-7 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 text-[11px]"
                    >
                      取消
                    </button>
                    <button
                      type="button"
                      onClick={handleApplyBatch}
                      disabled={!batchParsed.some((p) => p.valid)}
                      className="h-7 px-3 rounded-md bg-blue-600 text-white hover:bg-blue-500 disabled:opacity-40 text-[11px] font-medium"
                    >
                      解析并填入 ({batchParsed.filter((p) => p.valid).length} 条有效)
                    </button>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* === Directory, Alias & Options === */}
          <div className="space-y-3.5">
            <div className="flex items-center gap-2 text-slate-500 dark:text-slate-400">
              <span className="h-px flex-1 bg-slate-200 dark:bg-slate-800" />
              <span className="text-[11px] font-medium">站点目录与选项</span>
              <span className="h-px flex-1 bg-slate-200 dark:bg-slate-800" />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-slate-700 dark:text-slate-200 font-medium mb-1">
                  <span className="text-rose-500 mr-0.5">*</span>代号 (Alias)
                </label>
                <input
                  value={alias}
                  onChange={(e) => {
                    setAliasTouched(true);
                    setAlias(e.target.value);
                  }}
                  placeholder="作为站点目录及配置文件名"
                  className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
                <p className="text-[11px] text-slate-400 mt-1 font-mono truncate">
                  默认目录：{baseDir}/sites/{effectiveAlias}
                </p>
              </div>
              {projectType !== 'tcp_udp' && (
                <div>
                  <label className="block text-slate-700 dark:text-slate-200 font-medium mb-1">
                    自定义站点根目录（可选）
                  </label>
                  <input
                    value={customRootDir}
                    onChange={(e) => setCustomRootDir(e.target.value)}
                    placeholder={`${baseDir}/sites/${effectiveAlias}`}
                    className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
              )}
            </div>

            {/* Clean checkboxes matching 1Panel screenshot */}
            <div className="space-y-2 pt-0.5">
              <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
                <label className="inline-flex items-center gap-2 cursor-pointer">
                  <input type="checkbox" checked={listenIpv6} onChange={(e) => setListenIpv6(e.target.checked)} />
                  <span>监听 IPv6</span>
                </label>
                <label className="inline-flex items-center gap-2 cursor-pointer">
                  <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
                  <span>创建后立即启用</span>
                </label>
                {projectType !== 'tcp_udp' && (
                  <>
                    <label className="inline-flex items-center gap-2 cursor-pointer">
                      <input type="checkbox" checked={gzip} onChange={(e) => setGzip(e.target.checked)} />
                      <span>Gzip 压缩</span>
                    </label>
                    <label className="inline-flex items-center gap-2 cursor-pointer">
                      <input type="checkbox" checked={websocket} onChange={(e) => setWebsocket(e.target.checked)} />
                      <span>WebSocket 透传</span>
                    </label>
                  </>
                )}
              </div>

              {projectType !== 'tcp_udp' && (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
                  <div className="rounded-md border border-slate-200 dark:border-slate-800 p-2.5 space-y-2">
                    <label className="inline-flex items-center gap-2 cursor-pointer font-medium">
                      <input type="checkbox" checked={createFtp} onChange={(e) => setCreateFtp(e.target.checked)} />
                      <span>创建 FTP 账号</span>
                    </label>
                    {createFtp ? (
                      <input
                        value={ftpAccount}
                        onChange={(e) => setFtpAccount(e.target.value)}
                        placeholder={`ftp_${effectiveAlias}`}
                        className="w-full h-7 px-2 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-[11px]"
                      />
                    ) : (
                      <p className="text-[11px] text-slate-400">关联站点目录作为 FTP 根目录</p>
                    )}
                  </div>
                  <div className="rounded-md border border-slate-200 dark:border-slate-800 p-2.5 space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="font-medium inline-flex items-center gap-1">
                        <Database className="w-3.5 h-3.5 text-slate-500" />
                        同步创建数据库
                      </span>
                      <select
                        value={createDbEngine}
                        onChange={(e) => setCreateDbEngine(e.target.value as 'none' | 'mysql' | 'postgresql' | 'redis')}
                        className="h-6 px-1.5 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-[11px]"
                      >
                        <option value="none">不创建</option>
                        <option value="mysql">MySQL / MariaDB</option>
                        <option value="postgresql">PostgreSQL</option>
                        <option value="redis">Redis</option>
                      </select>
                    </div>
                    {createDbEngine !== 'none' ? (
                      <input
                        value={createDbName}
                        onChange={(e) => setCreateDbName(e.target.value)}
                        placeholder={`db_${effectiveAlias.replace(/[^a-z0-9_]/gi, '_')}`}
                        className="w-full h-7 px-2 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-[11px]"
                      />
                    ) : (
                      <p className="text-[11px] text-slate-400">可选为该站点一并创建独立库并关联</p>
                    )}
                  </div>
                </div>
              )}
            </div>

            {/* BT-style SSL deferral hint */}
            {projectType !== 'tcp_udp' && (
              <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/50 px-3 py-2 flex items-center gap-2 text-[11px] text-slate-600 dark:text-slate-400">
                <ShieldCheck className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
                <span>
                  创建站点时默认以 HTTP 快速上线；创建完成后可在「站点设置 → SSL」中一键申请 Let&apos;s Encrypt、部署商用证书或选用证书夹中的已有证书。
                </span>
              </div>
            )}

            <div>
              <label className="block text-slate-700 dark:text-slate-200 font-medium mb-1">备注</label>
              <input
                value={remark}
                onChange={(e) => setRemark(e.target.value)}
                placeholder="可选站点用途说明"
                className="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950"
              />
            </div>
          </div>

          {/* Live Nginx Config Preview */}
          {previewOpen && (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 overflow-hidden">
              <div className="px-3 py-2 bg-slate-100 dark:bg-slate-800/80 flex items-center justify-between text-[11px]">
                <span className="font-medium inline-flex items-center gap-1.5 text-slate-700 dark:text-slate-200">
                  <Eye className="w-3.5 h-3.5 text-blue-500" />
                  实时 Nginx 配置预览
                </span>
                <span className="font-mono text-slate-500">
                  {projectType === 'tcp_udp'
                    ? `${baseDir}/conf/stream.d/${effectiveAlias}.conf`
                    : `${baseDir}/conf/sites/${effectiveAlias}.conf`}
                </span>
              </div>
              <pre className="p-3 bg-slate-950 text-emerald-300 font-mono text-[11px] leading-relaxed max-h-64 overflow-auto">
                {previewConf}
              </pre>
            </div>
          )}
        </form>

        {/* Sticky Footer */}
        <div className="px-6 py-3.5 border-t border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 flex items-center justify-between shrink-0">
          <span className="text-[11px] text-slate-500">
            确认后将自动写入 OpenResty 站点配置并执行 <code className="font-mono">openresty -t &amp;&amp; reload</code>
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onClose}
              className="h-8 px-4 rounded-md border border-slate-200 dark:border-slate-700 text-xs text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              取消
            </button>
            <button
              type="button"
              disabled={submitting}
              onClick={(e) => void handleSubmit(e)}
              className="h-8 px-5 rounded-md bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-xs font-medium shadow-sm"
            >
              {submitting ? '创建中...' : '确认创建'}
            </button>
          </div>
        </div>
      </div>

      {/* Inline Quick-Create Runtime Modal */}
      {quickRtOpen && (
        <div
          className="fixed inset-0 z-[60] bg-slate-950/60 flex items-center justify-center p-4"
          onClick={() => setQuickRtOpen(false)}
        >
          <div
            className="w-full max-w-md rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xl overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h3 className="text-sm font-semibold">快捷新建 {currentLangLabel} 运行环境</h3>
              <button type="button" onClick={() => setQuickRtOpen(false)} className="text-slate-400 hover:text-slate-600">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-4 space-y-3 text-xs">
              {quickRtErr && (
                <div className="rounded border border-rose-200 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/40 px-2.5 py-1.5 text-rose-600 dark:text-rose-300">
                  {quickRtErr}
                </div>
              )}
              <div className="grid grid-cols-2 gap-2.5">
                <div>
                  <label className="block text-slate-600 dark:text-slate-300 mb-1">名称</label>
                  <input
                    value={quickRtForm.name}
                    onChange={(e) => setQuickRtForm({ ...quickRtForm, name: e.target.value })}
                    className="w-full h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-slate-600 dark:text-slate-300 mb-1">端口</label>
                  <input
                    value={quickRtForm.port}
                    onChange={(e) => setQuickRtForm({ ...quickRtForm, port: e.target.value })}
                    className="w-full h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
                  />
                </div>
              </div>
              {runtimeLanguage === 'php' && (
                <div>
                  <label className="block text-slate-600 dark:text-slate-300 mb-1">PHP 运行模式</label>
                  <select
                    value={quickRtForm.runtimeMode}
                    onChange={(e) => {
                      const mode = e.target.value as 'traditional' | 'swoole' | 'thinkphp' | 'async';
                      setQuickRtForm({
                        ...quickRtForm,
                        runtimeMode: mode,
                        port: mode === 'traditional' ? '9000' : '9501',
                        image: mode === 'swoole' ? `phpswoole/swoole:php${quickRtForm.version}-alpine` : `php:${quickRtForm.version}-fpm-alpine`,
                      });
                    }}
                    className="w-full h-8 px-2 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
                  >
                    <option value="traditional">PHP-FPM（传统 FastCGI）</option>
                    <option value="swoole">Swoole（常驻内存反代）</option>
                    <option value="thinkphp">ThinkPHP（常驻异步反代）</option>
                  </select>
                </div>
              )}
              <div className="grid grid-cols-3 gap-2.5">
                <div>
                  <label className="block text-slate-600 dark:text-slate-300 mb-1">版本</label>
                  <input
                    value={quickRtForm.version}
                    onChange={(e) => setQuickRtForm({ ...quickRtForm, version: e.target.value })}
                    className="w-full h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
                  />
                </div>
                <div className="col-span-2">
                  <label className="block text-slate-600 dark:text-slate-300 mb-1">容器镜像</label>
                  <input
                    value={quickRtForm.image}
                    onChange={(e) => setQuickRtForm({ ...quickRtForm, image: e.target.value })}
                    className="w-full h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
                  />
                </div>
              </div>
              <div>
                <label className="block text-slate-600 dark:text-slate-300 mb-1">备注（可选）</label>
                <input
                  value={quickRtForm.remark}
                  onChange={(e) => setQuickRtForm({ ...quickRtForm, remark: e.target.value })}
                  className="w-full h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
                />
              </div>
            </div>
            <div className="px-4 py-3 border-t border-slate-200 dark:border-slate-800 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setQuickRtOpen(false)}
                className="h-8 px-3 rounded border border-slate-200 dark:border-slate-700 text-xs"
              >
                取消
              </button>
              <button
                type="button"
                disabled={quickRtBusy}
                onClick={() => void handleQuickCreateRuntime()}
                className="h-8 px-4 rounded bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium disabled:opacity-50"
              >
                {quickRtBusy ? '创建中...' : '创建并选中'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
