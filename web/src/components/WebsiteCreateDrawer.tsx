import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertCircle,
  ArrowLeft,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  Database,
  Eye,
  FileCode2,
  FolderOpen,
  GitBranch,
  Globe,
  Info,
  Layers,
  Plus,
  Server,
  ShieldCheck,
  Terminal,
  Trash2,
  X,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import {
  REWRITE_SNIPPETS,
  deriveSiteAlias,
  generateWebsiteNginxConf,
  isValidDomainOrIp,
  normalizeFastcgiPass,
  normalizeProxyPass,
  parseDomainLine,
} from '../lib/nginxConfig';
import type {
  AppStoreTemplate,
  OpenRestyStatus,
  PanelDatabaseItem,
  PanelWebsite,
  RuntimeEnvironmentItem,
  SslCertificateItem,
  StreamSniConfig,
  WebsiteDomainEntry,
  WebsiteGroup,
  WebsiteProjectType,
  WebsiteRuntimeLanguage,
} from '../types';

export interface WebsiteSavePayload extends Record<string, unknown> {
  primaryDomain: string;
  aliases: string[];
  domainEntries: WebsiteDomainEntry[];
  type: 'proxy' | 'static' | 'redirect' | 'subsite' | 'tcp_udp';
  projectType: WebsiteProjectType;
}

interface WebsiteCreateDrawerProps {
  open: boolean;
  editingSite: PanelWebsite | null;
  openresty: OpenRestyStatus | null;
  streamSni?: StreamSniConfig | null;
  groups: WebsiteGroup[];
  certs: SslCertificateItem[];
  databases: PanelDatabaseItem[];
  runtimes: RuntimeEnvironmentItem[];
  appTemplates: AppStoreTemplate[];
  websites: PanelWebsite[];
  busy: boolean;
  initialProjectType?: WebsiteProjectType;
  initialRuntimeLang?: WebsiteRuntimeLanguage;
  onClose: () => void;
  onOpenGroups: () => void;
  onOpenPopupFiles: (dirPath: string, filePath?: string) => void;
  onSubmit: (payloads: WebsiteSavePayload[], isBatchCreate: boolean) => Promise<void>;
}

const CREATE_TABS: Array<{
  id: WebsiteProjectType;
  label: string;
  desc: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: 'deployment', label: '应用部署', desc: '关联已安装容器应用，或先按模板安装部署新应用后再自动生成反向代理入口。', icon: Server },
  { id: 'runtime', label: '运行环境', desc: '支持传统 PHP-FPM（FastCGI）、Swoole/ThinkPHP 异步及 Java/Node/Go/Python/.NET 常驻进程。', icon: Layers },
  { id: 'static', label: '静态网站', desc: '托管 HTML、Vue/React SPA 单页应用或文档站，支持伪静态规则与静态资源缓存。', icon: Globe },
  { id: 'proxy', label: '反向代理', desc: '将域名请求转发至宿主机或内网 HTTP/HTTPS 服务，支持 WebSocket 透传。', icon: GitBranch },
  { id: 'subsite', label: '子站 / 重定向', desc: '配置子路径代理挂载（location /app/）或 301 / 302 域名跳转规则。', icon: FolderOpen },
  { id: 'tcp_udp', label: 'TCP/UDP 代理', desc: '通过 OpenResty Stream 模块配置四层 TCP / UDP 端口转发。', icon: Terminal },
];

const RUNTIME_LANGS: Array<{
  id: WebsiteRuntimeLanguage;
  label: string;
  defaultPort: string;
  defaultCmd: string;
}> = [
  { id: 'php', label: 'PHP', defaultPort: '9000', defaultCmd: 'php artisan serve --host=127.0.0.1 --port=8000' },
  { id: 'java', label: 'Java', defaultPort: '8080', defaultCmd: 'java -jar app.jar --server.port=8080' },
  { id: 'node', label: 'Node.js', defaultPort: '3000', defaultCmd: 'npm run start' },
  { id: 'go', label: 'Go', defaultPort: '8080', defaultCmd: './server' },
  { id: 'python', label: 'Python', defaultPort: '8000', defaultCmd: 'gunicorn -w 4 -b 127.0.0.1:8000 app:app' },
  { id: 'dotnet', label: '.NET', defaultPort: '5000', defaultCmd: 'dotnet app.dll --urls http://127.0.0.1:5000' },
];

const PHP_MODES: Array<{
  id: 'traditional' | 'swoole' | 'thinkphp' | 'async';
  label: string;
  desc: string;
  defaultUpstream: string;
  defaultCmd: string;
}> = [
  {
    id: 'traditional',
    label: '传统 PHP-FPM',
    desc: 'Nginx 直接托管静态文件，并将 .php 请求通过 FastCGI 协议交给 PHP-FPM 池处理（适合 WordPress、Laravel、普通 PHP 站点）。',
    defaultUpstream: '127.0.0.1:9000',
    defaultCmd: '',
  },
  {
    id: 'swoole',
    label: 'Swoole 常驻进程',
    desc: '静态资源由 Nginx 直出，动态请求通过 try_files $uri @backend 反代到 Swoole HTTP/WebSocket 常驻端口（支持 Hyperf、Laravel Octane）。',
    defaultUpstream: 'http://127.0.0.1:9501',
    defaultCmd: 'php bin/hyperf.php start',
  },
  {
    id: 'thinkphp',
    label: 'ThinkPHP 异步',
    desc: '静态资源由 Nginx 直出，动态请求反代到 Workerman/Think-Swoole 监听端口，并自动附加 WebSocket 升级头。',
    defaultUpstream: 'http://127.0.0.1:8080',
    defaultCmd: 'php think worker:server',
  },
  {
    id: 'async',
    label: '通用异步项目',
    desc: '适用于 RoadRunner、FrankenPHP 或自定义常驻进程：静态文件直出，其余请求透传到 HTTP/WS 监听地址。',
    defaultUpstream: 'http://127.0.0.1:8000',
    defaultCmd: 'rr serve -c .rr.yaml',
  },
];

const REWRITE_OPTIONS = Object.entries(REWRITE_SNIPPETS).map(([id, item]) => ({
  id,
  label: item.label,
  desc: item.desc,
}));

export const WebsiteCreateDrawer: React.FC<WebsiteCreateDrawerProps> = ({
  open,
  editingSite,
  openresty,
  streamSni,
  groups,
  certs,
  databases,
  runtimes,
  appTemplates,
  websites,
  busy,
  initialProjectType,
  initialRuntimeLang,
  onClose,
  onOpenGroups,
  onOpenPopupFiles,
  onSubmit,
}) => {
  const baseDir = openresty?.baseDir || openresty?.paths?.baseDir || '/opt/netpulse/data/openresty';
  const defaultHttpsPort = streamSni?.enabled
    ? Number(streamSni.defaultPort) || 9443
    : Number(openresty?.httpsPort) || 443;

  const [projectType, setProjectType] = useState<WebsiteProjectType>('proxy');
  const [groupId, setGroupId] = useState('grp-default');
  const [name, setName] = useState('');

  // Deployment mode
  const [appSource, setAppSource] = useState<'installed' | 'new'>('installed');
  const [selectedAppId, setSelectedAppId] = useState('');
  const [appDeployName, setAppDeployName] = useState('');
  const [appDeployVersion, setAppDeployVersion] = useState('');
  const [appDeployPort, setAppDeployPort] = useState('8080');
  const [appDeployWorkDir, setAppDeployWorkDir] = useState('');
  const [deployingApp, setDeployingApp] = useState(false);

  // Runtime mode
  const [runtimeLang, setRuntimeLang] = useState<WebsiteRuntimeLanguage>('php');
  const [runtimeMode, setRuntimeMode] = useState<'traditional' | 'swoole' | 'thinkphp' | 'async'>('traditional');
  const [selectedRuntimeId, setSelectedRuntimeId] = useState('');
  const [fastcgiPass, setFastcgiPass] = useState('127.0.0.1:9000');
  const [runDir, setRunDir] = useState('');
  const [runCommand, setRunCommand] = useState('');

  // Domain rows + Batch input
  const [batchInputOpen, setBatchInputOpen] = useState(false);
  const [batchText, setBatchText] = useState('');
  const [batchCreateSeparate, setBatchCreateSeparate] = useState(false);
  const [domainRows, setDomainRows] = useState<WebsiteDomainEntry[]>([
    { domain: '', hostname: '', port: 80, allowFirewall: false, ssl: false },
  ]);

  // Target config
  const [proxyPass, setProxyPass] = useState('http://127.0.0.1:8080');
  const [subsiteMode, setSubsiteMode] = useState<'subsite' | 'redirect'>('redirect');
  const [subsitePath, setSubsitePath] = useState('/app/');
  const [parentSiteId, setParentSiteId] = useState('');
  const [redirectUrl, setRedirectUrl] = useState('');
  const [redirectCode, setRedirectCode] = useState(301);
  const [indexFiles, setIndexFiles] = useState('index.html index.htm');
  const [rewritePreset, setRewritePreset] = useState('default');
  const [rewriteConf, setRewriteConf] = useState(REWRITE_SNIPPETS.default.snippet);
  const [showRewriteEditor, setShowRewriteEditor] = useState(false);

  // TCP/UDP proxy config
  const [tcpProtocol, setTcpProtocol] = useState<'tcp' | 'udp' | 'tcp_udp'>('tcp');
  const [tcpListenPort, setTcpListenPort] = useState(3306);
  const [tcpTarget, setTcpTarget] = useState('127.0.0.1:3306');

  // Advanced settings
  const [alias, setAlias] = useState('');
  const [aliasTouched, setAliasTouched] = useState(false);
  const [rootDir, setRootDir] = useState('');
  const [rootDirTouched, setRootDirTouched] = useState(false);
  const [listenIpv6, setListenIpv6] = useState(true);
  const [enabled, setEnabled] = useState(true);
  const [sslCertId, setSslCertId] = useState('');
  const [httpsEnabled, setHttpsEnabled] = useState(false);
  const [httpsPort, setHttpsPort] = useState(443);
  const [forceHttps, setForceHttps] = useState(false);
  const [hsts, setHsts] = useState(false);
  const [http2, setHttp2] = useState(true);
  const [gzip, setGzip] = useState(true);
  const [websocket, setWebsocket] = useState(true);
  const [clientMaxBodySize, setClientMaxBodySize] = useState('50m');
  const [dbMode, setDbMode] = useState<'none' | 'existing' | 'mysql' | 'postgresql'>('none');
  const [databaseId, setDatabaseId] = useState('');
  const [createDbName, setCreateDbName] = useState('');
  const [ftpEnabled, setFtpEnabled] = useState(false);
  const [ftpAccount, setFtpAccount] = useState('');
  const [remark, setRemark] = useState('');
  const [formError, setFormError] = useState('');

  // Live Nginx preview panel
  const [showPreview, setShowPreview] = useState(false);
  const [copiedPreview, setCopiedPreview] = useState(false);

  const isPhpTraditionalMode =
    projectType === 'runtime' && runtimeLang === 'php' && runtimeMode === 'traditional';

  const isAsyncRuntimeMode =
    projectType === 'runtime' && !isPhpTraditionalMode;

  const isRedirectMode = projectType === 'subsite' && subsiteMode === 'redirect';
  const showRootDirField = projectType === 'static' || projectType === 'runtime';
  const showDatabaseField = projectType === 'runtime';
  const showFtpField = projectType === 'static' || projectType === 'runtime';
  const showHttpTuningFields = projectType !== 'tcp_udp' && !isRedirectMode;
  const sniPortConflict =
    Boolean(streamSni?.enabled) &&
    projectType !== 'tcp_udp' &&
    httpsEnabled &&
    Number(httpsPort) === Number(streamSni?.listenPort || 443);

  const trulyInstalledApps = useMemo(
    () => appTemplates.filter((a) => Boolean(a.installed)),
    [appTemplates]
  );

  const deployableTemplates = useMemo(
    () => appTemplates,
    [appTemplates]
  );

  const matchingRuntimes = useMemo(
    () => runtimes.filter((r) => r.language === runtimeLang),
    [runtimes, runtimeLang]
  );

  // Live parse batch textarea lines
  const batchValidation = useMemo(() => {
    const defaultPort = openresty?.httpPort || 80;
    const lines = batchText.split(/\r?\n/);
    const validEntries: WebsiteDomainEntry[] = [];
    const errors: Array<{ lineNo: number; raw: string; error: string }> = [];
    lines.forEach((raw, idx) => {
      const trimmed = raw.trim();
      if (!trimmed || trimmed.startsWith('#')) return;
      const parsed = parseDomainLine(raw, defaultPort);
      if (parsed.valid && parsed.entry) {
        validEntries.push(parsed.entry);
      } else if (parsed.error) {
        errors.push({ lineNo: idx + 1, raw: trimmed, error: parsed.error });
      }
    });
    return { validEntries, errors };
  }, [batchText, openresty?.httpPort]);

  // Initialize form when opened
  useEffect(() => {
    if (!open) return;
    setFormError('');
    setBatchInputOpen(false);
    setBatchText('');
    setBatchCreateSeparate(false);
    setShowRewriteEditor(false);
    setShowPreview(false);
    setCopiedPreview(false);

    if (editingSite) {
      const inferredProjectType: WebsiteProjectType =
        editingSite.projectType ||
        (editingSite.type === 'static'
          ? 'static'
          : editingSite.type === 'redirect' || editingSite.type === 'subsite'
          ? 'subsite'
          : editingSite.type === 'tcp_udp'
          ? 'tcp_udp'
          : editingSite.runtimeId || editingSite.runtimeLanguage
          ? 'runtime'
          : editingSite.appId
          ? 'deployment'
          : 'proxy');
      setProjectType(inferredProjectType);
      setGroupId(editingSite.groupId || groups[0]?.id || 'grp-default');
      setName(editingSite.name || '');
      setAppSource(editingSite.appSource || 'installed');
      setSelectedAppId(editingSite.appId || '');
      setAppDeployName('');
      setAppDeployVersion('');
      setAppDeployPort('8080');
      setAppDeployWorkDir('');
      setRuntimeLang(editingSite.runtimeLanguage || 'php');
      setRuntimeMode(editingSite.runtimeMode || 'traditional');
      setSelectedRuntimeId(editingSite.runtimeId || '');
      setFastcgiPass(editingSite.fastcgiPass || '127.0.0.1:9000');
      setRunDir(editingSite.runDir || '');
      setRunCommand(editingSite.runCommand || '');

      const rows: WebsiteDomainEntry[] =
        editingSite.domainEntries && editingSite.domainEntries.length > 0
          ? editingSite.domainEntries.map((d) => ({
              domain: d.domain,
              hostname: d.hostname || d.domain,
              port: d.port || editingSite.httpPort || 80,
              allowFirewall: Boolean(d.allowFirewall),
              ssl: Boolean(d.ssl),
            }))
          : [
              {
                domain: editingSite.primaryDomain,
                hostname: editingSite.primaryDomain,
                port: editingSite.httpPort || 80,
                allowFirewall: Boolean(editingSite.allowFirewall),
                ssl: Boolean(editingSite.httpsEnabled),
              },
              ...(editingSite.aliases || []).map((a) => ({
                domain: a,
                hostname: a,
                port: editingSite.httpPort || 80,
                allowFirewall: false,
                ssl: Boolean(editingSite.httpsEnabled),
              })),
            ];
      setDomainRows(rows);
      setProxyPass(editingSite.proxyPass || 'http://127.0.0.1:8080');
      setSubsiteMode(editingSite.type === 'subsite' ? 'subsite' : 'redirect');
      setSubsitePath(editingSite.subsitePath || '/app/');
      setParentSiteId(editingSite.parentSiteId || '');
      setRedirectUrl(editingSite.redirectUrl || '');
      setRedirectCode(editingSite.redirectCode || 301);
      setIndexFiles(editingSite.indexFiles || 'index.html index.htm');
      const preset = editingSite.rewritePreset || 'default';
      setRewritePreset(preset);
      setRewriteConf(
        editingSite.rewriteConf?.trim() || (REWRITE_SNIPPETS[preset] || REWRITE_SNIPPETS.default).snippet
      );
      setTcpProtocol(editingSite.tcpProtocol || 'tcp');
      setTcpListenPort(editingSite.tcpListenPort || 3306);
      setTcpTarget(editingSite.tcpTarget || '127.0.0.1:3306');
      setAlias(editingSite.alias || deriveSiteAlias(editingSite.primaryDomain));
      setAliasTouched(true);
      setRootDir(editingSite.rootDir || `${baseDir}/sites/${editingSite.primaryDomain}`);
      setRootDirTouched(true);
      setListenIpv6(editingSite.listenIpv6 !== false);
      setEnabled(editingSite.enabled);
      setSslCertId(editingSite.sslCertId || '');
      setHttpsEnabled(editingSite.httpsEnabled);
      setHttpsPort(editingSite.httpsPort || 443);
      setForceHttps(editingSite.forceHttps);
      setHsts(Boolean(editingSite.hsts));
      setHttp2(editingSite.http2);
      setGzip(editingSite.gzip);
      setWebsocket(editingSite.websocket);
      setClientMaxBodySize(editingSite.clientMaxBodySize || '50m');
      setDbMode(editingSite.databaseId ? 'existing' : 'none');
      setDatabaseId(editingSite.databaseId || '');
      setCreateDbName('');
      setFtpEnabled(Boolean(editingSite.ftpAccount));
      setFtpAccount(editingSite.ftpAccount || '');
      setRemark(editingSite.remark || '');
    } else {
      const nextProj = initialProjectType || 'proxy';
      const nextLang = initialRuntimeLang || 'php';
      setProjectType(nextProj);
      setGroupId(groups[0]?.id || 'grp-default');
      setName('');
      setAppSource(trulyInstalledApps.length > 0 ? 'installed' : 'new');
      setSelectedAppId('');
      setAppDeployName('');
      setAppDeployVersion('');
      setAppDeployPort('8080');
      setAppDeployWorkDir('/opt/netpulse/data/apps');
      setRuntimeLang(nextLang);
      setRuntimeMode('traditional');
      setSelectedRuntimeId('');
      setFastcgiPass('127.0.0.1:9000');
      const langMeta = RUNTIME_LANGS.find((l) => l.id === nextLang) || RUNTIME_LANGS[0];
      setRunDir('');
      setRunCommand(nextLang === 'php' ? '' : langMeta.defaultCmd);
      setDomainRows([{ domain: '', hostname: '', port: openresty?.httpPort || 80, allowFirewall: false, ssl: false }]);
      setProxyPass(nextLang === 'php' ? 'http://127.0.0.1:9501' : `http://127.0.0.1:${langMeta.defaultPort}`);
      setSubsiteMode('redirect');
      setSubsitePath('/app/');
      setParentSiteId(websites[0]?.id || '');
      setRedirectUrl('');
      setRedirectCode(301);
      setIndexFiles(nextLang === 'php' ? 'index.php index.html index.htm' : 'index.html index.htm');
      setRewritePreset(nextProj === 'static' ? 'spa' : 'default');
      setRewriteConf(nextProj === 'static' ? REWRITE_SNIPPETS.spa.snippet : REWRITE_SNIPPETS.default.snippet);
      setTcpProtocol('tcp');
      setTcpListenPort(3306);
      setTcpTarget('127.0.0.1:3306');
      setAlias('');
      setAliasTouched(false);
      setRootDir('');
      setRootDirTouched(false);
      setListenIpv6(true);
      setEnabled(true);
      setSslCertId('');
      setHttpsEnabled(false);
      setHttpsPort(defaultHttpsPort);
      setForceHttps(false);
      setHsts(false);
      setHttp2(true);
      setGzip(true);
      setWebsocket(true);
      setClientMaxBodySize('50m');
      setDbMode('none');
      setDatabaseId(databases[0]?.id || '');
      setCreateDbName('');
      setFtpEnabled(false);
      setFtpAccount('');
      setRemark('');
    }
  }, [open, editingSite, initialProjectType, initialRuntimeLang, groups, openresty, databases, websites, baseDir, trulyInstalledApps.length, defaultHttpsPort]);

  // Auto-derive alias & rootDir from primary domain when not manually edited
  const firstDomain = domainRows[0]?.domain || (batchValidation.validEntries[0]?.domain ?? '');
  useEffect(() => {
    if (!editingSite && !aliasTouched) {
      const derived = projectType === 'tcp_udp' ? `tcp_${tcpListenPort}` : deriveSiteAlias(firstDomain);
      setAlias(derived);
      if (!rootDirTouched && derived) {
        setRootDir(`${baseDir}/sites/${derived}`);
      }
    }
  }, [firstDomain, projectType, tcpListenPort, editingSite, aliasTouched, rootDirTouched, baseDir]);

  const handleSelectApp = (appId: string) => {
    setSelectedAppId(appId);
    const tpl = appTemplates.find((a) => a.id === appId);
    if (tpl) {
      const p = String(tpl.port || parseInt(String(tpl.defaultPort || '').replace(/[^\d]/g, ''), 10) || 8080);
      setAppDeployPort(p);
      setAppDeployName(tpl.installedName || tpl.defaultName || tpl.id);
      setAppDeployVersion(tpl.installedVersion || tpl.latestVersion || tpl.version || 'latest');
      setAppDeployWorkDir(`/opt/netpulse/data/apps/${tpl.id}`);
      setProxyPass(`http://127.0.0.1:${p}`);
      if (!name) setName(tpl.name);
    }
  };

  const handleSelectRuntime = (rtId: string) => {
    setSelectedRuntimeId(rtId);
    const rt = runtimes.find((r) => r.id === rtId);
    if (rt) {
      const p = rt.port || (runtimeLang === 'php' ? '9000' : '8080');
      if (isPhpTraditionalMode) {
        setFastcgiPass(`127.0.0.1:${p}`);
      } else {
        setProxyPass(`http://127.0.0.1:${p}`);
      }
      if (!name) setName(rt.name);
    }
  };

  const handleChangeRewritePreset = (presetId: string) => {
    setRewritePreset(presetId);
    const snippet = (REWRITE_SNIPPETS[presetId] || REWRITE_SNIPPETS.default).snippet;
    setRewriteConf(snippet);
  };

  const updateDomainRow = (idx: number, patch: Partial<WebsiteDomainEntry>) => {
    setDomainRows((prev) =>
      prev.map((row, i) => {
        if (i !== idx) return row;
        const next = { ...row, ...patch };
        if (patch.domain !== undefined && (!row.hostname || row.hostname === row.domain)) {
          next.hostname = patch.domain;
        }
        if (patch.ssl === true && next.port === 80) {
          next.port = 443;
        }
        return next;
      })
    );
  };

  const addDomainRow = () => {
    setDomainRows((prev) => [
      ...prev,
      { domain: '', hostname: '', port: openresty?.httpPort || 80, allowFirewall: false, ssl: false },
    ]);
  };

  const removeDomainRow = (idx: number) => {
    setDomainRows((prev) => (prev.length <= 1 ? prev : prev.filter((_, i) => i !== idx)));
  };

  const applyBatchInputToRows = () => {
    if (batchValidation.errors.length > 0) {
      setFormError(`有 ${batchValidation.errors.length} 行格式错误，请先修正后再解析到列表`);
      return;
    }
    if (batchValidation.validEntries.length === 0) return;
    setFormError('');
    setDomainRows(batchValidation.validEntries);
    setBatchInputOpen(false);
  };

  // Live Nginx preview derived directly from current form state
  const previewConf = useMemo(() => {
    const entries =
      batchInputOpen && batchValidation.validEntries.length > 0
        ? batchValidation.validEntries
        : domainRows.filter((r) => r.domain.trim());
    const primary = entries[0]?.domain?.trim().toLowerCase() || 'example.com';
    const aliases = entries.slice(1).map((e) => e.domain.trim().toLowerCase());
    const safeAlias = alias.trim() || (projectType === 'tcp_udp' ? `tcp_${tcpListenPort}` : deriveSiteAlias(primary));
    const effectiveType: PanelWebsite['type'] =
      projectType === 'static'
        ? 'static'
        : projectType === 'tcp_udp'
        ? 'tcp_udp'
        : projectType === 'subsite'
        ? subsiteMode
        : 'proxy';
    return generateWebsiteNginxConf(
      {
        name: name.trim() || primary,
        primaryDomain: primary,
        aliases,
        domainEntries: entries,
        alias: safeAlias,
        type: effectiveType,
        projectType,
        runtimeLanguage: projectType === 'runtime' ? runtimeLang : undefined,
        runtimeMode: projectType === 'runtime' && runtimeLang === 'php' ? runtimeMode : undefined,
        fastcgiPass: isPhpTraditionalMode ? normalizeFastcgiPass(fastcgiPass) : undefined,
        proxyPass: !isPhpTraditionalMode ? normalizeProxyPass(proxyPass) : undefined,
        rootDir: rootDir.trim() || `${baseDir}/sites/${safeAlias}`,
        indexFiles: indexFiles.trim() || (isPhpTraditionalMode ? 'index.php index.html index.htm' : 'index.html index.htm'),
        rewritePreset,
        rewriteConf,
        subsitePath: projectType === 'subsite' && subsiteMode === 'subsite' ? subsitePath : undefined,
        redirectUrl: projectType === 'subsite' && subsiteMode === 'redirect' ? redirectUrl || 'https://target.example.com' : undefined,
        redirectCode,
        tcpProtocol,
        tcpListenPort,
        tcpTarget,
        listenIpv6,
        enabled,
        httpPort: entries[0]?.port || openresty?.httpPort || 80,
        httpsEnabled: httpsEnabled || Boolean(sslCertId) || entries.some((e) => e.ssl),
        httpsPort,
        forceHttps,
        hsts,
        http2,
        gzip,
        websocket,
        clientMaxBodySize,
      },
      baseDir
    );
  }, [
    batchInputOpen,
    batchValidation.validEntries,
    domainRows,
    alias,
    projectType,
    tcpListenPort,
    tcpProtocol,
    tcpTarget,
    subsiteMode,
    subsitePath,
    redirectUrl,
    redirectCode,
    name,
    runtimeLang,
    runtimeMode,
    isPhpTraditionalMode,
    fastcgiPass,
    proxyPass,
    rootDir,
    baseDir,
    indexFiles,
    rewritePreset,
    rewriteConf,
    listenIpv6,
    enabled,
    openresty?.httpPort,
    httpsEnabled,
    sslCertId,
    httpsPort,
    forceHttps,
    hsts,
    http2,
    gzip,
    websocket,
    clientMaxBodySize,
  ]);

  const handleCopyPreview = async () => {
    try {
      await navigator.clipboard.writeText(previewConf);
      setCopiedPreview(true);
      setTimeout(() => setCopiedPreview(false), 1800);
    } catch {
      // ignore clipboard errors inside restricted frames
    }
  };

  const handleConfirm = async () => {
    setFormError('');
    const activeTab = projectType;

    // Collect domain entries
    let entries: WebsiteDomainEntry[] = [];
    if (batchInputOpen && batchText.trim()) {
      if (batchValidation.errors.length > 0) {
        setFormError(`批量域名存在 ${batchValidation.errors.length} 行格式错误，请先修正（第 ${batchValidation.errors[0].lineNo} 行：${batchValidation.errors[0].error}）`);
        return;
      }
      entries = batchValidation.validEntries;
    } else {
      entries = domainRows
        .map((r) => ({
          domain: r.domain.trim().toLowerCase(),
          hostname: (r.hostname || r.domain).trim().toLowerCase(),
          port: Number(r.port) || 80,
          allowFirewall: Boolean(r.allowFirewall),
          ssl: Boolean(r.ssl),
        }))
        .filter((r) => r.domain);
      for (const e of entries) {
        if (!isValidDomainOrIp(e.domain)) {
          setFormError(`域名或 IP 格式无效：${e.domain}（支持标准域名、IPv4 或 *.domain.com 泛解析）`);
          return;
        }
        if (e.port < 1 || e.port > 65535) {
          setFormError(`端口超出范围 (1-65535)：${e.port}`);
          return;
        }
      }
    }

    if (activeTab !== 'tcp_udp' && entries.length === 0) {
      setFormError('请至少填写一个有效域名（支持 IP 或 *.domain.com 泛解析）');
      return;
    }

    if (activeTab === 'tcp_udp') {
      if (!tcpListenPort || tcpListenPort <= 0 || tcpListenPort > 65535) {
        setFormError('请填写合法的 TCP/UDP 监听端口（1 - 65535）');
        return;
      }
      if (!tcpTarget.trim()) {
        setFormError('请填写 TCP/UDP 上游目标地址（例如 127.0.0.1:3306）');
        return;
      }
    }

    if (activeTab === 'deployment') {
      if (!selectedAppId) {
        setFormError(appSource === 'installed' ? '请选择一个已安装应用，或切换到「新建并部署应用」' : '请选择要安装部署的应用模板');
        return;
      }
      if (appSource === 'new') {
        const portNum = Number(appDeployPort);
        if (!portNum || portNum < 1 || portNum > 65535) {
          setFormError('请填写合法的应用监听端口（1 - 65535）');
          return;
        }
      }
    }

    if (isPhpTraditionalMode) {
      if (!fastcgiPass.trim()) {
        setFormError('请填写 PHP-FPM FastCGI 地址（例如 127.0.0.1:9000 或 unix:/run/php/php8.3-fpm.sock）');
        return;
      }
    } else if (
      (activeTab === 'proxy' || activeTab === 'deployment' || activeTab === 'runtime' || (activeTab === 'subsite' && subsiteMode === 'subsite')) &&
      !proxyPass.trim()
    ) {
      setFormError('请填写后端反代上游地址（例如 http://127.0.0.1:8080）');
      return;
    }

    if (activeTab === 'subsite' && subsiteMode === 'redirect' && !redirectUrl.trim()) {
      setFormError('请填写重定向目标 URL（例如 https://target.example.com）');
      return;
    }

    // If deploying a brand new app from template, install it first via real API!
    let effectiveProxyPass = proxyPass.trim();
    if (activeTab === 'deployment' && appSource === 'new' && !editingSite) {
      const tpl = appTemplates.find((a) => a.id === selectedAppId);
      setDeployingApp(true);
      try {
        const portStr = String(Number(appDeployPort) || tpl?.port || 8080);
        effectiveProxyPass = `http://127.0.0.1:${portStr}`;
        await apiRequest('/api/panel/appstore/install', {
          method: 'POST',
          body: JSON.stringify({
            appId: selectedAppId,
            name: appDeployName.trim() || tpl?.defaultName || tpl?.id,
            version: appDeployVersion.trim() || tpl?.latestVersion || tpl?.version || 'latest',
            port: portStr,
            workDir: appDeployWorkDir.trim() || `/opt/netpulse/data/apps/${selectedAppId}`,
            autoCreateSite: false,
          }),
        });
      } catch (e: any) {
        setFormError(`应用安装失败：${e?.message || '未知错误'}`);
        setDeployingApp(false);
        return;
      } finally {
        setDeployingApp(false);
      }
    }

    const effectiveType: WebsiteSavePayload['type'] =
      activeTab === 'static'
        ? 'static'
        : activeTab === 'tcp_udp'
        ? 'tcp_udp'
        : activeTab === 'subsite'
        ? subsiteMode
        : 'proxy';

    const selectedGroup = groups.find((g) => g.id === groupId) || groups[0];
    const selectedApp = appTemplates.find((a) => a.id === selectedAppId);
    const selectedRt = runtimes.find((r) => r.id === selectedRuntimeId);
    const selectedDb = databases.find((d) => d.id === databaseId);

    const buildSinglePayload = (
      primary: WebsiteDomainEntry,
      aliasesList: string[],
      allEntries: WebsiteDomainEntry[],
      customAlias?: string
    ): WebsiteSavePayload => {
      const safeAlias = customAlias || deriveSiteAlias(primary.domain);
      const anySsl = httpsEnabled || Boolean(sslCertId) || allEntries.some((e) => e.ssl);
      const anyFw = allEntries.some((e) => e.allowFirewall);
      return {
        id: editingSite?.id || undefined,
        name: name.trim() || primary.domain,
        primaryDomain: primary.domain,
        aliases: aliasesList,
        domainEntries: allEntries,
        type: effectiveType,
        projectType: activeTab,
        runtimeLanguage: activeTab === 'runtime' ? runtimeLang : undefined,
        runtimeMode: activeTab === 'runtime' && runtimeLang === 'php' ? runtimeMode : undefined,
        runtimeId: activeTab === 'runtime' ? selectedRuntimeId || undefined : undefined,
        runtimeName: activeTab === 'runtime' ? selectedRt?.name || undefined : undefined,
        fastcgiPass: isPhpTraditionalMode ? normalizeFastcgiPass(fastcgiPass) : undefined,
        runDir: isAsyncRuntimeMode ? runDir.trim() || undefined : undefined,
        runCommand: isAsyncRuntimeMode ? runCommand.trim() || undefined : undefined,
        appId: activeTab === 'deployment' ? selectedAppId || undefined : undefined,
        appName: activeTab === 'deployment' ? appDeployName.trim() || selectedApp?.name || undefined : undefined,
        appSource: activeTab === 'deployment' ? appSource : undefined,
        groupId: selectedGroup?.id || 'grp-default',
        groupName: selectedGroup?.name || '默认分组',
        alias: safeAlias,
        rootDir: rootDirTouched && !batchCreateSeparate ? rootDir.trim() : `${baseDir}/sites/${safeAlias}`,
        listenIpv6,
        allowFirewall: anyFw,
        enabled,
        httpPort: Number(primary.port) || 80,
        httpsEnabled: anySsl,
        httpsPort: Number(httpsPort) || 443,
        forceHttps,
        hsts,
        http2,
        gzip,
        websocket,
        clientMaxBodySize: clientMaxBodySize.trim() || '50m',
        sslCertId,
        proxyPass: isPhpTraditionalMode ? '' : effectiveProxyPass ? normalizeProxyPass(effectiveProxyPass) : '',
        subsitePath: activeTab === 'subsite' && subsiteMode === 'subsite' ? subsitePath.trim() || '/app/' : undefined,
        parentSiteId: activeTab === 'subsite' && subsiteMode === 'subsite' ? parentSiteId || undefined : undefined,
        redirectUrl: activeTab === 'subsite' && subsiteMode === 'redirect' ? redirectUrl.trim() : undefined,
        redirectCode: Number(redirectCode) || 301,
        tcpProtocol: activeTab === 'tcp_udp' ? tcpProtocol : undefined,
        tcpListenPort: activeTab === 'tcp_udp' ? Number(tcpListenPort) : undefined,
        tcpTarget: activeTab === 'tcp_udp' ? tcpTarget.trim() : undefined,
        indexFiles: indexFiles.trim() || (isPhpTraditionalMode ? 'index.php index.html index.htm' : 'index.html index.htm'),
        rewritePreset,
        rewriteConf: rewriteConf.trim() || undefined,
        databaseId: showDatabaseField && dbMode === 'existing' ? databaseId || undefined : undefined,
        databaseName: showDatabaseField && dbMode === 'existing' ? selectedDb?.name || undefined : undefined,
        createDatabaseEngine: showDatabaseField && (dbMode === 'mysql' || dbMode === 'postgresql') ? dbMode : 'none',
        createDatabaseName: showDatabaseField ? createDbName.trim() || undefined : undefined,
        ftpAccount: showFtpField && ftpEnabled ? ftpAccount.trim() || safeAlias.replace(/[^a-zA-Z0-9_]/g, '_').slice(0, 20) : undefined,
        remark: remark.trim(),
      };
    };

    if (activeTab === 'tcp_udp') {
      const dummyEntry: WebsiteDomainEntry = {
        domain: `tcp-${tcpListenPort}`,
        hostname: tcpTarget.trim(),
        port: Number(tcpListenPort),
        allowFirewall: Boolean(domainRows[0]?.allowFirewall),
        ssl: false,
      };
      await onSubmit([buildSinglePayload(dummyEntry, [], [dummyEntry], alias.trim() || `tcp_${tcpListenPort}`)], false);
      return;
    }

    if (!editingSite && batchCreateSeparate && entries.length > 1) {
      const payloads = entries.map((entry) => buildSinglePayload(entry, [], [entry], deriveSiteAlias(entry.domain)));
      await onSubmit(payloads, true);
      return;
    }

    const primary = entries[0];
    const aliasesList = entries.slice(1).map((e) => e.domain);
    await onSubmit([buildSinglePayload(primary, aliasesList, entries, alias.trim() || deriveSiteAlias(primary.domain))], false);
  };

  if (!open) return null;

  const currentTabMeta = CREATE_TABS.find((t) => t.id === projectType) || CREATE_TABS[0];
  const currentPhpModeMeta = PHP_MODES.find((m) => m.id === runtimeMode) || PHP_MODES[0];
  const effectivePreviewDir = rootDir.trim() || `${baseDir}/sites/${alias || 'your-site'}`;
  const effectiveConfPath =
    projectType === 'tcp_udp'
      ? `${baseDir}/conf/stream.d/${alias || `tcp_${tcpListenPort}`}.conf`
      : `${baseDir}/conf/sites/${alias || 'your-site'}.conf`;

  return (
    <div className="fixed inset-0 z-50 bg-black/50 backdrop-blur-[1px] flex justify-end">
      <div className="flex-1 hidden sm:block" onClick={onClose} />

      <div className="w-full max-w-3xl bg-white dark:bg-slate-900 border-l border-slate-200 dark:border-slate-800 shadow-2xl flex flex-col h-full text-xs">
        {/* Drawer Header */}
        <div className="flex items-center justify-between px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 shrink-0">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={onClose}
              className="inline-flex items-center gap-1 text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white pr-3 border-r border-slate-200 dark:border-slate-700"
            >
              <ArrowLeft className="w-4 h-4" />
              返回
            </button>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              {editingSite ? `编辑站点 · ${editingSite.primaryDomain}` : '创建网站（支持批量建站）'}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
            aria-label="关闭抽屉"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Drawer Scrollable Body */}
        <div className="flex-1 overflow-y-auto px-6 py-5 space-y-5">
          {/* 6-mode segmented tabs */}
          <div className="inline-flex flex-wrap border border-slate-200 dark:border-slate-700 rounded-lg overflow-hidden bg-slate-50 dark:bg-slate-950/60">
            {CREATE_TABS.map((t) => {
              const active = projectType === t.id;
              return (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => {
                    setProjectType(t.id);
                    if (t.id === 'static' && rewritePreset === 'default') {
                      handleChangeRewritePreset('spa');
                    }
                  }}
                  className={`px-3.5 py-2 text-xs font-medium transition-colors border-r last:border-r-0 border-slate-200 dark:border-slate-700 ${
                    active
                      ? 'bg-indigo-600 text-white'
                      : 'text-slate-600 dark:text-slate-300 hover:bg-white dark:hover:bg-slate-800'
                  }`}
                >
                  {t.label}
                </button>
              );
            })}
          </div>

          {/* Info hint banner */}
          <div className="flex items-start gap-2 rounded-lg bg-slate-100 dark:bg-slate-800/70 border border-slate-200/80 dark:border-slate-700/80 px-3.5 py-2.5 text-slate-600 dark:text-slate-300">
            <Info className="w-3.5 h-3.5 text-indigo-500 shrink-0 mt-0.5" />
            <span>{currentTabMeta.desc}</span>
          </div>

          {formError && (
            <div className="flex items-start gap-2 rounded-lg border border-rose-300 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/40 px-3.5 py-2.5 text-rose-700 dark:text-rose-300">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{formError}</span>
            </div>
          )}

          {/* Group + Display Name row */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <div className="flex items-center justify-between mb-1.5">
                <label className="font-medium text-slate-700 dark:text-slate-200">
                  <span className="text-rose-500 mr-0.5">*</span>网站分组 / 分类
                </label>
                <button
                  type="button"
                  onClick={onOpenGroups}
                  className="text-[11px] text-indigo-600 dark:text-indigo-400 hover:underline"
                >
                  分类设置
                </button>
              </div>
              <select
                value={groupId}
                onChange={(e) => setGroupId(e.target.value)}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              >
                {groups.map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.name}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-200 mb-1.5">
                站点名称（可选，默认主域名）
              </label>
              <input
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="例如：公司官网 / API 网关"
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
            </div>
          </div>

          {/* ===== Mode-specific Configuration ===== */}
          {projectType === 'deployment' && (
            <div className="space-y-3 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40 p-4">
              <div className="flex flex-wrap items-center gap-5">
                <label className="inline-flex items-center gap-2 cursor-pointer font-medium text-slate-700 dark:text-slate-200">
                  <input
                    type="radio"
                    name="appSource"
                    checked={appSource === 'installed'}
                    onChange={() => {
                      setAppSource('installed');
                      setSelectedAppId('');
                    }}
                    className="accent-indigo-600"
                  />
                  已安装应用 ({trulyInstalledApps.length})
                </label>
                <label className="inline-flex items-center gap-2 cursor-pointer font-medium text-slate-700 dark:text-slate-200">
                  <input
                    type="radio"
                    name="appSource"
                    checked={appSource === 'new'}
                    onChange={() => {
                      setAppSource('new');
                      setSelectedAppId('');
                    }}
                    className="accent-indigo-600"
                  />
                  新建并部署应用
                </label>
              </div>

              {appSource === 'installed' && trulyInstalledApps.length === 0 ? (
                <div className="rounded-lg border border-dashed border-slate-300 dark:border-slate-700 bg-white/70 dark:bg-slate-900/50 px-4 py-3 flex flex-wrap items-center justify-between gap-2 text-slate-600 dark:text-slate-300">
                  <span>当前节点暂无已安装的容器应用实例。</span>
                  <button
                    type="button"
                    onClick={() => setAppSource('new')}
                    className="text-indigo-600 dark:text-indigo-400 font-medium hover:underline"
                  >
                    切换至新建并部署 →
                  </button>
                </div>
              ) : (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label className="block text-slate-500 mb-1">
                      <span className="text-rose-500 mr-0.5">*</span>
                      {appSource === 'installed' ? '选择已安装应用' : '选择应用模板'}
                    </label>
                    <select
                      value={selectedAppId}
                      onChange={(e) => handleSelectApp(e.target.value)}
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                    >
                      <option value="">请选择应用…</option>
                      {(appSource === 'installed' ? trulyInstalledApps : deployableTemplates).map((app) => (
                        <option key={app.id} value={app.id}>
                          {app.name} ({app.port || app.defaultPort || '8080'}) {app.installed ? '· 已运行' : ''}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label className="block text-slate-500 mb-1">
                      <span className="text-rose-500 mr-0.5">*</span>
                      {appSource === 'new' ? '部署后监听端口' : '反代上游地址'}
                    </label>
                    {appSource === 'new' ? (
                      <input
                        type="number"
                        value={appDeployPort}
                        onChange={(e) => {
                          setAppDeployPort(e.target.value);
                          if (e.target.value) setProxyPass(`http://127.0.0.1:${e.target.value}`);
                        }}
                        placeholder="8080"
                        className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                      />
                    ) : (
                      <input
                        value={proxyPass}
                        onChange={(e) => setProxyPass(e.target.value)}
                        placeholder="http://127.0.0.1:8080"
                        className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                      />
                    )}
                  </div>
                </div>
              )}

              {appSource === 'new' && selectedAppId && (
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-1">
                  <div>
                    <label className="block text-slate-500 mb-1">应用实例名</label>
                    <input
                      value={appDeployName}
                      onChange={(e) => setAppDeployName(e.target.value)}
                      placeholder="例如：my-wordpress"
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    />
                  </div>
                  <div>
                    <label className="block text-slate-500 mb-1">镜像版本</label>
                    <input
                      value={appDeployVersion}
                      onChange={(e) => setAppDeployVersion(e.target.value)}
                      placeholder="latest"
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    />
                  </div>
                  <div>
                    <label className="block text-slate-500 mb-1">部署目录</label>
                    <input
                      value={appDeployWorkDir}
                      onChange={(e) => setAppDeployWorkDir(e.target.value)}
                      placeholder={`/opt/netpulse/data/apps/${selectedAppId}`}
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    />
                  </div>
                  <p className="sm:col-span-3 text-[11px] text-indigo-600 dark:text-indigo-400">
                    提交时将先调用应用安装接口注册/部署该实例，随后自动生成指向 <span className="font-mono">http://127.0.0.1:{appDeployPort || '8080'}</span> 的反向代理站点。
                  </p>
                </div>
              )}
            </div>
          )}

          {projectType === 'runtime' && (
            <div className="space-y-3 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40 p-4">
              <div>
                <label className="block text-slate-500 mb-1.5">运行环境类型</label>
                <div className="flex flex-wrap gap-1.5">
                  {RUNTIME_LANGS.map((l) => (
                    <button
                      key={l.id}
                      type="button"
                      onClick={() => {
                        setRuntimeLang(l.id);
                        setSelectedRuntimeId('');
                        if (l.id === 'php') {
                          setIndexFiles('index.php index.html index.htm');
                          const modeMeta = PHP_MODES.find((m) => m.id === runtimeMode) || PHP_MODES[0];
                          if (modeMeta.id === 'traditional') {
                            setFastcgiPass(modeMeta.defaultUpstream);
                            setRunCommand('');
                          } else {
                            setProxyPass(modeMeta.defaultUpstream);
                            setRunCommand(modeMeta.defaultCmd);
                          }
                        } else {
                          setIndexFiles('index.html index.htm');
                          setProxyPass(`http://127.0.0.1:${l.defaultPort}`);
                          setRunCommand(l.defaultCmd);
                        }
                      }}
                      className={`px-3 py-1.5 rounded-lg border text-xs font-medium transition-colors ${
                        runtimeLang === l.id
                          ? 'border-indigo-600 bg-indigo-50 text-indigo-700 dark:bg-indigo-950/50 dark:text-indigo-300 dark:border-indigo-500'
                          : 'border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
                      }`}
                    >
                      {l.label}
                    </button>
                  ))}
                </div>
              </div>

              {runtimeLang === 'php' && (
                <div className="space-y-2">
                  <label className="block text-slate-500">PHP 运行模式</label>
                  <div className="inline-flex flex-wrap border border-slate-200 dark:border-slate-700 rounded-lg overflow-hidden bg-white dark:bg-slate-950">
                    {PHP_MODES.map((m) => (
                      <button
                        key={m.id}
                        type="button"
                        onClick={() => {
                          setRuntimeMode(m.id);
                          if (m.id === 'traditional') {
                            setFastcgiPass(m.defaultUpstream);
                            setRunCommand('');
                          } else {
                            setProxyPass(m.defaultUpstream);
                            setRunCommand(m.defaultCmd);
                          }
                        }}
                        className={`px-3 py-1.5 text-xs border-r last:border-r-0 border-slate-200 dark:border-slate-700 ${
                          runtimeMode === m.id
                            ? 'bg-emerald-600 text-white font-medium'
                            : 'text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
                        }`}
                      >
                        {m.label}
                      </button>
                    ))}
                  </div>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                    {currentPhpModeMeta.desc}
                  </p>
                </div>
              )}

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-500 mb-1">绑定运行环境实例</label>
                  <select
                    value={selectedRuntimeId}
                    onChange={(e) => handleSelectRuntime(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  >
                    <option value="">
                      {matchingRuntimes.length > 0 ? '选择已有运行时实例…' : '当前语言暂无实例（可手动填写地址）'}
                    </option>
                    {matchingRuntimes.map((rt) => (
                      <option key={rt.id} value={rt.id}>
                        {rt.name} (v{rt.version} · :{rt.port})
                      </option>
                    ))}
                  </select>
                </div>

                {isPhpTraditionalMode ? (
                  <div>
                    <label className="block text-slate-500 mb-1">
                      <span className="text-rose-500 mr-0.5">*</span>PHP-FPM 地址 (FastCGI)
                    </label>
                    <input
                      value={fastcgiPass}
                      onChange={(e) => setFastcgiPass(e.target.value)}
                      placeholder="127.0.0.1:9000 或 unix:/run/php/php8.3-fpm.sock"
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    />
                  </div>
                ) : (
                  <div>
                    <label className="block text-slate-500 mb-1">
                      <span className="text-rose-500 mr-0.5">*</span>常驻进程监听地址 (HTTP/WS)
                    </label>
                    <input
                      value={proxyPass}
                      onChange={(e) => setProxyPass(e.target.value)}
                      placeholder="http://127.0.0.1:8080"
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    />
                  </div>
                )}
              </div>

              {isAsyncRuntimeMode && (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label className="block text-slate-500 mb-1">运行目录 (runDir，可选)</label>
                    <input
                      value={runDir}
                      onChange={(e) => setRunDir(e.target.value)}
                      placeholder={effectivePreviewDir}
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    />
                  </div>
                  <div>
                    <label className="block text-slate-500 mb-1">启动命令 (runCommand，可选记录)</label>
                    <input
                      value={runCommand}
                      onChange={(e) => setRunCommand(e.target.value)}
                      placeholder="npm run start / php bin/hyperf.php start"
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    />
                  </div>
                </div>
              )}

              {isPhpTraditionalMode && (
                <div className="space-y-2.5">
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label className="block text-slate-500 mb-1">伪静态规则模板</label>
                      <select
                        value={rewritePreset}
                        onChange={(e) => handleChangeRewritePreset(e.target.value)}
                        className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                      >
                        {REWRITE_OPTIONS.map((p) => (
                          <option key={p.id} value={p.id}>
                            {p.label}
                          </option>
                        ))}
                      </select>
                    </div>
                    <div>
                      <label className="block text-slate-500 mb-1">默认索引文件</label>
                      <input
                        value={indexFiles}
                        onChange={(e) => setIndexFiles(e.target.value)}
                        className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                      />
                    </div>
                  </div>
                  <div>
                    <button
                      type="button"
                      onClick={() => setShowRewriteEditor((v) => !v)}
                      className="inline-flex items-center gap-1 text-[11px] text-indigo-600 dark:text-indigo-400 hover:underline"
                    >
                      {showRewriteEditor ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                      自定义伪静态 Nginx 片段（写入 server 块）
                    </button>
                    {showRewriteEditor && (
                      <textarea
                        rows={4}
                        value={rewriteConf}
                        onChange={(e) => setRewriteConf(e.target.value)}
                        className="mt-1.5 w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-950 text-emerald-300 font-mono leading-relaxed"
                      />
                    )}
                  </div>
                </div>
              )}
            </div>
          )}

          {projectType === 'proxy' && (
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40 p-4 space-y-3">
              <div>
                <label className="block text-slate-500 mb-1">
                  <span className="text-rose-500 mr-0.5">*</span>反代上游地址 (proxy_pass)
                </label>
                <input
                  value={proxyPass}
                  onChange={(e) => setProxyPass(e.target.value)}
                  placeholder="http://127.0.0.1:8080"
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
            </div>
          )}

          {projectType === 'static' && (
            <div className="space-y-3 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40 p-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-500 mb-1">默认索引文件</label>
                  <input
                    value={indexFiles}
                    onChange={(e) => setIndexFiles(e.target.value)}
                    placeholder="index.html index.htm"
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-slate-500 mb-1">路由 / 伪静态模式</label>
                  <select
                    value={rewritePreset}
                    onChange={(e) => handleChangeRewritePreset(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  >
                    <option value="default">标准静态 HTML（未命中返回 404）</option>
                    <option value="spa">SPA 单页应用（history 回退 index.html）</option>
                  </select>
                </div>
              </div>
              <div>
                <button
                  type="button"
                  onClick={() => setShowRewriteEditor((v) => !v)}
                  className="inline-flex items-center gap-1 text-[11px] text-indigo-600 dark:text-indigo-400 hover:underline"
                >
                  {showRewriteEditor ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                  自定义路由 / try_files 片段
                </button>
                {showRewriteEditor && (
                  <textarea
                    rows={4}
                    value={rewriteConf}
                    onChange={(e) => setRewriteConf(e.target.value)}
                    className="mt-1.5 w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-950 text-emerald-300 font-mono leading-relaxed"
                  />
                )}
              </div>
            </div>
          )}

          {projectType === 'subsite' && (
            <div className="space-y-3 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40 p-4">
              <div className="flex items-center gap-5">
                <label className="inline-flex items-center gap-2 cursor-pointer font-medium text-slate-700 dark:text-slate-200">
                  <input
                    type="radio"
                    checked={subsiteMode === 'redirect'}
                    onChange={() => setSubsiteMode('redirect')}
                    className="accent-indigo-600"
                  />
                  域名重定向 (301 / 302)
                </label>
                <label className="inline-flex items-center gap-2 cursor-pointer font-medium text-slate-700 dark:text-slate-200">
                  <input
                    type="radio"
                    checked={subsiteMode === 'subsite'}
                    onChange={() => setSubsiteMode('subsite')}
                    className="accent-indigo-600"
                  />
                  子路径挂载 (Subsite)
                </label>
              </div>
              {subsiteMode === 'redirect' ? (
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <div className="sm:col-span-2">
                    <label className="block text-slate-500 mb-1">
                      <span className="text-rose-500 mr-0.5">*</span>目标跳转 URL
                    </label>
                    <input
                      value={redirectUrl}
                      onChange={(e) => setRedirectUrl(e.target.value)}
                      placeholder="https://target.example.com"
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    />
                  </div>
                  <div>
                    <label className="block text-slate-500 mb-1">状态码</label>
                    <select
                      value={redirectCode}
                      onChange={(e) => setRedirectCode(Number(e.target.value))}
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                    >
                      <option value={301}>301 永久跳转</option>
                      <option value={302}>302 临时跳转</option>
                    </select>
                  </div>
                </div>
              ) : (
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <div>
                    <label className="block text-slate-500 mb-1">挂载路径</label>
                    <input
                      value={subsitePath}
                      onChange={(e) => setSubsitePath(e.target.value)}
                      placeholder="/app/"
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    />
                  </div>
                  <div className="sm:col-span-2">
                    <label className="block text-slate-500 mb-1">上游目标地址</label>
                    <input
                      value={proxyPass}
                      onChange={(e) => setProxyPass(e.target.value)}
                      placeholder="http://127.0.0.1:8080"
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    />
                  </div>
                </div>
              )}
            </div>
          )}

          {projectType === 'tcp_udp' && (
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40 p-4">
              <div>
                <label className="block text-slate-500 mb-1">协议</label>
                <select
                  value={tcpProtocol}
                  onChange={(e) => setTcpProtocol(e.target.value as 'tcp' | 'udp' | 'tcp_udp')}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                >
                  <option value="tcp">TCP</option>
                  <option value="udp">UDP</option>
                  <option value="tcp_udp">TCP + UDP</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-500 mb-1">
                  <span className="text-rose-500 mr-0.5">*</span>监听端口
                </label>
                <input
                  type="number"
                  value={tcpListenPort}
                  onChange={(e) => setTcpListenPort(Number(e.target.value))}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">
                  <span className="text-rose-500 mr-0.5">*</span>转发目标 (host:port)
                </label>
                <input
                  value={tcpTarget}
                  onChange={(e) => setTcpTarget(e.target.value)}
                  placeholder="127.0.0.1:3306"
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
            </div>
          )}

          {/* ===== Domain Section ===== */}
          {projectType !== 'tcp_udp' && (
            <div className="space-y-3">
              <div className="flex items-center gap-3">
                <div className="h-px flex-1 bg-slate-200 dark:bg-slate-800" />
                <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400">域名绑定</span>
                <div className="h-px flex-1 bg-slate-200 dark:bg-slate-800" />
              </div>

              {!batchInputOpen ? (
                <div className="space-y-2">
                  <div className="hidden sm:grid grid-cols-[1fr_1fr_84px_66px_46px_64px] gap-2 px-1 text-[11px] text-slate-500">
                    <span>
                      <span className="text-rose-500 mr-0.5">*</span>域名
                    </span>
                    <span>Hostname</span>
                    <span>
                      <span className="text-rose-500 mr-0.5">*</span>端口
                    </span>
                    <span className="text-center">防火墙放行</span>
                    <span className="text-center">SSL</span>
                    <span className="text-center">操作</span>
                  </div>

                  {domainRows.map((row, idx) => (
                    <div
                      key={idx}
                      className="grid grid-cols-1 sm:grid-cols-[1fr_1fr_84px_66px_46px_64px] gap-2 items-center rounded-lg border sm:border-0 border-slate-200 dark:border-slate-800 p-2.5 sm:p-0"
                    >
                      <input
                        value={row.domain}
                        onChange={(e) => updateDomainRow(idx, { domain: e.target.value })}
                        placeholder={idx === 0 ? 'app.example.com' : 'www.example.com'}
                        className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                      />
                      <input
                        value={row.hostname || ''}
                        onChange={(e) => updateDomainRow(idx, { hostname: e.target.value })}
                        placeholder="自动同步域名"
                        className="w-full px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900 font-mono text-slate-600 dark:text-slate-300"
                      />
                      <input
                        type="number"
                        value={row.port}
                        onChange={(e) => updateDomainRow(idx, { port: Number(e.target.value) })}
                        className="w-full px-2.5 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                      />
                      <label className="flex sm:justify-center items-center gap-1.5 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={Boolean(row.allowFirewall)}
                          onChange={(e) => updateDomainRow(idx, { allowFirewall: e.target.checked })}
                          className="accent-indigo-600"
                        />
                        <span className="sm:hidden text-slate-500">防火墙放行</span>
                      </label>
                      <label className="flex sm:justify-center items-center gap-1.5 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={Boolean(row.ssl)}
                          onChange={(e) => updateDomainRow(idx, { ssl: e.target.checked })}
                          className="accent-indigo-600"
                        />
                        <span className="sm:hidden text-slate-500">SSL</span>
                      </label>
                      <div className="flex items-center sm:justify-center gap-1">
                        {idx === domainRows.length - 1 && (
                          <button
                            type="button"
                            onClick={addDomainRow}
                            className="p-1.5 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
                            title="新增域名行"
                          >
                            <Plus className="w-3.5 h-3.5" />
                          </button>
                        )}
                        {domainRows.length > 1 && (
                          <button
                            type="button"
                            onClick={() => removeDomainRow(idx)}
                            className="p-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-rose-500 hover:bg-rose-50 dark:hover:bg-rose-950/30"
                            title="移除此域名"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        )}
                      </div>
                    </div>
                  ))}

                  <div className="flex items-center gap-2 pt-1">
                    <button
                      type="button"
                      onClick={() => {
                        setBatchText(
                          domainRows
                            .filter((r) => r.domain.trim())
                            .map((r) => (r.port && r.port !== 80 ? `${r.domain}:${r.port}` : r.domain))
                            .join('\n')
                        );
                        setBatchInputOpen(true);
                      }}
                      className="px-3 py-1.5 rounded-lg border border-indigo-200 dark:border-indigo-800 text-indigo-600 dark:text-indigo-400 bg-indigo-50/50 dark:bg-indigo-950/30 hover:bg-indigo-50 dark:hover:bg-indigo-950/60 font-medium"
                    >
                      批量输入 / 批量建站
                    </button>
                  </div>
                </div>
              ) : (
                <div className="space-y-2.5 rounded-xl border border-indigo-200 dark:border-indigo-800/70 bg-indigo-50/30 dark:bg-indigo-950/20 p-3.5">
                  <textarea
                    rows={5}
                    value={batchText}
                    onChange={(e) => setBatchText(e.target.value)}
                    placeholder={`每行填写一个域名，默认 80 端口，支持 # 注释行\nIP 地址格式：192.168.1.199\n泛解析添加方法：*.domain.com\n自定义端口格式：www.domain.com:8080`}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono leading-relaxed"
                  />

                  {/* Live validation summary */}
                  {batchText.trim() && (
                    <div className="space-y-1 text-[11px]">
                      <div className="flex flex-wrap items-center gap-3">
                        <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 font-medium">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          有效 {batchValidation.validEntries.length} 条
                        </span>
                        {batchValidation.errors.length > 0 && (
                          <span className="inline-flex items-center gap-1 text-rose-600 dark:text-rose-400 font-medium">
                            <AlertCircle className="w-3.5 h-3.5" />
                            格式错误 {batchValidation.errors.length} 条
                          </span>
                        )}
                      </div>
                      {batchValidation.errors.length > 0 && (
                        <ul className="space-y-0.5 text-rose-600 dark:text-rose-400 pl-4 list-disc font-mono">
                          {batchValidation.errors.slice(0, 5).map((err) => (
                            <li key={err.lineNo}>
                              第 {err.lineNo} 行「{err.raw}」：{err.error}
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  )}

                  <div className="flex flex-wrap items-center justify-between gap-2">
                    {!editingSite && (
                      <label className="inline-flex items-center gap-1.5 cursor-pointer text-slate-700 dark:text-slate-200">
                        <input
                          type="checkbox"
                          checked={batchCreateSeparate}
                          onChange={(e) => setBatchCreateSeparate(e.target.checked)}
                          className="accent-indigo-600"
                        />
                        每行域名单独创建一个站点（批量建站）
                      </label>
                    )}
                    <div className="flex items-center gap-2 ml-auto">
                      <button
                        type="button"
                        onClick={() => setBatchInputOpen(false)}
                        className="px-2.5 py-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900"
                      >
                        返回表格输入
                      </button>
                      <button
                        type="button"
                        onClick={applyBatchInputToRows}
                        disabled={batchValidation.validEntries.length === 0 || batchValidation.errors.length > 0}
                        className="px-3 py-1 rounded-lg bg-indigo-600 text-white hover:bg-indigo-500 font-medium disabled:opacity-40"
                      >
                        解析到列表
                      </button>
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* ===== Advanced Settings ===== */}
          <div className="space-y-4">
            <div className="flex items-center gap-3">
              <div className="h-px flex-1 bg-slate-200 dark:bg-slate-800" />
              <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400">高级设置</span>
              <div className="h-px flex-1 bg-slate-200 dark:bg-slate-800" />
            </div>

            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-200 mb-1">
                <span className="text-rose-500 mr-0.5">*</span>别名 / 站点目录名 (Alias)
              </label>
              <input
                value={alias}
                onChange={(e) => {
                  setAliasTouched(true);
                  setAlias(e.target.value);
                  if (!rootDirTouched) {
                    setRootDir(`${baseDir}/sites/${e.target.value || 'site'}`);
                  }
                }}
                placeholder="Alias 将作为网站目录名与配置文件名"
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
              />
              <p className="text-[11px] text-slate-400 mt-1">
                配置文件路径：<span className="font-mono text-slate-600 dark:text-slate-300">{effectiveConfPath}</span>
              </p>
            </div>

            {(showRootDirField || showHttpTuningFields) && (
              <div className={`grid grid-cols-1 ${showRootDirField && showHttpTuningFields ? 'sm:grid-cols-[1fr_140px]' : ''} gap-3`}>
                {showRootDirField && (
                  <div>
                    <label className="block font-medium text-slate-700 dark:text-slate-200 mb-1">网站根目录</label>
                    <div className="flex items-center gap-2">
                      <input
                        value={rootDir}
                        onChange={(e) => {
                          setRootDirTouched(true);
                          setRootDir(e.target.value);
                        }}
                        placeholder={`${baseDir}/sites/${alias || 'example.com'}`}
                        className="flex-1 px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                      />
                      <button
                        type="button"
                        onClick={() => onOpenPopupFiles(effectivePreviewDir)}
                        className="px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 shrink-0"
                        title="在悬浮文件管理器中打开"
                      >
                        <FolderOpen className="w-4 h-4" />
                      </button>
                    </div>
                  </div>
                )}
                {showHttpTuningFields && (
                  <div>
                    <label className="block font-medium text-slate-700 dark:text-slate-200 mb-1">上传大小限制</label>
                    <input
                      value={clientMaxBodySize}
                      onChange={(e) => setClientMaxBodySize(e.target.value)}
                      placeholder="50m"
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    />
                  </div>
                )}
              </div>
            )}

            {/* Database & FTP: only rendered for modes that genuinely need them */}
            {(showDatabaseField || showFtpField) && (
              <div className={`grid grid-cols-1 ${showDatabaseField && showFtpField ? 'sm:grid-cols-2' : ''} gap-3`}>
                {showDatabaseField && (
                  <div>
                    <label className="flex items-center gap-1 font-medium text-slate-700 dark:text-slate-200 mb-1">
                      <Database className="w-3.5 h-3.5 text-slate-400" /> 数据库
                    </label>
                    <select
                      value={dbMode}
                      onChange={(e) => setDbMode(e.target.value as 'none' | 'existing' | 'mysql' | 'postgresql')}
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                    >
                      <option value="none">不创建 / 不关联</option>
                      <option value="existing">关联已有数据库实例</option>
                      <option value="mysql">同步创建 MySQL 数据库</option>
                      <option value="postgresql">同步创建 PostgreSQL 数据库</option>
                    </select>
                    {dbMode === 'existing' && (
                      <select
                        value={databaseId}
                        onChange={(e) => setDatabaseId(e.target.value)}
                        className="w-full mt-2 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                      >
                        <option value="">请选择数据库…</option>
                        {databases.map((d) => (
                          <option key={d.id} value={d.id}>
                            {d.name} ({d.engine})
                          </option>
                        ))}
                      </select>
                    )}
                    {(dbMode === 'mysql' || dbMode === 'postgresql') && (
                      <input
                        value={createDbName}
                        onChange={(e) => setCreateDbName(e.target.value)}
                        placeholder="库名（留空自动根据别名生成）"
                        className="w-full mt-2 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                      />
                    )}
                  </div>
                )}

                {showFtpField && (
                  <div>
                    <label className="block font-medium text-slate-700 dark:text-slate-200 mb-1">FTP 账号</label>
                    <select
                      value={ftpEnabled ? 'create' : 'none'}
                      onChange={(e) => setFtpEnabled(e.target.value === 'create')}
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                    >
                      <option value="none">不创建</option>
                      <option value="create">创建独立 FTP 账号</option>
                    </select>
                    {ftpEnabled && (
                      <input
                        value={ftpAccount}
                        onChange={(e) => setFtpAccount(e.target.value)}
                        placeholder="FTP 用户名（留空自动生成）"
                        className="w-full mt-2 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                      />
                    )}
                  </div>
                )}
              </div>
            )}

            {/* SSL Cert & Remark */}
            {projectType !== 'tcp_udp' && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="flex items-center gap-1 font-medium text-slate-700 dark:text-slate-200 mb-1">
                    <ShieldCheck className="w-3.5 h-3.5 text-emerald-500" /> 关联托管 SSL 证书
                  </label>
                  <select
                    value={sslCertId}
                    onChange={(e) => {
                      setSslCertId(e.target.value);
                      if (e.target.value) setHttpsEnabled(true);
                    }}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  >
                    <option value="">暂不绑定证书</option>
                    {certs.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.primaryDomain || c.name} (剩余 {c.daysRemaining ?? '?'} 天)
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block font-medium text-slate-700 dark:text-slate-200 mb-1">备注</label>
                  <input
                    value={remark}
                    onChange={(e) => setRemark(e.target.value)}
                    placeholder="请输入备注，可为空"
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  />
                </div>
              </div>
            )}

            {/* Checkboxes + Dynamic HTTPS Port */}
            <div className="space-y-2 pt-1">
              <div className="flex flex-wrap items-center gap-x-5 gap-y-2.5 text-slate-700 dark:text-slate-200">
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={listenIpv6}
                    onChange={(e) => setListenIpv6(e.target.checked)}
                    className="accent-indigo-600"
                  />
                  监听 IPv6
                </label>
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={enabled}
                    onChange={(e) => setEnabled(e.target.checked)}
                    className="accent-indigo-600"
                  />
                  立即启用站点
                </label>
                {projectType !== 'tcp_udp' && (
                  <>
                    <label className="inline-flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={httpsEnabled}
                        onChange={(e) => setHttpsEnabled(e.target.checked)}
                        className="accent-indigo-600"
                      />
                      <span>
                        启用 HTTPS (
                        <span className={`font-mono ${sniPortConflict ? 'text-amber-600 dark:text-amber-400' : ''}`}>
                          {streamSni?.enabled ? `${streamSni.listenPort}→${httpsPort}` : httpsPort}
                        </span>
                        )
                      </span>
                    </label>
                    <label className="inline-flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={forceHttps}
                        onChange={(e) => setForceHttps(e.target.checked)}
                        className="accent-indigo-600"
                      />
                      强制 HTTPS
                    </label>
                    <label className="inline-flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={hsts}
                        onChange={(e) => setHsts(e.target.checked)}
                        className="accent-indigo-600"
                      />
                      HSTS
                    </label>
                    <label className="inline-flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={http2}
                        onChange={(e) => setHttp2(e.target.checked)}
                        className="accent-indigo-600"
                      />
                      HTTP/2
                    </label>
                    {showHttpTuningFields && (
                      <>
                        <label className="inline-flex items-center gap-1.5 cursor-pointer">
                          <input
                            type="checkbox"
                            checked={gzip}
                            onChange={(e) => setGzip(e.target.checked)}
                            className="accent-indigo-600"
                          />
                          Gzip
                        </label>
                        <label className="inline-flex items-center gap-1.5 cursor-pointer">
                          <input
                            type="checkbox"
                            checked={websocket}
                            onChange={(e) => setWebsocket(e.target.checked)}
                            className="accent-indigo-600"
                          />
                          WebSocket 透传
                        </label>
                      </>
                    )}
                  </>
                )}
              </div>

              {projectType !== 'tcp_udp' && streamSni?.enabled && (
                <div
                  className={`flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2 text-[11px] ${
                    sniPortConflict
                      ? 'border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/30 text-amber-800 dark:text-amber-300'
                      : 'border-blue-200 dark:border-blue-900 bg-blue-50/70 dark:bg-blue-950/30 text-blue-700 dark:text-blue-300'
                  }`}
                >
                  <span>
                    {sniPortConflict
                      ? `端口冲突：当前节点已启用共用 ${streamSni.listenPort}（SNI 分流），站点 HTTPS 不能直接监听 ${streamSni.listenPort}。`
                      : `已启用共用 ${streamSni.listenPort}（SNI 分流）：公网访问 :${streamSni.listenPort}，站点内部 HTTPS 监听 :${httpsPort}。`}
                  </span>
                  {sniPortConflict && (
                    <button
                      type="button"
                      onClick={() => setHttpsPort(Number(streamSni.defaultPort) || 9443)}
                      className="px-2 py-0.5 rounded bg-amber-600 text-white hover:bg-amber-500 font-medium shrink-0"
                    >
                      改为推荐端口 :{streamSni.defaultPort}
                    </button>
                  )}
                </div>
              )}
            </div>

            {/* Live Nginx Config Preview */}
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 overflow-hidden">
              <div className="flex items-center justify-between px-3.5 py-2 bg-slate-50 dark:bg-slate-950/70">
                <button
                  type="button"
                  onClick={() => setShowPreview((v) => !v)}
                  className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200 hover:text-indigo-600 dark:hover:text-indigo-400"
                >
                  {showPreview ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                  <Eye className="w-3.5 h-3.5 text-indigo-500" />
                  <span>实时预览生成的 Nginx 配置</span>
                </button>
                {showPreview && (
                  <button
                    type="button"
                    onClick={() => void handleCopyPreview()}
                    className="inline-flex items-center gap-1 text-[11px] px-2 py-0.5 rounded border border-slate-300 dark:border-slate-700 hover:bg-white dark:hover:bg-slate-800"
                  >
                    <Copy className="w-3 h-3" />
                    {copiedPreview ? '已复制' : '复制配置'}
                  </button>
                )}
              </div>
              {showPreview && (
                <pre className="p-3.5 bg-slate-950 text-emerald-300 font-mono text-[11px] leading-relaxed overflow-x-auto max-h-72 overflow-y-auto border-t border-slate-800">
                  {previewConf}
                </pre>
              )}
            </div>
          </div>
        </div>

        {/* Drawer Sticky Footer */}
        <div className="flex flex-wrap items-center justify-between gap-2 px-6 py-3.5 border-t border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 shrink-0">
          <div className="flex flex-wrap items-center gap-1.5">
            {projectType !== 'tcp_udp' && (
              <button
                type="button"
                onClick={() => onOpenPopupFiles(effectivePreviewDir)}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200"
              >
                <FolderOpen className="w-3.5 h-3.5" />
                站点目录
              </button>
            )}
            <button
              type="button"
              onClick={() => {
                const confDir = effectiveConfPath.slice(0, effectiveConfPath.lastIndexOf('/')) || `${baseDir}/conf`;
                onOpenPopupFiles(confDir, effectiveConfPath);
              }}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200"
            >
              <FileCode2 className="w-3.5 h-3.5" />
              Nginx 配置
            </button>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200"
            >
              取消
            </button>
            <button
              type="button"
              onClick={() => void handleConfirm()}
              disabled={busy || deployingApp}
              className="px-5 py-1.5 rounded-lg bg-indigo-600 text-white font-medium hover:bg-indigo-500 disabled:opacity-50"
            >
              {deployingApp
                ? '正在部署应用...'
                : busy
                ? '提交中...'
                : editingSite
                ? '保存并重载'
                : batchCreateSeparate && batchValidation.validEntries.length > 1
                ? `批量创建 (${batchValidation.validEntries.length})`
                : appSource === 'new' && projectType === 'deployment'
                ? '安装应用并创建站点'
                : '确认创建'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
