import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Database,
  FileCode2,
  FolderOpen,
  Layers,
  RefreshCw,
  RotateCw,
  ScrollText,
  Settings2,
  ShieldCheck,
  Terminal,
  Trash2,
  X,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import {
  REWRITE_SNIPPETS,
  generateWebsiteNginxConf,
  isAsyncRuntime,
  isPhpTraditional,
  isValidDomainOrIp,
  normalizeFastcgiPass,
  normalizeProxyPass,
} from '../lib/nginxConfig';
import type {
  OpenRestyStatus,
  PanelWebsite,
  SslCertificateItem,
  StreamSniConfig,
  WebsiteGroup,
} from '../types';

type SettingsTab = 'basic' | 'ssl' | 'rewrite' | 'nginx' | 'logs' | 'runtime';

interface WebsiteSettingsModalProps {
  open: boolean;
  site: PanelWebsite | null;
  initialTab?: SettingsTab;
  openresty: OpenRestyStatus | null;
  streamSni?: StreamSniConfig | null;
  groups: WebsiteGroup[];
  certs: SslCertificateItem[];
  onClose: () => void;
  onUpdated: () => Promise<void>;
  onDeleted: (siteId: string) => void;
  onNotify: (type: 'success' | 'error' | 'info', msg: string) => void;
  onOpenPopupFiles: (dirPath: string, filePath?: string) => void;
}

const NAV_ITEMS: Array<{ id: SettingsTab; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { id: 'basic', label: '基本设置', icon: Settings2 },
  { id: 'ssl', label: 'SSL / HTTPS', icon: ShieldCheck },
  { id: 'rewrite', label: '伪静态 / 路由', icon: Layers },
  { id: 'nginx', label: 'Nginx 配置', icon: FileCode2 },
  { id: 'logs', label: '运行日志', icon: ScrollText },
  { id: 'runtime', label: '运行与关联', icon: Terminal },
];

export const WebsiteSettingsModal: React.FC<WebsiteSettingsModalProps> = ({
  open,
  site,
  initialTab = 'basic',
  openresty,
  streamSni,
  groups,
  certs,
  onClose,
  onUpdated,
  onDeleted,
  onNotify,
  onOpenPopupFiles,
}) => {
  const [tab, setTab] = useState<SettingsTab>(initialTab);
  const [saving, setSaving] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);

  // Editable form state synced from site
  const [primaryDomain, setPrimaryDomain] = useState('');
  const [aliasesText, setAliasesText] = useState('');
  const [groupId, setGroupId] = useState('grp-default');
  const [rootDir, setRootDir] = useState('');
  const [httpPort, setHttpPort] = useState(80);
  const [listenIpv6, setListenIpv6] = useState(true);
  const [clientMaxBodySize, setClientMaxBodySize] = useState('50m');
  const [gzip, setGzip] = useState(true);
  const [websocket, setWebsocket] = useState(true);
  const [enabled, setEnabled] = useState(true);
  const [remark, setRemark] = useState('');

  // SSL
  const [sslCertId, setSslCertId] = useState('');
  const [httpsEnabled, setHttpsEnabled] = useState(false);
  const [httpsPort, setHttpsPort] = useState(443);
  const [forceHttps, setForceHttps] = useState(false);
  const [http2, setHttp2] = useState(true);
  const [hsts, setHsts] = useState(false);

  // Rewrite & upstream
  const [rewritePreset, setRewritePreset] = useState('default');
  const [rewriteConf, setRewriteConf] = useState('');
  const [indexFiles, setIndexFiles] = useState('index.html index.htm');
  const [fastcgiPass, setFastcgiPass] = useState('127.0.0.1:9000');
  const [proxyPass, setProxyPass] = useState('');
  const [redirectUrl, setRedirectUrl] = useState('');
  const [redirectCode, setRedirectCode] = useState(301);
  const [tcpTarget, setTcpTarget] = useState('');
  const [tcpListenPort, setTcpListenPort] = useState(3306);
  const [runDir, setRunDir] = useState('');
  const [runCommand, setRunCommand] = useState('');

  // Live Nginx config file
  const [nginxContent, setNginxContent] = useState('');
  const [nginxPath, setNginxPath] = useState('');
  const [nginxLoading, setNginxLoading] = useState(false);
  const [nginxError, setNginxError] = useState('');

  // Logs viewer
  const [logKind, setLogKind] = useState<'access' | 'error'>('access');
  const [logPath, setLogPath] = useState('');
  const [logContent, setLogContent] = useState('');
  const [logLoading, setLogLoading] = useState(false);

  const baseDir = openresty?.baseDir || openresty?.paths?.baseDir || '/opt/netpulse/data/openresty';

  const isTcp = site?.type === 'tcp_udp' || site?.projectType === 'tcp_udp';
  const isRedirect = site?.type === 'redirect';
  const isPhpFpm = site ? isPhpTraditional(site) : false;
  const isAsync = site ? isAsyncRuntime(site) : false;
  const showRootDir = Boolean(site && (site.type === 'static' || site.projectType === 'runtime'));
  const showDbFtp = Boolean(
    site && (site.projectType === 'runtime' || site.type === 'static' || site.databaseName || site.ftpAccount)
  );
  const sniConflict =
    Boolean(streamSni?.enabled) &&
    !isTcp &&
    httpsEnabled &&
    Number(httpsPort) === Number(streamSni?.listenPort || 443);

  const effectiveConfPath = useMemo(() => {
    if (!site) return '';
    if (site.confPath) return site.confPath;
    const safeAlias = site.alias || site.primaryDomain.replace(/^\*\./, 'wildcard_');
    return isTcp ? `${baseDir}/conf/stream.d/${safeAlias}.conf` : `${baseDir}/conf/sites/${safeAlias}.conf`;
  }, [site, baseDir, isTcp]);

  // Sync form when site opens
  useEffect(() => {
    if (!open || !site) return;
    setTab(initialTab);
    setConfirmDelete(false);
    setPrimaryDomain(site.primaryDomain || '');
    setAliasesText((site.aliases || []).join('\n'));
    setGroupId(site.groupId || groups[0]?.id || 'grp-default');
    setRootDir(site.rootDir || `${baseDir}/sites/${site.alias || site.primaryDomain}`);
    setHttpPort(site.httpPort || 80);
    setListenIpv6(site.listenIpv6 !== false);
    setClientMaxBodySize(site.clientMaxBodySize || '50m');
    setGzip(site.gzip !== false);
    setWebsocket(site.websocket !== false);
    setEnabled(site.enabled !== false);
    setRemark(site.remark || '');

    setSslCertId(site.sslCertId || '');
    setHttpsEnabled(Boolean(site.httpsEnabled));
    setHttpsPort(site.httpsPort || 443);
    setForceHttps(Boolean(site.forceHttps));
    setHttp2(site.http2 !== false);
    setHsts(Boolean(site.hsts));

    const preset = site.rewritePreset || 'default';
    setRewritePreset(preset);
    setRewriteConf(site.rewriteConf?.trim() || (REWRITE_SNIPPETS[preset] || REWRITE_SNIPPETS.default).snippet);
    setIndexFiles(site.indexFiles || (isPhpTraditional(site) ? 'index.php index.html index.htm' : 'index.html index.htm'));
    setFastcgiPass(site.fastcgiPass || '127.0.0.1:9000');
    setProxyPass(site.proxyPass || 'http://127.0.0.1:8080');
    setRedirectUrl(site.redirectUrl || '');
    setRedirectCode(site.redirectCode || 301);
    setTcpTarget(site.tcpTarget || '127.0.0.1:3306');
    setTcpListenPort(site.tcpListenPort || 3306);
    setRunDir(site.runDir || '');
    setRunCommand(site.runCommand || '');
  }, [open, site, initialTab, groups, baseDir]);

  const loadNginxFile = useCallback(async () => {
    if (!effectiveConfPath) return;
    setNginxLoading(true);
    setNginxError('');
    try {
      const res = await apiRequest<{ path: string; content: string }>(
        `/api/panel/files/content?path=${encodeURIComponent(effectiveConfPath)}`
      );
      setNginxPath(res.path || effectiveConfPath);
      setNginxContent(res.content || '');
    } catch (e: any) {
      setNginxError(e?.message || '读取配置文件失败，已显示按参数生成的内容');
      if (site) setNginxContent(generateWebsiteNginxConf(site, baseDir));
      setNginxPath(effectiveConfPath);
    } finally {
      setNginxLoading(false);
    }
  }, [effectiveConfPath, site, baseDir]);

  const loadLogs = useCallback(
    async (kind: 'access' | 'error') => {
      if (!site) return;
      setLogLoading(true);
      try {
        const res = await apiRequest<{ path: string; content: string }>(
          `/api/panel/websites/${encodeURIComponent(site.id)}/logs?kind=${kind}`
        );
        setLogPath(res.path || '');
        setLogContent(res.content || '');
      } catch (e: any) {
        onNotify('error', e?.message || '读取运行日志失败');
        setLogContent('');
      } finally {
        setLogLoading(false);
      }
    },
    [site, onNotify]
  );

  useEffect(() => {
    if (!open || !site) return;
    if (tab === 'nginx') void loadNginxFile();
    if (tab === 'logs') void loadLogs(logKind);
  }, [open, site, tab, logKind, loadNginxFile, loadLogs]);

  if (!open || !site) return null;

  const handleSaveFields = async () => {
    const cleanPrimary = primaryDomain.trim().toLowerCase();
    const aliases = aliasesText
      .split(/\r?\n|,/)
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);

    if (!isTcp) {
      if (!isValidDomainOrIp(cleanPrimary)) {
        onNotify('error', `主域名格式无效：${cleanPrimary}`);
        return;
      }
      for (const a of aliases) {
        if (!isValidDomainOrIp(a)) {
          onNotify('error', `附加域名格式无效：${a}`);
          return;
        }
      }
    }

    const selectedGroup = groups.find((g) => g.id === groupId);
    const patch: Record<string, unknown> = {
      primaryDomain: isTcp ? site.primaryDomain : cleanPrimary,
      aliases,
      groupId: selectedGroup?.id || groupId,
      groupName: selectedGroup?.name || site.groupName,
      rootDir: rootDir.trim() || site.rootDir,
      httpPort: Number(httpPort) || 80,
      listenIpv6,
      clientMaxBodySize: clientMaxBodySize.trim() || '50m',
      gzip,
      websocket,
      enabled,
      remark: remark.trim(),
      sslCertId,
      httpsEnabled,
      httpsPort: Number(httpsPort) || 443,
      forceHttps,
      http2,
      hsts,
      rewritePreset,
      rewriteConf: rewriteConf.trim(),
      indexFiles: indexFiles.trim() || 'index.html index.htm',
      runDir: runDir.trim() || undefined,
      runCommand: runCommand.trim() || undefined,
    };

    if (isPhpFpm) {
      patch.fastcgiPass = normalizeFastcgiPass(fastcgiPass);
      patch.proxyPass = '';
    } else if (site.type === 'redirect') {
      patch.redirectUrl = redirectUrl.trim();
      patch.redirectCode = Number(redirectCode) || 301;
    } else if (isTcp) {
      patch.tcpListenPort = Number(tcpListenPort) || site.tcpListenPort;
      patch.tcpTarget = tcpTarget.trim();
    } else if (site.type !== 'static') {
      patch.proxyPass = normalizeProxyPass(proxyPass);
    }

    setSaving(true);
    try {
      const res = await apiRequest<{ output?: string }>(`/api/panel/websites/${encodeURIComponent(site.id)}`, {
        method: 'PUT',
        body: JSON.stringify(patch),
      });
      await apiRequest('/api/panel/openresty/reload', { method: 'POST' }).catch(() => undefined);
      onNotify('success', res.output || '站点配置已保存并重载 OpenResty');
      await onUpdated();
    } catch (e: any) {
      onNotify('error', e?.message || '保存配置失败');
    } finally {
      setSaving(false);
    }
  };

  const handleSaveNginxFile = async () => {
    const targetPath = nginxPath || effectiveConfPath;
    if (!targetPath) return;
    setSaving(true);
    try {
      await apiRequest('/api/panel/files/content', {
        method: 'PUT',
        body: JSON.stringify({ path: targetPath, content: nginxContent }),
      });
      const reloadRes = await apiRequest<{ message?: string }>('/api/panel/openresty/reload', { method: 'POST' });
      onNotify('success', reloadRes.message || 'Nginx 配置已保存并热重载');
      setNginxError('');
    } catch (e: any) {
      onNotify('error', e?.message || '保存 Nginx 配置文件失败');
    } finally {
      setSaving(false);
    }
  };

  const handleClearLog = async () => {
    setSaving(true);
    try {
      await apiRequest(`/api/panel/websites/${encodeURIComponent(site.id)}/logs?kind=${logKind}`, {
        method: 'DELETE',
      });
      setLogContent('');
      onNotify('success', `已清空 ${logKind}.log`);
    } catch (e: any) {
      onNotify('error', e?.message || '清空日志失败');
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async () => {
    setSaving(true);
    try {
      await apiRequest(`/api/panel/websites/${encodeURIComponent(site.id)}`, { method: 'DELETE' });
      onNotify('success', `已删除站点 ${site.primaryDomain}`);
      onDeleted(site.id);
      onClose();
      await onUpdated();
    } catch (e: any) {
      onNotify('error', e?.message || '删除站点失败');
    } finally {
      setSaving(false);
      setConfirmDelete(false);
    }
  };

  const boundCert = sslCertId ? certs.find((c) => c.id === sslCertId) : undefined;

  return (
    <div className="fixed inset-0 z-[55] bg-black/55 backdrop-blur-[1px] flex items-center justify-center p-3 sm:p-6">
      <div className="w-full max-w-4xl h-[min(86vh,700px)] bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 shadow-2xl flex flex-col overflow-hidden text-xs">
        {/* Header */}
        <div className="flex items-center justify-between px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 shrink-0">
          <div className="flex items-center gap-2.5 min-w-0">
            <span className={`w-2 h-2 rounded-full shrink-0 ${enabled ? 'bg-emerald-500' : 'bg-slate-400'}`} />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white font-mono truncate">
              {site.primaryDomain}
            </h2>
            <span className="text-[11px] text-slate-500 dark:text-slate-400 hidden sm:inline">
              · 站点设置与日志
            </span>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
            aria-label="关闭设置窗口"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Body: Left vertical tabs + Right content */}
        <div className="flex-1 flex flex-col sm:flex-row min-h-0">
          <nav className="sm:w-44 shrink-0 border-b sm:border-b-0 sm:border-r border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 p-2 flex sm:flex-col gap-1 overflow-x-auto">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const active = tab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setTab(item.id)}
                  className={`shrink-0 flex items-center gap-2 px-3 py-2 rounded-lg text-left font-medium transition-colors whitespace-nowrap ${
                    active
                      ? 'bg-indigo-600 text-white shadow-sm'
                      : 'text-slate-600 dark:text-slate-300 hover:bg-white dark:hover:bg-slate-800'
                  }`}
                >
                  <Icon className="w-3.5 h-3.5 shrink-0" />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>

          <div className="flex-1 overflow-y-auto p-5 space-y-4 min-h-0">
            {tab === 'basic' && (
              <div className="space-y-4">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <div>
                    <label className="block font-medium text-slate-700 dark:text-slate-200 mb-1">
                      主域名 / 标识
                    </label>
                    <input
                      value={primaryDomain}
                      disabled={isTcp}
                      onChange={(e) => setPrimaryDomain(e.target.value)}
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono disabled:opacity-60"
                    />
                  </div>
                  <div>
                    <label className="block font-medium text-slate-700 dark:text-slate-200 mb-1">网站分组</label>
                    <select
                      value={groupId}
                      onChange={(e) => setGroupId(e.target.value)}
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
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
                    <label className="block font-medium text-slate-700 dark:text-slate-200 mb-1">
                      附加域名（每行一个，支持 *.domain.com 或 IP）
                    </label>
                    <textarea
                      rows={3}
                      value={aliasesText}
                      onChange={(e) => setAliasesText(e.target.value)}
                      placeholder="www.example.com"
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    />
                  </div>
                )}

                {!isTcp && (
                  <div className={`grid grid-cols-1 ${showRootDir ? 'sm:grid-cols-[1fr_110px_130px]' : isRedirect ? 'sm:grid-cols-[140px]' : 'sm:grid-cols-[140px_140px]'} gap-3`}>
                    {showRootDir && (
                      <div>
                        <label className="block font-medium text-slate-700 dark:text-slate-200 mb-1">网站根目录</label>
                        <div className="flex gap-2">
                          <input
                            value={rootDir}
                            onChange={(e) => setRootDir(e.target.value)}
                            className="flex-1 px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                          />
                          <button
                            type="button"
                            onClick={() => onOpenPopupFiles(rootDir)}
                            className="px-2.5 py-2 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
                            title="打开目录"
                          >
                            <FolderOpen className="w-4 h-4" />
                          </button>
                        </div>
                      </div>
                    )}
                    <div>
                      <label className="block font-medium text-slate-700 dark:text-slate-200 mb-1">HTTP 端口</label>
                      <input
                        type="number"
                        value={httpPort}
                        onChange={(e) => setHttpPort(Number(e.target.value))}
                        className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                      />
                    </div>
                    {!isRedirect && (
                      <div>
                        <label className="block font-medium text-slate-700 dark:text-slate-200 mb-1">上传限制</label>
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

                <div>
                  <label className="block font-medium text-slate-700 dark:text-slate-200 mb-1">备注</label>
                  <input
                    value={remark}
                    onChange={(e) => setRemark(e.target.value)}
                    placeholder="站点用途说明"
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  />
                </div>

                <div className="flex flex-wrap items-center gap-5 pt-1 text-slate-700 dark:text-slate-200">
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} className="accent-indigo-600" />
                    启用站点
                  </label>
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input type="checkbox" checked={listenIpv6} onChange={(e) => setListenIpv6(e.target.checked)} className="accent-indigo-600" />
                    监听 IPv6
                  </label>
                  {!isTcp && !isRedirect && (
                    <>
                      <label className="inline-flex items-center gap-1.5 cursor-pointer">
                        <input type="checkbox" checked={gzip} onChange={(e) => setGzip(e.target.checked)} className="accent-indigo-600" />
                        启用 Gzip
                      </label>
                      <label className="inline-flex items-center gap-1.5 cursor-pointer">
                        <input type="checkbox" checked={websocket} onChange={(e) => setWebsocket(e.target.checked)} className="accent-indigo-600" />
                        WebSocket 透传
                      </label>
                    </>
                  )}
                </div>
              </div>
            )}

            {tab === 'ssl' && (
              <div className="space-y-4">
                {isTcp ? (
                  <p className="text-slate-500">TCP/UDP 四层转发站点不终止 TLS 证书；如需按 SNI 分流请使用「共用 443」功能。</p>
                ) : (
                  <>
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                      <div className="sm:col-span-2">
                        <label className="block font-medium text-slate-700 dark:text-slate-200 mb-1">绑定 SSL 证书</label>
                        <select
                          value={sslCertId}
                          onChange={(e) => {
                            setSslCertId(e.target.value);
                            if (e.target.value) setHttpsEnabled(true);
                          }}
                          className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                        >
                          <option value="">不绑定证书（使用默认路径）</option>
                          {certs.map((c) => (
                            <option key={c.id} value={c.id}>
                              {c.primaryDomain || c.name}（剩余 {c.daysRemaining ?? '?'} 天）
                            </option>
                          ))}
                        </select>
                      </div>
                      <div>
                        <label className="block font-medium text-slate-700 dark:text-slate-200 mb-1">HTTPS 端口</label>
                        <input
                          type="number"
                          value={httpsPort}
                          onChange={(e) => setHttpsPort(Number(e.target.value))}
                          className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                        />
                      </div>
                    </div>

                    {boundCert && (
                      <div className="rounded-lg border border-emerald-200 dark:border-emerald-900 bg-emerald-50/60 dark:bg-emerald-950/30 p-3 flex items-start gap-2.5 text-emerald-800 dark:text-emerald-300">
                        <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
                        <div className="space-y-0.5">
                          <div className="font-medium font-mono">{boundCert.primaryDomain || boundCert.name}</div>
                          <div className="text-[11px] opacity-85">
                            剩余有效期 {boundCert.daysRemaining ?? '?'} 天
                            {boundCert.notAfter ? ` · 到期时间 ${boundCert.notAfter}` : ''}
                          </div>
                        </div>
                      </div>
                    )}

                    <div className="flex flex-wrap items-center gap-5 pt-1 text-slate-700 dark:text-slate-200">
                      <label className="inline-flex items-center gap-1.5 cursor-pointer">
                        <input type="checkbox" checked={httpsEnabled} onChange={(e) => setHttpsEnabled(e.target.checked)} className="accent-indigo-600" />
                        启用 HTTPS
                      </label>
                      <label className="inline-flex items-center gap-1.5 cursor-pointer">
                        <input type="checkbox" checked={forceHttps} onChange={(e) => setForceHttps(e.target.checked)} className="accent-indigo-600" />
                        强制 HTTP 跳转 HTTPS (301)
                      </label>
                      <label className="inline-flex items-center gap-1.5 cursor-pointer">
                        <input type="checkbox" checked={http2} onChange={(e) => setHttp2(e.target.checked)} className="accent-indigo-600" />
                        启用 HTTP/2
                      </label>
                      <label className="inline-flex items-center gap-1.5 cursor-pointer">
                        <input type="checkbox" checked={hsts} onChange={(e) => setHsts(e.target.checked)} className="accent-indigo-600" />
                        启用 HSTS 响应头
                      </label>
                    </div>

                    {streamSni?.enabled && (
                      <div
                        className={`flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2 text-[11px] ${
                          sniConflict
                            ? 'border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/30 text-amber-800 dark:text-amber-300'
                            : 'border-blue-200 dark:border-blue-900 bg-blue-50/70 dark:bg-blue-950/30 text-blue-700 dark:text-blue-300'
                        }`}
                      >
                        <span>
                          {sniConflict
                            ? `端口冲突：当前节点已开启共用 ${streamSni.listenPort}（SNI 分流），该站点不可直接监听 ${streamSni.listenPort}。`
                            : `当前节点已开启共用 ${streamSni.listenPort}（SNI 分流）：公网访问 :${streamSni.listenPort} → 本站点内部监听 :${httpsPort}。`}
                        </span>
                        {sniConflict && (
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
                  </>
                )}
              </div>
            )}

            {tab === 'rewrite' && (
              <div className="space-y-4">
                {isTcp ? (
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                    <div>
                      <label className="block font-medium text-slate-700 dark:text-slate-200 mb-1">监听端口</label>
                      <input
                        type="number"
                        value={tcpListenPort}
                        onChange={(e) => setTcpListenPort(Number(e.target.value))}
                        className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                      />
                    </div>
                    <div>
                      <label className="block font-medium text-slate-700 dark:text-slate-200 mb-1">上游转发目标</label>
                      <input
                        value={tcpTarget}
                        onChange={(e) => setTcpTarget(e.target.value)}
                        className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                      />
                    </div>
                  </div>
                ) : site.type === 'redirect' ? (
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                    <div className="sm:col-span-2">
                      <label className="block font-medium text-slate-700 dark:text-slate-200 mb-1">目标跳转 URL</label>
                      <input
                        value={redirectUrl}
                        onChange={(e) => setRedirectUrl(e.target.value)}
                        className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                      />
                    </div>
                    <div>
                      <label className="block font-medium text-slate-700 dark:text-slate-200 mb-1">状态码</label>
                      <select
                        value={redirectCode}
                        onChange={(e) => setRedirectCode(Number(e.target.value))}
                        className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                      >
                        <option value={301}>301 永久重定向</option>
                        <option value={302}>302 临时重定向</option>
                      </select>
                    </div>
                  </div>
                ) : (
                  <>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                      {isPhpFpm ? (
                        <div>
                          <label className="block font-medium text-slate-700 dark:text-slate-200 mb-1">
                            PHP-FPM FastCGI 地址
                          </label>
                          <input
                            value={fastcgiPass}
                            onChange={(e) => setFastcgiPass(e.target.value)}
                            className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                          />
                        </div>
                      ) : site.type !== 'static' ? (
                        <div>
                          <label className="block font-medium text-slate-700 dark:text-slate-200 mb-1">
                            反向代理上游地址 (proxy_pass)
                          </label>
                          <input
                            value={proxyPass}
                            onChange={(e) => setProxyPass(e.target.value)}
                            className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                          />
                        </div>
                      ) : null}

                      {(isPhpFpm || site.type === 'static') && (
                        <div>
                          <label className="block font-medium text-slate-700 dark:text-slate-200 mb-1">
                            默认索引文件 (index)
                          </label>
                          <input
                            value={indexFiles}
                            onChange={(e) => setIndexFiles(e.target.value)}
                            className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                          />
                        </div>
                      )}
                    </div>

                    {(isPhpFpm || site.type === 'static') && (
                      <div className="space-y-2.5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <label className="font-medium text-slate-700 dark:text-slate-200">伪静态规则模板</label>
                          <select
                            value={rewritePreset}
                            onChange={(e) => {
                              const id = e.target.value;
                              setRewritePreset(id);
                              setRewriteConf((REWRITE_SNIPPETS[id] || REWRITE_SNIPPETS.default).snippet);
                            }}
                            className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                          >
                            {Object.entries(REWRITE_SNIPPETS).map(([id, item]) => (
                              <option key={id} value={id}>
                                {item.label}
                              </option>
                            ))}
                          </select>
                        </div>
                        <p className="text-[11px] text-slate-500">
                          {(REWRITE_SNIPPETS[rewritePreset] || REWRITE_SNIPPETS.default).desc}
                        </p>
                        <textarea
                          rows={8}
                          value={rewriteConf}
                          onChange={(e) => setRewriteConf(e.target.value)}
                          className="w-full px-3.5 py-2.5 rounded-lg border border-slate-700 bg-slate-950 text-emerald-300 font-mono text-[11px] leading-relaxed"
                        />
                      </div>
                    )}

                    {!isPhpFpm && site.type !== 'static' && (
                      <p className="text-[11px] text-slate-500 leading-relaxed">
                        {isAsync
                          ? '当前为常驻进程模式：静态资源由 Nginx 尝试直接响应，动态请求自动通过 try_files $uri @backend 转发到上游并携带 WebSocket 升级头。'
                          : '当前为反向代理模式：所有请求均会透传至上方 proxy_pass 地址，如需自定义复杂 location 规则请切换到「Nginx 配置」直接编辑。'}
                      </p>
                    )}
                  </>
                )}
              </div>
            )}

            {tab === 'nginx' && (
              <div className="space-y-3 flex flex-col h-full">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-[11px] text-slate-500 truncate">{nginxPath || effectiveConfPath}</span>
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => void loadNginxFile()}
                      disabled={nginxLoading}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
                    >
                      <RefreshCw className={`w-3 h-3 ${nginxLoading ? 'animate-spin' : ''}`} />
                      重新读取
                    </button>
                    <button
                      type="button"
                      onClick={() => setNginxContent(generateWebsiteNginxConf(site, baseDir))}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-indigo-200 dark:border-indigo-800 text-indigo-600 dark:text-indigo-400 hover:bg-indigo-50 dark:hover:bg-indigo-950/30"
                    >
                      <RotateCw className="w-3 h-3" />
                      按参数重新生成
                    </button>
                  </div>
                </div>
                {nginxError && (
                  <div className="flex items-center gap-2 rounded-lg border border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/30 px-3 py-2 text-amber-700 dark:text-amber-300 text-[11px]">
                    <AlertCircle className="w-3.5 h-3.5 shrink-0" />
                    <span>{nginxError}</span>
                  </div>
                )}
                <textarea
                  value={nginxContent}
                  onChange={(e) => setNginxContent(e.target.value)}
                  spellCheck={false}
                  className="flex-1 min-h-[340px] w-full p-3.5 rounded-lg border border-slate-700 bg-slate-950 text-emerald-300 font-mono text-[11px] leading-relaxed"
                />
              </div>
            )}

            {tab === 'logs' && (
              <div className="space-y-3 flex flex-col h-full">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="inline-flex rounded-lg border border-slate-200 dark:border-slate-700 overflow-hidden">
                    <button
                      type="button"
                      onClick={() => setLogKind('access')}
                      className={`px-3 py-1.5 font-medium ${
                        logKind === 'access'
                          ? 'bg-indigo-600 text-white'
                          : 'bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-300'
                      }`}
                    >
                      访问日志 (access.log)
                    </button>
                    <button
                      type="button"
                      onClick={() => setLogKind('error')}
                      className={`px-3 py-1.5 font-medium border-l border-slate-200 dark:border-slate-700 ${
                        logKind === 'error'
                          ? 'bg-indigo-600 text-white'
                          : 'bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-300'
                      }`}
                    >
                      错误日志 (error.log)
                    </button>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => void loadLogs(logKind)}
                      disabled={logLoading}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
                    >
                      <RefreshCw className={`w-3 h-3 ${logLoading ? 'animate-spin' : ''}`} />
                      刷新
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleClearLog()}
                      disabled={saving}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-rose-200 dark:border-rose-900 text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/30"
                    >
                      <Trash2 className="w-3 h-3" />
                      清空日志
                    </button>
                  </div>
                </div>
                {logPath && <div className="font-mono text-[11px] text-slate-400 truncate">{logPath}</div>}
                <pre className="flex-1 min-h-[320px] overflow-auto rounded-lg border border-slate-800 bg-slate-950 text-slate-200 font-mono text-[11px] leading-relaxed p-3.5 whitespace-pre-wrap">
                  {logLoading ? '正在读取日志...' : logContent || '（当前日志为空）'}
                </pre>
              </div>
            )}

            {tab === 'runtime' && (
              <div className="space-y-4">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40 p-4">
                  <div>
                    <div className="text-[11px] text-slate-400">项目类型 / 模式</div>
                    <div className="font-mono font-medium text-slate-900 dark:text-white mt-0.5">
                      {site.projectType || site.type}
                      {site.runtimeLanguage ? ` / ${site.runtimeLanguage.toUpperCase()}` : ''}
                      {site.runtimeMode ? ` (${site.runtimeMode})` : ''}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-slate-400">上游 / 处理方式</div>
                    <div className="font-mono font-medium text-indigo-600 dark:text-indigo-400 mt-0.5 break-all">
                      {isPhpFpm
                        ? `fastcgi://${site.fastcgiPass || '127.0.0.1:9000'}`
                        : isTcp
                        ? `${(site.tcpProtocol || 'tcp').toUpperCase()} :${site.tcpListenPort} → ${site.tcpTarget}`
                        : site.type === 'redirect'
                        ? `${site.redirectCode || 301} → ${site.redirectUrl}`
                        : site.type === 'static'
                        ? site.rootDir
                        : site.proxyPass || '—'}
                    </div>
                  </div>
                  {showDbFtp ? (
                    <>
                      <div>
                        <div className="text-[11px] text-slate-400">关联数据库</div>
                        <div className="inline-flex items-center gap-1.5 mt-0.5 text-slate-800 dark:text-slate-200">
                          <Database className="w-3.5 h-3.5 text-indigo-500" />
                          <span>{site.databaseName || '未关联'}</span>
                        </div>
                      </div>
                      <div>
                        <div className="text-[11px] text-slate-400">FTP 账号</div>
                        <div className="font-mono mt-0.5 text-slate-800 dark:text-slate-200">
                          {site.ftpAccount || '未开启'}
                        </div>
                      </div>
                    </>
                  ) : (
                    <div className="sm:col-span-2 text-[11px] text-slate-500">
                      当前为纯代理/应用转发入口，数据库与持久化文件由容器或上游服务自行管理。
                    </div>
                  )}
                </div>

                {isAsync && (
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label className="block font-medium text-slate-700 dark:text-slate-200 mb-1">运行目录 (runDir)</label>
                      <input
                        value={runDir}
                        onChange={(e) => setRunDir(e.target.value)}
                        placeholder={rootDir}
                        className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                      />
                    </div>
                    <div>
                      <label className="block font-medium text-slate-700 dark:text-slate-200 mb-1">启动命令 (runCommand)</label>
                      <input
                        value={runCommand}
                        onChange={(e) => setRunCommand(e.target.value)}
                        placeholder="npm run start"
                        className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                      />
                    </div>
                  </div>
                )}

                <div className="flex flex-wrap items-center gap-2 pt-2">
                  {!isTcp && (
                    <button
                      type="button"
                      onClick={() => onOpenPopupFiles(site.rootDir || `${baseDir}/sites/${site.primaryDomain}`)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
                    >
                      <FolderOpen className="w-3.5 h-3.5" />
                      在文件管理器打开目录
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => {
                      const confDir = effectiveConfPath.slice(0, effectiveConfPath.lastIndexOf('/')) || `${baseDir}/conf`;
                      onOpenPopupFiles(confDir, effectiveConfPath);
                    }}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
                  >
                    <FileCode2 className="w-3.5 h-3.5" />
                    在文件管理器打开配置
                  </button>
                </div>

                <div className="pt-4 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
                  <div className="text-[11px] text-slate-500">
                    删除站点将移除对应 Nginx 配置文件，不会自动删除网站根目录文件。
                  </div>
                  {!confirmDelete ? (
                    <button
                      type="button"
                      onClick={() => setConfirmDelete(true)}
                      className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-rose-200 dark:border-rose-900 text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/30"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      删除此站点
                    </button>
                  ) : (
                    <div className="inline-flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => setConfirmDelete(false)}
                        className="px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700"
                      >
                        取消
                      </button>
                      <button
                        type="button"
                        disabled={saving}
                        onClick={() => void handleDelete()}
                        className="px-3 py-1.5 rounded-lg bg-rose-600 text-white font-medium hover:bg-rose-500 disabled:opacity-50"
                      >
                        确认删除
                      </button>
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Sticky Footer */}
        <div className="flex items-center justify-between px-5 py-3 border-t border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 shrink-0">
          <span className="text-[11px] font-mono text-slate-400 truncate max-w-[60%]">
            {effectiveConfPath}
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800"
            >
              关闭
            </button>
            {tab === 'nginx' ? (
              <button
                type="button"
                disabled={saving || nginxLoading}
                onClick={() => void handleSaveNginxFile()}
                className="px-4 py-1.5 rounded-lg bg-indigo-600 text-white font-medium hover:bg-indigo-500 disabled:opacity-50"
              >
                {saving ? '保存中...' : '保存配置并重载'}
              </button>
            ) : tab !== 'logs' ? (
              <button
                type="button"
                disabled={saving}
                onClick={() => void handleSaveFields()}
                className="px-4 py-1.5 rounded-lg bg-indigo-600 text-white font-medium hover:bg-indigo-500 disabled:opacity-50"
              >
                {saving ? '保存中...' : '保存并重载'}
              </button>
            ) : null}
          </div>
        </div>
      </div>
    </div>
  );
};
