import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  FileCode2,
  Plus,
  RefreshCw,
  RotateCw,
  Save,
  ShieldAlert,
  Trash2,
  Wand2,
  ArrowRight,
  Globe,
  Layers,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import type { OpenRestyStatus, PanelWebsite, StreamSniConfig, StreamSniRule } from '../types';

interface StreamSniPanelProps {
  nodeId: string;
  websites: PanelWebsite[];
  openresty: OpenRestyStatus | null;
  onChanged: () => Promise<void> | void;
  onOpenFloatingFiles?: (dirPath: string, filePath?: string) => void;
  onNotify: (type: 'success' | 'error' | 'info', msg: string) => void;
}

export const OPTIMIZED_MAIN_NGINX_CONF = `user  root;
worker_processes  auto;
error_log  /opt/netpulse/data/openresty/logs/error.log notice;
error_log  /dev/stdout notice;
pid        /var/run/nginx.pid;
worker_rlimit_nofile 51200;

include /usr/local/openresty/nginx/conf/modules-enabled/*.conf;

events {
    use epoll;
    worker_connections 5120;
    multi_accept on;
}

http {
    include       /usr/local/openresty/nginx/conf/mime.types;
    default_type  application/octet-stream;
    log_format  main  '$remote_addr - $remote_user [$time_local] "$request" '
                      '$status $body_bytes_sent "$http_referer" '
                      '"$http_user_agent" "$http_x_forwarded_for"';
    access_log  /opt/netpulse/data/openresty/logs/access.log  main;
    access_log  /dev/stdout main;

    server_tokens off;
    sendfile   on;
    tcp_nopush on;
    tcp_nodelay on;

    server_names_hash_bucket_size 512;
    client_header_buffer_size 32k;
    client_max_body_size 50m;
    keepalive_timeout 60;
    keepalive_requests 5000;

    gzip on;
    gzip_min_length  1k;
    gzip_buffers     4 16k;
    gzip_http_version 1.1;
    gzip_comp_level 5;
    gzip_types     text/plain text/css text/xml text/javascript application/json application/ld+json application/javascript application/x-javascript application/xml application/xhtml+xml application/rss+xml application/atom+xml application/wasm image/svg+xml font/ttf font/otf;
    gzip_vary on;
    gzip_proxied   any;

    limit_conn_zone $binary_remote_addr zone=perip:10m;
    limit_conn_zone $server_name zone=perserver:10m;

    include /opt/netpulse/data/openresty/conf/http.d/*.conf;
    include /opt/netpulse/data/openresty/conf/conf.d/*.conf;
    include /opt/netpulse/data/openresty/conf/sites/*.conf;
    include /opt/netpulse/data/openresty/conf/default/*.conf;
}

stream {
    log_format streamlog '$remote_addr[$time_local] '
                         '$protocol $status $bytes_sent $bytes_received '
                         '$session_time';
    access_log /opt/netpulse/data/openresty/logs/stream-access.log streamlog;
    access_log /dev/stdout streamlog;

    include /opt/netpulse/data/openresty/conf/stream.d/*.conf;
}
`;

export function renderClientStreamSniConf(cfg: Pick<
  StreamSniConfig,
  'listenPort' | 'ipv6' | 'reuseport' | 'rejectEmptySni' | 'emptyTarget' | 'defaultPort' | 'defaultTarget' | 'proxyTimeout' | 'proxyConnectTimeout' | 'rules'
>): string {
  const lines: string[] = [];
  lines.push('# Managed by NetPulse Stream 443 SNI Router (stream.d/443-sni.conf)');
  lines.push('map $ssl_preread_server_name $backend {');
  if (cfg.rejectEmptySni) {
    lines.push(`    ${'""'.padEnd(22)} ${cfg.emptyTarget || '127.0.0.1:1'};       # 无SNI  直接拒绝`);
  }
  for (const r of cfg.rules) {
    if (!r.enabled || !r.domain.trim() || !r.target.trim()) continue;
    const remark = r.remark?.trim() ? `   # ${r.remark.trim()}` : '';
    lines.push(`    ${r.domain.trim().padEnd(22)} ${r.target.trim()};${remark}`);
  }
  const fallbackTarget = cfg.defaultTarget?.trim() || `127.0.0.1:${cfg.defaultPort || 9443}`;
  lines.push(`    ${'default'.padEnd(22)} ${fallbackTarget};   # 兜底（如交给HTTP模块）`);
  lines.push('}');
  lines.push('');
  lines.push('server {');
  const rp = cfg.reuseport ? ' reuseport' : '';
  lines.push(`    listen ${cfg.listenPort || 443}${rp};`);
  if (cfg.ipv6) {
    lines.push(`    listen [::]:${cfg.listenPort || 443}${rp};`);
  }
  lines.push('    ssl_preread on;                    # 关键：只读SNI，不解密TLS');
  lines.push('    proxy_pass $backend;');
  lines.push(`    proxy_timeout ${cfg.proxyTimeout || '30s'};`);
  lines.push(`    proxy_connect_timeout ${cfg.proxyConnectTimeout || '10s'};`);
  lines.push('}');
  return lines.join('\n') + '\n';
}

export const StreamSniPanel: React.FC<StreamSniPanelProps> = ({
  nodeId,
  websites,
  openresty,
  onChanged,
  onOpenFloatingFiles,
  onNotify,
}) => {
  const [config, setConfig] = useState<StreamSniConfig | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [newRule, setNewRule] = useState({ domain: '', target: '127.0.0.1:8443', remark: '' });

  const loadConfig = useCallback(async () => {
    setLoading(true);
    try {
      const res = await apiRequest<{ config: StreamSniConfig }>(
        `/api/panel/openresty/stream?nodeId=${encodeURIComponent(nodeId)}`
      );
      setConfig(res.config);
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : '加载 Stream 443 配置失败');
    } finally {
      setLoading(false);
    }
  }, [nodeId, onNotify]);

  useEffect(() => {
    void loadConfig();
  }, [loadConfig]);

  const renderedPreview = useMemo(() => {
    if (!config) return '';
    return renderClientStreamSniConf(config);
  }, [config]);

  const conflictSites = useMemo(() => {
    if (!config) return [];
    const targetPort = Number(config.listenPort) || 443;
    return websites.filter(
      (w) => w.enabled && w.httpsEnabled && Number(w.httpsPort || 443) === targetPort
    );
  }, [websites, config]);

  const openrestyPortConflict = useMemo(() => {
    if (!config) return false;
    const listen = Number(config.listenPort) || 443;
    return Number(openresty?.httpsPort || 443) === listen;
  }, [openresty, config]);

  const handleSave = async (autoMigrate443 = false, ensureStreamInclude = true) => {
    if (!config) return;
    setBusy(autoMigrate443 ? 'migrate' : 'save');
    try {
      const res = await apiRequest<{ config: StreamSniConfig; message?: string; migratedCount?: number }>(
        '/api/panel/openresty/stream',
        {
          method: 'PUT',
          body: JSON.stringify({
            ...config,
            nodeId,
            autoMigrate443,
            ensureStreamInclude,
          }),
        }
      );
      setConfig(res.config);
      onNotify(
        'success',
        res.message ||
          (autoMigrate443
            ? `已自动将原 ${config.listenPort} 端口迁移至 ${config.defaultPort}，写入 stream.d/443-sni.conf 并热重载 OpenResty`
            : '共用443端口配置已保存并热重载')
      );
      await onChanged();
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : '保存共用443端口配置失败');
    } finally {
      setBusy(null);
    }
  };

  const handleAddRule = () => {
    if (!config) return;
    const domain = newRule.domain.trim();
    const target = newRule.target.trim();
    if (!domain || !target) {
      onNotify('error', '请填写 SNI 域名和转发目标（如 127.0.0.1:8443）');
      return;
    }
    const rule: StreamSniRule = {
      id: `sni-${Date.now()}`,
      domain,
      target,
      remark: newRule.remark.trim(),
      enabled: true,
    };
    setConfig({ ...config, rules: [...config.rules, rule] });
    setNewRule({ domain: '', target: '127.0.0.1:8443', remark: '' });
  };

  const updateRule = (id: string, patch: Partial<StreamSniRule>) => {
    if (!config) return;
    setConfig({
      ...config,
      rules: config.rules.map((r) => (r.id === id ? { ...r, ...patch } : r)),
    });
  };

  const removeRule = (id: string) => {
    if (!config) return;
    setConfig({
      ...config,
      rules: config.rules.filter((r) => r.id !== id),
    });
  };

  const handleDefaultPortChange = (portVal: number) => {
    if (!config) return;
    const p = Math.max(1, Math.min(65535, portVal || 9443));
    setConfig({
      ...config,
      defaultPort: p,
      defaultTarget: `127.0.0.1:${p}`,
    });
  };

  const copyConf = () => {
    void navigator.clipboard?.writeText(renderedPreview);
    onNotify('success', '已复制 443-sni.conf 配置内容');
  };

  if (loading && !config) {
    return <div className="py-12 text-center text-xs text-slate-500">正在检测 443 端口占用与 Stream 配置...</div>;
  }

  if (!config) return null;

  const hasConflict = conflictSites.length > 0 || openrestyPortConflict || !config.nginxStreamIncludeOk;

  return (
    <div className="space-y-4">
      {/* Header Banner */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <Layers className="w-4 h-4 text-blue-600 dark:text-blue-400" />
            <span className="text-sm font-semibold text-slate-900 dark:text-white">
              共用443端口
            </span>
            <label className="inline-flex items-center gap-1.5 text-xs cursor-pointer ml-1">
              <input
                type="checkbox"
                checked={config.enabled}
                onChange={(e) => setConfig({ ...config, enabled: e.target.checked })}
                className="rounded border-slate-300"
              />
              <span className={config.enabled ? 'text-emerald-600 dark:text-emerald-400 font-medium' : 'text-slate-400'}>
                {config.enabled ? '已启用' : '未启用'}
              </span>
            </label>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            基于 <code className="font-mono text-[11px] bg-slate-100 dark:bg-slate-800 px-1 rounded">ssl_preread on</code> 只读 SNI 不解密 TLS，将不同域名分发给后端服务，最后 <code className="font-mono text-[11px]">default</code> 兜底转发给 HTTP 模块（默认 <code className="font-mono text-[11px]">127.0.0.1:{config.defaultPort}</code>）。
          </p>
          <div className="text-[11px] font-mono text-slate-400">
            当前文件：{config.enabled ? config.confPath : `${config.confPath}.disabled`}（启用写入 .conf 由 stream.d/*.conf 加载；未启用重命名为 .conf.disabled 自动跳过）
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => void loadConfig()}
            className="h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 text-xs inline-flex items-center gap-1 hover:bg-slate-50 dark:hover:bg-slate-800"
          >
            <RefreshCw className="w-3.5 h-3.5" /> 重新检测
          </button>
          {onOpenFloatingFiles && (
            <button
              type="button"
              onClick={() => {
                const targetFile = config.enabled ? config.confPath : `${config.confPath}.disabled`;
                const dir = config.confPath.slice(0, config.confPath.lastIndexOf('/')) || '/opt/netpulse/data/openresty/conf/stream.d';
                onOpenFloatingFiles(dir, targetFile);
              }}
              className="h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 text-xs inline-flex items-center gap-1 hover:bg-slate-50 dark:hover:bg-slate-800"
            >
              <FileCode2 className="w-3.5 h-3.5" /> 编辑 {config.enabled ? '443-sni.conf' : '443-sni.conf.disabled'}
            </button>
          )}
          <button
            type="button"
            disabled={busy === 'save'}
            onClick={() => void handleSave(false, true)}
            className="h-8 px-3.5 rounded-md bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium inline-flex items-center gap-1.5"
          >
            <Save className="w-3.5 h-3.5" /> {busy === 'save' ? '保存中...' : '保存并热重载'}
          </button>
        </div>
      </div>

      {/* Auto Check & One-Click Port Migration Banner */}
      {hasConflict ? (
        <div className="rounded-xl border border-amber-300 dark:border-amber-800/80 bg-amber-50 dark:bg-amber-950/30 p-4 flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <AlertTriangle className="w-5 h-5 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
            <div className="space-y-1 text-xs">
              <div className="font-semibold text-amber-900 dark:text-amber-200">
                自动检测发现以下配置冲突，推荐一键迁移修复：
              </div>
              <ul className="space-y-0.5 text-amber-800 dark:text-amber-300">
                {!config.nginxStreamIncludeOk && (
                  <li>• <code className="font-mono">nginx.conf</code> 尚未加载 <code className="font-mono">stream.d/*.conf</code>（保存时将自动注入优化版 stream 块）</li>
                )}
                {openrestyPortConflict && (
                  <li>• OpenResty 默认 HTTPS 监听端口当前为 <code className="font-mono">:{config.listenPort}</code>，会与 Stream 抢占端口</li>
                )}
                {conflictSites.length > 0 && (
                  <li>
                    • 检测到 <strong>{conflictSites.length}</strong> 个网站正在直接监听 <code className="font-mono">:{config.listenPort}</code>：
                    <span className="font-mono ml-1">{conflictSites.map((s) => s.primaryDomain).join(', ')}</span>
                  </li>
                )}
              </ul>
            </div>
          </div>
          <button
            type="button"
            disabled={busy === 'migrate'}
            onClick={() => void handleSave(true, true)}
            className="h-9 px-4 rounded-md bg-amber-600 hover:bg-amber-500 text-white text-xs font-medium inline-flex items-center gap-1.5 shrink-0"
          >
            <Wand2 className="w-3.5 h-3.5" />
            {busy === 'migrate'
              ? '自动迁移中...'
              : `一键迁移 :${config.listenPort} → :${config.defaultPort} 并启用分流`}
          </button>
        </div>
      ) : (
        <div className="rounded-lg border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50/70 dark:bg-emerald-950/30 px-4 py-2.5 flex items-center gap-2 text-xs text-emerald-700 dark:text-emerald-300">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>
            端口健康检查通过：<code className="font-mono">nginx.conf</code> 已加载 <code className="font-mono">stream.d/*.conf</code>，所有 HTTP/HTTPS 站点均已避开 <code className="font-mono">:{config.listenPort}</code> 冲突，兜底转发至 <code className="font-mono">{config.defaultTarget}</code>。
          </span>
        </div>
      )}

      {/* Main Split Grid: Visual Rules Editor + Live Config Preview */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* Left: Visual SNI Node Editor */}
        <div className="xl:col-span-7 space-y-4">
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
                <Globe className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                SNI 分流节点列表
              </h3>
              <span className="text-[11px] text-slate-400">按顺序匹配域名，未命中走最下方 default 兜底</span>
            </div>

            {/* Special Top Rule: Empty SNI */}
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-950/60 p-3 flex flex-wrap items-center justify-between gap-3 text-xs">
              <div className="flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-rose-500 shrink-0" />
                <span className="font-mono font-semibold text-slate-800 dark:text-slate-100">&quot;&quot; (无 SNI 探测)</span>
                <ArrowRight className="w-3.5 h-3.5 text-slate-400" />
                <code className="font-mono text-rose-600 dark:text-rose-400">{config.emptyTarget || '127.0.0.1:1'}</code>
              </div>
              <label className="inline-flex items-center gap-1.5 cursor-pointer text-slate-600 dark:text-slate-300">
                <input
                  type="checkbox"
                  checked={config.rejectEmptySni}
                  onChange={(e) => setConfig({ ...config, rejectEmptySni: e.target.checked })}
                />
                直接拒绝无 SNI 连接
              </label>
            </div>

            {/* Custom SNI Domain Rules */}
            <div className="space-y-2">
              {config.rules.map((rule) => (
                <div
                  key={rule.id}
                  className="rounded-lg border border-slate-200 dark:border-slate-800 p-2.5 flex flex-col sm:flex-row sm:items-center gap-2 text-xs"
                >
                  <input
                    type="checkbox"
                    checked={rule.enabled}
                    onChange={(e) => updateRule(rule.id, { enabled: e.target.checked })}
                    className="shrink-0"
                    title="启用/停用"
                  />
                  <input
                    value={rule.domain}
                    onChange={(e) => updateRule(rule.id, { domain: e.target.value })}
                    placeholder="域名，如 us2.wimotek.com"
                    className="flex-1 h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
                  />
                  <ArrowRight className="w-3.5 h-3.5 text-slate-400 hidden sm:block shrink-0" />
                  <input
                    value={rule.target}
                    onChange={(e) => updateRule(rule.id, { target: e.target.value })}
                    placeholder="127.0.0.1:8443"
                    className="w-full sm:w-36 h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
                  />
                  <input
                    value={rule.remark || ''}
                    onChange={(e) => updateRule(rule.id, { remark: e.target.value })}
                    placeholder="备注（如 服务A）"
                    className="w-full sm:w-28 h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
                  />
                  <button
                    type="button"
                    onClick={() => removeRule(rule.id)}
                    className="p-1.5 rounded border border-slate-200 dark:border-slate-700 text-rose-600 hover:bg-rose-50 dark:hover:bg-rose-950/30 self-end sm:self-center shrink-0"
                    title="删除节点"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              ))}
            </div>

            {/* Add New SNI Node Row */}
            <div className="rounded-lg border border-dashed border-blue-300 dark:border-blue-800/80 bg-blue-50/40 dark:bg-blue-950/20 p-2.5 flex flex-col sm:flex-row sm:items-center gap-2 text-xs">
              <input
                value={newRule.domain}
                onChange={(e) => setNewRule({ ...newRule, domain: e.target.value })}
                placeholder="新增 SNI 域名，如 ntfy.wimotek.com"
                className="flex-1 h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 font-mono"
              />
              <input
                value={newRule.target}
                onChange={(e) => setNewRule({ ...newRule, target: e.target.value })}
                placeholder="127.0.0.1:8443"
                className="w-full sm:w-36 h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 font-mono"
              />
              <input
                value={newRule.remark}
                onChange={(e) => setNewRule({ ...newRule, remark: e.target.value })}
                placeholder="备注"
                className="w-full sm:w-28 h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900"
              />
              <button
                type="button"
                onClick={handleAddRule}
                className="h-8 px-3 rounded bg-blue-600 hover:bg-blue-500 text-white font-medium inline-flex items-center justify-center gap-1 shrink-0"
              >
                <Plus className="w-3.5 h-3.5" /> 添加节点
              </button>
            </div>

            {/* Fixed Bottom Rule: Default Fallback to HTTP Module */}
            <div className="rounded-lg border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50/50 dark:bg-emerald-950/20 p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono font-semibold text-emerald-800 dark:text-emerald-200">
                  default (兜底交给 HTTP 模块)
                </span>
                <ArrowRight className="w-3.5 h-3.5 text-emerald-500" />
                <span className="text-slate-500">127.0.0.1:</span>
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={config.defaultPort}
                  onChange={(e) => handleDefaultPortChange(Number(e.target.value))}
                  className="w-20 h-7 px-2 rounded border border-emerald-300 dark:border-emerald-800 bg-white dark:bg-slate-900 font-mono"
                />
              </div>
              <span className="text-[11px] text-emerald-700 dark:text-emerald-300">
                所有常规 HTTPS 网站自动迁至此端口
              </span>
            </div>
          </div>

          {/* Listen & Timeout Parameters */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
            <div>
              <label className="block text-slate-500 mb-1">入口共享端口</label>
              <input
                type="number"
                value={config.listenPort}
                onChange={(e) => setConfig({ ...config, listenPort: Number(e.target.value) || 443 })}
                className="w-full h-8 px-2 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
              />
            </div>
            <div>
              <label className="block text-slate-500 mb-1">proxy_timeout</label>
              <input
                value={config.proxyTimeout}
                onChange={(e) => setConfig({ ...config, proxyTimeout: e.target.value })}
                className="w-full h-8 px-2 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
              />
            </div>
            <div>
              <label className="block text-slate-500 mb-1">connect_timeout</label>
              <input
                value={config.proxyConnectTimeout}
                onChange={(e) => setConfig({ ...config, proxyConnectTimeout: e.target.value })}
                className="w-full h-8 px-2 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
              />
            </div>
            <div className="flex flex-col justify-end gap-1.5 pb-0.5">
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={config.ipv6}
                  onChange={(e) => setConfig({ ...config, ipv6: e.target.checked })}
                />
                监听 IPv6 [::]
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={config.reuseport}
                  onChange={(e) => setConfig({ ...config, reuseport: e.target.checked })}
                />
                开启 reuseport
              </label>
            </div>
          </div>
        </div>

        {/* Right: Live 443-sni.conf Preview */}
        <div className="xl:col-span-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden flex flex-col">
          <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2">
            <span className="text-xs font-semibold font-mono text-slate-700 dark:text-slate-200">
              实时预览 · stream.d/443-sni.conf
            </span>
            <button
              type="button"
              onClick={copyConf}
              className="h-7 px-2.5 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-[11px] inline-flex items-center gap-1"
            >
              <Copy className="w-3 h-3" /> 复制
            </button>
          </div>
          <pre className="flex-1 p-4 bg-slate-950 text-emerald-300 font-mono text-[11px] leading-relaxed overflow-auto">
            {renderedPreview}
          </pre>
        </div>
      </div>
    </div>
  );
};

interface NginxTunerPanelProps {
  nodeId: string;
  openresty: OpenRestyStatus | null;
  onNotify: (type: 'success' | 'error' | 'info', msg: string) => void;
  onChanged: () => Promise<void> | void;
}

export const NginxTunerPanel: React.FC<NginxTunerPanelProps> = ({
  nodeId,
  openresty,
  onNotify,
  onChanged,
}) => {
  const baseDir = openresty?.baseDir || openresty?.paths?.baseDir || '/opt/netpulse/data/openresty';
  const mainConfPath = openresty?.paths?.mainConfFile || `${baseDir}/conf/nginx.conf`;
  const [content, setContent] = useState('');
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);

  const loadConf = useCallback(async () => {
    setLoading(true);
    try {
      const res = await apiRequest<{ content: string }>(
        `/api/panel/files/content?nodeId=${encodeURIComponent(nodeId)}&path=${encodeURIComponent(mainConfPath)}`
      );
      setContent(res.content || OPTIMIZED_MAIN_NGINX_CONF);
    } catch {
      setContent(OPTIMIZED_MAIN_NGINX_CONF);
    } finally {
      setLoading(false);
    }
  }, [nodeId, mainConfPath]);

  useEffect(() => {
    void loadConf();
  }, [loadConf]);

  const handleSaveAndReload = async () => {
    setBusy('save');
    try {
      await apiRequest('/api/panel/files/content', {
        method: 'PUT',
        body: JSON.stringify({ nodeId, path: mainConfPath, content }),
      });
      await apiRequest(`/api/panel/openresty/reload?nodeId=${encodeURIComponent(nodeId)}`, {
        method: 'POST',
        body: JSON.stringify({ nodeId }),
      });
      onNotify('success', '已保存优化版 nginx.conf 并通过语法校验热重载');
      await onChanged();
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : '保存 nginx.conf 失败');
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
      <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
            <FileCode2 className="w-4 h-4 text-blue-600 dark:text-blue-400" />
            默认 nginx.conf 调优模板（融合 1Panel 最佳实践）
          </h3>
          <p className="text-[11px] text-slate-500 mt-0.5 font-mono">
            {mainConfPath} · 已集成 epoll / rlimit 51200 / Gzip 5级 / keepalive 5000 / limit_conn_zone / stream.d/*.conf
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => {
              setContent(OPTIMIZED_MAIN_NGINX_CONF);
              onNotify('info', '已填充推荐的优化版 nginx.conf，请确认后点击「保存并热重载」');
            }}
            className="h-8 px-3 rounded-md border border-indigo-200 dark:border-indigo-800 text-indigo-600 dark:text-indigo-400 hover:bg-indigo-50 dark:hover:bg-indigo-950/40 text-xs font-medium inline-flex items-center gap-1"
          >
            <Wand2 className="w-3.5 h-3.5" /> 一键套用优化模板
          </button>
          <button
            type="button"
            onClick={() => void loadConf()}
            disabled={loading}
            className="h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 text-xs inline-flex items-center gap-1"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} /> 重置
          </button>
          <button
            type="button"
            disabled={busy === 'save'}
            onClick={() => void handleSaveAndReload()}
            className="h-8 px-3.5 rounded-md bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium inline-flex items-center gap-1.5"
          >
            <RotateCw className={`w-3.5 h-3.5 ${busy === 'save' ? 'animate-spin' : ''}`} /> 保存并热重载
          </button>
        </div>
      </div>
      <textarea
        value={content}
        onChange={(e) => setContent(e.target.value)}
        spellCheck={false}
        rows={26}
        className="w-full p-4 bg-slate-950 text-slate-100 font-mono text-xs leading-relaxed focus:outline-none"
      />
    </div>
  );
};
