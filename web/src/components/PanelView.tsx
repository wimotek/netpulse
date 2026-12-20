import React, { useEffect, useState, useCallback } from 'react';
import {
  Server,
  Globe,
  Box,
  Shield,
  Database,
  Store,
  RefreshCw,
  Play,
  Square,
  RotateCw,
  Trash2,
  Plus,
  Network,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import type {
  AppStoreTemplate,
  DockerContainerItem,
  OpenRestyStatus,
  PanelDatabaseItem,
  PanelNode,
  PanelSystemMetrics,
  PanelWebsite,
  SslCertificateItem,
} from '../types';

type PanelTab = 'openresty' | 'docker' | 'ssl' | 'databases' | 'appstore';

export const PanelView: React.FC = () => {
  const [nodes, setNodes] = useState<PanelNode[]>([{ id: 'local', name: '本机宿主机 (local)', type: 'local', online: true }]);
  const [nodeId, setNodeId] = useState('local');
  const [tab, setTab] = useState<PanelTab>('openresty');
  const [metrics, setMetrics] = useState<PanelSystemMetrics | null>(null);
  const [openresty, setOpenresty] = useState<OpenRestyStatus | null>(null);
  const [websites, setWebsites] = useState<PanelWebsite[]>([]);
  const [containers, setContainers] = useState<DockerContainerItem[]>([]);
  const [certs, setCerts] = useState<SslCertificateItem[]>([]);
  const [databases, setDatabases] = useState<PanelDatabaseItem[]>([]);
  const [apps, setApps] = useState<AppStoreTemplate[]>([]);
  const [loading, setLoading] = useState(true);
  const [feedback, setFeedback] = useState('');

  const [newSite, setNewSite] = useState({
    primaryDomain: '',
    type: 'proxy' as 'proxy' | 'static' | 'redirect',
    proxyPass: 'http://127.0.0.1:8080',
    redirectUrl: 'https://example.com',
    httpPort: 80,
    httpsEnabled: false,
    httpsPort: 443,
  });

  const loadAll = useCallback(async (targetNode: string) => {
    setLoading(true);
    const q = `?nodeId=${encodeURIComponent(targetNode)}`;
    try {
      const [nRes, mRes, oRes, wRes, cRes, sRes, dRes, aRes] = await Promise.all([
        apiRequest<{ nodes?: PanelNode[] }>('/api/panel/nodes').catch(() => ({ nodes: [] })),
        apiRequest<{ metrics?: PanelSystemMetrics }>(`/api/panel/system${q}`).catch(() => ({ metrics: undefined })),
        apiRequest<{ status?: OpenRestyStatus }>(`/api/panel/openresty${q}`).catch(() => ({ status: undefined })),
        apiRequest<{ websites?: PanelWebsite[] }>(`/api/panel/websites${q}`).catch(() => ({ websites: [] })),
        apiRequest<{ containers?: DockerContainerItem[] }>(`/api/panel/docker/containers${q}`).catch(() => ({ containers: [] })),
        apiRequest<{ certificates?: SslCertificateItem[] }>('/api/panel/ssl/certificates').catch(() => ({ certificates: [] })),
        apiRequest<{ databases?: PanelDatabaseItem[] }>('/api/panel/databases').catch(() => ({ databases: [] })),
        apiRequest<{ templates?: AppStoreTemplate[] }>('/api/panel/appstore').catch(() => ({ templates: [] })),
      ]);
      if (nRes.nodes && nRes.nodes.length > 0) setNodes(nRes.nodes);
      setMetrics(mRes.metrics || null);
      setOpenresty(oRes.status || null);
      setWebsites(wRes.websites || []);
      setContainers(cRes.containers || []);
      setCerts(sRes.certificates || []);
      setDatabases(dRes.databases || []);
      setApps(aRes.templates || []);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll(nodeId);
  }, [nodeId, loadAll]);

  const initOpenResty = async () => {
    setFeedback('正在以 Host 网络模式初始化并启动 OpenResty...');
    try {
      await apiRequest('/api/panel/openresty/init', {
        method: 'POST',
        body: JSON.stringify({ nodeId, startNow: true }),
      });
      setFeedback('OpenResty (network_mode: host) 初始化并启动成功');
      await loadAll(nodeId);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '初始化 OpenResty 失败');
    }
  };

  const reloadOpenResty = async () => {
    setFeedback('正在校验 Nginx 配置并热重载 OpenResty...');
    try {
      const res = await apiRequest<{ message?: string }>('/api/panel/openresty/reload', {
        method: 'POST',
        body: JSON.stringify({ nodeId }),
      });
      setFeedback(res.message || 'OpenResty 热重载完成');
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '重载失败');
    }
  };

  const createWebsite = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newSite.primaryDomain.trim()) return;
    try {
      await apiRequest('/api/panel/websites', {
        method: 'POST',
        body: JSON.stringify({ ...newSite, nodeId }),
      });
      setNewSite({ ...newSite, primaryDomain: '' });
      setFeedback('站点已创建并应用至 OpenResty');
      await loadAll(nodeId);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '创建站点失败');
    }
  };

  const containerAction = async (id: string, action: 'start' | 'stop' | 'restart' | 'remove') => {
    setFeedback(`正在执行容器 ${action}...`);
    try {
      await apiRequest(`/api/panel/docker/containers/${encodeURIComponent(id)}/${action}?nodeId=${encodeURIComponent(nodeId)}`, {
        method: 'POST',
        body: JSON.stringify({ nodeId }),
      });
      setFeedback(`容器 ${action} 已完成`);
      await loadAll(nodeId);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '容器操作失败');
    }
  };

  const deployAppTemplate = async (app: AppStoreTemplate) => {
    setFeedback(`正在部署应用 ${app.name}...`);
    try {
      await apiRequest('/api/panel/stacks', {
        method: 'POST',
        body: JSON.stringify({
          nodeId,
          name: app.defaultName,
          composeYaml: app.composeTemplate,
          deployNow: true,
        }),
      });
      setFeedback(`应用 ${app.name} 已提交 Compose 部署`);
      await loadAll(nodeId);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '应用部署失败');
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight">主机运维面板</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            管理宿主机 Docker 容器、Host 网络模式 OpenResty 反向代理、SSL/ACME 证书与数据库
          </p>
        </div>
        <div className="flex items-center gap-2">
          <select
            value={nodeId}
            onChange={(e) => setNodeId(e.target.value)}
            className="h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-xs font-medium"
          >
            {nodes.map((n) => (
              <option key={n.id} value={n.id}>{n.name}</option>
            ))}
          </select>
          <button
            type="button"
            onClick={() => void loadAll(nodeId)}
            disabled={loading}
            className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium inline-flex items-center gap-1.5"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            刷新
          </button>
        </div>
      </div>

      {feedback && (
        <div className="rounded-md border border-blue-200 dark:border-blue-900/60 bg-blue-50 dark:bg-blue-950/30 px-3.5 py-2 text-xs text-blue-800 dark:text-blue-200 flex items-center justify-between">
          <span>{feedback}</span>
          <button type="button" onClick={() => setFeedback('')} className="hover:underline">关闭</button>
        </div>
      )}

      {/* System Metrics Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">CPU 使用率</div>
          <div className="text-xl font-semibold tabular-nums mt-1">
            {metrics ? `${metrics.cpuUsagePercent.toFixed(1)}%` : '-'}
          </div>
          <div className="text-[11px] text-slate-400 font-mono mt-1">
            {metrics ? `${metrics.cpuCores} Cores · ${metrics.arch}` : '等待采集'}
          </div>
        </div>
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">内存使用</div>
          <div className="text-xl font-semibold tabular-nums mt-1">
            {metrics ? `${metrics.memPercent.toFixed(1)}%` : '-'}
          </div>
          <div className="text-[11px] text-slate-400 font-mono tabular-nums mt-1">
            {metrics ? `${metrics.memUsedMb} / ${metrics.memTotalMb} MB` : '-'}
          </div>
        </div>
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">根分区磁盘</div>
          <div className="text-xl font-semibold tabular-nums mt-1">
            {metrics ? `${metrics.diskPercent.toFixed(1)}%` : '-'}
          </div>
          <div className="text-[11px] text-slate-400 font-mono tabular-nums mt-1">
            {metrics ? `${metrics.diskUsedGb} / ${metrics.diskTotalGb} GB` : '-'}
          </div>
        </div>
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">宿主机 Docker 引擎</div>
          <div className="text-sm font-semibold mt-1.5 flex items-center gap-1.5">
            <span className={`w-2 h-2 rounded-full ${metrics?.dockerAvailable ? 'bg-emerald-500' : 'bg-amber-500'}`} />
            {metrics?.dockerAvailable ? '已连接宿主机守护进程' : '未检测到 Docker Socket'}
          </div>
          <div className="text-[11px] text-slate-400 font-mono mt-1 truncate">
            {metrics?.dockerVersion || '/var/run/docker.sock'}
          </div>
        </div>
      </div>

      {/* Sub-tabs */}
      <div className="border-b border-slate-200 dark:border-slate-800 flex items-center gap-5 text-xs font-medium overflow-x-auto">
        {([
          { id: 'openresty', label: `OpenResty 站点 (${websites.length})`, icon: Globe },
          { id: 'docker', label: `Docker 容器 (${containers.length})`, icon: Box },
          { id: 'ssl', label: `SSL 证书 (${certs.length})`, icon: Shield },
          { id: 'databases', label: `数据库 (${databases.length})`, icon: Database },
          { id: 'appstore', label: `应用商店 (${apps.length})`, icon: Store },
        ] as const).map(({ id, label, icon: Icon }) => (
          <button
            key={id}
            type="button"
            onClick={() => setTab(id)}
            className={`pb-2.5 border-b-2 inline-flex items-center gap-1.5 whitespace-nowrap transition-colors ${
              tab === id
                ? 'border-blue-600 text-blue-600 dark:text-blue-400'
                : 'border-transparent text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
            }`}
          >
            <Icon className="w-3.5 h-3.5" />
            {label}
          </button>
        ))}
      </div>

      {tab === 'openresty' && (
        <div className="space-y-4">
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 flex flex-wrap items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="flex items-center gap-2">
                <Server className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                <span className="font-semibold text-sm">OpenResty 网关引擎</span>
                <span className="text-xs font-mono text-emerald-600 dark:text-emerald-400 flex items-center gap-1">
                  <Network className="w-3.5 h-3.5" />
                  network_mode: host
                </span>
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400 font-mono">
                状态: {openresty?.running ? '运行中' : openresty?.installed ? '已安装未启动' : '未初始化'} · 目录: {openresty?.baseDir || '/opt/netpulse-openresty'} · 监听: {openresty?.httpPort || 80}/{openresty?.httpsPort || 443}
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => void initOpenResty()}
                className="h-8 px-3 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium"
              >
                初始化 / 启动 OpenResty (Host)
              </button>
              <button
                type="button"
                onClick={() => void reloadOpenResty()}
                className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium"
              >
                校验并重载配置
              </button>
            </div>
          </div>

          <form onSubmit={createWebsite} className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 grid grid-cols-1 md:grid-cols-6 gap-2.5">
            <input
              placeholder="主域名 (app.example.com)"
              value={newSite.primaryDomain}
              onChange={(e) => setNewSite({ ...newSite, primaryDomain: e.target.value })}
              className="h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono md:col-span-2"
            />
            <select
              value={newSite.type}
              onChange={(e) => setNewSite({ ...newSite, type: e.target.value as 'proxy' | 'static' | 'redirect' })}
              className="h-9 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
            >
              <option value="proxy">反向代理 (Proxy)</option>
              <option value="static">静态站点 (Static)</option>
              <option value="redirect">重定向 (301/302)</option>
            </select>
            <input
              placeholder={newSite.type === 'redirect' ? '目标 URL' : '反代上游 (http://127.0.0.1:8080)'}
              value={newSite.type === 'redirect' ? newSite.redirectUrl : newSite.proxyPass}
              onChange={(e) =>
                setNewSite(
                  newSite.type === 'redirect'
                    ? { ...newSite, redirectUrl: e.target.value }
                    : { ...newSite, proxyPass: e.target.value }
                )
              }
              disabled={newSite.type === 'static'}
              className="h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono md:col-span-2 disabled:opacity-50"
            />
            <button type="submit" className="h-9 px-3 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center justify-center gap-1">
              <Plus className="w-3.5 h-3.5" /> 创建站点
            </button>
          </form>

          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800">
                <tr>
                  <th className="py-2.5 px-4 font-medium">域名</th>
                  <th className="py-2.5 px-4 font-medium">类型 / 上游</th>
                  <th className="py-2.5 px-4 font-medium">端口</th>
                  <th className="py-2.5 px-4 font-medium">状态</th>
                  <th className="py-2.5 px-4 font-medium text-right">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {websites.map((w) => (
                  <tr key={w.id}>
                    <td className="py-2.5 px-4 font-mono font-medium">{w.primaryDomain}</td>
                    <td className="py-2.5 px-4 font-mono text-slate-600 dark:text-slate-300">
                      {w.type} {w.proxyPass ? `→ ${w.proxyPass}` : w.redirectUrl ? `→ ${w.redirectUrl}` : ''}
                    </td>
                    <td className="py-2.5 px-4 font-mono tabular-nums">
                      {w.httpPort}{w.httpsEnabled ? ` / ${w.httpsPort} (HTTPS)` : ''}
                    </td>
                    <td className="py-2.5 px-4">
                      <span className="inline-flex items-center gap-1.5">
                        <span className={`w-1.5 h-1.5 rounded-full ${w.enabled ? 'bg-emerald-500' : 'bg-slate-400'}`} />
                        {w.enabled ? '已启用' : '已停用'}
                      </span>
                    </td>
                    <td className="py-2.5 px-4 text-right space-x-2">
                      <button
                        type="button"
                        onClick={async () => {
                          await apiRequest(`/api/panel/websites/${encodeURIComponent(w.id)}/toggle`, {
                            method: 'POST',
                            body: JSON.stringify({ enabled: !w.enabled }),
                          });
                          await loadAll(nodeId);
                        }}
                        className="text-blue-600 dark:text-blue-400 hover:underline"
                      >
                        {w.enabled ? '停用' : '启用'}
                      </button>
                      <button
                        type="button"
                        onClick={async () => {
                          await apiRequest(`/api/panel/websites/${encodeURIComponent(w.id)}`, { method: 'DELETE' });
                          await loadAll(nodeId);
                        }}
                        className="text-red-600 dark:text-red-400 hover:underline"
                      >
                        删除
                      </button>
                    </td>
                  </tr>
                ))}
                {websites.length === 0 && (
                  <tr><td colSpan={5} className="py-8 text-center text-slate-400">暂无 OpenResty 站点</td></tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'docker' && (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800">
              <tr>
                <th className="py-2.5 px-4 font-medium">容器名称</th>
                <th className="py-2.5 px-4 font-medium">镜像</th>
                <th className="py-2.5 px-4 font-medium">状态</th>
                <th className="py-2.5 px-4 font-medium">网络 / 端口</th>
                <th className="py-2.5 px-4 font-medium text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {containers.map((c) => (
                <tr key={c.id}>
                  <td className="py-2.5 px-4 font-mono font-medium">{c.name}</td>
                  <td className="py-2.5 px-4 font-mono text-slate-500 max-w-[220px] truncate">{c.image}</td>
                  <td className="py-2.5 px-4">
                    <span className="inline-flex items-center gap-1.5">
                      <span className={`w-1.5 h-1.5 rounded-full ${c.state === 'running' ? 'bg-emerald-500' : 'bg-slate-400'}`} />
                      {c.status}
                    </span>
                  </td>
                  <td className="py-2.5 px-4 font-mono text-slate-500 max-w-[200px] truncate">{c.ports || c.networks || '-'}</td>
                  <td className="py-2.5 px-4 text-right whitespace-nowrap space-x-1.5">
                    <button type="button" onClick={() => void containerAction(c.id, 'start')} title="启动" className="p-1 rounded hover:bg-slate-100 dark:hover:bg-slate-800 text-emerald-600"><Play className="w-3.5 h-3.5 inline" /></button>
                    <button type="button" onClick={() => void containerAction(c.id, 'stop')} title="停止" className="p-1 rounded hover:bg-slate-100 dark:hover:bg-slate-800 text-amber-600"><Square className="w-3.5 h-3.5 inline" /></button>
                    <button type="button" onClick={() => void containerAction(c.id, 'restart')} title="重启" className="p-1 rounded hover:bg-slate-100 dark:hover:bg-slate-800 text-blue-600"><RotateCw className="w-3.5 h-3.5 inline" /></button>
                    <button type="button" onClick={() => void containerAction(c.id, 'remove')} title="删除" className="p-1 rounded hover:bg-slate-100 dark:hover:bg-slate-800 text-red-600"><Trash2 className="w-3.5 h-3.5 inline" /></button>
                  </td>
                </tr>
              ))}
              {containers.length === 0 && (
                <tr><td colSpan={5} className="py-8 text-center text-slate-400">暂无宿主机容器记录</td></tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'ssl' && (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800">
              <tr>
                <th className="py-2.5 px-4 font-medium">证书域名</th>
                <th className="py-2.5 px-4 font-medium">签发机构</th>
                <th className="py-2.5 px-4 font-medium">剩余天数</th>
                <th className="py-2.5 px-4 font-medium">到期时间</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {certs.map((cert) => (
                <tr key={cert.id}>
                  <td className="py-2.5 px-4 font-mono font-medium">{(cert.domains || []).join(', ')}</td>
                  <td className="py-2.5 px-4">{cert.issuer || cert.provider || 'ACME'}</td>
                  <td className="py-2.5 px-4 font-mono tabular-nums">{cert.daysRemaining ?? '-'} 天</td>
                  <td className="py-2.5 px-4 font-mono text-slate-500">{cert.notAfter || '-'}</td>
                </tr>
              ))}
              {certs.length === 0 && (
                <tr><td colSpan={4} className="py-8 text-center text-slate-400">暂无托管 SSL 证书</td></tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'databases' && (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800">
              <tr>
                <th className="py-2.5 px-4 font-medium">连接名称</th>
                <th className="py-2.5 px-4 font-medium">引擎</th>
                <th className="py-2.5 px-4 font-medium">主机 / 端口</th>
                <th className="py-2.5 px-4 font-medium">状态</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {databases.map((db) => (
                <tr key={db.id}>
                  <td className="py-2.5 px-4 font-medium">{db.name}</td>
                  <td className="py-2.5 px-4 font-mono uppercase">{db.engine}</td>
                  <td className="py-2.5 px-4 font-mono">{db.host}:{db.port}</td>
                  <td className="py-2.5 px-4">{db.status || '就绪'}</td>
                </tr>
              ))}
              {databases.length === 0 && (
                <tr><td colSpan={4} className="py-8 text-center text-slate-400">暂无纳管数据库实例</td></tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'appstore' && (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {apps.map((app) => (
            <div key={app.id} className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 flex flex-col justify-between gap-3">
              <div>
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-sm">{app.name}</span>
                  <span className="text-[11px] font-mono text-slate-500">{app.defaultPort}</span>
                </div>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-1.5 leading-relaxed">{app.description}</p>
                <div className="mt-2.5 text-[11px] font-mono text-slate-400 truncate">
                  {app.image} · {app.singleMountSummary}
                </div>
              </div>
              <button
                type="button"
                onClick={() => void deployAppTemplate(app)}
                className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium"
              >
                一键部署 Compose
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
