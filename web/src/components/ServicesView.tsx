import React, { useEffect, useState, useCallback, useMemo } from 'react';
import {
  Cpu,
  HardDrive,
  Network,
  Shield,
  Cog,
  RefreshCw,
  Play,
  Square,
  RotateCw,
  Search,
  Activity,
  Plus,
  Trash2,
  Power,
  ShieldCheck,
  ShieldOff,
  X,
  AlertTriangle,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import type {
  FirewallRuleItem,
  FirewallStatus,
  PanelNode,
  PanelSystemMetrics,
  PortEntryItem,
  ServiceEntryItem,
} from '../types';

interface ServicesViewProps {
  nodeId: string;
  nodes: PanelNode[];
  onChangeNode: (id: string) => void;
}

function fmtBytesGB(b?: number): string {
  if (!b || b <= 0) return '0 GB';
  return `${(b / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function fmtUptime(sec?: number): string {
  if (!sec || sec <= 0) return '-';
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  if (d > 0) return `${d} 天 ${h} 小时 ${m} 分`;
  return `${h} 小时 ${m} 分`;
}

const FIREWALL_PRESETS = [
  { label: 'SSH (22/tcp)', port: '22', protocol: 'tcp', action: 'allow', comment: 'SSH' },
  { label: 'HTTP (80/tcp)', port: '80', protocol: 'tcp', action: 'allow', comment: 'HTTP' },
  { label: 'HTTPS (443/tcp)', port: '443', protocol: 'tcp', action: 'allow', comment: 'HTTPS' },
  { label: 'NetPulse (3000/tcp)', port: '3000', protocol: 'tcp', action: 'allow', comment: 'NetPulse' },
  { label: 'HTTPS 3443/tcp', port: '3443', protocol: 'tcp', action: 'allow', comment: 'NetPulse HTTPS' },
] as const;

export const ServicesView: React.FC<ServicesViewProps> = ({ nodeId, nodes, onChangeNode }) => {
  const [tab, setTab] = useState<'host' | 'systemd' | 'ports' | 'firewall'>('host');
  const [metrics, setMetrics] = useState<PanelSystemMetrics | null>(null);
  const [services, setServices] = useState<ServiceEntryItem[]>([]);
  const [ports, setPorts] = useState<PortEntryItem[]>([]);
  const [systemdAvailable, setSystemdAvailable] = useState(false);
  const [firewall, setFirewall] = useState<FirewallStatus | null>(null);
  const [search, setSearch] = useState('');
  const [fwSearch, setFwSearch] = useState('');
  const [loading, setLoading] = useState(true);
  const [fwBusy, setFwBusy] = useState(false);
  const [feedback, setFeedback] = useState('');
  const [confirmToggleEnable, setConfirmToggleEnable] = useState<boolean | null>(null);
  const [ruleModalOpen, setRuleModalOpen] = useState(false);
  const [ruleForm, setRuleForm] = useState({
    port: '',
    protocol: 'tcp',
    action: 'allow',
    source: '',
    comment: '',
  });

  const loadAll = useCallback(async (targetNode: string) => {
    setLoading(true);
    const q = `?nodeId=${encodeURIComponent(targetNode)}`;
    try {
      const [mRes, sRes, fRes] = await Promise.all([
        apiRequest<{ metrics?: PanelSystemMetrics }>(`/api/panel/system${q}`).catch(() => ({ metrics: undefined })),
        apiRequest<{ services?: ServiceEntryItem[]; ports?: PortEntryItem[]; systemdAvailable?: boolean }>(`/api/panel/services${q}`).catch(() => ({
          services: [],
          ports: [],
          systemdAvailable: false,
        })),
        apiRequest<{ firewall?: FirewallStatus }>(`/api/panel/firewall${q}`).catch(() => ({ firewall: undefined })),
      ]);
      setMetrics(mRes.metrics || null);
      setServices(sRes.services || []);
      setPorts(sRes.ports || []);
      setSystemdAvailable(Boolean(sRes.systemdAvailable));
      setFirewall(fRes.firewall || null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll(nodeId);
  }, [nodeId, loadAll]);

  const runServiceAction = async (name: string, action: 'start' | 'stop' | 'restart') => {
    setFeedback(`正在对服务 ${name} 执行 ${action}...`);
    try {
      await apiRequest(`/api/panel/services/${encodeURIComponent(name)}/${action}?nodeId=${encodeURIComponent(nodeId)}`, {
        method: 'POST',
        body: '{}',
      });
      setFeedback(`服务 ${name} 已执行 ${action}`);
      await loadAll(nodeId);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '操作服务失败');
    }
  };

  const toggleFirewall = async (enable: boolean) => {
    setFwBusy(true);
    setConfirmToggleEnable(null);
    setFeedback(enable ? '正在启用宿主机防火墙...' : '正在停用宿主机防火墙...');
    try {
      const res = await apiRequest<{ firewall?: FirewallStatus; output?: string }>('/api/panel/firewall/toggle', {
        method: 'POST',
        body: JSON.stringify({ nodeId, enable }),
      });
      if (res.firewall) setFirewall(res.firewall);
      setFeedback(enable ? `防火墙已启用${res.output ? ` (${res.output})` : ''}` : `防火墙已停用${res.output ? ` (${res.output})` : ''}`);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '切换防火墙状态失败');
    } finally {
      setFwBusy(false);
    }
  };

  const reloadFirewall = async () => {
    setFwBusy(true);
    setFeedback('正在重载防火墙规则...');
    try {
      const res = await apiRequest<{ firewall?: FirewallStatus; output?: string }>('/api/panel/firewall/reload', {
        method: 'POST',
        body: JSON.stringify({ nodeId }),
      });
      if (res.firewall) setFirewall(res.firewall);
      setFeedback(`防火墙规则已重载${res.output ? ` (${res.output})` : ''}`);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '重载防火墙失败');
    } finally {
      setFwBusy(false);
    }
  };

  const addFirewallRule = async (payload: { port: string; protocol: string; action: string; source?: string; comment?: string }) => {
    if (!payload.port.trim()) {
      setFeedback('请填写端口号或端口范围（如 8080 或 8000:8100）');
      return;
    }
    setFwBusy(true);
    try {
      const res = await apiRequest<{ firewall?: FirewallStatus; output?: string }>('/api/panel/firewall/rules', {
        method: 'POST',
        body: JSON.stringify({
          nodeId,
          port: payload.port.trim(),
          protocol: payload.protocol,
          action: payload.action,
          source: (payload.source || '').trim(),
          comment: (payload.comment || '').trim(),
        }),
      });
      if (res.firewall) setFirewall(res.firewall);
      setRuleModalOpen(false);
      setRuleForm({ port: '', protocol: 'tcp', action: 'allow', source: '', comment: '' });
      setFeedback(`防火墙规则已生效：${payload.action.toUpperCase()} ${payload.port}/${payload.protocol}`);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '添加防火墙规则失败');
    } finally {
      setFwBusy(false);
    }
  };

  const deleteFirewallRule = async (rule: FirewallRuleItem) => {
    setFwBusy(true);
    try {
      const res = await apiRequest<{ firewall?: FirewallStatus; output?: string }>('/api/panel/firewall/rules/delete', {
        method: 'POST',
        body: JSON.stringify({
          nodeId,
          id: rule.id,
          number: rule.number || 0,
          port: rule.port,
          protocol: rule.protocol,
          action: rule.action,
          source: rule.source === 'Anywhere' ? '' : rule.source,
        }),
      });
      if (res.firewall) setFirewall(res.firewall);
      setFeedback(`已删除防火墙规则：${rule.port}/${rule.protocol}`);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '删除防火墙规则失败');
    } finally {
      setFwBusy(false);
    }
  };

  const memPct = useMemo(() => {
    if (!metrics) return 0;
    if (typeof metrics.memPercent === 'number') return metrics.memPercent;
    if (metrics.memTotalBytes && metrics.memTotalBytes > 0 && metrics.memUsedBytes) {
      return (metrics.memUsedBytes / metrics.memTotalBytes) * 100;
    }
    return 0;
  }, [metrics]);

  const filteredServices = useMemo(() => {
    const kw = search.trim().toLowerCase();
    if (!kw) return services;
    return services.filter(
      (s) => s.name.toLowerCase().includes(kw) || s.description.toLowerCase().includes(kw)
    );
  }, [services, search]);

  const filteredPorts = useMemo(() => {
    const kw = search.trim().toLowerCase();
    if (!kw) return ports;
    return ports.filter(
      (p) =>
        p.port.toLowerCase().includes(kw) ||
        p.process.toLowerCase().includes(kw) ||
        p.localAddress.toLowerCase().includes(kw)
    );
  }, [ports, search]);

  const parsedFirewallRules = useMemo(() => firewall?.parsedRules || [], [firewall]);

  const filteredFirewallRules = useMemo(() => {
    const kw = fwSearch.trim().toLowerCase();
    if (!kw) return parsedFirewallRules;
    return parsedFirewallRules.filter((r) =>
      `${r.port} ${r.protocol} ${r.action} ${r.source} ${r.comment || ''} ${r.raw || ''}`.toLowerCase().includes(kw)
    );
  }, [parsedFirewallRules, fwSearch]);

  const hasSshAllowRule = useMemo(
    () => parsedFirewallRules.some((r) => (r.port === '22' || r.port.startsWith('22')) && r.action === 'allow'),
    [parsedFirewallRules]
  );

  const fwEditable = firewall?.backend === 'ufw' || firewall?.backend === 'firewalld';

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight">系统服务、端口与防火墙管理</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            宿主机 CPU/内存/磁盘/网卡监控、Systemd 服务启停、监听端口一键放行/封禁及 UFW / firewalld 规则管理
          </p>
        </div>
        <div className="flex items-center gap-2">
          <select
            value={nodeId}
            onChange={(e) => onChangeNode(e.target.value)}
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
        <div className="rounded-md border border-blue-200 dark:border-blue-900/60 bg-blue-50 dark:bg-blue-950/30 px-3.5 py-2 text-xs text-blue-800 dark:text-blue-200 flex items-center justify-between gap-3">
          <span>{feedback}</span>
          <button type="button" onClick={() => setFeedback('')} className="hover:underline shrink-0">关闭</button>
        </div>
      )}

      <div className="border-b border-slate-200 dark:border-slate-800 flex items-center gap-5 text-xs font-medium overflow-x-auto">
        {([
          { id: 'host', label: '宿主机指标与进程', icon: Cpu },
          { id: 'systemd', label: `Systemd 服务 (${services.length})`, icon: Cog },
          { id: 'ports', label: `监听端口 (${ports.length})`, icon: Network },
          { id: 'firewall', label: `防火墙管理 (${parsedFirewallRules.length})`, icon: Shield },
        ] as const).map(({ id, label, icon: Icon }) => (
          <button
            key={id}
            type="button"
            onClick={() => setTab(id)}
            className={`pb-2.5 border-b-2 inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors ${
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

      {tab === 'host' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
              <div className="text-xs text-slate-500">CPU 使用率</div>
              <div className="text-2xl font-semibold tabular-nums mt-1">{metrics ? `${metrics.cpuUsagePercent.toFixed(1)}%` : '-'}</div>
              <div className="text-[11px] font-mono text-slate-400 mt-1 truncate">
                {metrics ? `${metrics.cpuCores} 核 · ${metrics.arch}` : '-'}
              </div>
            </div>
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
              <div className="text-xs text-slate-500">内存占用</div>
              <div className="text-2xl font-semibold tabular-nums mt-1">{metrics ? `${memPct.toFixed(1)}%` : '-'}</div>
              <div className="text-[11px] font-mono tabular-nums text-slate-400 mt-1">
                {metrics?.memTotalBytes ? `${fmtBytesGB(metrics.memUsedBytes)} / ${fmtBytesGB(metrics.memTotalBytes)}` : '-'}
              </div>
            </div>
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
              <div className="text-xs text-slate-500">系统平均负载</div>
              <div className="text-xl font-semibold font-mono tabular-nums mt-1.5">
                {Array.isArray(metrics?.loadAvg) ? metrics.loadAvg.map((v) => v.toFixed(2)).join(' / ') : metrics?.loadAvg || '-'}
              </div>
              <div className="text-[11px] text-slate-400 mt-1">运行时间: {fmtUptime(metrics?.uptimeSeconds)}</div>
            </div>
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
              <div className="text-xs text-slate-500">操作系统与内核</div>
              <div className="text-sm font-semibold mt-1.5 truncate">{metrics?.distro || metrics?.os || metrics?.hostname || '-'}</div>
              <div className="text-[11px] font-mono text-slate-400 mt-1 truncate">{metrics?.kernel || '-'}</div>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Disks */}
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 text-xs font-semibold flex items-center gap-1.5">
                <HardDrive className="w-3.5 h-3.5 text-slate-500" />
                磁盘挂载分区
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800">
                    <tr>
                      <th className="py-2 px-4 font-medium">挂载点</th>
                      <th className="py-2 px-3 font-medium">已用 / 总量</th>
                      <th className="py-2 px-3 font-medium">使用率</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {(metrics?.disks || []).map((d) => (
                      <tr key={`${d.filesystem}-${d.mount}`}>
                        <td className="py-2 px-4 font-mono">{d.mount}</td>
                        <td className="py-2 px-3 font-mono tabular-nums text-slate-500">{d.used} / {d.size}</td>
                        <td className="py-2 px-3 font-mono tabular-nums font-medium">{d.usePercent}</td>
                      </tr>
                    ))}
                    {(!metrics?.disks || metrics.disks.length === 0) && (
                      <tr><td colSpan={3} className="py-6 text-center text-slate-400">暂无磁盘数据</td></tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Network Interfaces */}
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 text-xs font-semibold flex items-center gap-1.5">
                <Network className="w-3.5 h-3.5 text-slate-500" />
                网络接口
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800">
                    <tr>
                      <th className="py-2 px-4 font-medium">接口</th>
                      <th className="py-2 px-3 font-medium">IPv4</th>
                      <th className="py-2 px-3 font-medium">IPv6</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {(metrics?.networkInterfaces || []).map((ni) => (
                      <tr key={ni.name}>
                        <td className="py-2 px-4 font-mono font-medium">{ni.name}</td>
                        <td className="py-2 px-3 font-mono text-slate-600 dark:text-slate-300">{ni.ipv4 || '-'}</td>
                        <td className="py-2 px-3 font-mono text-slate-500 max-w-[180px] truncate" title={ni.ipv6 || ''}>{ni.ipv6 || '-'}</td>
                      </tr>
                    ))}
                    {(!metrics?.networkInterfaces || metrics.networkInterfaces.length === 0) && (
                      <tr><td colSpan={3} className="py-6 text-center text-slate-400">暂无网卡信息</td></tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>

          {/* Top Processes */}
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 text-xs font-semibold flex items-center gap-1.5">
              <Activity className="w-3.5 h-3.5 text-slate-500" />
              活跃进程 Top CPU
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800">
                  <tr>
                    <th className="py-2 px-4 font-medium">PID</th>
                    <th className="py-2 px-3 font-medium">用户</th>
                    <th className="py-2 px-3 font-medium">CPU%</th>
                    <th className="py-2 px-3 font-medium">MEM%</th>
                    <th className="py-2 px-4 font-medium">命令</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                  {(metrics?.topProcesses || []).map((p) => (
                    <tr key={`${p.pid}-${p.command}`}>
                      <td className="py-2 px-4 font-mono tabular-nums">{p.pid}</td>
                      <td className="py-2 px-3 font-mono text-slate-500">{p.user}</td>
                      <td className="py-2 px-3 font-mono tabular-nums">{p.cpu}</td>
                      <td className="py-2 px-3 font-mono tabular-nums">{p.mem}</td>
                      <td className="py-2 px-4 font-mono text-slate-600 dark:text-slate-300 max-w-md truncate">{p.command}</td>
                    </tr>
                  ))}
                  {(!metrics?.topProcesses || metrics.topProcesses.length === 0) && (
                    <tr><td colSpan={5} className="py-6 text-center text-slate-400">暂无进程采样数据</td></tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {tab === 'systemd' && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="搜索服务名或描述..."
                className="h-8 pl-8 pr-3 w-64 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-xs"
              />
            </div>
            <div className="text-xs text-slate-500">
              Systemd 状态: {systemdAvailable ? '可用' : '容器或非 Systemd 环境'}
            </div>
          </div>
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800">
                <tr>
                  <th className="py-2.5 px-4 font-medium">服务单元</th>
                  <th className="py-2.5 px-3 font-medium">状态</th>
                  <th className="py-2.5 px-3 font-medium">描述</th>
                  <th className="py-2.5 px-4 font-medium text-right">控制</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {filteredServices.map((s) => (
                  <tr key={s.name}>
                    <td className="py-2 px-4 font-mono font-medium">{s.name}</td>
                    <td className="py-2 px-3 whitespace-nowrap">
                      <span className={s.active === 'active' ? 'text-emerald-600 dark:text-emerald-400 font-medium' : 'text-slate-500'}>
                        {s.active} ({s.sub})
                      </span>
                    </td>
                    <td className="py-2 px-3 text-slate-500 max-w-md truncate">{s.description}</td>
                    <td className="py-2 px-4 text-right whitespace-nowrap space-x-1">
                      <button type="button" onClick={() => void runServiceAction(s.name, 'start')} title="启动" className="p-1 rounded hover:bg-emerald-50 dark:hover:bg-emerald-950/30 text-emerald-600"><Play className="w-3.5 h-3.5 inline" /></button>
                      <button type="button" onClick={() => void runServiceAction(s.name, 'stop')} title="停止" className="p-1 rounded hover:bg-amber-50 dark:hover:bg-amber-950/30 text-amber-600"><Square className="w-3.5 h-3.5 inline" /></button>
                      <button type="button" onClick={() => void runServiceAction(s.name, 'restart')} title="重启" className="p-1 rounded hover:bg-blue-50 dark:hover:bg-blue-950/30 text-blue-600"><RotateCw className="w-3.5 h-3.5 inline" /></button>
                    </td>
                  </tr>
                ))}
                {filteredServices.length === 0 && (
                  <tr><td colSpan={4} className="py-8 text-center text-slate-400">暂无可管理的 Systemd 服务</td></tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'ports' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="按端口号、进程名或监听地址搜索..."
                className="h-8 pl-8 pr-3 w-72 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-xs"
              />
            </div>
            <button
              type="button"
              onClick={() => setTab('firewall')}
              className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium inline-flex items-center gap-1.5"
            >
              <Shield className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400" />
              前往防火墙规则管理
            </button>
          </div>

          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800">
                <tr>
                  <th className="py-2.5 px-4 font-medium">协议</th>
                  <th className="py-2.5 px-3 font-medium">监听地址</th>
                  <th className="py-2.5 px-3 font-medium">端口</th>
                  <th className="py-2.5 px-3 font-medium">状态</th>
                  <th className="py-2.5 px-3 font-medium">关联进程</th>
                  <th className="py-2.5 px-4 font-medium text-right">快捷防火墙</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {filteredPorts.map((p, idx) => {
                  const proto = p.protocol.toLowerCase().startsWith('udp') ? 'udp' : 'tcp';
                  const numericPort = /^\d+$/.test(p.port.trim());
                  return (
                    <tr key={`${p.protocol}-${p.localAddress}-${p.port}-${idx}`} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30">
                      <td className="py-2 px-4 font-mono uppercase">{p.protocol}</td>
                      <td className="py-2 px-3 font-mono text-slate-500">{p.localAddress}</td>
                      <td className="py-2 px-3 font-mono tabular-nums font-semibold">{p.port}</td>
                      <td className="py-2 px-3 font-mono text-emerald-600 dark:text-emerald-400">{p.state}</td>
                      <td className="py-2 px-3 font-mono text-slate-600 dark:text-slate-300">{p.process || '-'}</td>
                      <td className="py-2 px-4 text-right whitespace-nowrap space-x-2">
                        {numericPort && fwEditable ? (
                          <>
                            <button
                              type="button"
                              disabled={fwBusy}
                              onClick={() => void addFirewallRule({ port: p.port, protocol: proto, action: 'allow', comment: p.process || 'Port allow' })}
                              className="text-emerald-600 dark:text-emerald-400 hover:underline disabled:opacity-50"
                            >
                              放行
                            </button>
                            <button
                              type="button"
                              disabled={fwBusy}
                              onClick={() => void addFirewallRule({ port: p.port, protocol: proto, action: 'deny', comment: p.process || 'Port deny' })}
                              className="text-red-600 dark:text-red-400 hover:underline disabled:opacity-50"
                            >
                              封禁
                            </button>
                          </>
                        ) : (
                          <span className="text-slate-400">-</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
                {filteredPorts.length === 0 && (
                  <tr><td colSpan={6} className="py-8 text-center text-slate-400">暂无监听端口数据</td></tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'firewall' && (
        <div className="space-y-4">
          {/* Firewall Status & Primary Actions */}
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-3 min-w-0">
                <div className={`w-9 h-9 rounded-md border flex items-center justify-center shrink-0 ${
                  firewall?.active
                    ? 'border-emerald-200 dark:border-emerald-900/60 bg-emerald-50 dark:bg-emerald-950/30 text-emerald-600 dark:text-emerald-400'
                    : 'border-amber-200 dark:border-amber-900/60 bg-amber-50 dark:bg-amber-950/30 text-amber-600 dark:text-amber-400'
                }`}>
                  {firewall?.active ? <ShieldCheck className="w-4 h-4" /> : <ShieldOff className="w-4 h-4" />}
                </div>
                <div className="min-w-0">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="text-sm font-semibold">
                      防火墙引擎：{(firewall?.backend || '未检测到').toUpperCase()}
                    </span>
                    <span className={`text-xs font-medium ${firewall?.active ? 'text-emerald-600 dark:text-emerald-400' : 'text-amber-600 dark:text-amber-400'}`}>
                      {firewall?.active ? '运行中' : '已停用'}
                    </span>
                  </div>
                  <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 font-mono tabular-nums">
                    默认策略：入站 {(firewall?.defaultIncoming || 'deny').toUpperCase()} · 出站 {(firewall?.defaultOutgoing || 'allow').toUpperCase()} · 已配置 {parsedFirewallRules.length} 条规则
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                {fwEditable && (
                  <>
                    <button
                      type="button"
                      disabled={fwBusy}
                      onClick={() => setConfirmToggleEnable(!firewall?.active)}
                      className={`h-8 px-3 rounded-md border text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap disabled:opacity-50 ${
                        firewall?.active
                          ? 'border-amber-300 dark:border-amber-800 text-amber-700 dark:text-amber-300 hover:bg-amber-50 dark:hover:bg-amber-950/30'
                          : 'border-emerald-300 dark:border-emerald-800 text-emerald-700 dark:text-emerald-300 hover:bg-emerald-50 dark:hover:bg-emerald-950/30'
                      }`}
                    >
                      <Power className="w-3.5 h-3.5" />
                      {firewall?.active ? '停用防火墙' : '启用防火墙'}
                    </button>
                    <button
                      type="button"
                      disabled={fwBusy}
                      onClick={() => void reloadFirewall()}
                      className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap"
                    >
                      <RotateCw className="w-3.5 h-3.5" />
                      重载规则
                    </button>
                    <button
                      type="button"
                      disabled={fwBusy}
                      onClick={() => {
                        setRuleForm({ port: '', protocol: 'tcp', action: 'allow', source: '', comment: '' });
                        setRuleModalOpen(true);
                      }}
                      className="h-8 px-3 rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-white text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap"
                    >
                      <Plus className="w-3.5 h-3.5" />
                      新增规则
                    </button>
                  </>
                )}
              </div>
            </div>

            {/* Inline Safety Confirmation for Enable / Disable */}
            {confirmToggleEnable !== null && (
              <div className="rounded-md border border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/30 p-3 flex flex-wrap items-center justify-between gap-3 text-xs">
                <div className="flex items-start gap-2 text-amber-800 dark:text-amber-200">
                  <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                  <div>
                    {confirmToggleEnable ? (
                      <>
                        确认启用宿主机防火墙？
                        {!hasSshAllowRule && (
                          <span className="font-semibold"> 检测到规则列表中尚未显式放行 SSH (22/tcp)，建议先放行 22 端口以避免断开远程连接。</span>
                        )}
                      </>
                    ) : (
                      '确认停用宿主机防火墙？停用后宿主机端口将不再受入站规则保护。'
                    )}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setConfirmToggleEnable(null)}
                    className="h-7 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200"
                  >
                    取消
                  </button>
                  <button
                    type="button"
                    disabled={fwBusy}
                    onClick={() => void toggleFirewall(confirmToggleEnable)}
                    className="h-7 px-3 rounded-md bg-amber-600 hover:bg-amber-700 text-white font-medium"
                  >
                    确认{confirmToggleEnable ? '启用' : '停用'}
                  </button>
                </div>
              </div>
            )}

            {/* Quick Presets Row */}
            {fwEditable && (
              <div className="pt-2.5 border-t border-slate-100 dark:border-slate-800 flex flex-wrap items-center gap-2">
                <span className="text-xs text-slate-500 shrink-0">常用端口一键放行：</span>
                {FIREWALL_PRESETS.map((preset) => (
                  <button
                    key={preset.label}
                    type="button"
                    disabled={fwBusy}
                    onClick={() => void addFirewallRule(preset)}
                    className="h-7 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 text-xs font-mono text-slate-700 dark:text-slate-200"
                  >
                    + {preset.label}
                  </button>
                ))}
              </div>
            )}

            {!fwEditable && firewall && (
              <div className="text-xs text-amber-600 dark:text-amber-400">
                当前节点检测到的后端为 {firewall.backend || 'none'}。在线规则增删与启停需宿主机安装 ufw 或 firewalld，下方可查看原始规则输出。
              </div>
            )}
          </div>

          {/* Rules Search & Structured Table */}
          <div className="flex items-center justify-between gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                value={fwSearch}
                onChange={(e) => setFwSearch(e.target.value)}
                placeholder="筛选端口、协议、策略、来源 IP 或备注..."
                className="h-8 pl-8 pr-3 w-72 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-xs"
              />
            </div>
            <span className="text-xs text-slate-500 font-mono tabular-nums">
              显示 {filteredFirewallRules.length} / {parsedFirewallRules.length} 条规则
            </span>
          </div>

          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800">
                <tr>
                  <th className="py-2.5 px-4 font-medium w-16">编号</th>
                  <th className="py-2.5 px-3 font-medium">端口 / 范围</th>
                  <th className="py-2.5 px-3 font-medium">协议</th>
                  <th className="py-2.5 px-3 font-medium">策略</th>
                  <th className="py-2.5 px-3 font-medium">来源 IP / CIDR</th>
                  <th className="py-2.5 px-3 font-medium">备注</th>
                  <th className="py-2.5 px-4 font-medium text-right">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {filteredFirewallRules.map((rule) => {
                  const actionColor =
                    rule.action === 'allow'
                      ? 'text-emerald-600 dark:text-emerald-400'
                      : rule.action === 'deny'
                        ? 'text-red-600 dark:text-red-400'
                        : rule.action === 'reject'
                          ? 'text-amber-600 dark:text-amber-400'
                          : 'text-blue-600 dark:text-blue-400';
                  const actionLabel =
                    rule.action === 'allow'
                      ? 'ALLOW 放行'
                      : rule.action === 'deny'
                        ? 'DENY 拒绝'
                        : rule.action === 'reject'
                          ? 'REJECT 退回'
                          : 'LIMIT 限速';
                  return (
                    <tr key={rule.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30">
                      <td className="py-2.5 px-4 font-mono tabular-nums text-slate-500">#{rule.number || '-'}</td>
                      <td className="py-2.5 px-3 font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100">{rule.port}</td>
                      <td className="py-2.5 px-3 font-mono uppercase text-slate-600 dark:text-slate-300">{rule.protocol}</td>
                      <td className={`py-2.5 px-3 font-mono font-semibold whitespace-nowrap ${actionColor}`}>{actionLabel}</td>
                      <td className="py-2.5 px-3 font-mono text-slate-600 dark:text-slate-300">{rule.source || 'Anywhere'}</td>
                      <td className="py-2.5 px-3 text-slate-500">{rule.comment || '-'}</td>
                      <td className="py-2.5 px-4 text-right whitespace-nowrap">
                        {fwEditable ? (
                          <button
                            type="button"
                            disabled={fwBusy}
                            onClick={() => void deleteFirewallRule(rule)}
                            className="text-red-600 dark:text-red-400 hover:underline disabled:opacity-50 inline-flex items-center gap-1"
                          >
                            <Trash2 className="w-3 h-3" /> 删除
                          </button>
                        ) : (
                          <span className="text-slate-400">-</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
                {!loading && filteredFirewallRules.length === 0 && (
                  <tr>
                    <td colSpan={7} className="py-10 text-center text-slate-400">
                      暂无结构化防火墙规则。可点击上方「新增规则」或常用端口快捷放行按钮进行配置。
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          {/* Collapsible Raw Firewall Output */}
          <details className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
            <summary className="px-4 py-2.5 text-xs font-medium text-slate-600 dark:text-slate-300 cursor-pointer select-none hover:bg-slate-50 dark:hover:bg-slate-800/40">
              查看原始防火墙规则输出 (raw)
            </summary>
            <div className="p-3 border-t border-slate-200 dark:border-slate-800">
              <pre className="bg-slate-950 text-slate-200 p-3 rounded font-mono text-[11px] overflow-x-auto max-h-60">
                {firewall?.rawRules || (firewall?.rules || []).join('\n') || '(无防火墙规则输出)'}
              </pre>
            </div>
          </details>
        </div>
      )}

      {/* Add Firewall Rule Modal */}
      {ruleModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-950/50 backdrop-blur-xs flex items-center justify-center p-4">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void addFirewallRule(ruleForm);
            }}
            className="w-full max-w-md rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold">新增防火墙入站规则</h3>
              <button type="button" onClick={() => setRuleModalOpen(false)} className="text-slate-400 hover:text-slate-600">
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs">
              <div>
                <label className="block text-slate-500 mb-1">端口或范围</label>
                <input
                  value={ruleForm.port}
                  onChange={(e) => setRuleForm({ ...ruleForm, port: e.target.value })}
                  placeholder="例如 8080 或 8000:8100"
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  required
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">协议</label>
                <select
                  value={ruleForm.protocol}
                  onChange={(e) => setRuleForm({ ...ruleForm, protocol: e.target.value })}
                  className="w-full h-9 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                >
                  <option value="tcp">TCP</option>
                  <option value="udp">UDP</option>
                  <option value="any">TCP + UDP (any)</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-500 mb-1">策略动作</label>
                <select
                  value={ruleForm.action}
                  onChange={(e) => setRuleForm({ ...ruleForm, action: e.target.value })}
                  className="w-full h-9 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                >
                  <option value="allow">ALLOW（放行）</option>
                  <option value="deny">DENY（静默拒绝）</option>
                  <option value="reject">REJECT（主动退回）</option>
                  <option value="limit">LIMIT（防爆破限速）</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-500 mb-1">来源 IP / CIDR（留空为全部）</label>
                <input
                  value={ruleForm.source}
                  onChange={(e) => setRuleForm({ ...ruleForm, source: e.target.value })}
                  placeholder="例如 10.0.0.0/8"
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
              <div className="col-span-2">
                <label className="block text-slate-500 mb-1">规则备注（可选）</label>
                <input
                  value={ruleForm.comment}
                  onChange={(e) => setRuleForm({ ...ruleForm, comment: e.target.value })}
                  placeholder="例如 Internal Admin / API Gateway"
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setRuleModalOpen(false)}
                className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-700 text-xs"
              >
                取消
              </button>
              <button
                type="submit"
                disabled={fwBusy}
                className="h-8 px-4 rounded-md bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-white text-xs font-medium"
              >
                保存并生效
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
