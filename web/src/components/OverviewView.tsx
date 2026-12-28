import React, { useEffect, useState, useCallback, useMemo } from 'react';
import {
  Box,
  FolderOpen,
  Server,
  Database,
  Globe,
  Cloud,
  Activity,
  ShieldCheck,
  RefreshCw,
  Lock,
  ArrowUpRight,
  Command,
  Store,
  Layers,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import type { NavSection, OverviewData, PanelSystemMetrics } from '../types';
import { FloatingNotice } from './FloatingNotice';

interface OverviewViewProps {
  nodeId: string;
  onNavigate: (section: NavSection) => void;
  onOpenCommandPalette: () => void;
  onOpenPathInFiles: (dirPath: string) => void;
}

function formatUptime(sec: number): string {
  if (!sec || sec < 0) return '0m';
  const days = Math.floor(sec / 86400);
  const hours = Math.floor((sec % 86400) / 3600);
  const mins = Math.floor((sec % 3600) / 60);
  if (days > 0) return `${days}d ${hours}h`;
  if (hours > 0) return `${hours}h ${mins}m`;
  return `${mins}m ${sec % 60}s`;
}

export const OverviewView: React.FC<OverviewViewProps> = ({
  nodeId,
  onNavigate,
  onOpenCommandPalette,
  onOpenPathInFiles,
}) => {
  const [data, setData] = useState<OverviewData | null>(null);
  const [metrics, setMetrics] = useState<PanelSystemMetrics | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const [ov, sys] = await Promise.all([
        apiRequest<OverviewData>('/api/overview'),
        apiRequest<{ metrics?: PanelSystemMetrics }>(`/api/panel/system?nodeId=${encodeURIComponent(nodeId)}`).catch(() => ({ metrics: undefined })),
      ]);
      setData(ov);
      setMetrics(sys.metrics || null);
    } catch (err) {
      setError(err instanceof Error ? err.message : '加载总览数据失败');
    } finally {
      setLoading(false);
    }
  }, [nodeId]);

  useEffect(() => {
    void load();
  }, [load]);

  const memPercent = useMemo(() => {
    if (!metrics) return null;
    if (typeof metrics.memPercent === 'number') return metrics.memPercent;
    if (metrics.memTotalBytes && metrics.memTotalBytes > 0 && metrics.memUsedBytes) {
      return (metrics.memUsedBytes / metrics.memTotalBytes) * 100;
    }
    return null;
  }, [metrics]);

  const rootDiskPercent = useMemo(() => {
    if (!metrics) return null;
    if (typeof metrics.diskPercent === 'number') return `${metrics.diskPercent.toFixed(1)}%`;
    const root = (metrics.disks || []).find((d) => d.mount === '/') || metrics.disks?.[0];
    return root ? root.usePercent : null;
  }, [metrics]);

  const shortcuts: Array<{
    title: string;
    desc: string;
    icon: React.ComponentType<{ className?: string }>;
    action: () => void;
  }> = [
    { title: '应用商店', desc: '一键部署 / MCP & AI 自动管理', icon: Store, action: () => onNavigate('appstore') },
    { title: '网站与共用443端口', desc: '反代、共用443端口与 nginx.conf', icon: Server, action: () => onNavigate('websites') },
    { title: 'SSL / ACME 证书', desc: '自动签发续签与一键部署', icon: ShieldCheck, action: () => onNavigate('ssl') },
    { title: '运行环境', desc: 'PHP / Java / Node.js / Go / Python', icon: Layers, action: () => onNavigate('runtimes') },
    { title: '数据库管理', desc: 'MySQL / PG / Redis 控制台', icon: Database, action: () => onNavigate('databases') },
    { title: '容器管理', desc: '容器 / Compose / 镜像 / 卷', icon: Box, action: () => onNavigate('containers') },
    { title: '文件管理', desc: '浏览、书签与在线编辑', icon: FolderOpen, action: () => onNavigate('files') },
    { title: 'DNS 解析同步', desc: '多服务商 IPv4 / IPv6 与记录管理', icon: Globe, action: () => onNavigate('dns') },
  ];

  if (loading && !data) {
    return (
      <div className="p-6 text-sm text-slate-500 dark:text-slate-400">正在加载控制面总览...</div>
    );
  }

  return (
    <div className="w-full space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight">运行总览</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            宿主机资源、Docker 容器、文件管理与多云 DNS 控制面的统一工作台
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={onOpenCommandPalette}
            className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-300"
          >
            <Command className="w-3.5 h-3.5" />
            <span>快捷指令</span>
            <kbd className="font-mono text-[10px] text-slate-400 ml-1">⌘K</kbd>
          </button>
          <button
            type="button"
            onClick={() => void load()}
            disabled={loading}
            className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium inline-flex items-center gap-1.5"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            刷新
          </button>
        </div>
      </div>

      <FloatingNotice
        message={error}
        type="error"
        onClose={() => setError('')}
      />

      {/* Host Live Resource Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <button
          type="button"
          onClick={() => onNavigate('services')}
          className="text-left rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 hover:border-blue-500/50 transition-colors"
        >
          <div className="text-xs text-slate-500 dark:text-slate-400">宿主机 CPU</div>
          <div className="text-2xl font-semibold tabular-nums mt-1">
            {metrics ? `${metrics.cpuUsagePercent.toFixed(1)}%` : '-'}
          </div>
          <div className="text-[11px] font-mono text-slate-400 mt-1">
            {metrics ? `${metrics.cpuCores} 核 · ${metrics.arch}` : '点击查看主机指标'}
          </div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('services')}
          className="text-left rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 hover:border-blue-500/50 transition-colors"
        >
          <div className="text-xs text-slate-500 dark:text-slate-400">宿主机内存 / 根分区</div>
          <div className="text-2xl font-semibold tabular-nums mt-1">
            {memPercent !== null ? `${memPercent.toFixed(1)}%` : '-'}
            <span className="text-sm font-normal text-slate-400 ml-2">磁盘 {rootDiskPercent || '-'}</span>
          </div>
          <div className="text-[11px] font-mono text-slate-400 mt-1 truncate">
            {metrics?.hostname || data?.containerInfo?.hostname || '-'}
          </div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('containers')}
          className="text-left rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 hover:border-blue-500/50 transition-colors"
        >
          <div className="text-xs text-slate-500 dark:text-slate-400">宿主机 Docker 引擎</div>
          <div className={`text-sm font-semibold mt-2 ${metrics?.dockerAvailable ? 'text-emerald-600 dark:text-emerald-400' : 'text-amber-600 dark:text-amber-400'}`}>
            {metrics?.dockerAvailable ? '已连接守护进程' : '等待接入 Socket'}
          </div>
          <div className="text-[11px] font-mono text-slate-400 mt-1.5 truncate">
            {metrics?.dockerVersion || '/var/run/docker.sock'}
          </div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('monitors')}
          className="text-left rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 hover:border-blue-500/50 transition-colors"
        >
          <div className="text-xs text-slate-500 dark:text-slate-400">可用性监控 / 计划任务</div>
          <div className="text-2xl font-semibold tabular-nums mt-1">
            <span className="text-emerald-600 dark:text-emerald-400">{data?.monitorsUp ?? 0}</span>
            <span className="text-sm font-normal text-slate-400 ml-1">/ {data?.monitorsTotal ?? 0}</span>
          </div>
          <div className="text-[11px] text-slate-400 tabular-nums mt-1">
            启用 Cron {data?.activeCronJobs ?? 0} · DNS 规则 {data?.dnsRules ?? 0} · 主机 {data?.cloudHosts ?? 0}
          </div>
        </button>
      </div>

      {/* Quick Shortcuts Launchpad */}
      <div className="space-y-2.5">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold">快捷入口</h3>
          <span className="text-xs text-slate-400">高频运维功能一键直达</span>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-4 gap-3">
          {shortcuts.map(({ title, desc, icon: Icon, action }) => (
            <button
              key={title}
              type="button"
              onClick={action}
              className="text-left rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-4 py-3 hover:border-blue-500/60 transition-colors flex items-start gap-3"
            >
              <Icon className="w-4 h-4 text-blue-600 dark:text-blue-400 mt-0.5 shrink-0" />
              <div className="min-w-0">
                <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">{title}</div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5 truncate">{desc}</div>
              </div>
            </button>
          ))}
        </div>
      </div>

      {/* Runtime & TLS Details */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold flex items-center gap-2">
              <Activity className="w-4 h-4 text-slate-500" />
              控制面运行状态
            </h3>
            <button
              type="button"
              onClick={() => onNavigate('services')}
              className="text-xs text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-0.5"
            >
              主机详情 <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          </div>
          <dl className="grid grid-cols-2 gap-y-3 gap-x-4 text-xs">
            <div>
              <dt className="text-slate-500 dark:text-slate-400">运行引擎</dt>
              <dd className="font-mono mt-0.5">{data?.containerInfo?.nodeVersion || 'Go Single Binary'}</dd>
            </div>
            <div>
              <dt className="text-slate-500 dark:text-slate-400">平台 / 架构</dt>
              <dd className="font-mono mt-0.5">{data?.containerInfo?.platform || 'linux'} / {data?.containerInfo?.arch || 'amd64'}</dd>
            </div>
            <div>
              <dt className="text-slate-500 dark:text-slate-400">连续运行时间</dt>
              <dd className="font-mono mt-0.5 tabular-nums">{formatUptime(data?.containerInfo?.uptimeSeconds || 0)}</dd>
            </div>
            <div>
              <dt className="text-slate-500 dark:text-slate-400">数据目录</dt>
              <dd className="font-mono mt-0.5 truncate">{data?.containerInfo?.dataDir || '/opt/netpulse/data'}</dd>
            </div>
          </dl>
        </div>

        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold flex items-center gap-2">
              <Lock className="w-4 h-4 text-slate-500" />
              TLS 传输安全与面板入口
            </h3>
            <button
              type="button"
              onClick={() => onNavigate('security')}
              className="text-xs text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-0.5"
            >
              安全设置 <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          </div>
          <dl className="grid grid-cols-2 gap-y-3 gap-x-4 text-xs">
            <div>
              <dt className="text-slate-500 dark:text-slate-400">HTTPS 状态</dt>
              <dd className={`mt-0.5 font-medium ${data?.tlsStatus?.httpsListening ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-500'}`}>
                {data?.tlsStatus?.httpsListening ? `监听中 :${data.tlsStatus.httpsPort}` : '仅 HTTP'}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500 dark:text-slate-400">证书有效期</dt>
              <dd className="mt-0.5 font-mono tabular-nums">
                {data?.tlsStatus?.hasCert ? `剩余 ${data.tlsStatus.daysRemaining ?? '-'} 天` : '未加载证书'}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500 dark:text-slate-400">DNS 同步目标</dt>
              <dd className="mt-0.5 font-mono tabular-nums">
                IPv4 {data?.totalIpv4Targets ?? 0} · IPv6 {data?.totalIpv6Targets ?? 0}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500 dark:text-slate-400">OCI 抢机任务</dt>
              <dd className="mt-0.5 font-mono tabular-nums">
                运行中 {data?.runningSnipers ?? 0} · 累计 {data?.totalSniperAttempts ?? 0} 次
              </dd>
            </div>
          </dl>
        </div>
      </div>

      {/* Recent Audit Logs */}
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <h3 className="text-sm font-semibold flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-slate-500" />
            最近审计事件
          </h3>
          <button
            type="button"
            onClick={() => onNavigate('security')}
            className="text-xs text-slate-500 hover:text-slate-900 dark:hover:text-slate-100"
          >
            查看全部
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 dark:text-slate-400 border-b border-slate-200 dark:border-slate-800">
              <tr>
                <th className="py-2.5 px-4 font-medium">时间</th>
                <th className="py-2.5 px-4 font-medium">动作</th>
                <th className="py-2.5 px-4 font-medium">操作者 / IP</th>
                <th className="py-2.5 px-4 font-medium">详情</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {(data?.recentLogs || []).slice(0, 8).map((log) => (
                <tr key={log.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                  <td className="py-2.5 px-4 font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                    {new Date(log.timestamp).toLocaleString()}
                  </td>
                  <td className="py-2.5 px-4 font-mono whitespace-nowrap font-medium">
                    <span
                      className={
                        log.severity === 'error'
                          ? 'text-red-600 dark:text-red-400'
                          : log.severity === 'warning'
                            ? 'text-amber-600 dark:text-amber-400'
                            : log.severity === 'success'
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : 'text-slate-700 dark:text-slate-200'
                      }
                    >
                      {log.action}
                    </span>
                  </td>
                  <td className="py-2.5 px-4 font-mono text-slate-600 dark:text-slate-300 whitespace-nowrap">
                    {log.actor} · {log.ip}
                  </td>
                  <td className="py-2.5 px-4 text-slate-600 dark:text-slate-300 max-w-md truncate">
                    {log.details}
                  </td>
                </tr>
              ))}
              {(!data?.recentLogs || data.recentLogs.length === 0) && (
                <tr>
                  <td colSpan={4} className="py-8 text-center text-slate-400">
                    暂无审计事件
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
