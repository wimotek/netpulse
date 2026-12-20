import React, { useEffect, useState, useCallback } from 'react';
import {
  Globe,
  Cloud,
  Activity,
  Clock,
  ShieldCheck,
  RefreshCw,
  Server,
  Lock,
  ArrowUpRight,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import type { NavSection, OverviewData } from '../types';

interface OverviewViewProps {
  onNavigate: (section: NavSection) => void;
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

export const OverviewView: React.FC<OverviewViewProps> = ({ onNavigate }) => {
  const [data, setData] = useState<OverviewData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await apiRequest<OverviewData>('/api/overview');
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : '加载总览数据失败');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  if (loading && !data) {
    return (
      <div className="p-6 text-sm text-slate-500 dark:text-slate-400">正在加载控制面总览...</div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight">运行总览</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            多云资产、DNS 同步、主机服务与安全审计的统一实时视图
          </p>
        </div>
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

      {error && (
        <div className="rounded-md border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 px-4 py-2.5 text-xs text-red-700 dark:text-red-300">
          {error}
        </div>
      )}

      {/* 4-column KPI strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <button
          type="button"
          onClick={() => onNavigate('dns')}
          className="text-left rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 hover:border-blue-500/50 transition-colors"
        >
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400 mb-2">
            <span>DNS 规则 / 服务商</span>
            <Globe className="w-4 h-4 text-blue-600 dark:text-blue-400" />
          </div>
          <div className="text-2xl font-semibold tabular-nums">
            {data?.dnsRules ?? 0}
            <span className="text-sm font-normal text-slate-400 ml-1.5">/ {data?.dnsProviders ?? 0}</span>
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-1.5 tabular-nums">
            IPv4 {data?.totalIpv4Targets ?? 0} · IPv6 {data?.totalIpv6Targets ?? 0}
          </div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('cloud')}
          className="text-left rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 hover:border-blue-500/50 transition-colors"
        >
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400 mb-2">
            <span>多云主机 / OCI 配置</span>
            <Cloud className="w-4 h-4 text-blue-600 dark:text-blue-400" />
          </div>
          <div className="text-2xl font-semibold tabular-nums">
            {data?.cloudHosts ?? 0}
            <span className="text-sm font-normal text-slate-400 ml-1.5">/ {data?.ociProfiles ?? 0}</span>
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-1.5 tabular-nums">
            运行中抢机任务 {data?.runningSnipers ?? 0}（累计 {data?.totalSniperAttempts ?? 0} 次）
          </div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('ops')}
          className="text-left rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 hover:border-blue-500/50 transition-colors"
        >
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400 mb-2">
            <span>服务可用性拨测</span>
            <Activity className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
          </div>
          <div className="text-2xl font-semibold tabular-nums">
            <span className="text-emerald-600 dark:text-emerald-400">{data?.monitorsUp ?? 0}</span>
            <span className="text-sm font-normal text-slate-400 ml-1.5">/ {data?.monitorsTotal ?? 0} 正常</span>
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-1.5 tabular-nums">
            异常 {data?.monitorsDown ?? 0} · 通知渠道 {data?.notificationChannels ?? 0}
          </div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('ops')}
          className="text-left rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 hover:border-blue-500/50 transition-colors"
        >
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400 mb-2">
            <span>计划任务 / 审计日志</span>
            <Clock className="w-4 h-4 text-slate-500 dark:text-slate-400" />
          </div>
          <div className="text-2xl font-semibold tabular-nums">
            {data?.activeCronJobs ?? 0}
            <span className="text-sm font-normal text-slate-400 ml-1.5">启用</span>
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-1.5 tabular-nums">
            审计条目 {data?.auditStats?.totalLogs ?? data?.recentLogs?.length ?? 0}
          </div>
        </button>
      </div>

      {/* Runtime & TLS Details */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold flex items-center gap-2">
              <Server className="w-4 h-4 text-slate-500" />
              运行时环境
            </h3>
            <button
              type="button"
              onClick={() => onNavigate('panel')}
              className="text-xs text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-0.5"
            >
              进入主机面板 <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          </div>
          <dl className="grid grid-cols-2 gap-y-3 gap-x-4 text-xs">
            <div>
              <dt className="text-slate-500 dark:text-slate-400">引擎</dt>
              <dd className="font-mono mt-0.5 text-slate-900 dark:text-slate-100">
                {data?.containerInfo?.nodeVersion || 'Go Single Binary'}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500 dark:text-slate-400">平台 / 架构</dt>
              <dd className="font-mono mt-0.5 text-slate-900 dark:text-slate-100">
                {data?.containerInfo?.platform || 'linux'} / {data?.containerInfo?.arch || 'amd64'}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500 dark:text-slate-400">主机名</dt>
              <dd className="font-mono mt-0.5 text-slate-900 dark:text-slate-100 truncate">
                {data?.containerInfo?.hostname || '-'}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500 dark:text-slate-400">连续运行时间</dt>
              <dd className="font-mono mt-0.5 tabular-nums text-slate-900 dark:text-slate-100">
                {formatUptime(data?.containerInfo?.uptimeSeconds || 0)}
              </dd>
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
              <dd className="mt-0.5 flex items-center gap-1.5 font-medium">
                <span
                  className={`w-2 h-2 rounded-full ${
                    data?.tlsStatus?.httpsListening ? 'bg-emerald-500' : 'bg-slate-400'
                  }`}
                />
                {data?.tlsStatus?.httpsListening
                  ? `监听中 :${data.tlsStatus.httpsPort}`
                  : '未开启 HTTPS'}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500 dark:text-slate-400">证书状态</dt>
              <dd className="mt-0.5 font-mono tabular-nums">
                {data?.tlsStatus?.hasCert
                  ? `有效（剩余 ${data.tlsStatus.daysRemaining ?? '-'} 天）`
                  : '未加载证书'}
              </dd>
            </div>
            <div className="col-span-2">
              <dt className="text-slate-500 dark:text-slate-400">数据目录</dt>
              <dd className="font-mono mt-0.5 text-slate-700 dark:text-slate-300 truncate">
                {data?.containerInfo?.dataDir || '/data'}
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
                  <td className="py-2.5 px-4 font-mono whitespace-nowrap">
                    <span className="inline-flex items-center gap-1.5">
                      <span
                        className={`w-1.5 h-1.5 rounded-full ${
                          log.severity === 'error'
                            ? 'bg-red-500'
                            : log.severity === 'warning'
                              ? 'bg-amber-500'
                              : log.severity === 'success'
                                ? 'bg-emerald-500'
                                : 'bg-blue-500'
                        }`}
                      />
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
