import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ScrollText,
  RefreshCw,
  Search,
  Download,
  Trash2,
  ShieldAlert,
  CheckCircle2,
  AlertTriangle,
  Info,
  Eraser,
  X,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import { canWriteSection } from '../lib/permissions';
import type { AuditLogEntry, AuthStatus } from '../types';
import { FloatingNotice } from './FloatingNotice';

interface AuditStats {
  totalEntries?: number;
  totalLogs?: number;
  fileSizeBytes?: number;
  diskBytes?: number;
  maxSizeBytes?: number;
  maxMb?: number;
  pruneCount?: number;
  lastPrunedAt?: string;
}

interface AuditLogsViewProps {
  authStatus: AuthStatus | null;
}

const SEVERITY_OPTIONS = [
  { id: 'all', label: '全部级别' },
  { id: 'info', label: '信息' },
  { id: 'success', label: '成功' },
  { id: 'warning', label: '警告' },
  { id: 'error', label: '错误' },
] as const;

const CATEGORY_LABELS: Record<string, string> = {
  auth: '身份认证',
  security: '安全策略',
  users: '用户与权限',
  websites: '网站与反代',
  ssl: 'SSL 证书',
  panel: '容器与面板',
  dns: 'DNS 解析',
  cloud: '多云与 OCI',
  mcp: 'MCP / API',
  backup: '备份与恢复',
  system: '系统运行',
};

function formatBytes(bytes?: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export const AuditLogsView: React.FC<AuditLogsViewProps> = ({ authStatus }) => {
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [stats, setStats] = useState<AuditStats>({});
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState('');

  const [search, setSearch] = useState('');
  const [category, setCategory] = useState('all');
  const [severity, setSeverity] = useState('all');
  const [limit, setLimit] = useState(200);
  const [autoRefresh, setAutoRefresh] = useState(false);
  const [selectedLog, setSelectedLog] = useState<AuditLogEntry | null>(null);

  const canManage = canWriteSection(authStatus, 'audit') && (!authStatus?.role || authStatus.role === 'admin');

  const loadLogs = useCallback(async () => {
    setLoading(true);
    try {
      const qs = new URLSearchParams();
      qs.set('limit', String(limit));
      if (category !== 'all') qs.set('category', category);
      if (severity !== 'all') qs.set('severity', severity);
      if (search.trim()) qs.set('q', search.trim());
      const res = await apiRequest<{ logs?: AuditLogEntry[]; stats?: AuditStats }>(`/api/audit/logs?${qs.toString()}`);
      setLogs(res.logs || []);
      setStats(res.stats || {});
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '读取审计日志失败');
    } finally {
      setLoading(false);
    }
  }, [limit, category, severity, search]);

  useEffect(() => {
    void loadLogs();
  }, [loadLogs]);

  useEffect(() => {
    if (!autoRefresh) return;
    const timer = window.setInterval(() => void loadLogs(), 5000);
    return () => window.clearInterval(timer);
  }, [autoRefresh, loadLogs]);

  const categories = useMemo(() => {
    const set = new Set<string>(Object.keys(CATEGORY_LABELS));
    for (const l of logs) {
      if (l.category) set.add(l.category);
    }
    return Array.from(set);
  }, [logs]);

  const filteredLogs = useMemo(() => {
    const kw = search.trim().toLowerCase();
    return logs.filter((l) => {
      if (category !== 'all' && l.category !== category) return false;
      if (severity !== 'all' && l.severity !== severity) return false;
      if (!kw) return true;
      return (
        (l.action || '').toLowerCase().includes(kw) ||
        (l.actor || '').toLowerCase().includes(kw) ||
        (l.ip || '').toLowerCase().includes(kw) ||
        (l.target || '').toLowerCase().includes(kw) ||
        (l.details || '').toLowerCase().includes(kw)
      );
    });
  }, [logs, category, severity, search]);

  const summary = useMemo(() => {
    let warnings = 0;
    let errors = 0;
    let successes = 0;
    for (const l of filteredLogs) {
      if (l.severity === 'warning') warnings += 1;
      else if (l.severity === 'error') errors += 1;
      else if (l.severity === 'success') successes += 1;
    }
    return { total: filteredLogs.length, warnings, errors, successes };
  }, [filteredLogs]);

  const exportFile = (format: 'json' | 'csv') => {
    const filename = `netpulse-audit-${new Date().toISOString().slice(0, 10)}.${format}`;
    let content = '';
    let mime = 'application/json;charset=utf-8';
    if (format === 'json') {
      content = JSON.stringify(filteredLogs, null, 2);
    } else {
      mime = 'text/csv;charset=utf-8';
      const esc = (v: string) => `"${String(v ?? '').replace(/"/g, '""')}"`;
      const header = ['timestamp', 'category', 'severity', 'action', 'actor', 'ip', 'target', 'details'].join(',');
      const rows = filteredLogs.map((l) =>
        [l.timestamp, l.category, l.severity, l.action, l.actor, l.ip, l.target || '', l.details].map(esc).join(',')
      );
      content = [header, ...rows].join('\n');
    }
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
    setFeedback(`已导出 ${filteredLogs.length} 条审计记录为 ${format.toUpperCase()}`);
  };

  const handleEnforceCap = async () => {
    setBusy(true);
    try {
      await apiRequest('/api/audit/enforce', { method: 'POST', body: '{}' });
      setFeedback('已执行审计日志容量上限裁剪');
      await loadLogs();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '执行容量策略失败');
    } finally {
      setBusy(false);
    }
  };

  const handlePurgeLogs = async () => {
    setBusy(true);
    try {
      await apiRequest('/api/audit/purge', { method: 'POST', body: '{}' });
      setFeedback('已清空历史审计日志，并记录清空操作事件');
      await loadLogs();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '清空审计日志失败');
    } finally {
      setBusy(false);
    }
  };

  const renderSeverityBadge = (sev: string) => {
    if (sev === 'error') {
      return (
        <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-red-50 dark:bg-red-950/40 text-red-700 dark:text-red-300 text-[11px] font-medium">
          <ShieldAlert className="w-3 h-3" /> 错误
        </span>
      );
    }
    if (sev === 'warning') {
      return (
        <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-amber-50 dark:bg-amber-950/40 text-amber-700 dark:text-amber-300 text-[11px] font-medium">
          <AlertTriangle className="w-3 h-3" /> 警告
        </span>
      );
    }
    if (sev === 'success') {
      return (
        <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-emerald-50 dark:bg-emerald-950/40 text-emerald-700 dark:text-emerald-300 text-[11px] font-medium">
          <CheckCircle2 className="w-3 h-3" /> 成功
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 text-[11px] font-medium">
        <Info className="w-3 h-3" /> 信息
      </span>
    );
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight flex items-center gap-2">
            <ScrollText className="w-5 h-5 text-blue-600 dark:text-blue-400" />
            审计日志中心
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            集中检索登录认证、容器编排、用户权限、安全策略与 MCP/API 调用审计记录
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <label className="inline-flex items-center gap-1.5 text-xs text-slate-600 dark:text-slate-300 px-2">
            <input
              type="checkbox"
              checked={autoRefresh}
              onChange={(e) => setAutoRefresh(e.target.checked)}
              className="rounded accent-blue-600"
            />
            自动刷新 (5s)
          </label>
          <button
            type="button"
            onClick={() => exportFile('csv')}
            className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium inline-flex items-center gap-1.5"
          >
            <Download className="w-3.5 h-3.5" /> 导出 CSV
          </button>
          <button
            type="button"
            onClick={() => exportFile('json')}
            className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium inline-flex items-center gap-1.5"
          >
            <Download className="w-3.5 h-3.5" /> 导出 JSON
          </button>
          <button
            type="button"
            disabled={loading}
            onClick={() => void loadLogs()}
            className="h-8 px-3 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center gap-1.5"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} /> 刷新
          </button>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-4 py-3">
          <div className="text-xs text-slate-500">当前筛选记录</div>
          <div className="text-xl font-semibold tabular-nums mt-0.5">{summary.total}</div>
          <div className="text-[11px] text-slate-400 mt-0.5">
            总库 {stats.totalEntries ?? stats.totalLogs ?? logs.length} 条
          </div>
        </div>
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-4 py-3">
          <div className="text-xs text-slate-500">警告 / 错误事件</div>
          <div className="text-xl font-semibold tabular-nums mt-0.5">
            <span className="text-amber-600 dark:text-amber-400">{summary.warnings}</span>
            <span className="text-slate-300 dark:text-slate-700 mx-1">/</span>
            <span className="text-red-600 dark:text-red-400">{summary.errors}</span>
          </div>
          <div className="text-[11px] text-slate-400 mt-0.5">成功操作 {summary.successes} 次</div>
        </div>
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-4 py-3">
          <div className="text-xs text-slate-500">存储占用</div>
          <div className="text-xl font-semibold tabular-nums mt-0.5">
            {formatBytes(stats.fileSizeBytes ?? stats.diskBytes)}
          </div>
          <div className="text-[11px] text-slate-400 mt-0.5">
            上限 {stats.maxSizeBytes ? formatBytes(stats.maxSizeBytes) : `${stats.maxMb ?? 20} MB`}
          </div>
        </div>
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-4 py-3 flex flex-col justify-between">
          <div>
            <div className="text-xs text-slate-500">自动裁剪次数</div>
            <div className="text-xl font-semibold tabular-nums mt-0.5">{stats.pruneCount ?? 0}</div>
          </div>
          {canManage && (
            <div className="flex items-center gap-2 mt-1">
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleEnforceCap()}
                className="text-[11px] text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-1"
              >
                <Eraser className="w-3 h-3" /> 容量裁剪
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => void handlePurgeLogs()}
                className="text-[11px] text-red-600 dark:text-red-400 hover:underline inline-flex items-center gap-1"
              >
                <Trash2 className="w-3 h-3" /> 清空
              </button>
            </div>
          )}
        </div>
      </div>

      <FloatingNotice
        message={feedback}
        type="auto"
        onClose={() => setFeedback('')}
      />

      {/* Filter Toolbar */}
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-3 space-y-2.5">
        <div className="flex flex-wrap items-center gap-1.5">
          {[
            { id: 'all', label: '全部审计' },
            { id: 'websites', label: '网站与跨节点同步' },
            { id: 'users', label: '成员与分组权限' },
            { id: 'security', label: '安全策略' },
            { id: 'auth', label: '登录认证' },
          ].map((quick) => (
            <button
              key={quick.id}
              type="button"
              onClick={() => setCategory(quick.id)}
              className={`h-7 px-2.5 rounded-md text-xs font-medium whitespace-nowrap transition-colors ${
                category === quick.id
                  ? 'bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900'
                  : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800'
              }`}
            >
              {quick.label}
            </button>
          ))}
        </div>
        <div className="flex flex-wrap items-center gap-2.5">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="搜索动作、操作者、IP、目标对象或详情..."
            className="w-full h-8 pl-8 pr-3 rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-xs focus:outline-none focus:border-blue-500"
          />
        </div>
        <select
          value={category}
          onChange={(e) => setCategory(e.target.value)}
          className="h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
        >
          <option value="all">全部分类</option>
          {categories.map((cat) => (
            <option key={cat} value={cat}>{CATEGORY_LABELS[cat] || cat}</option>
          ))}
        </select>
        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
        >
          {SEVERITY_OPTIONS.map((opt) => (
            <option key={opt.id} value={opt.id}>{opt.label}</option>
          ))}
        </select>
        <select
          value={limit}
          onChange={(e) => setLimit(Number(e.target.value))}
          className="h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
        >
          <option value={100}>最近 100 条</option>
          <option value={200}>最近 200 条</option>
          <option value={500}>最近 500 条</option>
          <option value={1000}>最近 1000 条</option>
        </select>
        </div>
      </div>

      {/* Audit Table */}
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800">
            <tr>
              <th className="py-2.5 px-4 font-medium whitespace-nowrap">时间</th>
              <th className="py-2.5 px-3 font-medium whitespace-nowrap">级别</th>
              <th className="py-2.5 px-3 font-medium whitespace-nowrap">分类</th>
              <th className="py-2.5 px-3 font-medium whitespace-nowrap">动作</th>
              <th className="py-2.5 px-3 font-medium whitespace-nowrap">操作者 / IP</th>
              <th className="py-2.5 px-4 font-medium">详情摘要</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
            {filteredLogs.map((l) => (
              <tr
                key={l.id}
                onClick={() => setSelectedLog(l)}
                className="hover:bg-slate-50/80 dark:hover:bg-slate-800/40 cursor-pointer"
              >
                <td className="py-2.5 px-4 font-mono text-[11px] text-slate-500 whitespace-nowrap tabular-nums">
                  {new Date(l.timestamp).toLocaleString()}
                </td>
                <td className="py-2.5 px-3 whitespace-nowrap">{renderSeverityBadge(l.severity)}</td>
                <td className="py-2.5 px-3 whitespace-nowrap text-slate-600 dark:text-slate-300">
                  {CATEGORY_LABELS[l.category] || l.category}
                </td>
                <td className="py-2.5 px-3 font-mono font-medium whitespace-nowrap text-slate-900 dark:text-slate-100">
                  {l.action}
                </td>
                <td className="py-2.5 px-3 font-mono text-[11px] whitespace-nowrap">
                  <div className="text-slate-800 dark:text-slate-200">{l.actor || '-'}</div>
                  <div className="text-slate-400">{l.ip || '-'}</div>
                </td>
                <td className="py-2.5 px-4 text-slate-600 dark:text-slate-300 max-w-[380px] truncate" title={l.details}>
                  {l.target ? <span className="font-mono text-blue-600 dark:text-blue-400 mr-1.5">[{l.target}]</span> : null}
                  {l.details}
                </td>
              </tr>
            ))}
            {filteredLogs.length === 0 && (
              <tr>
                <td colSpan={6} className="py-10 text-center text-slate-400">
                  {loading ? '正在读取审计日志...' : '没有符合当前筛选条件的审计记录'}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {/* Log Detail Modal */}
      {selectedLog && (
        <div className="fixed inset-0 z-50 bg-slate-950/55 flex items-center justify-center p-4" onClick={() => setSelectedLog(null)}>
          <div
            className="w-full max-w-xl rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between">
              <div className="font-semibold text-sm flex items-center gap-2">
                审计事件详情
                {renderSeverityBadge(selectedLog.severity)}
              </div>
              <button type="button" onClick={() => setSelectedLog(null)} className="text-slate-400 hover:text-slate-700">
                <X className="w-4 h-4" />
              </button>
            </div>
            <dl className="grid grid-cols-2 gap-3 text-xs">
              <div className="rounded border border-slate-200 dark:border-slate-800 p-2.5">
                <dt className="text-slate-400">事件 ID</dt>
                <dd className="font-mono mt-0.5 break-all">{selectedLog.id}</dd>
              </div>
              <div className="rounded border border-slate-200 dark:border-slate-800 p-2.5">
                <dt className="text-slate-400">时间</dt>
                <dd className="font-mono mt-0.5">{selectedLog.timestamp}</dd>
              </div>
              <div className="rounded border border-slate-200 dark:border-slate-800 p-2.5">
                <dt className="text-slate-400">分类 / 动作</dt>
                <dd className="font-mono mt-0.5">{selectedLog.category} · {selectedLog.action}</dd>
              </div>
              <div className="rounded border border-slate-200 dark:border-slate-800 p-2.5">
                <dt className="text-slate-400">操作者 / 来源 IP</dt>
                <dd className="font-mono mt-0.5">{selectedLog.actor} · {selectedLog.ip}</dd>
              </div>
            </dl>
            {selectedLog.target && (
              <div className="text-xs">
                <div className="text-slate-400 mb-1">目标对象</div>
                <div className="font-mono rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 px-3 py-2 break-all">
                  {selectedLog.target}
                </div>
              </div>
            )}
            <div className="text-xs">
              <div className="text-slate-400 mb-1">完整详情</div>
              <pre className="font-mono rounded border border-slate-200 dark:border-slate-800 bg-slate-950 text-slate-100 p-3 whitespace-pre-wrap break-words text-[11px]">
                {selectedLog.details}
              </pre>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
