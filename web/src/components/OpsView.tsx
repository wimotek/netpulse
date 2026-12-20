import React, { useEffect, useState, useCallback } from 'react';
import { Activity, Clock, Bell, HardDrive, Cpu, Play, Plus, Trash2, RefreshCw } from 'lucide-react';
import { apiRequest } from '../lib/api';
import type { BackupArchive, CronJobItem, McpTokenItem, NotificationChannel, ServiceMonitor } from '../types';

type OpsTab = 'monitors' | 'cron' | 'notifications' | 'backups' | 'mcp';

export const OpsView: React.FC = () => {
  const [tab, setTab] = useState<OpsTab>('monitors');
  const [monitors, setMonitors] = useState<ServiceMonitor[]>([]);
  const [crons, setCrons] = useState<CronJobItem[]>([]);
  const [channels, setChannels] = useState<NotificationChannel[]>([]);
  const [backups, setBackups] = useState<BackupArchive[]>([]);
  const [mcpTokens, setMcpTokens] = useState<McpTokenItem[]>([]);
  const [feedback, setFeedback] = useState('');

  const [newMon, setNewMon] = useState({ name: '', type: 'http', target: 'https://', intervalSec: 60 });
  const [newCron, setNewCron] = useState({ name: '', schedule: '0 */6 * * *', actionType: 'dns_sync' });

  const loadAll = useCallback(async () => {
    const [m, c, n, b, t] = await Promise.all([
      apiRequest<ServiceMonitor[]>('/api/monitors').catch(() => []),
      apiRequest<CronJobItem[]>('/api/cron/jobs').catch(() => []),
      apiRequest<NotificationChannel[]>('/api/notifications/channels').catch(() => []),
      apiRequest<{ archives?: BackupArchive[] }>('/api/backups/archives').catch(() => ({ archives: [] })),
      apiRequest<{ tokens?: McpTokenItem[] }>('/api/mcp/tokens').catch(() => ({ tokens: [] })),
    ]);
    setMonitors(Array.isArray(m) ? m : []);
    setCrons(Array.isArray(c) ? c : []);
    setChannels(Array.isArray(n) ? n : []);
    setBackups(b.archives || []);
    setMcpTokens(t.tokens || []);
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const createMonitor = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newMon.name.trim() || !newMon.target.trim()) return;
    await apiRequest('/api/monitors', { method: 'POST', body: JSON.stringify({ ...newMon, enabled: true }) });
    setNewMon({ name: '', type: 'http', target: 'https://', intervalSec: 60 });
    setFeedback('拨测监控项已创建');
    await loadAll();
  };

  const createCron = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newCron.name.trim()) return;
    await apiRequest('/api/cron/jobs', { method: 'POST', body: JSON.stringify({ ...newCron, enabled: true }) });
    setNewCron({ name: '', schedule: '0 */6 * * *', actionType: 'dns_sync' });
    setFeedback('计划任务已创建');
    await loadAll();
  };

  const createBackup = async () => {
    setFeedback('正在打包加密备份快照...');
    try {
      await apiRequest('/api/backups/create', { method: 'POST', body: JSON.stringify({ note: '手动快照' }) });
      setFeedback('备份快照创建完成');
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '备份失败');
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight">运维自动化与备份中心</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            HTTP/TCP 拨测监控、Cron 计划调度、事件通知渠道、配置迁移快照与 MCP 接口令牌
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadAll()}
          className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-xs font-medium inline-flex items-center gap-1.5"
        >
          <RefreshCw className="w-3.5 h-3.5" /> 刷新
        </button>
      </div>

      {feedback && (
        <div className="rounded-md border border-blue-200 dark:border-blue-900/60 bg-blue-50 dark:bg-blue-950/30 px-3.5 py-2 text-xs text-blue-800 dark:text-blue-200 flex items-center justify-between">
          <span>{feedback}</span>
          <button type="button" onClick={() => setFeedback('')} className="hover:underline">关闭</button>
        </div>
      )}

      <div className="border-b border-slate-200 dark:border-slate-800 flex items-center gap-5 text-xs font-medium overflow-x-auto">
        {([
          { id: 'monitors', label: `拨测监控 (${monitors.length})`, icon: Activity },
          { id: 'cron', label: `计划任务 (${crons.length})`, icon: Clock },
          { id: 'notifications', label: `通知渠道 (${channels.length})`, icon: Bell },
          { id: 'backups', label: `备份迁移 (${backups.length})`, icon: HardDrive },
          { id: 'mcp', label: `MCP 令牌 (${mcpTokens.length})`, icon: Cpu },
        ] as const).map(({ id, label, icon: Icon }) => (
          <button
            key={id}
            type="button"
            onClick={() => setTab(id)}
            className={`pb-2.5 border-b-2 inline-flex items-center gap-1.5 whitespace-nowrap ${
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

      {tab === 'monitors' && (
        <div className="space-y-4">
          <form onSubmit={createMonitor} className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 grid grid-cols-1 md:grid-cols-5 gap-2.5">
            <input
              placeholder="监控名称"
              value={newMon.name}
              onChange={(e) => setNewMon({ ...newMon, name: e.target.value })}
              className="h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
            />
            <select
              value={newMon.type}
              onChange={(e) => setNewMon({ ...newMon, type: e.target.value })}
              className="h-9 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
            >
              <option value="http">HTTP / HTTPS</option>
              <option value="tcp">TCP 端口</option>
            </select>
            <input
              placeholder="目标地址 (https://... 或 host:port)"
              value={newMon.target}
              onChange={(e) => setNewMon({ ...newMon, target: e.target.value })}
              className="h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono md:col-span-2"
            />
            <button type="submit" className="h-9 px-3 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center justify-center gap-1">
              <Plus className="w-3.5 h-3.5" /> 添加拨测
            </button>
          </form>

          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800">
                <tr>
                  <th className="py-2.5 px-4 font-medium">名称</th>
                  <th className="py-2.5 px-4 font-medium">目标</th>
                  <th className="py-2.5 px-4 font-medium">状态 / 延迟</th>
                  <th className="py-2.5 px-4 font-medium text-right">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {monitors.map((m) => (
                  <tr key={m.id}>
                    <td className="py-2.5 px-4 font-medium">{m.name}</td>
                    <td className="py-2.5 px-4 font-mono">{m.target}</td>
                    <td className="py-2.5 px-4 font-mono tabular-nums">
                      <span className="inline-flex items-center gap-1.5">
                        <span className={`w-1.5 h-1.5 rounded-full ${m.status === 'up' ? 'bg-emerald-500' : m.status === 'down' ? 'bg-red-500' : 'bg-slate-400'}`} />
                        {m.status} {m.latencyMs != null ? `· ${m.latencyMs}ms` : ''}
                      </span>
                    </td>
                    <td className="py-2.5 px-4 text-right space-x-2">
                      <button
                        type="button"
                        onClick={async () => {
                          await apiRequest(`/api/monitors/${encodeURIComponent(m.id)}/check`, { method: 'POST', body: '{}' });
                          await loadAll();
                        }}
                        className="text-blue-600 dark:text-blue-400 hover:underline"
                      >
                        立即探测
                      </button>
                      <button
                        type="button"
                        onClick={async () => {
                          await apiRequest(`/api/monitors/${encodeURIComponent(m.id)}`, { method: 'DELETE' });
                          await loadAll();
                        }}
                        className="text-red-600 dark:text-red-400 hover:underline"
                      >
                        删除
                      </button>
                    </td>
                  </tr>
                ))}
                {monitors.length === 0 && (
                  <tr><td colSpan={4} className="py-8 text-center text-slate-400">暂无拨测监控项</td></tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'cron' && (
        <div className="space-y-4">
          <form onSubmit={createCron} className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 grid grid-cols-1 md:grid-cols-4 gap-2.5">
            <input
              placeholder="任务名称"
              value={newCron.name}
              onChange={(e) => setNewCron({ ...newCron, name: e.target.value })}
              className="h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
            />
            <input
              placeholder="Cron 表达式 (0 */6 * * *)"
              value={newCron.schedule}
              onChange={(e) => setNewCron({ ...newCron, schedule: e.target.value })}
              className="h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
            />
            <select
              value={newCron.actionType}
              onChange={(e) => setNewCron({ ...newCron, actionType: e.target.value })}
              className="h-9 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
            >
              <option value="dns_sync">DNS 全量同步</option>
              <option value="cloud_sync">多云主机同步</option>
              <option value="ssl_renew">SSL 证书续签检查</option>
              <option value="backup">系统配置备份</option>
            </select>
            <button type="submit" className="h-9 px-3 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center justify-center gap-1">
              <Plus className="w-3.5 h-3.5" /> 新建任务
            </button>
          </form>

          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800">
                <tr>
                  <th className="py-2.5 px-4 font-medium">任务</th>
                  <th className="py-2.5 px-4 font-medium">Cron</th>
                  <th className="py-2.5 px-4 font-medium">动作</th>
                  <th className="py-2.5 px-4 font-medium text-right">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {crons.map((c) => (
                  <tr key={c.id}>
                    <td className="py-2.5 px-4 font-medium">{c.name}</td>
                    <td className="py-2.5 px-4 font-mono">{c.schedule}</td>
                    <td className="py-2.5 px-4 font-mono text-slate-500">{c.actionType}</td>
                    <td className="py-2.5 px-4 text-right space-x-2">
                      <button
                        type="button"
                        onClick={async () => {
                          await apiRequest(`/api/cron/jobs/${encodeURIComponent(c.id)}/run`, { method: 'POST', body: '{}' });
                          setFeedback(`已触发任务: ${c.name}`);
                          await loadAll();
                        }}
                        className="text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-0.5"
                      >
                        <Play className="w-3 h-3" /> 执行
                      </button>
                      <button
                        type="button"
                        onClick={async () => {
                          await apiRequest(`/api/cron/jobs/${encodeURIComponent(c.id)}`, { method: 'DELETE' });
                          await loadAll();
                        }}
                        className="text-red-600 dark:text-red-400 hover:underline"
                      >
                        删除
                      </button>
                    </td>
                  </tr>
                ))}
                {crons.length === 0 && (
                  <tr><td colSpan={4} className="py-8 text-center text-slate-400">暂无计划任务</td></tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'notifications' && (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3">
          {channels.map((ch) => (
            <div key={ch.id} className="flex items-center justify-between border-b last:border-b-0 border-slate-100 dark:border-slate-800 pb-2.5 last:pb-0 text-xs">
              <div>
                <div className="font-medium">{ch.name}</div>
                <div className="font-mono text-slate-500">{ch.type}</div>
              </div>
              <button
                type="button"
                onClick={async () => {
                  await apiRequest(`/api/notifications/channels/${encodeURIComponent(ch.id)}/test`, { method: 'POST', body: '{}' });
                  setFeedback(`已发送测试通知到 ${ch.name}`);
                }}
                className="text-blue-600 dark:text-blue-400 hover:underline"
              >
                发送测试
              </button>
            </div>
          ))}
          {channels.length === 0 && <div className="text-xs text-slate-400 text-center py-6">暂无通知渠道</div>}
        </div>
      )}

      {tab === 'backups' && (
        <div className="space-y-3">
          <div className="flex justify-end">
            <button
              type="button"
              onClick={() => void createBackup()}
              className="h-8 px-3 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium"
            >
              立即创建配置快照
            </button>
          </div>
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800">
                <tr>
                  <th className="py-2.5 px-4 font-medium">文件名</th>
                  <th className="py-2.5 px-4 font-medium">大小</th>
                  <th className="py-2.5 px-4 font-medium">创建时间</th>
                  <th className="py-2.5 px-4 font-medium text-right">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {backups.map((b) => (
                  <tr key={b.id}>
                    <td className="py-2.5 px-4 font-mono">{b.filename}</td>
                    <td className="py-2.5 px-4 font-mono tabular-nums">{(b.sizeBytes / 1024).toFixed(1)} KB</td>
                    <td className="py-2.5 px-4 font-mono text-slate-500">{new Date(b.createdAt).toLocaleString()}</td>
                    <td className="py-2.5 px-4 text-right space-x-2">
                      <a href={`/api/backups/archives/${encodeURIComponent(b.id)}/download`} className="text-blue-600 dark:text-blue-400 hover:underline">下载</a>
                      <button
                        type="button"
                        onClick={async () => {
                          await apiRequest(`/api/backups/archives/${encodeURIComponent(b.id)}`, { method: 'DELETE' });
                          await loadAll();
                        }}
                        className="text-red-600 dark:text-red-400 hover:underline"
                      >
                        <Trash2 className="w-3.5 h-3.5 inline" />
                      </button>
                    </td>
                  </tr>
                ))}
                {backups.length === 0 && (
                  <tr><td colSpan={4} className="py-8 text-center text-slate-400">暂无备份快照</td></tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'mcp' && (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-2.5">
          {mcpTokens.map((tk) => (
            <div key={tk.id} className="flex items-center justify-between border-b last:border-b-0 border-slate-100 dark:border-slate-800 pb-2.5 last:pb-0 text-xs">
              <div>
                <div className="font-medium">{tk.name}</div>
                <div className="font-mono text-slate-500">{tk.prefix}*** · {(tk.scopes || []).join(', ')}</div>
              </div>
              <span className="font-mono text-slate-400">{tk.enabled ? '启用' : '停用'}</span>
            </div>
          ))}
          {mcpTokens.length === 0 && <div className="text-xs text-slate-400 text-center py-6">暂无 MCP 访问令牌</div>}
        </div>
      )}
    </div>
  );
};
