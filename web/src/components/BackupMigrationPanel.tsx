import React, { useCallback, useEffect, useState } from 'react';
import {
  Archive,
  Clock,
  Database,
  Download,
  ExternalLink,
  FolderCog,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import type { BackupScheduleItem, NavSection } from '../types';

interface BackupScopeItem {
  id: string;
  label: string;
}

interface BackupArchiveItem {
  id: string;
  filename: string;
  sizeBytes?: number;
  scopes?: string[];
  encrypted?: boolean;
  includeSecrets?: boolean;
  note?: string;
  createdAt?: string;
}

interface ControlPlaneDBSnapshot {
  filename: string;
  driver: string;
  sizeBytes: number;
  createdAt: string;
  method: string;
}

interface ControlPlaneDBStatus {
  driver: string;
  journalMode: string;
  target: string;
  writePoolMax: number;
  readPoolMax: number;
  busyTimeoutMs?: number;
  schemaVersion: number;
  stateKeys: number;
  auditCount: number;
  sessionCount: number;
  sizeBytes: number;
  migratedFromJson?: boolean;
  backupEnabled: boolean;
  backupDir: string;
  backupIntervalHours: number;
  backupRetentionCount: number;
  backupRetentionDays: number;
  lastSnapshotAt?: string;
  lastSnapshotFile?: string;
  snapshotCount: number;
  snapshots?: ControlPlaneDBSnapshot[];
}

interface BackupMigrationPanelProps {
  onNotify: (text: string, type?: 'info' | 'success' | 'error') => void;
  onNavigate?: (section: NavSection) => void;
}

function formatBytes(bytes?: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export const BackupMigrationPanel: React.FC<BackupMigrationPanelProps> = ({
  onNotify,
  onNavigate,
}) => {
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState('');
  const [scopes, setScopes] = useState<BackupScopeItem[]>([]);
  const [archives, setArchives] = useState<BackupArchiveItem[]>([]);
  const [schedules, setSchedules] = useState<BackupScheduleItem[]>([]);
  const [effectiveDir, setEffectiveDir] = useState('/opt/netpulse/data/backups');
  const [defaultDir, setDefaultDir] = useState('/opt/netpulse/data/backups');
  const [customDir, setCustomDir] = useState('');
  const [dbStatus, setDbStatus] = useState<ControlPlaneDBStatus | null>(null);

  const [createOpen, setCreateOpen] = useState(false);
  const [createForm, setCreateForm] = useState({
    scopes: [] as string[],
    includeSecrets: true,
    encrypt: false,
    passphrase: '',
    note: '',
  });

  const [restoreOpen, setRestoreOpen] = useState(false);
  const [restoreForm, setRestoreForm] = useState({
    archiveId: '',
    passphrase: '',
    mode: 'merge' as 'merge' | 'replace',
  });

  const [schedOpen, setSchedOpen] = useState(false);
  const [schedForm, setSchedForm] = useState({
    id: '',
    name: '每日凌晨自动全量备份',
    enabled: true,
    cronExpression: '0 3 * * *',
    scopes: [] as string[],
    includeSecrets: true,
    encrypt: false,
    passphrase: '',
    retentionCount: 7,
    retentionDays: 30,
  });

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [scopeRes, archRes, setRes, schedRes, dbRes] = await Promise.all([
        apiRequest<{ scopes?: Array<string | BackupScopeItem> }>('/api/backups/scopes').catch(() => ({ scopes: [] as Array<string | BackupScopeItem> })),
        apiRequest<{ archives?: BackupArchiveItem[]; effectiveDir?: string; defaultDir?: string }>('/api/backups/archives').catch(() => ({ archives: [] as BackupArchiveItem[], effectiveDir: undefined as string | undefined, defaultDir: undefined as string | undefined })),
        apiRequest<{ customDir?: string; defaultDir?: string; effectiveDir?: string; settings?: { customDir?: string } }>('/api/backups/settings').catch(() => ({ customDir: undefined as string | undefined, defaultDir: undefined as string | undefined, effectiveDir: undefined as string | undefined, settings: undefined as { customDir?: string } | undefined })),
        apiRequest<{ schedules?: BackupScheduleItem[] }>('/api/backups/schedules').catch(() => ({ schedules: [] as BackupScheduleItem[] })),
        apiRequest<{ database?: ControlPlaneDBStatus }>('/api/system/database/status').catch(() => ({ database: undefined as ControlPlaneDBStatus | undefined })),
      ]);
      const normalized = (scopeRes.scopes || []).map((s) =>
        typeof s === 'string' ? { id: s, label: s } : s
      );
      setScopes(normalized);
      setArchives(archRes.archives || []);
      setSchedules(schedRes.schedules || []);
      setDbStatus(dbRes.database || null);
      setDefaultDir(setRes.defaultDir || archRes.defaultDir || '/opt/netpulse/data/backups');
      setEffectiveDir(setRes.effectiveDir || archRes.effectiveDir || '/opt/netpulse/data/backups');
      setCustomDir(setRes.customDir ?? setRes.settings?.customDir ?? '');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '加载备份与迁移数据失败', 'error');
    } finally {
      setLoading(false);
    }
  }, [onNotify]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleTestDir = async () => {
    setBusy('test-dir');
    try {
      const res = await apiRequest<{ message?: string }>('/api/backups/settings/test-dir', {
        method: 'POST',
        body: JSON.stringify({ dir: customDir.trim() }),
      });
      onNotify(res.message || '目录可写校验通过', 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '目录校验失败', 'error');
    } finally {
      setBusy('');
    }
  };

  const handleSaveDir = async () => {
    setBusy('save-dir');
    try {
      await apiRequest('/api/backups/settings', {
        method: 'PUT',
        body: JSON.stringify({ customDir: customDir.trim() }),
      });
      onNotify('备份与迁移存储目录已保存', 'success');
      await loadAll();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '保存目录失败', 'error');
    } finally {
      setBusy('');
    }
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy('create');
    try {
      await apiRequest('/api/backups/create', {
        method: 'POST',
        body: JSON.stringify({
          scopes: createForm.scopes.length > 0 ? createForm.scopes : scopes.map((s) => s.id),
          includeSecrets: createForm.includeSecrets,
          encrypt: createForm.encrypt,
          passphrase: createForm.encrypt ? createForm.passphrase : undefined,
          note: createForm.note.trim(),
        }),
      });
      setCreateOpen(false);
      onNotify('已生成全量配置迁移快照', 'success');
      await loadAll();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '创建快照失败', 'error');
    } finally {
      setBusy('');
    }
  };

  const handleRestore = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy('restore');
    try {
      const res = await apiRequest<{ message?: string }>('/api/backups/restore', {
        method: 'POST',
        body: JSON.stringify(restoreForm),
      });
      setRestoreOpen(false);
      onNotify(res.message || '迁移快照已恢复完成', 'success');
      await loadAll();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '恢复快照失败', 'error');
    } finally {
      setBusy('');
    }
  };

  const handleDelete = async (item: BackupArchiveItem) => {
    setBusy(`del-${item.id}`);
    try {
      await apiRequest(`/api/backups/archives/${encodeURIComponent(item.id)}`, { method: 'DELETE' });
      onNotify(`已删除快照 ${item.filename}`, 'success');
      await loadAll();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '删除失败', 'error');
    } finally {
      setBusy('');
    }
  };

  const handleSaveSchedule = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy('save-sched');
    try {
      const payload = {
        name: schedForm.name.trim(),
        enabled: schedForm.enabled,
        cronExpression: schedForm.cronExpression.trim(),
        scopes: schedForm.scopes.length > 0 ? schedForm.scopes : scopes.map((s) => s.id),
        includeSecrets: schedForm.includeSecrets,
        encrypt: schedForm.encrypt,
        passphrase: schedForm.encrypt ? schedForm.passphrase : '',
        retentionCount: Number(schedForm.retentionCount) || 7,
        retentionDays: Math.max(0, Number(schedForm.retentionDays) || 0),
      };
      if (schedForm.id) {
        await apiRequest(`/api/backups/schedules/${encodeURIComponent(schedForm.id)}`, {
          method: 'PUT',
          body: JSON.stringify(payload),
        });
      } else {
        await apiRequest('/api/backups/schedules', {
          method: 'POST',
          body: JSON.stringify(payload),
        });
      }
      setSchedOpen(false);
      onNotify('定时备份计划已保存并同步到计划任务列表', 'success');
      await loadAll();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '保存备份计划失败', 'error');
    } finally {
      setBusy('');
    }
  };

  const handleToggleSchedule = async (sc: BackupScheduleItem) => {
    setBusy(`toggle-sc-${sc.id}`);
    try {
      await apiRequest(`/api/backups/schedules/${encodeURIComponent(sc.id)}`, {
        method: 'PUT',
        body: JSON.stringify({ enabled: !sc.enabled }),
      });
      onNotify(`备份计划「${sc.name}」已${!sc.enabled ? '启用' : '暂停'}`, 'success');
      await loadAll();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '切换失败', 'error');
    } finally {
      setBusy('');
    }
  };

  const handleRunSchedule = async (sc: BackupScheduleItem) => {
    setBusy(`run-sc-${sc.id}`);
    try {
      await apiRequest(`/api/backups/schedules/${encodeURIComponent(sc.id)}/run`, { method: 'POST' });
      onNotify(`备份计划「${sc.name}」已触发执行`, 'success');
      await loadAll();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '执行失败', 'error');
    } finally {
      setBusy('');
    }
  };

  const handleDeleteSchedule = async (sc: BackupScheduleItem) => {
    setBusy(`del-sc-${sc.id}`);
    try {
      await apiRequest(`/api/backups/schedules/${encodeURIComponent(sc.id)}`, { method: 'DELETE' });
      onNotify(`已删除备份计划「${sc.name}」`, 'success');
      await loadAll();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '删除失败', 'error');
    } finally {
      setBusy('');
    }
  };

  const handleCreateDbSnapshot = async () => {
    setBusy('db-snap');
    try {
      const res = await apiRequest<{ snapshot?: ControlPlaneDBSnapshot; database?: ControlPlaneDBStatus }>('/api/system/database/backup', {
        method: 'POST',
        body: JSON.stringify({}),
      });
      if (res.database) setDbStatus(res.database);
      onNotify(`已生成控制面数据库在线快照 ${res.snapshot?.filename || ''}`.trim(), 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '创建数据库快照失败', 'error');
    } finally {
      setBusy('');
    }
  };

  return (
    <div className="space-y-4">
      {dbStatus && (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold flex items-center gap-2">
                <Database className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                控制面双模数据库（{dbStatus.driver.toUpperCase()}）
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                模式: <span className="font-mono text-slate-700 dark:text-slate-300">{dbStatus.journalMode}</span>
                {' · '}连接池: <span className="font-mono text-slate-700 dark:text-slate-300">W:{dbStatus.writePoolMax} / R:{dbStatus.readPoolMax}</span>
                {dbStatus.busyTimeoutMs ? <> · 锁等待: <span className="font-mono text-slate-700 dark:text-slate-300">{dbStatus.busyTimeoutMs}ms</span></> : null}
                {' · '}数据体积: <span className="font-mono text-slate-700 dark:text-slate-300">{formatBytes(dbStatus.sizeBytes)}</span>
              </p>
              <p className="text-[11px] font-mono text-slate-400 mt-1">
                自动快照: {dbStatus.backupEnabled ? `每 ${dbStatus.backupIntervalHours}h · 保留 ${dbStatus.backupRetentionCount} 份${dbStatus.backupRetentionDays > 0 ? ` / ${dbStatus.backupRetentionDays} 天` : ''}` : '已关闭'}
                {' · '}已有快照 {dbStatus.snapshotCount} 份
                {dbStatus.lastSnapshotAt ? ` · 最近: ${new Date(dbStatus.lastSnapshotAt).toLocaleString()}` : ''}
              </p>
            </div>
            <button
              type="button"
              disabled={busy === 'db-snap'}
              onClick={() => void handleCreateDbSnapshot()}
              className="h-8 px-3 rounded-md bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-medium inline-flex items-center gap-1.5"
            >
              <Database className="w-3.5 h-3.5" /> {busy === 'db-snap' ? '快照中...' : '立即创建在线快照'}
            </button>
          </div>
          {dbStatus.snapshots && dbStatus.snapshots.length > 0 && (
            <div className="pt-2 border-t border-slate-100 dark:border-slate-800 space-y-1 text-[11px] font-mono text-slate-500">
              {dbStatus.snapshots.slice(0, 3).map((snap) => (
                <div key={snap.filename} className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-slate-700 dark:text-slate-300 truncate">{snap.filename}</span>
                  <span className="shrink-0 tabular-nums">
                    {snap.method} · {formatBytes(snap.sizeBytes)} · {new Date(snap.createdAt).toLocaleString()}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold flex items-center gap-2">
              <Archive className="w-4 h-4 text-blue-600 dark:text-blue-400" />
              全量配置快照与跨机迁移
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
              导出 DNS、多云凭据、网站、安全与用户等配置包，支持加密打包与跨实例恢复；下方定时备份计划保存后会自动同步至「自动化任务 → 定时调度（计划任务）」列表。
            </p>
            <p className="text-[11px] font-mono text-slate-400 mt-1">
              当前生效目录: {effectiveDir || defaultDir}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {onNavigate && (
              <button
                type="button"
                onClick={() => onNavigate('ops')}
                className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs inline-flex items-center gap-1.5"
              >
                <ExternalLink className="w-3.5 h-3.5" /> 查看计划任务
              </button>
            )}
            <button
              type="button"
              onClick={() => void loadAll()}
              disabled={loading}
              className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs inline-flex items-center gap-1.5"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} /> 刷新
            </button>
            <button
              type="button"
              onClick={() => {
                setRestoreForm({ archiveId: archives[0]?.id || '', passphrase: '', mode: 'merge' });
                setRestoreOpen(true);
              }}
              className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs inline-flex items-center gap-1.5"
            >
              <Upload className="w-3.5 h-3.5" /> 恢复快照
            </button>
            <button
              type="button"
              onClick={() => {
                setCreateForm({
                  scopes: scopes.map((s) => s.id),
                  includeSecrets: true,
                  encrypt: false,
                  passphrase: '',
                  note: '',
                });
                setCreateOpen(true);
              }}
              className="h-8 px-3 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center gap-1.5"
            >
              <Plus className="w-3.5 h-3.5" /> 创建迁移快照
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 pt-3 border-t border-slate-100 dark:border-slate-800 text-xs">
          <FolderCog className="w-4 h-4 text-slate-400 shrink-0" />
          <input
            value={customDir}
            onChange={(e) => setCustomDir(e.target.value)}
            placeholder={`自定义备份目录（留空使用默认 ${defaultDir}）`}
            className="flex-1 min-w-[220px] h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
          />
          <button
            type="button"
            disabled={busy === 'test-dir'}
            onClick={() => void handleTestDir()}
            className="h-9 px-3 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
          >
            测试可写
          </button>
          <button
            type="button"
            disabled={busy === 'save-dir'}
            onClick={() => void handleSaveDir()}
            className="h-9 px-3.5 rounded-md bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 font-medium"
          >
            保存目录
          </button>
        </div>
      </div>

      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800">
            <tr>
              <th className="py-2.5 px-4 font-medium">快照文件</th>
              <th className="py-2.5 px-4 font-medium">包含模块</th>
              <th className="py-2.5 px-4 font-medium">大小 / 创建时间</th>
              <th className="py-2.5 px-4 font-medium text-right">操作</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
            {archives.length === 0 ? (
              <tr>
                <td colSpan={4} className="py-8 text-center text-slate-400">
                  暂无迁移备份文件，点击「创建迁移快照」立即生成
                </td>
              </tr>
            ) : (
              archives.map((arch) => (
                <tr key={arch.id}>
                  <td className="py-2.5 px-4 font-mono">
                    <div className="font-semibold text-slate-900 dark:text-slate-100">{arch.filename}</div>
                    {arch.note && <div className="text-[11px] text-slate-500 font-sans">{arch.note}</div>}
                  </td>
                  <td className="py-2.5 px-4 font-mono text-slate-500">
                    {(arch.scopes || []).join(', ') || 'all'}
                    {arch.encrypted ? ' · AES加密' : ''}
                    {arch.includeSecrets ? ' · 含凭据' : ''}
                  </td>
                  <td className="py-2.5 px-4 font-mono tabular-nums text-slate-500">
                    <div>{formatBytes(arch.sizeBytes)}</div>
                    <div className="text-[11px]">{arch.createdAt ? new Date(arch.createdAt).toLocaleString() : '-'}</div>
                  </td>
                  <td className="py-2.5 px-4 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-1.5">
                      <a
                        href={`/api/backups/archives/${encodeURIComponent(arch.id)}/download`}
                        className="h-7 px-2.5 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 inline-flex items-center gap-1"
                      >
                        <Download className="w-3 h-3" /> 下载
                      </a>
                      <button
                        type="button"
                        onClick={() => {
                          setRestoreForm({ archiveId: arch.id, passphrase: '', mode: 'merge' });
                          setRestoreOpen(true);
                        }}
                        className="h-7 px-2.5 rounded border border-blue-200 dark:border-blue-900/60 text-blue-600 dark:text-blue-400 hover:bg-blue-50 dark:hover:bg-blue-950/30 inline-flex items-center gap-1"
                      >
                        <RotateCcw className="w-3 h-3" /> 恢复
                      </button>
                      <button
                        type="button"
                        disabled={busy === `del-${arch.id}`}
                        onClick={() => void handleDelete(arch)}
                        className="h-7 px-2 rounded border border-slate-200 dark:border-slate-700 text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30"
                      >
                        <Trash2 className="w-3 h-3" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Scheduled Backup Policies (synced to Cron Jobs list) */}
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h4 className="text-sm font-semibold flex items-center gap-2">
              <Clock className="w-4 h-4 text-blue-600 dark:text-blue-400" />
              定时备份计划 ({schedules.length})
            </h4>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              新建或修改后会自动落地到「自动化任务 → 定时调度（计划任务）」列表，支持在计划任务中统一查看与手动触发。
            </p>
          </div>
          <button
            type="button"
            onClick={() => {
              setSchedForm({
                id: '',
                name: '每日凌晨自动全量备份',
                enabled: true,
                cronExpression: '0 3 * * *',
                scopes: scopes.map((s) => s.id),
                includeSecrets: true,
                encrypt: false,
                passphrase: '',
                retentionCount: 7,
                retentionDays: 30,
              });
              setSchedOpen(true);
            }}
            className="h-8 px-3 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center gap-1.5"
          >
            <Plus className="w-3.5 h-3.5" /> 新增备份计划
          </button>
        </div>

        {schedules.length === 0 ? (
          <div className="py-6 text-center text-xs text-slate-400 border border-dashed border-slate-200 dark:border-slate-800 rounded-md">
            暂无自动定时备份计划
          </div>
        ) : (
          <div className="divide-y divide-slate-100 dark:divide-slate-800 text-xs">
            {schedules.map((sc) => (
              <div key={sc.id} className="py-2.5 flex flex-wrap items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="font-semibold text-slate-900 dark:text-slate-100">{sc.name}</span>
                    <span className="font-mono text-blue-600 dark:text-blue-400">{sc.cronExpression}</span>
                    <span className={sc.enabled ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-400'}>
                      ● {sc.enabled ? '已启用' : '已暂停'}
                    </span>
                  </div>
                  <div className="text-[11px] font-mono text-slate-500 mt-0.5">
                    保留 {sc.retentionCount} 份{sc.retentionDays ? ` / ${sc.retentionDays} 天` : ''} · 模块: {(sc.scopes || []).join(', ') || 'all'} · 上次:{' '}
                    {sc.lastRunAt ? new Date(sc.lastRunAt).toLocaleString() : '未执行'} {sc.lastStatus || ''}
                  </div>
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  <button
                    type="button"
                    disabled={busy === `toggle-sc-${sc.id}`}
                    onClick={() => void handleToggleSchedule(sc)}
                    className="h-7 px-2.5 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
                  >
                    {sc.enabled ? '暂停' : '启用'}
                  </button>
                  <button
                    type="button"
                    disabled={busy === `run-sc-${sc.id}`}
                    onClick={() => void handleRunSchedule(sc)}
                    className="h-7 px-2.5 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 inline-flex items-center gap-1"
                  >
                    <Play className="w-3 h-3" /> 立即执行
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setSchedForm({
                        id: sc.id,
                        name: sc.name,
                        enabled: sc.enabled,
                        cronExpression: sc.cronExpression,
                        scopes: sc.scopes || scopes.map((s) => s.id),
                        includeSecrets: sc.includeSecrets ?? true,
                        encrypt: Boolean(sc.encrypt),
                        passphrase: '',
                        retentionCount: sc.retentionCount || 7,
                        retentionDays: sc.retentionDays ?? 30,
                      });
                      setSchedOpen(true);
                    }}
                    className="h-7 px-2.5 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
                  >
                    编辑
                  </button>
                  <button
                    type="button"
                    disabled={busy === `del-sc-${sc.id}`}
                    onClick={() => void handleDeleteSchedule(sc)}
                    className="h-7 px-2 rounded border border-slate-200 dark:border-slate-700 text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30"
                  >
                    <Trash2 className="w-3 h-3" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {createOpen && (
        <div className="fixed inset-0 z-50 bg-slate-950/55 flex items-center justify-center p-4">
          <form onSubmit={handleCreate} className="w-full max-w-md rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4 text-xs">
            <div className="flex items-center justify-between">
              <h4 className="text-sm font-semibold">创建迁移快照</h4>
              <button type="button" onClick={() => setCreateOpen(false)} className="text-slate-400 hover:text-slate-700">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div>
              <label className="block text-slate-500 mb-1.5">选择包含模块</label>
              <div className="grid grid-cols-2 gap-1.5 max-h-40 overflow-y-auto border border-slate-200 dark:border-slate-800 rounded-md p-2.5">
                {scopes.map((s) => {
                  const checked = createForm.scopes.includes(s.id);
                  return (
                    <label key={s.id} className="inline-flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={(e) => {
                          setCreateForm((prev) => ({
                            ...prev,
                            scopes: e.target.checked
                              ? [...prev.scopes, s.id]
                              : prev.scopes.filter((x) => x !== s.id),
                          }));
                        }}
                        className="accent-blue-600"
                      />
                      <span className="truncate">{s.label}</span>
                    </label>
                  );
                })}
              </div>
            </div>
            <div className="flex flex-wrap gap-4">
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={createForm.includeSecrets}
                  onChange={(e) => setCreateForm({ ...createForm, includeSecrets: e.target.checked })}
                  className="accent-blue-600"
                />
                <span>包含加密凭据</span>
              </label>
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={createForm.encrypt}
                  onChange={(e) => setCreateForm({ ...createForm, encrypt: e.target.checked })}
                  className="accent-blue-600"
                />
                <span>口令加密打包</span>
              </label>
            </div>
            {createForm.encrypt && (
              <input
                type="password"
                required
                value={createForm.passphrase}
                onChange={(e) => setCreateForm({ ...createForm, passphrase: e.target.value })}
                placeholder="输入加密口令"
                className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
              />
            )}
            <input
              type="text"
              value={createForm.note}
              onChange={(e) => setCreateForm({ ...createForm, note: e.target.value })}
              placeholder="备注说明（可选）"
              className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
            />
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setCreateOpen(false)} className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-700">
                取消
              </button>
              <button type="submit" disabled={busy === 'create'} className="h-8 px-4 rounded-md bg-blue-600 text-white font-medium">
                {busy === 'create' ? '生成中...' : '立即生成'}
              </button>
            </div>
          </form>
        </div>
      )}

      {restoreOpen && (
        <div className="fixed inset-0 z-50 bg-slate-950/55 flex items-center justify-center p-4">
          <form onSubmit={handleRestore} className="w-full max-w-md rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4 text-xs">
            <div className="flex items-center justify-between">
              <h4 className="text-sm font-semibold">恢复迁移快照</h4>
              <button type="button" onClick={() => setRestoreOpen(false)} className="text-slate-400 hover:text-slate-700">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div>
              <label className="block text-slate-500 mb-1">选择快照文件</label>
              <select
                value={restoreForm.archiveId}
                onChange={(e) => setRestoreForm({ ...restoreForm, archiveId: e.target.value })}
                className="w-full h-9 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
              >
                {archives.map((a) => (
                  <option key={a.id} value={a.id}>{a.filename}</option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-slate-500 mb-1">恢复模式</label>
              <select
                value={restoreForm.mode}
                onChange={(e) => setRestoreForm({ ...restoreForm, mode: e.target.value as 'merge' | 'replace' })}
                className="w-full h-9 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
              >
                <option value="merge">增量合并（保留现有不冲突项）</option>
                <option value="replace">完整覆盖（替换目标模块）</option>
              </select>
            </div>
            <input
              type="password"
              value={restoreForm.passphrase}
              onChange={(e) => setRestoreForm({ ...restoreForm, passphrase: e.target.value })}
              placeholder="解密口令（若备份未加密可留空）"
              className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
            />
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setRestoreOpen(false)} className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-700">
                取消
              </button>
              <button type="submit" disabled={busy === 'restore'} className="h-8 px-4 rounded-md bg-blue-600 text-white font-medium">
                {busy === 'restore' ? '恢复中...' : '确认恢复'}
              </button>
            </div>
          </form>
        </div>
      )}
      {schedOpen && (
        <div className="fixed inset-0 z-50 bg-slate-950/55 flex items-center justify-center p-4">
          <form onSubmit={handleSaveSchedule} className="w-full max-w-md rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4 text-xs">
            <div className="flex items-center justify-between">
              <h4 className="text-sm font-semibold">{schedForm.id ? '编辑定时备份计划' : '新增定时备份计划'}</h4>
              <button type="button" onClick={() => setSchedOpen(false)} className="text-slate-400 hover:text-slate-700">
                <X className="w-4 h-4" />
              </button>
            </div>
            <input
              required
              value={schedForm.name}
              onChange={(e) => setSchedForm({ ...schedForm, name: e.target.value })}
              placeholder="计划名称"
              className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
            />
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div>
                <label className="block text-slate-500 mb-1">Cron 表达式</label>
                <input
                  required
                  value={schedForm.cronExpression}
                  onChange={(e) => setSchedForm({ ...schedForm, cronExpression: e.target.value })}
                  placeholder="0 3 * * *"
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">保留份数</label>
                <input
                  type="number"
                  min={1}
                  value={schedForm.retentionCount}
                  onChange={(e) => setSchedForm({ ...schedForm, retentionCount: Number(e.target.value) })}
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">保留天数 (0=不限)</label>
                <input
                  type="number"
                  min={0}
                  value={schedForm.retentionDays}
                  onChange={(e) => setSchedForm({ ...schedForm, retentionDays: Number(e.target.value) })}
                  className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
            </div>
            <div>
              <label className="block text-slate-500 mb-1.5">备份模块</label>
              <div className="grid grid-cols-2 gap-1.5 max-h-36 overflow-y-auto border border-slate-200 dark:border-slate-800 rounded-md p-2.5">
                {scopes.map((s) => {
                  const checked = schedForm.scopes.includes(s.id);
                  return (
                    <label key={s.id} className="inline-flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={(e) => {
                          setSchedForm((prev) => ({
                            ...prev,
                            scopes: e.target.checked
                              ? [...prev.scopes, s.id]
                              : prev.scopes.filter((x) => x !== s.id),
                          }));
                        }}
                        className="accent-blue-600"
                      />
                      <span className="truncate">{s.label}</span>
                    </label>
                  );
                })}
              </div>
            </div>
            <div className="flex flex-wrap gap-4">
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={schedForm.enabled}
                  onChange={(e) => setSchedForm({ ...schedForm, enabled: e.target.checked })}
                  className="accent-blue-600"
                />
                <span>启用计划</span>
              </label>
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={schedForm.includeSecrets}
                  onChange={(e) => setSchedForm({ ...schedForm, includeSecrets: e.target.checked })}
                  className="accent-blue-600"
                />
                <span>包含凭据</span>
              </label>
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={schedForm.encrypt}
                  onChange={(e) => setSchedForm({ ...schedForm, encrypt: e.target.checked })}
                  className="accent-blue-600"
                />
                <span>加密打包</span>
              </label>
            </div>
            {schedForm.encrypt && (
              <input
                type="password"
                value={schedForm.passphrase}
                onChange={(e) => setSchedForm({ ...schedForm, passphrase: e.target.value })}
                placeholder="加密口令（编辑时留空保持不变）"
                className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
              />
            )}
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setSchedOpen(false)} className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-700">
                取消
              </button>
              <button type="submit" disabled={busy === 'save-sched'} className="h-8 px-4 rounded-md bg-blue-600 text-white font-medium">
                {busy === 'save-sched' ? '保存中...' : '保存并同步到计划任务'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
