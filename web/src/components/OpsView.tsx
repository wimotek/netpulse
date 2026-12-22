import React, { useEffect, useState, useCallback, useMemo, useRef } from 'react';
import {
  Activity,
  Bell,
  Clock,
  Archive,
  Cpu,
  Radio,
  Plus,
  RefreshCw,
  Trash2,
  Edit3,
  Play,
  Send,
  CheckCircle2,
  CheckCheck,
  Download,
  Upload,
  FolderCog,
  KeyRound,
  Terminal,
  Copy,
  X,
  Shield,
  Sparkles,
  RotateCcw,
  Info,
  FolderOpen,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import type {
  BackupArchive,
  BackupScheduleItem,
  CloudHost,
  CronJobItem,
  McpAccessLogItem,
  McpTokenItem,
  NotificationChannel,
  ServiceMonitor,
  SystemEventRecord,
  SystemEventRule,
} from '../types';

type OpsTab = 'monitors' | 'cron' | 'channels' | 'events' | 'backups' | 'mcp';

const CRON_TYPES = [
  { value: 'oci_ip_dns_policy', label: '云主机弹性 IP 轮换 & DNS 同步策略' },
  { value: 'dns_batch_sync', label: 'DNS 规则批量同步' },
  { value: 'oci_sniper_sweep', label: 'OCI 抢机巡检' },
  { value: 'cloud_ip_refresh', label: '云主机状态与 IP 刷新' },
  { value: 'monitor_sweep', label: '可用性监控全量巡检' },
  { value: 'audit_cleanup', label: '审计日志清理' },
];

const IP_POLICY_ACTIONS = [
  { value: 'sync_dns_only', label: '仅同步 DNS 解析' },
  { value: 'swap_ipv4', label: '轮换公网 IPv4' },
  { value: 'add_ipv6', label: '新增 IPv6 地址' },
  { value: 'swap_all_ipv6', label: '轮换全部 IPv6' },
  { value: 'delete_excess_ipv6', label: '清理多余 IPv6' },
  { value: 'rotate_dual_stack', label: '双栈 IPv4+IPv6 全轮换' },
];

const CHANNEL_TYPES = [
  { value: 'telegram', label: 'Telegram Bot' },
  { value: 'email', label: 'SMTP 邮件' },
  { value: 'bark', label: 'Bark (iOS)' },
  { value: 'serverchan', label: 'Server酱' },
  { value: 'discord', label: 'Discord Webhook' },
  { value: 'dingtalk', label: '钉钉机器人' },
  { value: 'wecom', label: '企业微信机器人' },
  { value: 'feishu', label: '飞书机器人' },
  { value: 'webhook', label: '通用 Webhook' },
];

export const OpsView: React.FC = () => {
  const [tab, setTab] = useState<OpsTab>('monitors');
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ type: 'success' | 'error' | 'info'; msg: string } | null>(null);

  // Core data
  const [monitors, setMonitors] = useState<ServiceMonitor[]>([]);
  const [jobs, setJobs] = useState<CronJobItem[]>([]);
  const [channels, setChannels] = useState<NotificationChannel[]>([]);
  const [hosts, setHosts] = useState<CloudHost[]>([]);

  // Event center
  const [eventCatalog, setEventCatalog] = useState<Array<{ id: string; name?: string; label?: string; description?: string; category?: string }>>([]);
  const [eventRules, setEventRules] = useState<SystemEventRule[]>([]);
  const [eventHistory, setEventHistory] = useState<SystemEventRecord[]>([]);
  const [eventStats, setEventStats] = useState<{ total?: number; unacknowledged?: number; failed?: number }>({});

  // Backups
  const [backupScopes, setBackupScopes] = useState<Array<{ id: string; label?: string; name?: string; description?: string } | string>>([]);
  const [archives, setArchives] = useState<BackupArchive[]>([]);
  const [backupDir, setBackupDir] = useState('');
  const [effectiveBackupDir, setEffectiveBackupDir] = useState('');
  const [defaultBackupDir, setDefaultBackupDir] = useState('');
  const [backupSchedules, setBackupSchedules] = useState<BackupScheduleItem[]>([]);

  // MCP
  const [mcpInfo, setMcpInfo] = useState<{
    endpoint?: string;
    protocolVersion?: string;
    tools?: Array<{ name: string; description?: string; inputSchema?: any }>;
    resources?: Array<{ uri: string; name?: string; description?: string }>;
    scopes?: string[];
  }>({});
  const [mcpTokens, setMcpTokens] = useState<McpTokenItem[]>([]);
  const [mcpLogs, setMcpLogs] = useState<McpAccessLogItem[]>([]);

  // Monitor selection, help popover & modal
  const [selectedMonId, setSelectedMonId] = useState<string | null>(null);
  const [showProbeHelp, setShowProbeHelp] = useState(false);
  const probeHelpRef = useRef<HTMLDivElement | null>(null);
  const [monModalOpen, setMonModalOpen] = useState(false);
  const [editingMon, setEditingMon] = useState<ServiceMonitor | null>(null);
  const [monForm, setMonForm] = useState({
    name: '',
    groupName: '',
    type: 'https',
    target: '',
    port: 443,
    expectedIp: '',
    httpMethod: 'GET',
    httpKeyword: '',
    expectedStatusCodes: '200-399',
    ignoreTlsErrors: false,
    checkTlsCert: true,
    tlsCertWarningDays: 14,
    intervalSeconds: 60,
    timeoutMs: 5000,
    failureThreshold: 2,
    enabled: true,
    notifyOnAlert: true,
  });

  // Cron modal
  const [cronModalOpen, setCronModalOpen] = useState(false);
  const [editingCron, setEditingCron] = useState<CronJobItem | null>(null);
  const [cronForm, setCronForm] = useState({
    name: '',
    type: 'dns_batch_sync',
    expression: '*/15 * * * *',
    enabled: true,
    policyScope: 'all',
    policyGroupsRaw: '',
    policyHostIds: [] as string[],
    policyAction: 'sync_dns_only',
    policyIpv6Count: 1,
    policySyncDnsAfter: true,
    policyNotify: true,
  });

  // Channel modal
  const [chModalOpen, setChModalOpen] = useState(false);
  const [editingCh, setEditingCh] = useState<NotificationChannel | null>(null);
  const [chForm, setChForm] = useState({
    name: '',
    type: 'telegram',
    enabled: true,
    target: '',
    secret: '',
    smtpHost: '',
    smtpPort: 465,
    smtpSecure: true,
    smtpUser: '',
    emailFrom: '',
    emailTo: '',
    serverChanVersion: 'turbo',
  });

  // Event rule & test emit modals
  const [evRuleModal, setEvRuleModal] = useState(false);
  const [evRuleForm, setEvRuleForm] = useState({
    id: '',
    name: '',
    event: 'monitor_down',
    enabled: true,
    channelIds: [] as string[],
    cooldownSeconds: 300,
    titleTemplate: '',
    bodyTemplate: '',
  });

  const [emitModal, setEmitModal] = useState(false);
  const [emitForm, setEmitForm] = useState({
    event: 'monitor_down',
    severity: 'warning',
    title: 'NetPulse 事件中心测试告警',
    message: '这是一条来自 NetPulse 事件中心的手动路由测试消息。',
  });

  // Backup Create / Restore / Schedule modals
  const [createBackupModal, setCreateBackupModal] = useState(false);
  const [createBackupForm, setCreateBackupForm] = useState({
    scopes: [] as string[],
    includeSecrets: true,
    encrypt: false,
    passphrase: '',
    note: '',
  });

  const [restoreModal, setRestoreModal] = useState(false);
  const [restoreForm, setRestoreForm] = useState({
    archiveId: '',
    rawText: '',
    passphrase: '',
    mode: 'merge' as 'merge' | 'replace',
    scopes: [] as string[],
  });
  const [inspectedInfo, setInspectedInfo] = useState<any>(null);

  const [bSchedModal, setBSchedModal] = useState(false);
  const [bSchedForm, setBSchedForm] = useState({
    id: '',
    name: '每日凌晨自动全量备份',
    enabled: true,
    cronExpression: '0 3 * * *',
    scopes: [] as string[],
    includeSecrets: true,
    encrypt: false,
    passphrase: '',
    retentionCount: 7,
  });

  // MCP Create Token & Playground
  const [mcpTokenModal, setMcpTokenModal] = useState(false);
  const [mcpTokenForm, setMcpTokenForm] = useState({
    name: '',
    scopes: ['read'],
    expiresAt: '',
  });
  const [createdRawToken, setCreatedRawToken] = useState('');
  const [playgroundReq, setPlaygroundReq] = useState(
    JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }, null, 2)
  );
  const [playgroundResp, setPlaygroundResp] = useState('');

  const notify = (type: 'success' | 'error' | 'info', msg: string) => setFeedback({ type, msg });

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [monRes, cronRes, chRes, hostsRes, evMeta, evRulesRes, evHistRes, bScopes, bArch, bSett, bSched, mInfo, mTok, mLogs] =
        await Promise.all([
          apiRequest<{ monitors?: ServiceMonitor[] }>('/api/monitors').catch(() => ({ monitors: [] })),
          apiRequest<{ jobs?: CronJobItem[] }>('/api/cron/jobs').catch(() => ({ jobs: [] })),
          apiRequest<{ channels?: NotificationChannel[] }>('/api/notifications/channels').catch(() => ({ channels: [] })),
          apiRequest<CloudHost[]>('/api/clouds/hosts').catch(() => []),
          apiRequest<{ events?: any[] }>('/api/events/meta').catch(() => ({ events: [] })),
          apiRequest<{ rules?: SystemEventRule[] }>('/api/events/rules').catch(() => ({ rules: [] })),
          apiRequest<{ history?: SystemEventRecord[]; stats?: any }>('/api/events/history?limit=100').catch(() => ({
            history: [],
            stats: {},
          })),
          apiRequest<{ scopes?: any[] }>('/api/backups/scopes').catch(() => ({ scopes: [] })),
          apiRequest<{ archives?: BackupArchive[]; effectiveDir?: string; defaultDir?: string }>('/api/backups/archives').catch(
            (): { archives?: BackupArchive[]; effectiveDir?: string; defaultDir?: string } => ({
              archives: [],
            })
          ),
          apiRequest<{ settings?: { customDir?: string }; defaultDir?: string; effectiveDir?: string }>('/api/backups/settings').catch(
            (): { settings?: { customDir?: string }; defaultDir?: string; effectiveDir?: string } => ({})
          ),
          apiRequest<{ schedules?: BackupScheduleItem[] }>('/api/backups/schedules').catch(() => ({ schedules: [] })),
          apiRequest<any>('/api/mcp/info').catch(() => ({})),
          apiRequest<{ tokens?: McpTokenItem[] }>('/api/mcp/tokens').catch(() => ({ tokens: [] })),
          apiRequest<{ logs?: McpAccessLogItem[] }>('/api/mcp/logs?limit=80').catch(() => ({ logs: [] })),
        ]);

      setMonitors(Array.isArray(monRes) ? monRes : monRes?.monitors || []);
      setJobs(Array.isArray(cronRes) ? cronRes : cronRes?.jobs || []);
      setChannels(Array.isArray(chRes) ? chRes : chRes?.channels || []);
      setHosts(Array.isArray(hostsRes) ? hostsRes : []);

      setEventCatalog(evMeta?.events || []);
      setEventRules(evRulesRes?.rules || []);
      setEventHistory(evHistRes?.history || []);
      setEventStats(evHistRes?.stats || {});

      const scList = bScopes?.scopes || [];
      setBackupScopes(scList);
      setArchives(bArch?.archives || []);
      setBackupDir(bSett?.settings?.customDir || '');
      setEffectiveBackupDir(bSett?.effectiveDir || bArch?.effectiveDir || '');
      setDefaultBackupDir(bSett?.defaultDir || bArch?.defaultDir || '');
      setBackupSchedules(bSched?.schedules || []);

      setMcpInfo(mInfo || {});
      setMcpTokens(mTok?.tokens || []);
      setMcpLogs(mLogs?.logs || []);
    } catch (e: any) {
      notify('error', e?.message || '加载运维模块失败');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  // ==================== Monitors ====================

  const isInteractiveEventTarget = (target: EventTarget | null): boolean => {
    if (!(target instanceof Element)) return false;
    return Boolean(target.closest('button, a, input, select, textarea, label, [role="button"]'));
  };

  const handleMonitorDoubleClick = (e: React.MouseEvent, m: ServiceMonitor) => {
    if (isInteractiveEventTarget(e.target)) return;
    e.stopPropagation();
    openMonModal(m);
  };

  const { groupedMonitorEntries, ungroupedMonitors } = useMemo(() => {
    const groups = new Map<string, ServiceMonitor[]>();
    const ungrouped: ServiceMonitor[] = [];
    for (const m of monitors) {
      const g = (m.groupName || '').trim();
      if (!g || g === '未分组') {
        ungrouped.push(m);
      } else {
        const arr = groups.get(g) || [];
        arr.push(m);
        groups.set(g, arr);
      }
    }
    return {
      groupedMonitorEntries: Array.from(groups.entries()).sort((a, b) => a[0].localeCompare(b[0])),
      ungroupedMonitors: ungrouped,
    };
  }, [monitors]);

  const selectedMonitor = useMemo(() => {
    if (monitors.length === 0) return null;
    if (selectedMonId) {
      const found = monitors.find((m) => m.id === selectedMonId);
      if (found) return found;
    }
    return monitors[0];
  }, [monitors, selectedMonId]);

  const monitorStats = useMemo(() => {
    const total = monitors.length;
    const up = monitors.filter((m) => m.status === 'up').length;
    const issues = monitors.filter((m) => m.status === 'down' || m.status === 'degraded').length;
    const paused = monitors.filter((m) => !m.enabled).length;
    const latencies = monitors.filter((m) => typeof m.lastLatencyMs === 'number' && m.lastLatencyMs > 0).map((m) => m.lastLatencyMs as number);
    const avgLatency = latencies.length > 0 ? Math.round(latencies.reduce((a, b) => a + b, 0) / latencies.length) : 0;
    return { total, up, issues, paused, avgLatency };
  }, [monitors]);

  useEffect(() => {
    if (!showProbeHelp) return;
    const onPointerDown = (e: MouseEvent) => {
      if (probeHelpRef.current && !probeHelpRef.current.contains(e.target as Node)) {
        setShowProbeHelp(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setShowProbeHelp(false);
    };
    document.addEventListener('mousedown', onPointerDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [showProbeHelp]);

  const monitorStats = useMemo(() => {
    const total = monitors.length;
    const up = monitors.filter((m) => m.status === 'up').length;
    const issues = monitors.filter((m) => m.status === 'down' || m.status === 'degraded').length;
    const paused = monitors.filter((m) => !m.enabled).length;
    const latencies = monitors.filter((m) => typeof m.lastLatencyMs === 'number' && m.lastLatencyMs > 0).map((m) => m.lastLatencyMs as number);
    const avgLatency = latencies.length > 0 ? Math.round(latencies.reduce((a, b) => a + b, 0) / latencies.length) : 0;
    return { total, up, issues, paused, avgLatency };
  }, [monitors]);

  useEffect(() => {
    if (!showProbeHelp) return;
    const onPointerDown = (e: MouseEvent) => {
      if (probeHelpRef.current && !probeHelpRef.current.contains(e.target as Node)) {
        setShowProbeHelp(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setShowProbeHelp(false);
    };
    document.addEventListener('mousedown', onPointerDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [showProbeHelp]);

  const openMonModal = (m?: ServiceMonitor) => {
    if (m) {
      setEditingMon(m);
      setMonForm({
        name: m.name,
        groupName: m.groupName || '',
        type: m.type || 'https',
        target: m.target,
        port: m.port || 443,
        expectedIp: m.expectedIp || '',
        httpMethod: (m.httpMethod || 'GET').toUpperCase(),
        httpKeyword: m.httpKeyword || '',
        expectedStatusCodes: m.expectedStatusCodes || '200-399',
        ignoreTlsErrors: Boolean(m.ignoreTlsErrors),
        checkTlsCert: m.checkTlsCert ?? true,
        tlsCertWarningDays: m.tlsCertWarningDays || 14,
        intervalSeconds: m.intervalSeconds || 60,
        timeoutMs: m.timeoutMs || 5000,
        failureThreshold: m.failureThreshold || 2,
        enabled: m.enabled ?? true,
        notifyOnAlert: m.notifyOnAlert ?? true,
      });
    } else {
      setEditingMon(null);
      setMonForm({
        name: '',
        groupName: '',
        type: 'https',
        target: '',
        port: 443,
        expectedIp: '',
        httpMethod: 'GET',
        httpKeyword: '',
        expectedStatusCodes: '200-399',
        ignoreTlsErrors: false,
        checkTlsCert: true,
        tlsCertWarningDays: 14,
        intervalSeconds: 60,
        timeoutMs: 5000,
        failureThreshold: 2,
        enabled: true,
        notifyOnAlert: true,
      });
    }
    setMonModalOpen(true);
  };

  const handleSaveMonitor = async () => {
    setBusy('save-mon');
    try {
      const payload = {
        ...monForm,
        port: Number(monForm.port) || 0,
        tlsCertWarningDays: Number(monForm.tlsCertWarningDays) || 14,
        intervalSeconds: Number(monForm.intervalSeconds) || 60,
        timeoutMs: Number(monForm.timeoutMs) || 5000,
        failureThreshold: Number(monForm.failureThreshold) || 2,
      };
      if (editingMon) {
        await apiRequest(`/api/monitors/${encodeURIComponent(editingMon.id)}`, {
          method: 'PUT',
          body: JSON.stringify(payload),
        });
        notify('success', '监控项已更新');
      } else {
        await apiRequest('/api/monitors', { method: 'POST', body: JSON.stringify(payload) });
        notify('success', '监控项已创建');
      }
      setMonModalOpen(false);
      await loadAll();
    } catch (e: any) {
      notify('error', e?.message || '保存监控项失败');
    } finally {
      setBusy(null);
    }
  };

  const handleCheckMonitor = async (id: string) => {
    setBusy(`check-${id}`);
    try {
      const res = await apiRequest<{ monitor?: ServiceMonitor }>(
        `/api/monitors/${encodeURIComponent(id)}/check`,
        { method: 'POST' }
      );
      notify(
        res.monitor?.status === 'up' ? 'success' : 'error',
        `探测结果: ${res.monitor?.status?.toUpperCase()} (${res.monitor?.lastLatencyMs ?? 0}ms) ${res.monitor?.lastMessage || ''}`
      );
      await loadAll();
    } catch (e: any) {
      notify('error', e?.message || '探测失败');
    } finally {
      setBusy(null);
    }
  };

  const handleCheckAllMonitors = async () => {
    setBusy('check-all-mon');
    try {
      const res = await apiRequest<{ checked?: number }>('/api/monitors/check-all', { method: 'POST' });
      notify('success', `已完成全部 ${res.checked ?? monitors.length} 个监控项巡检`);
      await loadAll();
    } catch (e: any) {
      notify('error', e?.message || '全量巡检失败');
    } finally {
      setBusy(null);
    }
  };

  const handleDeleteMonitor = async (m: ServiceMonitor) => {
    if (!window.confirm(`确认删除监控项「${m.name}」？`)) return;
    setBusy(`del-mon-${m.id}`);
    try {
      await apiRequest(`/api/monitors/${encodeURIComponent(m.id)}`, { method: 'DELETE' });
      notify('success', '已删除监控项');
      await loadAll();
    } catch (e: any) {
      notify('error', e?.message || '删除失败');
    } finally {
      setBusy(null);
    }
  };

  // ==================== Cron Jobs ====================

  const openCronModal = (job?: CronJobItem) => {
    if (job) {
      setEditingCron(job);
      setCronForm({
        name: job.name,
        type: job.type,
        expression: job.expression,
        enabled: job.enabled,
        policyScope: job.ipPolicy?.scope || 'all',
        policyGroupsRaw: (job.ipPolicy?.targetGroups || []).join(', '),
        policyHostIds: job.ipPolicy?.targetHostIds || [],
        policyAction: job.ipPolicy?.action || 'sync_dns_only',
        policyIpv6Count: job.ipPolicy?.ipv6Count || 1,
        policySyncDnsAfter: job.ipPolicy?.syncDnsAfter ?? true,
        policyNotify: job.ipPolicy?.notifyOnComplete ?? true,
      });
    } else {
      setEditingCron(null);
      setCronForm({
        name: '',
        type: 'dns_batch_sync',
        expression: '*/15 * * * *',
        enabled: true,
        policyScope: 'all',
        policyGroupsRaw: '',
        policyHostIds: [],
        policyAction: 'sync_dns_only',
        policyIpv6Count: 1,
        policySyncDnsAfter: true,
        policyNotify: true,
      });
    }
    setCronModalOpen(true);
  };

  const handleSaveCron = async () => {
    setBusy('save-cron');
    try {
      const payload: Record<string, any> = {
        name: cronForm.name.trim(),
        type: cronForm.type,
        expression: cronForm.expression.trim(),
        enabled: cronForm.enabled,
      };
      if (cronForm.type === 'oci_ip_dns_policy') {
        payload.ipPolicy = {
          scope: cronForm.policyScope,
          targetGroups: cronForm.policyGroupsRaw
            .split(/[,;\n]+/)
            .map((s) => s.trim())
            .filter(Boolean),
          targetHostIds: cronForm.policyHostIds,
          action: cronForm.policyAction,
          ipv6Count: Number(cronForm.policyIpv6Count) || 1,
          syncDnsAfter: cronForm.policySyncDnsAfter,
          notifyOnComplete: cronForm.policyNotify,
        };
      }
      if (editingCron) {
        await apiRequest(`/api/cron/jobs/${encodeURIComponent(editingCron.id)}`, {
          method: 'PUT',
          body: JSON.stringify(payload),
        });
        notify('success', '定时任务已更新');
      } else {
        await apiRequest('/api/cron/jobs', { method: 'POST', body: JSON.stringify(payload) });
        notify('success', '定时任务已创建');
      }
      setCronModalOpen(false);
      await loadAll();
    } catch (e: any) {
      notify('error', e?.message || '保存定时任务失败');
    } finally {
      setBusy(null);
    }
  };

  const handleToggleCron = async (job: CronJobItem) => {
    setBusy(`toggle-cron-${job.id}`);
    try {
      await apiRequest(`/api/cron/jobs/${encodeURIComponent(job.id)}`, {
        method: 'PUT',
        body: JSON.stringify({ enabled: !job.enabled }),
      });
      notify('success', `定时任务「${job.name}」已${!job.enabled ? '启用' : '暂停'}`);
      await loadAll();
    } catch (e: any) {
      notify('error', e?.message || '切换失败');
    } finally {
      setBusy(null);
    }
  };

  const handleRunCron = async (job: CronJobItem) => {
    setBusy(`run-cron-${job.id}`);
    try {
      const res = await apiRequest<{ job?: CronJobItem }>(
        `/api/cron/jobs/${encodeURIComponent(job.id)}/run`,
        { method: 'POST' }
      );
      notify('success', res.job?.lastSummary || `任务「${job.name}」已执行`);
      await loadAll();
    } catch (e: any) {
      notify('error', e?.message || '执行失败');
    } finally {
      setBusy(null);
    }
  };

  const handleDeleteCron = async (job: CronJobItem) => {
    if (!window.confirm(`确认删除定时任务「${job.name}」？`)) return;
    setBusy(`del-cron-${job.id}`);
    try {
      await apiRequest(`/api/cron/jobs/${encodeURIComponent(job.id)}`, { method: 'DELETE' });
      notify('success', '已删除定时任务');
      await loadAll();
    } catch (e: any) {
      notify('error', e?.message || '删除失败');
    } finally {
      setBusy(null);
    }
  };

  // ==================== Notification Channels ====================

  const openChModal = (ch?: NotificationChannel) => {
    if (ch) {
      setEditingCh(ch);
      setChForm({
        name: ch.name,
        type: ch.type,
        enabled: ch.enabled,
        target: ch.target || '',
        secret: '',
        smtpHost: ch.smtpHost || '',
        smtpPort: ch.smtpPort || 465,
        smtpSecure: ch.smtpSecure ?? true,
        smtpUser: ch.smtpUser || '',
        emailFrom: ch.emailFrom || '',
        emailTo: ch.emailTo || '',
        serverChanVersion: ch.serverChanVersion || 'turbo',
      });
    } else {
      setEditingCh(null);
      setChForm({
        name: '',
        type: 'telegram',
        enabled: true,
        target: '',
        secret: '',
        smtpHost: '',
        smtpPort: 465,
        smtpSecure: true,
        smtpUser: '',
        emailFrom: '',
        emailTo: '',
        serverChanVersion: 'turbo',
      });
    }
    setChModalOpen(true);
  };

  const handleSaveChannel = async () => {
    setBusy('save-ch');
    try {
      const payload: Record<string, any> = {
        name: chForm.name.trim(),
        type: chForm.type,
        enabled: chForm.enabled,
        target: chForm.target.trim(),
        smtpHost: chForm.smtpHost.trim(),
        smtpPort: Number(chForm.smtpPort) || 465,
        smtpSecure: chForm.smtpSecure,
        smtpUser: chForm.smtpUser.trim(),
        emailFrom: chForm.emailFrom.trim(),
        emailTo: chForm.emailTo.trim(),
        serverChanVersion: chForm.serverChanVersion,
      };
      if (chForm.secret) payload.secret = chForm.secret;
      if (editingCh) {
        await apiRequest(`/api/notifications/channels/${encodeURIComponent(editingCh.id)}`, {
          method: 'PUT',
          body: JSON.stringify(payload),
        });
        notify('success', '通知渠道已更新');
      } else {
        await apiRequest('/api/notifications/channels', {
          method: 'POST',
          body: JSON.stringify(payload),
        });
        notify('success', '通知渠道已创建');
      }
      setChModalOpen(false);
      await loadAll();
    } catch (e: any) {
      notify('error', e?.message || '保存渠道失败');
    } finally {
      setBusy(null);
    }
  };

  const handleTestChannel = async (ch: NotificationChannel) => {
    setBusy(`test-ch-${ch.id}`);
    try {
      const res = await apiRequest<{ ok?: boolean; message?: string }>(
        `/api/notifications/channels/${encodeURIComponent(ch.id)}/test`,
        { method: 'POST' }
      );
      notify(res.ok ? 'success' : 'error', res.message || `渠道 ${ch.name} 测试发送完成`);
      await loadAll();
    } catch (e: any) {
      notify('error', e?.message || '测试发送失败');
    } finally {
      setBusy(null);
    }
  };

  const handleDeleteChannel = async (ch: NotificationChannel) => {
    if (!window.confirm(`确认删除通知渠道「${ch.name}」？`)) return;
    setBusy(`del-ch-${ch.id}`);
    try {
      await apiRequest(`/api/notifications/channels/${encodeURIComponent(ch.id)}`, { method: 'DELETE' });
      notify('success', '已删除通知渠道');
      await loadAll();
    } catch (e: any) {
      notify('error', e?.message || '删除失败');
    } finally {
      setBusy(null);
    }
  };

  // ==================== Event Center ====================

  const handleSaveEventRule = async () => {
    setBusy('save-ev-rule');
    try {
      const payload = {
        name: evRuleForm.name.trim(),
        event: evRuleForm.event,
        enabled: evRuleForm.enabled,
        channelIds: evRuleForm.channelIds,
        cooldownSeconds: Number(evRuleForm.cooldownSeconds) || 0,
        titleTemplate: evRuleForm.titleTemplate.trim(),
        bodyTemplate: evRuleForm.bodyTemplate.trim(),
      };
      if (evRuleForm.id) {
        await apiRequest(`/api/events/rules/${encodeURIComponent(evRuleForm.id)}`, {
          method: 'PUT',
          body: JSON.stringify(payload),
        });
      } else {
        await apiRequest('/api/events/rules', { method: 'POST', body: JSON.stringify(payload) });
      }
      notify('success', '事件路由规则已保存');
      setEvRuleModal(false);
      await loadAll();
    } catch (e: any) {
      notify('error', e?.message || '保存事件规则失败');
    } finally {
      setBusy(null);
    }
  };

  const handleDeleteEventRule = async (id: string) => {
    setBusy(`del-evr-${id}`);
    try {
      await apiRequest(`/api/events/rules/${encodeURIComponent(id)}`, { method: 'DELETE' });
      notify('success', '已删除事件规则');
      await loadAll();
    } catch (e: any) {
      notify('error', e?.message || '删除失败');
    } finally {
      setBusy(null);
    }
  };

  const handleToggleEventChannelRouting = async (eventId: string, channelId: string) => {
    const ch = channels.find((c) => c.id === channelId);
    if (!ch) return;
    const currentChannelIds = channels
      .filter((c) => (c.events || []).includes(eventId))
      .map((c) => c.id);
    const nextChannelIds = currentChannelIds.includes(channelId)
      ? currentChannelIds.filter((id) => id !== channelId)
      : [...currentChannelIds, channelId];
    setBusy(`route-${eventId}-${channelId}`);
    try {
      await apiRequest('/api/events/routing', {
        method: 'PUT',
        body: JSON.stringify({ event: eventId, channelIds: nextChannelIds }),
      });
      await loadAll();
    } catch (e: any) {
      notify('error', e?.message || '更新事件路由失败');
    } finally {
      setBusy(null);
    }
  };

  const handleAckEvent = async (id: string) => {
    await apiRequest(`/api/events/history/${encodeURIComponent(id)}/ack`, { method: 'POST' });
    await loadAll();
  };

  const handleAckAllEvents = async () => {
    const res = await apiRequest<{ count?: number }>('/api/events/history/ack-all', { method: 'POST' });
    notify('success', `已批量确认 ${res.count ?? 0} 条未读事件`);
    await loadAll();
  };

  const handleClearEventHistory = async () => {
    if (!window.confirm('确认清空全部历史事件记录？')) return;
    await apiRequest('/api/events/history', { method: 'DELETE' });
    notify('success', '已清空事件历史');
    await loadAll();
  };

  const handleManualEmit = async () => {
    setBusy('emit-ev');
    try {
      await apiRequest('/api/events/emit', { method: 'POST', body: JSON.stringify(emitForm) });
      notify('success', '测试事件已触发并派发');
      setEmitModal(false);
      await loadAll();
    } catch (e: any) {
      notify('error', e?.message || '触发失败');
    } finally {
      setBusy(null);
    }
  };

  // ==================== Backups & Migration ====================

  const normalizedScopes = backupScopes.map((s) =>
    typeof s === 'string' ? { id: s, label: s } : { id: s.id, label: s.label || s.name || s.id }
  );

  const handleCreateBackup = async () => {
    setBusy('create-backup');
    try {
      const res = await apiRequest<{ archive?: BackupArchive }>('/api/backups/create', {
        method: 'POST',
        body: JSON.stringify({
          scopes: createBackupForm.scopes,
          includeSecrets: createBackupForm.includeSecrets,
          encrypt: createBackupForm.encrypt,
          passphrase: createBackupForm.passphrase,
          note: createBackupForm.note,
        }),
      });
      notify('success', `备份归档成功：${res.archive?.filename || 'OK'}`);
      setCreateBackupModal(false);
      await loadAll();
    } catch (e: any) {
      notify('error', e?.message || '创建备份失败');
    } finally {
      setBusy(null);
    }
  };

  const handleDeleteBackup = async (arch: BackupArchive) => {
    if (!window.confirm(`确认删除备份文件「${arch.filename}」？`)) return;
    setBusy(`del-bk-${arch.id}`);
    try {
      await apiRequest(`/api/backups/archives/${encodeURIComponent(arch.id)}`, { method: 'DELETE' });
      notify('success', '已删除备份归档');
      await loadAll();
    } catch (e: any) {
      notify('error', e?.message || '删除失败');
    } finally {
      setBusy(null);
    }
  };

  const handleInspectBackup = async () => {
    setBusy('inspect-bk');
    try {
      const res = await apiRequest<any>('/api/backups/inspect', {
        method: 'POST',
        body: JSON.stringify({
          archiveId: restoreForm.archiveId || undefined,
          rawText: restoreForm.archiveId ? undefined : restoreForm.rawText,
          passphrase: restoreForm.passphrase,
        }),
      });
      setInspectedInfo(res);
      notify('success', '备份校验通过，可确认恢复');
    } catch (e: any) {
      setInspectedInfo(null);
      notify('error', e?.message || '备份解析/解密失败');
    } finally {
      setBusy(null);
    }
  };

  const handleRestoreBackup = async () => {
    if (!window.confirm(`确认以「${restoreForm.mode === 'replace' ? '完全覆盖' : '增量合并'}」模式执行数据恢复？`)) return;
    setBusy('restore-bk');
    try {
      await apiRequest('/api/backups/restore', {
        method: 'POST',
        body: JSON.stringify({
          archiveId: restoreForm.archiveId || undefined,
          rawText: restoreForm.archiveId ? undefined : restoreForm.rawText,
          passphrase: restoreForm.passphrase,
          mode: restoreForm.mode,
          scopes: restoreForm.scopes,
        }),
      });
      notify('success', '数据恢复完成');
      setRestoreModal(false);
      await loadAll();
    } catch (e: any) {
      notify('error', e?.message || '恢复失败');
    } finally {
      setBusy(null);
    }
  };

  const handleSaveBackupDir = async () => {
    setBusy('save-bk-dir');
    try {
      await apiRequest('/api/backups/settings', {
        method: 'PUT',
        body: JSON.stringify({ customDir: backupDir.trim() }),
      });
      notify('success', '自定义备份目录已保存');
      await loadAll();
    } catch (e: any) {
      notify('error', e?.message || '目录不可写或无效');
    } finally {
      setBusy(null);
    }
  };

  const handleTestBackupDir = async () => {
    setBusy('test-bk-dir');
    try {
      const res = await apiRequest<{ dir?: string; message?: string }>('/api/backups/settings/test-dir', {
        method: 'POST',
        body: JSON.stringify({ dir: backupDir.trim() }),
      });
      notify('success', `${res.message || '目录可写'} (${res.dir || backupDir})`);
    } catch (e: any) {
      notify('error', e?.message || '测试目录失败');
    } finally {
      setBusy(null);
    }
  };

  const handleSaveBackupSchedule = async () => {
    setBusy('save-bsched');
    try {
      const payload = {
        name: bSchedForm.name.trim(),
        enabled: bSchedForm.enabled,
        cronExpression: bSchedForm.cronExpression.trim(),
        scopes: bSchedForm.scopes,
        includeSecrets: bSchedForm.includeSecrets,
        encrypt: bSchedForm.encrypt,
        passphrase: bSchedForm.passphrase,
        retentionCount: Number(bSchedForm.retentionCount) || 7,
      };
      if (bSchedForm.id) {
        await apiRequest(`/api/backups/schedules/${encodeURIComponent(bSchedForm.id)}`, {
          method: 'PUT',
          body: JSON.stringify(payload),
        });
      } else {
        await apiRequest('/api/backups/schedules', { method: 'POST', body: JSON.stringify(payload) });
      }
      notify('success', '自动备份计划已保存');
      setBSchedModal(false);
      await loadAll();
    } catch (e: any) {
      notify('error', e?.message || '保存备份计划失败');
    } finally {
      setBusy(null);
    }
  };

  const handleRunBackupSchedule = async (id: string) => {
    setBusy(`run-bsched-${id}`);
    try {
      await apiRequest(`/api/backups/schedules/${encodeURIComponent(id)}/run`, { method: 'POST' });
      notify('success', '备份计划已立即触发');
      await loadAll();
    } catch (e: any) {
      notify('error', e?.message || '触发失败');
    } finally {
      setBusy(null);
    }
  };

  const handleDeleteBackupSchedule = async (id: string) => {
    await apiRequest(`/api/backups/schedules/${encodeURIComponent(id)}`, { method: 'DELETE' });
    notify('success', '已删除备份计划');
    await loadAll();
  };

  // ==================== MCP ====================

  const handleCreateMcpToken = async () => {
    setBusy('create-mcp-tok');
    try {
      const res = await apiRequest<{ plainText?: string; rawToken?: string }>('/api/mcp/tokens', {
        method: 'POST',
        body: JSON.stringify(mcpTokenForm),
      });
      setCreatedRawToken(res.plainText || res.rawToken || '');
      notify('success', 'MCP 访问令牌已签发，请立即复制保存');
      await loadAll();
    } catch (e: any) {
      notify('error', e?.message || '签发令牌失败');
    } finally {
      setBusy(null);
    }
  };

  const handleToggleMcpToken = async (tok: McpTokenItem) => {
    await apiRequest(`/api/mcp/tokens/${encodeURIComponent(tok.id)}`, {
      method: 'PUT',
      body: JSON.stringify({ enabled: !tok.enabled }),
    });
    await loadAll();
  };

  const handleDeleteMcpToken = async (tok: McpTokenItem) => {
    if (!window.confirm(`确认吊销 MCP 令牌「${tok.name}」？`)) return;
    await apiRequest(`/api/mcp/tokens/${encodeURIComponent(tok.id)}`, { method: 'DELETE' });
    notify('success', '已吊销 MCP 令牌');
    await loadAll();
  };

  const handleRunPlayground = async () => {
    setBusy('mcp-play');
    try {
      const parsed = JSON.parse(playgroundReq);
      const res = await apiRequest<any>('/api/mcp/playground', {
        method: 'POST',
        body: JSON.stringify(parsed),
      });
      setPlaygroundResp(JSON.stringify(res, null, 2));
      await loadAll();
    } catch (e: any) {
      setPlaygroundResp(JSON.stringify({ error: e?.message || '请求无效' }, null, 2));
    } finally {
      setBusy(null);
    }
  };

  const handleClearMcpLogs = async () => {
    await apiRequest('/api/mcp/logs', { method: 'DELETE' });
    notify('success', '已清空 MCP 调用日志');
    await loadAll();
  };

  const formatBytes = (n: number) => {
    if (!n) return '0 B';
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  };

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-900 dark:text-white tracking-tight">
            监控、定时调度、事件中心、备份与 MCP
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400 mt-0.5">
            全栈可用性探活 · Cron 弹性 IP 轮换策略 · 9 渠道通知路由 · 加密备份迁移 · 原生 MCP JSON-RPC 2.0 网关
          </p>
        </div>
        <button
          onClick={() => void loadAll()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 self-start"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} /> 刷新全部
        </button>
      </div>

      {feedback && (
        <div
          className={`flex items-center justify-between gap-3 px-4 py-2.5 rounded-lg border text-xs ${
            feedback.type === 'error'
              ? 'bg-rose-50 dark:bg-rose-950/40 border-rose-200 dark:border-rose-900 text-rose-700 dark:text-rose-300'
              : feedback.type === 'success'
              ? 'bg-emerald-50 dark:bg-emerald-950/40 border-emerald-200 dark:border-emerald-900 text-emerald-700 dark:text-emerald-300'
              : 'bg-blue-50 dark:bg-blue-950/40 border-blue-200 dark:border-blue-900 text-blue-700 dark:text-blue-300'
          }`}
        >
          <span>{feedback.msg}</span>
          <button onClick={() => setFeedback(null)}>
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Tabs */}
      <div className="flex flex-wrap items-center gap-1 border-b border-slate-200 dark:border-slate-800">
        {[
          { id: 'monitors' as const, label: `可用性监控 (${monitors.length})`, icon: Activity },
          { id: 'cron' as const, label: `定时调度 (${jobs.length})`, icon: Clock },
          { id: 'channels' as const, label: `通知渠道 (${channels.length})`, icon: Bell },
          {
            id: 'events' as const,
            label: `事件中心 (${eventStats.unacknowledged || 0} 未确认)`,
            icon: Radio,
          },
          { id: 'backups' as const, label: `备份与迁移 (${archives.length})`, icon: Archive },
          { id: 'mcp' as const, label: `MCP 网关 (${mcpTokens.length})`, icon: Cpu },
        ].map((item) => {
          const Icon = item.icon;
          const active = tab === item.id;
          return (
            <button
              key={item.id}
              onClick={() => setTab(item.id)}
              className={`inline-flex items-center gap-1.5 px-3 py-2.5 text-sm font-medium border-b-2 transition-colors ${
                active
                  ? 'border-indigo-600 text-indigo-600 dark:text-indigo-400 dark:border-indigo-400'
                  : 'border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              <Icon className="w-4 h-4" />
              {item.label}
            </button>
          );
        })}
      </div>

      {/* ==================== TAB 1: MONITORS ==================== */}
      {tab === 'monitors' && (
        <div className="space-y-4">
          {/* Compact KPI summary strip */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-4 py-3">
              <div className="text-xs text-slate-500 dark:text-slate-400">监控总数</div>
              <div className="text-xl font-semibold tabular-nums text-slate-900 dark:text-white mt-0.5">{monitorStats.total}</div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400 tabular-nums mt-0.5">暂停 {monitorStats.paused} 项</div>
            </div>
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-4 py-3">
              <div className="text-xs text-slate-500 dark:text-slate-400">在线正常</div>
              <div className="text-xl font-semibold tabular-nums text-emerald-600 dark:text-emerald-400 mt-0.5">{monitorStats.up}</div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">健康探活通过</div>
            </div>
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-4 py-3">
              <div className="text-xs text-slate-500 dark:text-slate-400">告警 / 离线</div>
              <div className={`text-xl font-semibold tabular-nums mt-0.5 ${monitorStats.issues > 0 ? 'text-rose-600 dark:text-rose-400' : 'text-slate-900 dark:text-white'}`}>
                {monitorStats.issues}
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">支持多渠道告警联动</div>
            </div>
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-4 py-3">
              <div className="text-xs text-slate-500 dark:text-slate-400">平均响应延迟</div>
              <div className="text-xl font-semibold font-mono tabular-nums text-slate-900 dark:text-white mt-0.5">
                {monitorStats.avgLatency}<span className="text-xs font-normal text-slate-400 ml-0.5">ms</span>
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">最近一次探测均值</div>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span>双击监控项可直接编辑</span>
              <div className="relative" ref={probeHelpRef}>
                <button
                  type="button"
                  onClick={() => setShowProbeHelp((v) => !v)}
                  aria-label="自定义 HTTPS 端口与 GET / HEAD 探测说明"
                  aria-expanded={showProbeHelp}
                  title="自定义 HTTPS 端口与 GET / HEAD 探测说明"
                  className={`inline-flex items-center justify-center w-6 h-6 rounded-md border transition-colors ${
                    showProbeHelp
                      ? 'border-indigo-300 dark:border-indigo-700 bg-indigo-50 dark:bg-indigo-950/50 text-indigo-600 dark:text-indigo-400'
                      : 'border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-500 hover:text-indigo-600 dark:hover:text-indigo-400 hover:border-indigo-200 dark:hover:border-indigo-800'
                  }`}
                >
                  <Info className="w-3.5 h-3.5" />
                </button>
                {showProbeHelp && (
                  <div
                    role="dialog"
                    aria-label="探测说明"
                    className="absolute left-0 top-8 z-30 w-80 sm:w-96 rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 shadow-xl p-4 space-y-2 text-xs text-slate-600 dark:text-slate-300"
                  >
                    <div className="flex items-center justify-between gap-2 font-semibold text-slate-900 dark:text-white">
                      <span className="inline-flex items-center gap-1.5">
                        <Info className="w-3.5 h-3.5 text-indigo-500" />
                        自定义 HTTPS 端口与 GET / HEAD 探测说明
                      </span>
                      <button
                        type="button"
                        onClick={() => setShowProbeHelp(false)}
                        className="text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
                        aria-label="关闭说明"
                      >
                        <X className="w-3.5 h-3.5" />
                      </button>
                    </div>
                    <p className="leading-relaxed">
                      <strong className="text-slate-800 dark:text-slate-100">HEAD</strong>：只请求响应头、不下载正文，省流量且速度快；若服务端返回 405/501 将自动回退为 GET 重试。
                    </p>
                    <p className="leading-relaxed">
                      <strong className="text-slate-800 dark:text-slate-100">GET</strong>：发起完整 HTTP 请求并检查状态码与响应体，兼容性最好，适合真实页面校验或关键词匹配。
                    </p>
                    <p className="leading-relaxed">
                      若监控非标准端口（如 <span className="font-mono">https://jp3.wimotek.com:3443</span>）使用自签名证书或返回 301/302/401/403，请在编辑弹窗勾选「忽略 TLS/SSL 证书错误」并按实际填写「期望状态码」。
                    </p>
                  </div>
                )}
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={handleCheckAllMonitors}
                disabled={busy === 'check-all-mon'}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${busy === 'check-all-mon' ? 'animate-spin' : ''}`} />
                全部立即巡检
              </button>
              <button
                onClick={() => openMonModal()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500 whitespace-nowrap"
              >
                <Plus className="w-3.5 h-3.5" /> 新建监控
              </button>
            </div>
          </div>

          {monitors.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-300 dark:border-slate-700 p-12 text-center text-sm text-slate-500">
              尚未添加服务可用性监控项
            </div>
          ) : (
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
              {/* Left: Grouped & Ungrouped Monitor List */}
              <div className="lg:col-span-4 space-y-3">
                {groupedMonitorEntries.map(([groupName, groupItems]) => (
                  <div
                    key={groupName}
                    className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 overflow-hidden"
                  >
                    <div className="px-3.5 py-2 border-b border-slate-100 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 flex items-center justify-between">
                      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-700 dark:text-slate-200">
                        <FolderOpen className="w-3.5 h-3.5 text-indigo-500" />
                        {groupName}
                      </span>
                      <span className="text-[11px] font-mono tabular-nums text-slate-400">{groupItems.length}</span>
                    </div>
                    <div className="divide-y divide-slate-100 dark:divide-slate-800/80">
                      {groupItems.map((m) => {
                        const isSelected = selectedMonitor?.id === m.id;
                        return (
                          <div
                            key={m.id}
                            onClick={() => setSelectedMonId(m.id)}
                            onDoubleClick={(e) => handleMonitorDoubleClick(e, m)}
                            title="单击查看详情 · 双击直接编辑"
                            className={`px-3.5 py-2.5 cursor-pointer select-none transition-colors ${
                              isSelected
                                ? 'bg-indigo-50/80 dark:bg-indigo-950/35'
                                : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                            }`}
                          >
                            <div className="flex items-center justify-between gap-2">
                              <div className="min-w-0">
                                <div className="flex items-center gap-2">
                                  <span
                                    className={`w-2 h-2 rounded-full shrink-0 ${
                                      m.status === 'up'
                                        ? 'bg-emerald-500'
                                        : m.status === 'degraded'
                                        ? 'bg-amber-500'
                                        : m.status === 'down'
                                        ? 'bg-rose-500'
                                        : 'bg-slate-400'
                                    }`}
                                  />
                                  <span className="font-medium text-xs text-slate-900 dark:text-white truncate">
                                    {m.name}
                                  </span>
                                  <span className="text-[10px] font-mono uppercase text-slate-500">
                                    {m.type}
                                    {(m.type === 'http' || m.type === 'https') && m.httpMethod ? `/${m.httpMethod}` : ''}
                                  </span>
                                  {!m.enabled && <span className="text-[10px] text-slate-400">(暂停)</span>}
                                </div>
                                <div className="text-[11px] font-mono text-slate-500 truncate mt-0.5">
                                  {m.target}
                                  {m.type === 'tcp' && m.port ? `:${m.port}` : ''}
                                </div>
                              </div>
                              <div className="flex items-center gap-2 shrink-0">
                                <div className="text-right tabular-nums">
                                  <div className="text-[11px] font-semibold text-slate-700 dark:text-slate-200">
                                    {(m.uptimePercent ?? 100).toFixed(1)}%
                                  </div>
                                  <div className="text-[10px] font-mono text-slate-400">{m.lastLatencyMs ?? 0}ms</div>
                                </div>
                                <button
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    void handleCheckMonitor(m.id);
                                  }}
                                  disabled={busy === `check-${m.id}`}
                                  title="立即探测"
                                  className="p-1.5 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-white dark:hover:bg-slate-800 text-slate-500"
                                >
                                  <Play className="w-3 h-3" />
                                </button>
                                <button
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    openMonModal(m);
                                  }}
                                  title="编辑监控项"
                                  className="p-1.5 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-white dark:hover:bg-slate-800 text-slate-500"
                                >
                                  <Edit3 className="w-3 h-3" />
                                </button>
                              </div>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                ))}

                {ungroupedMonitors.length > 0 && (
                  <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 overflow-hidden">
                    <div className="px-3.5 py-2 border-b border-slate-100 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 flex items-center justify-between">
                      <span className="text-xs font-semibold text-slate-500 dark:text-slate-400">未分组监控</span>
                      <span className="text-[11px] font-mono text-slate-400">{ungroupedMonitors.length}</span>
                    </div>
                    <div className="divide-y divide-slate-100 dark:divide-slate-800/80">
                      {ungroupedMonitors.map((m) => {
                        const isSelected = selectedMonitor?.id === m.id;
                        return (
                          <div
                            key={m.id}
                            onClick={() => setSelectedMonId(m.id)}
                            onDoubleClick={(e) => handleMonitorDoubleClick(e, m)}
                            title="单击查看详情 · 双击直接编辑"
                            className={`px-3.5 py-2.5 cursor-pointer select-none transition-colors ${
                              isSelected
                                ? 'bg-indigo-50/80 dark:bg-indigo-950/35'
                                : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                            }`}
                          >
                            <div className="flex items-center justify-between gap-2">
                              <div className="min-w-0">
                                <div className="flex items-center gap-2">
                                  <span
                                    className={`w-2 h-2 rounded-full shrink-0 ${
                                      m.status === 'up'
                                        ? 'bg-emerald-500'
                                        : m.status === 'degraded'
                                        ? 'bg-amber-500'
                                        : m.status === 'down'
                                        ? 'bg-rose-500'
                                        : 'bg-slate-400'
                                    }`}
                                  />
                                  <span className="font-medium text-xs text-slate-900 dark:text-white truncate">
                                    {m.name}
                                  </span>
                                  <span className="text-[10px] font-mono uppercase text-slate-500">
                                    {m.type}
                                    {(m.type === 'http' || m.type === 'https') && m.httpMethod ? `/${m.httpMethod}` : ''}
                                  </span>
                                  {!m.enabled && <span className="text-[10px] text-slate-400">(暂停)</span>}
                                </div>
                                <div className="text-[11px] font-mono text-slate-500 truncate mt-0.5">
                                  {m.target}
                                  {m.type === 'tcp' && m.port ? `:${m.port}` : ''}
                                </div>
                              </div>
                              <div className="flex items-center gap-2 shrink-0">
                                <div className="text-right tabular-nums">
                                  <div className="text-[11px] font-semibold text-slate-700 dark:text-slate-200">
                                    {(m.uptimePercent ?? 100).toFixed(1)}%
                                  </div>
                                  <div className="text-[10px] font-mono text-slate-400">{m.lastLatencyMs ?? 0}ms</div>
                                </div>
                                <button
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    void handleCheckMonitor(m.id);
                                  }}
                                  disabled={busy === `check-${m.id}`}
                                  title="立即探测"
                                  className="p-1.5 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-white dark:hover:bg-slate-800 text-slate-500"
                                >
                                  <Play className="w-3 h-3" />
                                </button>
                                <button
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    openMonModal(m);
                                  }}
                                  title="编辑监控项"
                                  className="p-1.5 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-white dark:hover:bg-slate-800 text-slate-500"
                                >
                                  <Edit3 className="w-3 h-3" />
                                </button>
                              </div>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>

              {/* Right: Monitor Detail Card (double-click to edit) */}
              <div className="lg:col-span-8 space-y-3">
                {selectedMonitor && (
                  <div
                    onDoubleClick={(e) => handleMonitorDoubleClick(e, selectedMonitor)}
                    title="双击卡片空白处直接编辑该监控项"
                    className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-5 space-y-4 cursor-pointer"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="space-y-1 min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                            {selectedMonitor.name}
                          </h3>
                          <span className="text-xs font-mono uppercase px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-indigo-600 dark:text-indigo-400">
                            {selectedMonitor.type}
                            {(selectedMonitor.type === 'http' || selectedMonitor.type === 'https') &&
                            selectedMonitor.httpMethod
                              ? ` · ${selectedMonitor.httpMethod}`
                              : ''}
                          </span>
                          <span
                            className={`text-xs font-semibold uppercase ${
                              selectedMonitor.status === 'up'
                                ? 'text-emerald-600 dark:text-emerald-400'
                                : selectedMonitor.status === 'degraded'
                                ? 'text-amber-600 dark:text-amber-400'
                                : selectedMonitor.status === 'down'
                                ? 'text-rose-600 dark:text-rose-400'
                                : 'text-slate-400'
                            }`}
                          >
                            ● {selectedMonitor.status}
                          </span>
                          {selectedMonitor.groupName && (
                            <span className="text-xs text-slate-400">[{selectedMonitor.groupName}]</span>
                          )}
                          {!selectedMonitor.enabled && (
                            <span className="text-xs text-slate-400">(已暂停)</span>
                          )}
                        </div>
                        <div className="text-xs font-mono text-slate-500 break-all">
                          {selectedMonitor.target}
                          {selectedMonitor.type === 'tcp' && selectedMonitor.port ? `:${selectedMonitor.port}` : ''}
                        </div>
                      </div>

                      <div className="flex items-center gap-1.5 shrink-0">
                        <button
                          type="button"
                          onClick={() => void handleCheckMonitor(selectedMonitor.id)}
                          disabled={busy === `check-${selectedMonitor.id}`}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
                        >
                          <Play className="w-3 h-3" /> 立即探测
                        </button>
                        <button
                          type="button"
                          onClick={() => openMonModal(selectedMonitor)}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
                        >
                          <Edit3 className="w-3.5 h-3.5" /> 编辑
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleDeleteMonitor(selectedMonitor)}
                          className="p-1.5 rounded-md border border-slate-200 dark:border-slate-700 text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/30"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>

                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                      <div className="rounded-lg bg-slate-50 dark:bg-slate-950/70 border border-slate-100 dark:border-slate-800 px-3 py-2">
                        <div className="text-[11px] text-slate-500">可用率</div>
                        <div className="text-sm font-semibold tabular-nums mt-0.5">
                          {(selectedMonitor.uptimePercent ?? 100).toFixed(1)}%
                        </div>
                      </div>
                      <div className="rounded-lg bg-slate-50 dark:bg-slate-950/70 border border-slate-100 dark:border-slate-800 px-3 py-2">
                        <div className="text-[11px] text-slate-500">最近延迟</div>
                        <div className="text-sm font-semibold font-mono tabular-nums mt-0.5">
                          {selectedMonitor.lastLatencyMs ?? 0}ms
                        </div>
                      </div>
                      <div className="rounded-lg bg-slate-50 dark:bg-slate-950/70 border border-slate-100 dark:border-slate-800 px-3 py-2">
                        <div className="text-[11px] text-slate-500">周期 / 超时</div>
                        <div className="text-sm font-semibold font-mono tabular-nums mt-0.5">
                          {selectedMonitor.intervalSeconds}s / {selectedMonitor.timeoutMs}ms
                        </div>
                      </div>
                      <div className="rounded-lg bg-slate-50 dark:bg-slate-950/70 border border-slate-100 dark:border-slate-800 px-3 py-2">
                        <div className="text-[11px] text-slate-500">TLS 证书</div>
                        <div className="text-sm font-semibold font-mono tabular-nums mt-0.5">
                          {typeof selectedMonitor.tlsDaysRemaining === 'number'
                            ? `剩余 ${selectedMonitor.tlsDaysRemaining} 天`
                            : selectedMonitor.ignoreTlsErrors
                            ? '忽略校验'
                            : '—'}
                        </div>
                      </div>
                    </div>

                    {(selectedMonitor.type === 'http' || selectedMonitor.type === 'https') && (
                      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-500 border-t border-slate-100 dark:border-slate-800 pt-3">
                        <span>
                          方法: <strong className="font-mono text-slate-700 dark:text-slate-200">{selectedMonitor.httpMethod || 'GET'}</strong>
                        </span>
                        <span>
                          期望状态码: <strong className="font-mono text-slate-700 dark:text-slate-200">{selectedMonitor.expectedStatusCodes || '200-399'}</strong>
                        </span>
                        {selectedMonitor.httpKeyword && (
                          <span>
                            关键词: <strong className="font-mono text-slate-700 dark:text-slate-200">{selectedMonitor.httpKeyword}</strong>
                          </span>
                        )}
                        <span>
                          TLS 校验: <strong className="text-slate-700 dark:text-slate-200">{selectedMonitor.ignoreTlsErrors ? '已忽略自签名/私有证书错误' : '严格校验证书链'}</strong>
                        </span>
                        {selectedMonitor.tlsCertIssuer && (
                          <span>颁发者: {selectedMonitor.tlsCertIssuer}</span>
                        )}
                      </div>
                    )}

                    {/* Recent heartbeat timeline */}
                    <div className="space-y-1.5 pt-1">
                      <div className="flex items-center justify-between text-[11px] text-slate-500">
                        <span>最近探测记录（双击列表项或本详情卡片可直接编辑）</span>
                        <span className="font-mono">{selectedMonitor.lastMessage || '等待首次探测'}</span>
                      </div>
                      {selectedMonitor.history && selectedMonitor.history.length > 0 ? (
                        <div className="flex items-center gap-1">
                          {selectedMonitor.history.slice(-40).map((pt, idx) => (
                            <div
                              key={idx}
                              title={`${pt.timestamp} · ${pt.status} · ${pt.latencyMs}ms · ${pt.message}`}
                              className={`h-5 flex-1 max-w-[12px] rounded-sm ${
                                pt.status === 'up'
                                  ? 'bg-emerald-500'
                                  : pt.status === 'degraded'
                                  ? 'bg-amber-500'
                                  : 'bg-rose-500'
                              }`}
                            />
                          ))}
                        </div>
                      ) : (
                        <div className="text-xs text-slate-400">暂无历史探测点，点击「立即探测」即可获取实时状态</div>
                      )}
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      )}

      {/* ==================== TAB 2: CRON JOBS ==================== */}
      {tab === 'cron' && (
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <p className="text-xs text-slate-500">支持标准 5 段 Cron 表达式，内置云主机定时换 IP + DNS 级联同步策略</p>
            <button
              onClick={() => openCronModal()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500"
            >
              <Plus className="w-3.5 h-3.5" /> 新建定时任务
            </button>
          </div>
          {jobs.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-300 dark:border-slate-700 p-12 text-center text-sm text-slate-500">
              暂无定时任务
            </div>
          ) : (
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                  <tr>
                    <th className="py-2.5 px-4 font-medium">任务名称 / 类型</th>
                    <th className="py-2.5 px-4 font-medium">Cron 表达式 / 下次执行</th>
                    <th className="py-2.5 px-4 font-medium">上次结果 / 次数</th>
                    <th className="py-2.5 px-4 font-medium">状态</th>
                    <th className="py-2.5 px-4 font-medium text-right">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                  {jobs.map((job) => (
                    <tr key={job.id}>
                      <td className="py-3 px-4">
                        <div className="font-semibold text-slate-900 dark:text-white">
                          {job.name}
                          {job.systemProtected && (
                            <span className="ml-1.5 text-[11px] font-normal text-amber-600 dark:text-amber-400">
                              [系统内置]
                            </span>
                          )}
                        </div>
                        <div className="font-mono text-slate-500">
                          {CRON_TYPES.find((t) => t.value === job.type)?.label || job.type}
                          {job.ipPolicy ? ` · ${job.ipPolicy.action} (${job.ipPolicy.scope})` : ''}
                        </div>
                      </td>
                      <td className="py-3 px-4 font-mono">
                        <div className="text-slate-900 dark:text-white">{job.expression}</div>
                        <div className="text-[11px] text-slate-400">{job.nextRunAt || '-'}</div>
                      </td>
                      <td className="py-3 px-4 font-mono">
                        <div className="text-slate-700 dark:text-slate-300 truncate max-w-xs">
                          {job.lastSummary || job.lastStatus || '尚未执行'}
                        </div>
                        <div className="text-[11px] text-slate-400">累计 {job.runCount ?? 0} 次</div>
                      </td>
                      <td className="py-3 px-4">
                        <button
                          onClick={() => handleToggleCron(job)}
                          className={`font-medium ${
                            job.enabled
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : 'text-slate-400'
                          }`}
                        >
                          ● {job.enabled ? '已启用' : '已暂停'}
                        </button>
                      </td>
                      <td className="py-3 px-4 text-right">
                        <div className="inline-flex items-center gap-1">
                          <button
                            onClick={() => handleRunCron(job)}
                            disabled={busy === `run-cron-${job.id}`}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
                          >
                            <Play className="w-3 h-3" /> 立即执行
                          </button>
                          <button
                            onClick={() => openCronModal(job)}
                            className="p-1.5 rounded border border-slate-200 dark:border-slate-700"
                          >
                            <Edit3 className="w-3.5 h-3.5" />
                          </button>
                          {!job.systemProtected && (
                            <button
                              onClick={() => handleDeleteCron(job)}
                              className="p-1.5 rounded border border-slate-200 dark:border-slate-700 text-rose-600 dark:text-rose-400"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* ==================== TAB 3: NOTIFICATION CHANNELS ==================== */}
      {tab === 'channels' && (
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <p className="text-xs text-slate-500">支持 Telegram、SMTP 邮件、Bark、Server酱、Discord、钉钉、企业微信、飞书与自定义 Webhook</p>
            <button
              onClick={() => openChModal()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500"
            >
              <Plus className="w-3.5 h-3.5" /> 新增通知渠道
            </button>
          </div>
          {channels.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-300 dark:border-slate-700 p-12 text-center text-sm text-slate-500">
              尚未配置告警通知渠道
            </div>
          ) : (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              {channels.map((ch) => (
                <div
                  key={ch.id}
                  className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-4 space-y-2.5"
                >
                  <div className="flex items-start justify-between">
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-semibold text-sm text-slate-900 dark:text-white">{ch.name}</span>
                        <span className="text-xs font-mono uppercase text-indigo-600 dark:text-indigo-400">
                          {ch.type}
                        </span>
                        <span
                          className={`text-xs ${
                            ch.enabled ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-400'
                          }`}
                        >
                          ● {ch.enabled ? '启用' : '停用'}
                        </span>
                      </div>
                      <div className="text-xs font-mono text-slate-500 mt-1">
                        {ch.type === 'email'
                          ? `${ch.smtpHost}:${ch.smtpPort} -> ${ch.emailTo}`
                          : ch.target || ch.secretPreview || '已配置凭据'}
                      </div>
                    </div>
                    <div className="flex items-center gap-1">
                      <button
                        onClick={() => handleTestChannel(ch)}
                        disabled={busy === `test-ch-${ch.id}`}
                        className="inline-flex items-center gap-1 px-2.5 py-1 text-xs rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
                      >
                        <Send className="w-3 h-3" /> 测试
                      </button>
                      <button
                        onClick={() => openChModal(ch)}
                        className="p-1.5 rounded border border-slate-200 dark:border-slate-700"
                      >
                        <Edit3 className="w-3.5 h-3.5" />
                      </button>
                      <button
                        onClick={() => handleDeleteChannel(ch)}
                        className="p-1.5 rounded border border-slate-200 dark:border-slate-700 text-rose-600 dark:text-rose-400"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                  {ch.lastMessage && (
                    <div className="text-[11px] font-mono text-slate-500 bg-slate-50 dark:bg-slate-950/70 rounded px-2.5 py-1.5">
                      上次发送 ({ch.lastStatus}): {ch.lastMessage}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* ==================== TAB 4: EVENT CENTER ==================== */}
      {tab === 'events' && (
        <div className="space-y-5">
          {/* Routing Matrix */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="font-semibold text-sm text-slate-900 dark:text-white">事件与通知渠道路由矩阵</h3>
                <p className="text-xs text-slate-500">勾选即生效：控制每类系统事件自动推送到哪些通知渠道</p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  onClick={() => setEmitModal(true)}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700"
                >
                  <Sparkles className="w-3.5 h-3.5" /> 手动发送测试事件
                </button>
                <button
                  onClick={() => {
                    setEvRuleForm({
                      id: '',
                      name: '',
                      event: eventCatalog[0]?.id || 'monitor_down',
                      enabled: true,
                      channelIds: channels.map((c) => c.id),
                      cooldownSeconds: 300,
                      titleTemplate: '',
                      bodyTemplate: '',
                    });
                    setEvRuleModal(true);
                  }}
                  className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium rounded-lg bg-indigo-600 text-white"
                >
                  <Plus className="w-3.5 h-3.5" /> 新增自定义规则
                </button>
              </div>
            </div>

            {eventCatalog.length > 0 && channels.length > 0 ? (
              <div className="overflow-x-auto border border-slate-200 dark:border-slate-800 rounded-lg">
                <table className="w-full text-left text-xs">
                  <thead className="bg-slate-50 dark:bg-slate-950 border-b border-slate-200 dark:border-slate-800">
                    <tr>
                      <th className="py-2 px-3 font-medium">系统事件</th>
                      {channels.map((ch) => (
                        <th key={ch.id} className="py-2 px-3 font-medium text-center">
                          {ch.name}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {eventCatalog.map((ev) => (
                      <tr key={ev.id}>
                        <td className="py-2 px-3">
                          <div className="font-medium text-slate-800 dark:text-slate-200">
                            {ev.label || ev.name || ev.id}
                          </div>
                          <div className="font-mono text-[11px] text-slate-400">{ev.id}</div>
                        </td>
                        {channels.map((ch) => {
                          const checked = (ch.events || []).includes(ev.id);
                          return (
                            <td key={ch.id} className="py-2 px-3 text-center">
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={() => void handleToggleEventChannelRouting(ev.id, ch.id)}
                              />
                            </td>
                          );
                        })}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="text-xs text-slate-400">请先在「通知渠道」中至少配置一个渠道以使用矩阵路由。</p>
            )}
          </div>

          {/* Custom Event Rules */}
          {eventRules.length > 0 && (
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-4 space-y-2">
              <h3 className="font-semibold text-sm text-slate-900 dark:text-white">
                自定义冷却与模板规则 ({eventRules.length})
              </h3>
              <div className="divide-y divide-slate-100 dark:divide-slate-800 text-xs">
                {eventRules.map((r) => (
                  <div key={r.id} className="flex items-center justify-between py-2">
                    <div>
                      <span className="font-semibold text-slate-900 dark:text-white">{r.name}</span>
                      <span className="ml-2 font-mono text-indigo-600 dark:text-indigo-400">{r.event}</span>
                      <span className="ml-2 text-slate-500">
                        冷却 {r.cooldownSeconds}s · 触发 {r.triggerCount} 次
                      </span>
                    </div>
                    <button
                      onClick={() => handleDeleteEventRule(r.id)}
                      className="text-rose-600 dark:text-rose-400 hover:underline"
                    >
                      删除
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Event History */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="font-semibold text-sm text-slate-900 dark:text-white">
                事件触发历史 ({eventHistory.length})
              </h3>
              <div className="flex items-center gap-2">
                <button
                  onClick={handleAckAllEvents}
                  className="inline-flex items-center gap-1 px-2.5 py-1 text-xs rounded border border-slate-200 dark:border-slate-700"
                >
                  <CheckCheck className="w-3.5 h-3.5" /> 全部确认
                </button>
                <button
                  onClick={handleClearEventHistory}
                  className="inline-flex items-center gap-1 px-2.5 py-1 text-xs rounded border border-rose-200 dark:border-rose-900 text-rose-600 dark:text-rose-400"
                >
                  <Trash2 className="w-3.5 h-3.5" /> 清空历史
                </button>
              </div>
            </div>
            {eventHistory.length === 0 ? (
              <div className="py-8 text-center text-xs text-slate-400">暂无事件记录</div>
            ) : (
              <div className="divide-y divide-slate-100 dark:divide-slate-800 text-xs">
                {eventHistory.map((ev) => (
                  <div key={ev.id} className="py-2.5 flex items-start justify-between gap-3">
                    <div className="space-y-0.5 min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold text-slate-900 dark:text-white">{ev.title}</span>
                        <span className="font-mono text-indigo-600 dark:text-indigo-400">{ev.event}</span>
                        <span className="font-mono text-slate-400">{ev.createdAt}</span>
                      </div>
                      <p className="text-slate-600 dark:text-slate-300">{ev.message}</p>
                      <div className="text-[11px] font-mono text-slate-400">
                        派发: {ev.deliveryStatus} {ev.notifiedChannelNames?.length ? `-> ${ev.notifiedChannelNames.join(', ')}` : ''}
                      </div>
                    </div>
                    {!ev.acknowledged ? (
                      <button
                        onClick={() => void handleAckEvent(ev.id)}
                        className="shrink-0 inline-flex items-center gap-1 px-2 py-1 rounded border border-emerald-200 dark:border-emerald-800 text-emerald-600 dark:text-emerald-400"
                      >
                        <CheckCircle2 className="w-3 h-3" /> 确认
                      </button>
                    ) : (
                      <span className="shrink-0 text-[11px] text-slate-400">已确认</span>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* ==================== TAB 5: BACKUPS & MIGRATION ==================== */}
      {tab === 'backups' && (
        <div className="space-y-5">
          {/* Backup Directory & Actions */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="font-semibold text-sm text-slate-900 dark:text-white">全量配置快照与跨机迁移</h3>
                <p className="text-xs font-mono text-slate-500 mt-0.5">
                  当前生效存储目录: {effectiveBackupDir || defaultBackupDir || './data/backups'}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  onClick={() => {
                    setRestoreForm({ archiveId: archives[0]?.id || '', rawText: '', passphrase: '', mode: 'merge', scopes: [] });
                    setInspectedInfo(null);
                    setRestoreModal(true);
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700"
                >
                  <Upload className="w-3.5 h-3.5" /> 校验并恢复备份
                </button>
                <button
                  onClick={() => {
                    setCreateBackupForm({
                      scopes: normalizedScopes.map((s) => s.id),
                      includeSecrets: true,
                      encrypt: false,
                      passphrase: '',
                      note: '',
                    });
                    setCreateBackupModal(true);
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500"
                >
                  <Plus className="w-3.5 h-3.5" /> 立即创建备份
                </button>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-slate-100 dark:border-slate-800 text-xs">
              <FolderCog className="w-4 h-4 text-slate-400" />
              <input
                value={backupDir}
                onChange={(e) => setBackupDir(e.target.value)}
                placeholder={`自定义备份目录（留空使用默认 ${defaultBackupDir || './data/backups'}）`}
                className="flex-1 min-w-[240px] px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
              />
              <button
                onClick={handleTestBackupDir}
                disabled={busy === 'test-bk-dir'}
                className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700"
              >
                测试可写
              </button>
              <button
                onClick={handleSaveBackupDir}
                disabled={busy === 'save-bk-dir'}
                className="px-3 py-1.5 rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 font-medium"
              >
                保存目录
              </button>
            </div>
          </div>

          {/* Archives list */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                <tr>
                  <th className="py-2.5 px-4 font-medium">备份文件</th>
                  <th className="py-2.5 px-4 font-medium">包含模块 / 选项</th>
                  <th className="py-2.5 px-4 font-medium">大小 / 时间</th>
                  <th className="py-2.5 px-4 font-medium text-right">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {archives.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="py-8 text-center text-slate-400">
                      暂无备份文件
                    </td>
                  </tr>
                ) : (
                  archives.map((arch) => (
                    <tr key={arch.id}>
                      <td className="py-3 px-4 font-mono">
                        <div className="font-semibold text-slate-900 dark:text-white">{arch.filename}</div>
                        {arch.note && <div className="text-slate-500">{arch.note}</div>}
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-500">
                        {(arch.scopes || []).join(', ') || 'all'}
                        {arch.encrypted ? ' · AES加密' : ''}
                        {arch.includeSecrets ? ' · 含密文凭据' : ''}
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-500 tabular-nums">
                        <div>{formatBytes(arch.sizeBytes)}</div>
                        <div className="text-[11px]">{arch.createdAt}</div>
                      </td>
                      <td className="py-3 px-4 text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <a
                            href={`/api/backups/archives/${encodeURIComponent(arch.id)}/download`}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
                          >
                            <Download className="w-3 h-3" /> 下载
                          </a>
                          <button
                            onClick={() => {
                              setRestoreForm({ archiveId: arch.id, rawText: '', passphrase: '', mode: 'merge', scopes: [] });
                              setInspectedInfo(null);
                              setRestoreModal(true);
                            }}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-indigo-200 dark:border-indigo-800 text-indigo-600 dark:text-indigo-400"
                          >
                            <RotateCcw className="w-3 h-3" /> 恢复
                          </button>
                          <button
                            onClick={() => handleDeleteBackup(arch)}
                            className="p-1.5 rounded border border-slate-200 dark:border-slate-700 text-rose-600 dark:text-rose-400"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          {/* Backup Schedules */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="font-semibold text-sm text-slate-900 dark:text-white">
                自动定时备份计划 ({backupSchedules.length})
              </h3>
              <button
                onClick={() => {
                  setBSchedForm({
                    id: '',
                    name: '每日凌晨自动全量备份',
                    enabled: true,
                    cronExpression: '0 3 * * *',
                    scopes: normalizedScopes.map((s) => s.id),
                    includeSecrets: true,
                    encrypt: false,
                    passphrase: '',
                    retentionCount: 7,
                  });
                  setBSchedModal(true);
                }}
                className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700"
              >
                <Plus className="w-3.5 h-3.5" /> 新增备份计划
              </button>
            </div>
            {backupSchedules.length === 0 ? (
              <p className="text-xs text-slate-400">暂无自动备份计划</p>
            ) : (
              <div className="divide-y divide-slate-100 dark:divide-slate-800 text-xs">
                {backupSchedules.map((sc) => (
                  <div key={sc.id} className="py-2.5 flex items-center justify-between gap-2">
                    <div>
                      <div className="font-semibold text-slate-900 dark:text-white">
                        {sc.name}{' '}
                        <span className="font-mono text-indigo-600 dark:text-indigo-400">({sc.cronExpression})</span>
                      </div>
                      <div className="font-mono text-slate-500">
                        保留 {sc.retentionCount} 份 · 上次: {sc.lastRunAt || '未执行'} {sc.lastStatus || ''}
                      </div>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <button
                        onClick={() => handleRunBackupSchedule(sc.id)}
                        disabled={busy === `run-bsched-${sc.id}`}
                        className="px-2.5 py-1 rounded border border-slate-200 dark:border-slate-700"
                      >
                        立即执行
                      </button>
                      <button
                        onClick={() => handleDeleteBackupSchedule(sc.id)}
                        className="p-1.5 rounded border border-slate-200 dark:border-slate-700 text-rose-600 dark:text-rose-400"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* ==================== TAB 6: MCP GATEWAY & PLAYGROUND ==================== */}
      {tab === 'mcp' && (
        <div className="space-y-5">
          {/* Endpoint Info & Tokens */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="font-semibold text-sm text-slate-900 dark:text-white">
                  Model Context Protocol (MCP) JSON-RPC 2.0 网关
                </h3>
                <p className="text-xs font-mono text-slate-500 mt-0.5">
                  Endpoint: {mcpInfo.endpoint || '/api/mcp'} · Protocol: {mcpInfo.protocolVersion || '2025-03-26'} · Tools:{' '}
                  {mcpInfo.tools?.length ?? 0} · Resources: {mcpInfo.resources?.length ?? 0}
                </p>
              </div>
              <button
                onClick={() => {
                  setCreatedRawToken('');
                  setMcpTokenForm({ name: '', scopes: ['read'], expiresAt: '' });
                  setMcpTokenModal(true);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500"
              >
                <KeyRound className="w-3.5 h-3.5" /> 签发 MCP Token
              </button>
            </div>

            {mcpTokens.length > 0 && (
              <div className="border border-slate-200 dark:border-slate-800 rounded-lg divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                {mcpTokens.map((t) => (
                  <div key={t.id} className="px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <div className="font-semibold text-slate-900 dark:text-white">
                        {t.name}{' '}
                        <span className="font-mono text-slate-500">({t.tokenPrefix || t.prefix}...)</span>
                      </div>
                      <div className="font-mono text-slate-500">
                        Scopes: {(t.scopes || []).join(', ')} · 调用 {t.callCount ?? 0} 次 · 最近: {t.lastUsedAt || '未使用'}
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <button
                        onClick={() => void handleToggleMcpToken(t)}
                        className={`text-xs font-medium ${t.enabled ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-400'}`}
                      >
                        {t.enabled ? '启用中' : '已禁用'}
                      </button>
                      <button
                        onClick={() => void handleDeleteMcpToken(t)}
                        className="text-rose-600 dark:text-rose-400 hover:underline"
                      >
                        吊销
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Interactive Playground */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-4 space-y-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-sm text-slate-900 dark:text-white inline-flex items-center gap-1.5">
                  <Terminal className="w-4 h-4 text-indigo-500" /> MCP Playground 调试台
                </span>
                <div className="flex items-center gap-1">
                  {(['initialize', 'tools/list', 'resources/list'] as const).map((m) => (
                    <button
                      key={m}
                      onClick={() =>
                        setPlaygroundReq(JSON.stringify({ jsonrpc: '2.0', id: 1, method: m, params: {} }, null, 2))
                      }
                      className="px-2 py-0.5 rounded border border-slate-200 dark:border-slate-700 font-mono"
                    >
                      {m}
                    </button>
                  ))}
                </div>
              </div>
              <textarea
                rows={8}
                value={playgroundReq}
                onChange={(e) => setPlaygroundReq(e.target.value)}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-950 text-slate-100 font-mono"
              />
              <button
                onClick={handleRunPlayground}
                disabled={busy === 'mcp-play'}
                className="inline-flex items-center gap-1.5 px-4 py-1.5 font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500"
              >
                <Play className="w-3.5 h-3.5" /> 执行 JSON-RPC
              </button>
            </div>

            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-4 space-y-3 text-xs">
              <span className="font-semibold text-sm text-slate-900 dark:text-white block">响应输出</span>
              <pre className="p-3 rounded-lg bg-slate-950 text-emerald-300 font-mono overflow-auto h-56">
                {playgroundResp || '// 点击左侧执行 JSON-RPC 查看响应'}
              </pre>
            </div>
          </div>

          {/* MCP Access Logs */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-4 space-y-2 text-xs">
            <div className="flex items-center justify-between">
              <h3 className="font-semibold text-sm text-slate-900 dark:text-white">
                MCP 调用审计日志 ({mcpLogs.length})
              </h3>
              <button onClick={() => void handleClearMcpLogs()} className="text-rose-600 dark:text-rose-400 hover:underline">
                清空日志
              </button>
            </div>
            {mcpLogs.length === 0 ? (
              <p className="text-slate-400 py-4 text-center">暂无调用记录</p>
            ) : (
              <div className="divide-y divide-slate-100 dark:divide-slate-800 max-h-64 overflow-y-auto">
                {mcpLogs.map((l) => (
                  <div key={l.id} className="py-2 flex items-center justify-between font-mono">
                    <div className="truncate">
                      <span className="text-indigo-600 dark:text-indigo-400">{l.method}</span>
                      {l.toolOrResource && <span className="ml-1.5 text-slate-800 dark:text-slate-200">{l.toolOrResource}</span>}
                      <span className="ml-2 text-slate-400">({l.tokenName} · {l.ip})</span>
                    </div>
                    <span className="text-slate-500 shrink-0 tabular-nums">
                      {l.status} · {l.durationMs}ms
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* ==================== MODALS ==================== */}

      {/* Monitor Modal */}
      {monModalOpen && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 w-full max-w-lg p-5 space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <h3 className="font-semibold text-sm text-slate-900 dark:text-white">
                {editingMon ? '编辑监控项' : '新建可用性监控'}
              </h3>
              <button onClick={() => setMonModalOpen(false)} className="text-slate-400">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="grid grid-cols-3 gap-3">
              <div>
                <label className="block text-slate-500 mb-1">名称</label>
                <input
                  value={monForm.name}
                  onChange={(e) => setMonForm({ ...monForm, name: e.target.value })}
                  placeholder="例如：JP3 面板"
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">分组 (留空为未分组)</label>
                <input
                  value={monForm.groupName}
                  onChange={(e) => setMonForm({ ...monForm, groupName: e.target.value })}
                  placeholder="生产节点 / 留空"
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">监控类型</label>
                <select
                  value={monForm.type}
                  onChange={(e) => setMonForm({ ...monForm, type: e.target.value })}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                >
                  <option value="https">HTTPS</option>
                  <option value="http">HTTP</option>
                  <option value="tcp">TCP 端口</option>
                  <option value="dns">DNS 解析校验</option>
                </select>
              </div>
            </div>
            <div className="grid grid-cols-3 gap-3">
              <div className={monForm.type === 'tcp' || monForm.type === 'dns' ? 'col-span-2' : 'col-span-3'}>
                <label className="block text-slate-500 mb-1">目标地址 (支持非标准端口 URL / IP / 域名)</label>
                <input
                  value={monForm.target}
                  onChange={(e) => setMonForm({ ...monForm, target: e.target.value })}
                  placeholder={monForm.type === 'tcp' ? '1.2.3.4' : 'https://jp3.wimotek.com:3443'}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
              {monForm.type === 'tcp' && (
                <div>
                  <label className="block text-slate-500 mb-1">端口</label>
                  <input
                    type="number"
                    value={monForm.port}
                    onChange={(e) => setMonForm({ ...monForm, port: Number(e.target.value) })}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
              )}
              {monForm.type === 'dns' && (
                <div>
                  <label className="block text-slate-500 mb-1">期望 IP</label>
                  <input
                    value={monForm.expectedIp}
                    onChange={(e) => setMonForm({ ...monForm, expectedIp: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
              )}
            </div>
            {(monForm.type === 'http' || monForm.type === 'https') && (
              <>
                <div className="grid grid-cols-3 gap-3">
                  <div>
                    <label className="block text-slate-500 mb-1">HTTP 请求方法</label>
                    <select
                      value={monForm.httpMethod}
                      onChange={(e) => setMonForm({ ...monForm, httpMethod: e.target.value })}
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    >
                      <option value="GET">GET（完整请求）</option>
                      <option value="HEAD">HEAD（仅响应头）</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-slate-500 mb-1">期望状态码</label>
                    <input
                      value={monForm.expectedStatusCodes}
                      onChange={(e) => setMonForm({ ...monForm, expectedStatusCodes: e.target.value })}
                      placeholder="200-399 或 200,301,401,403"
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    />
                  </div>
                  <div>
                    <label className="block text-slate-500 mb-1">响应关键字 (可选)</label>
                    <input
                      value={monForm.httpKeyword}
                      onChange={(e) => setMonForm({ ...monForm, httpKeyword: e.target.value })}
                      placeholder="填写将自动使用 GET"
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                    />
                  </div>
                </div>
                <div className="rounded-lg bg-slate-50 dark:bg-slate-950/70 border border-slate-200/70 dark:border-slate-800 px-3 py-2 text-[11px] text-slate-500 leading-relaxed">
                  <strong>HEAD</strong> 仅获取响应头不下载正文（省流量、速度快，遇 405/501 自动降级 GET 重试）；<strong>GET</strong> 兼容性最好并支持关键词校验。若站点返回 301/302/401/403，请在「期望状态码」中填写实际状态码。
                </div>
              </>
            )}
            <div className="grid grid-cols-3 gap-3">
              <div>
                <label className="block text-slate-500 mb-1">周期 (秒)</label>
                <input
                  type="number"
                  value={monForm.intervalSeconds}
                  onChange={(e) => setMonForm({ ...monForm, intervalSeconds: Number(e.target.value) })}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">超时 (ms)</label>
                <input
                  type="number"
                  value={monForm.timeoutMs}
                  onChange={(e) => setMonForm({ ...monForm, timeoutMs: Number(e.target.value) })}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">失败告警阈值</label>
                <input
                  type="number"
                  value={monForm.failureThreshold}
                  onChange={(e) => setMonForm({ ...monForm, failureThreshold: Number(e.target.value) })}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-4">
              <label className="inline-flex items-center gap-1.5">
                <input
                  type="checkbox"
                  checked={monForm.enabled}
                  onChange={(e) => setMonForm({ ...monForm, enabled: e.target.checked })}
                />
                启用监控
              </label>
              <label className="inline-flex items-center gap-1.5">
                <input
                  type="checkbox"
                  checked={monForm.notifyOnAlert}
                  onChange={(e) => setMonForm({ ...monForm, notifyOnAlert: e.target.checked })}
                />
                故障告警
              </label>
              {monForm.type === 'https' && (
                <>
                  <label className="inline-flex items-center gap-1.5">
                    <input
                      type="checkbox"
                      checked={monForm.checkTlsCert}
                      onChange={(e) => setMonForm({ ...monForm, checkTlsCert: e.target.checked })}
                    />
                    检查 TLS 证书到期
                  </label>
                  <label className="inline-flex items-center gap-1.5">
                    <input
                      type="checkbox"
                      checked={monForm.ignoreTlsErrors}
                      onChange={(e) => setMonForm({ ...monForm, ignoreTlsErrors: e.target.checked })}
                    />
                    忽略 TLS/SSL 证书错误
                  </label>
                </>
              )}
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                onClick={() => setMonModalOpen(false)}
                className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700"
              >
                取消
              </button>
              <button
                onClick={handleSaveMonitor}
                disabled={busy === 'save-mon'}
                className="px-4 py-1.5 font-medium rounded-lg bg-indigo-600 text-white"
              >
                保存
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Cron Modal */}
      {cronModalOpen && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 w-full max-w-lg p-5 space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <h3 className="font-semibold text-sm text-slate-900 dark:text-white">
                {editingCron ? '编辑定时任务' : '新建定时任务'}
              </h3>
              <button onClick={() => setCronModalOpen(false)} className="text-slate-400">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-slate-500 mb-1">任务名称</label>
                <input
                  value={cronForm.name}
                  onChange={(e) => setCronForm({ ...cronForm, name: e.target.value })}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">Cron 表达式 (5 段)</label>
                <input
                  value={cronForm.expression}
                  onChange={(e) => setCronForm({ ...cronForm, expression: e.target.value })}
                  placeholder="*/15 * * * *"
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
            </div>
            <div>
              <label className="block text-slate-500 mb-1">任务类型</label>
              <select
                value={cronForm.type}
                onChange={(e) => setCronForm({ ...cronForm, type: e.target.value })}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
              >
                {CRON_TYPES.map((t) => (
                  <option key={t.value} value={t.value}>
                    {t.label}
                  </option>
                ))}
              </select>
            </div>
            {cronForm.type === 'oci_ip_dns_policy' && (
              <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-950/70 border border-slate-200 dark:border-slate-800 space-y-2.5">
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-slate-500 mb-1">作用范围</label>
                    <select
                      value={cronForm.policyScope}
                      onChange={(e) => setCronForm({ ...cronForm, policyScope: e.target.value })}
                      className="w-full px-2.5 py-1.5 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900"
                    >
                      <option value="all">全部云主机</option>
                      <option value="group">按主机分组</option>
                      <option value="hosts">指定主机</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-slate-500 mb-1">执行动作</label>
                    <select
                      value={cronForm.policyAction}
                      onChange={(e) => setCronForm({ ...cronForm, policyAction: e.target.value })}
                      className="w-full px-2.5 py-1.5 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900"
                    >
                      {IP_POLICY_ACTIONS.map((a) => (
                        <option key={a.value} value={a.value}>
                          {a.label}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>
                {cronForm.policyScope === 'group' && (
                  <input
                    value={cronForm.policyGroupsRaw}
                    onChange={(e) => setCronForm({ ...cronForm, policyGroupsRaw: e.target.value })}
                    placeholder="分组名，逗号分隔"
                    className="w-full px-2.5 py-1.5 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900"
                  />
                )}
                {cronForm.policyScope === 'hosts' && (
                  <div className="max-h-28 overflow-y-auto space-y-1">
                    {hosts.map((h) => (
                      <label key={h.id} className="flex items-center gap-2">
                        <input
                          type="checkbox"
                          checked={cronForm.policyHostIds.includes(h.id)}
                          onChange={(e) => {
                            const next = e.target.checked
                              ? [...cronForm.policyHostIds, h.id]
                              : cronForm.policyHostIds.filter((x) => x !== h.id);
                            setCronForm({ ...cronForm, policyHostIds: next });
                          }}
                        />
                        {h.name} ({h.region})
                      </label>
                    ))}
                  </div>
                )}
                <div className="flex items-center gap-4">
                  <label className="inline-flex items-center gap-1.5">
                    <input
                      type="checkbox"
                      checked={cronForm.policySyncDnsAfter}
                      onChange={(e) => setCronForm({ ...cronForm, policySyncDnsAfter: e.target.checked })}
                    />
                    换 IP 后自动推送 DNS
                  </label>
                  <label className="inline-flex items-center gap-1.5">
                    <input
                      type="checkbox"
                      checked={cronForm.policyNotify}
                      onChange={(e) => setCronForm({ ...cronForm, policyNotify: e.target.checked })}
                    />
                    完成后推送通知
                  </label>
                </div>
              </div>
            )}
            <label className="inline-flex items-center gap-1.5">
              <input
                type="checkbox"
                checked={cronForm.enabled}
                onChange={(e) => setCronForm({ ...cronForm, enabled: e.target.checked })}
              />
              立即启用该定时任务
            </label>
            <div className="flex justify-end gap-2 pt-2">
              <button
                onClick={() => setCronModalOpen(false)}
                className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700"
              >
                取消
              </button>
              <button
                onClick={handleSaveCron}
                disabled={busy === 'save-cron'}
                className="px-4 py-1.5 font-medium rounded-lg bg-indigo-600 text-white"
              >
                保存
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Channel Modal */}
      {chModalOpen && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 w-full max-w-lg p-5 space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <h3 className="font-semibold text-sm text-slate-900 dark:text-white">
                {editingCh ? '编辑通知渠道' : '新增通知渠道'}
              </h3>
              <button onClick={() => setChModalOpen(false)} className="text-slate-400">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-slate-500 mb-1">渠道名称</label>
                <input
                  value={chForm.name}
                  onChange={(e) => setChForm({ ...chForm, name: e.target.value })}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">渠道类型</label>
                <select
                  value={chForm.type}
                  onChange={(e) => setChForm({ ...chForm, type: e.target.value })}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                >
                  {CHANNEL_TYPES.map((t) => (
                    <option key={t.value} value={t.value}>
                      {t.label}
                    </option>
                  ))}
                </select>
              </div>
            </div>
            {chForm.type === 'email' ? (
              <div className="grid grid-cols-2 gap-3">
                <input
                  value={chForm.smtpHost}
                  onChange={(e) => setChForm({ ...chForm, smtpHost: e.target.value })}
                  placeholder="SMTP 主机 (smtp.gmail.com)"
                  className="px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
                <input
                  type="number"
                  value={chForm.smtpPort}
                  onChange={(e) => setChForm({ ...chForm, smtpPort: Number(e.target.value) })}
                  placeholder="端口 465"
                  className="px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
                <input
                  value={chForm.smtpUser}
                  onChange={(e) => setChForm({ ...chForm, smtpUser: e.target.value })}
                  placeholder="SMTP 用户名"
                  className="px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
                <input
                  type="password"
                  value={chForm.secret}
                  onChange={(e) => setChForm({ ...chForm, secret: e.target.value })}
                  placeholder="SMTP 密码/授权码"
                  className="px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
                <input
                  value={chForm.emailFrom}
                  onChange={(e) => setChForm({ ...chForm, emailFrom: e.target.value })}
                  placeholder="发件人邮箱"
                  className="px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
                <input
                  value={chForm.emailTo}
                  onChange={(e) => setChForm({ ...chForm, emailTo: e.target.value })}
                  placeholder="收件人邮箱"
                  className="px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
              </div>
            ) : (
              <div className="space-y-3">
                <div>
                  <label className="block text-slate-500 mb-1">
                    {chForm.type === 'telegram' ? 'Chat ID' : 'Webhook URL / 推送地址'}
                  </label>
                  <input
                    value={chForm.target}
                    onChange={(e) => setChForm({ ...chForm, target: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-slate-500 mb-1">
                    {chForm.type === 'telegram' ? 'Bot Token' : 'Secret / Key (可选，留空保持不变)'}
                  </label>
                  <input
                    type="password"
                    value={chForm.secret}
                    onChange={(e) => setChForm({ ...chForm, secret: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
              </div>
            )}
            <div className="flex justify-end gap-2 pt-2">
              <button
                onClick={() => setChModalOpen(false)}
                className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700"
              >
                取消
              </button>
              <button
                onClick={handleSaveChannel}
                disabled={busy === 'save-ch'}
                className="px-4 py-1.5 font-medium rounded-lg bg-indigo-600 text-white"
              >
                保存
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Event Rule Modal */}
      {evRuleModal && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 w-full max-w-md p-5 space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <h3 className="font-semibold text-sm text-slate-900 dark:text-white">新增事件规则</h3>
              <button onClick={() => setEvRuleModal(false)} className="text-slate-400">
                <X className="w-4 h-4" />
              </button>
            </div>
            <input
              value={evRuleForm.name}
              onChange={(e) => setEvRuleForm({ ...evRuleForm, name: e.target.value })}
              placeholder="规则名称"
              className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
            />
            <select
              value={evRuleForm.event}
              onChange={(e) => setEvRuleForm({ ...evRuleForm, event: e.target.value })}
              className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
            >
              {eventCatalog.map((ev) => (
                <option key={ev.id} value={ev.id}>
                  {ev.label || ev.name || ev.id}
                </option>
              ))}
            </select>
            <div>
              <label className="block text-slate-500 mb-1">冷却抑制时间 (秒)</label>
              <input
                type="number"
                value={evRuleForm.cooldownSeconds}
                onChange={(e) => setEvRuleForm({ ...evRuleForm, cooldownSeconds: Number(e.target.value) })}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
              />
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                onClick={() => setEvRuleModal(false)}
                className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700"
              >
                取消
              </button>
              <button
                onClick={handleSaveEventRule}
                className="px-4 py-1.5 font-medium rounded-lg bg-indigo-600 text-white"
              >
                保存规则
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Manual Emit Event Modal */}
      {emitModal && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 w-full max-w-md p-5 space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <h3 className="font-semibold text-sm text-slate-900 dark:text-white">手动发送测试事件</h3>
              <button onClick={() => setEmitModal(false)} className="text-slate-400">
                <X className="w-4 h-4" />
              </button>
            </div>
            <select
              value={emitForm.event}
              onChange={(e) => setEmitForm({ ...emitForm, event: e.target.value })}
              className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
            >
              {eventCatalog.map((ev) => (
                <option key={ev.id} value={ev.id}>
                  {ev.label || ev.name || ev.id}
                </option>
              ))}
            </select>
            <input
              value={emitForm.title}
              onChange={(e) => setEmitForm({ ...emitForm, title: e.target.value })}
              placeholder="事件标题"
              className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
            />
            <textarea
              rows={3}
              value={emitForm.message}
              onChange={(e) => setEmitForm({ ...emitForm, message: e.target.value })}
              className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
            />
            <div className="flex justify-end gap-2">
              <button
                onClick={() => setEmitModal(false)}
                className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700"
              >
                取消
              </button>
              <button
                onClick={handleManualEmit}
                className="px-4 py-1.5 font-medium rounded-lg bg-indigo-600 text-white"
              >
                发送测试
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Create Backup Modal */}
      {createBackupModal && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 w-full max-w-lg p-5 space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <h3 className="font-semibold text-sm text-slate-900 dark:text-white">创建数据迁移备份</h3>
              <button onClick={() => setCreateBackupModal(false)} className="text-slate-400">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="flex flex-wrap gap-2">
              {normalizedScopes.map((sc) => {
                const checked = createBackupForm.scopes.includes(sc.id);
                return (
                  <label key={sc.id} className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded border border-slate-200 dark:border-slate-700">
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={(e) => {
                        const next = e.target.checked
                          ? [...createBackupForm.scopes, sc.id]
                          : createBackupForm.scopes.filter((x) => x !== sc.id);
                        setCreateBackupForm({ ...createBackupForm, scopes: next });
                      }}
                    />
                    {sc.label}
                  </label>
                );
              })}
            </div>
            <div className="flex items-center gap-4">
              <label className="inline-flex items-center gap-1.5">
                <input
                  type="checkbox"
                  checked={createBackupForm.includeSecrets}
                  onChange={(e) => setCreateBackupForm({ ...createBackupForm, includeSecrets: e.target.checked })}
                />
                包含敏感 API 凭据与密钥
              </label>
              <label className="inline-flex items-center gap-1.5">
                <input
                  type="checkbox"
                  checked={createBackupForm.encrypt}
                  onChange={(e) => setCreateBackupForm({ ...createBackupForm, encrypt: e.target.checked })}
                />
                使用口令加密归档
              </label>
            </div>
            {createBackupForm.encrypt && (
              <input
                type="password"
                value={createBackupForm.passphrase}
                onChange={(e) => setCreateBackupForm({ ...createBackupForm, passphrase: e.target.value })}
                placeholder="输入加密口令 (恢复时必填)"
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
              />
            )}
            <input
              value={createBackupForm.note}
              onChange={(e) => setCreateBackupForm({ ...createBackupForm, note: e.target.value })}
              placeholder="备份备注 (可选)"
              className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
            />
            <div className="flex justify-end gap-2 pt-2">
              <button
                onClick={() => setCreateBackupModal(false)}
                className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700"
              >
                取消
              </button>
              <button
                onClick={handleCreateBackup}
                disabled={busy === 'create-backup'}
                className="px-4 py-1.5 font-medium rounded-lg bg-indigo-600 text-white"
              >
                创建快照
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Restore Backup Modal */}
      {restoreModal && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 w-full max-w-lg p-5 space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <h3 className="font-semibold text-sm text-slate-900 dark:text-white">校验与恢复备份</h3>
              <button onClick={() => setRestoreModal(false)} className="text-slate-400">
                <X className="w-4 h-4" />
              </button>
            </div>
            <select
              value={restoreForm.archiveId}
              onChange={(e) => setRestoreForm({ ...restoreForm, archiveId: e.target.value })}
              className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
            >
              <option value="">-- 粘贴外部 JSON 备份内容 --</option>
              {archives.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.filename} ({formatBytes(a.sizeBytes)})
                </option>
              ))}
            </select>
            {!restoreForm.archiveId && (
              <textarea
                rows={4}
                value={restoreForm.rawText}
                onChange={(e) => setRestoreForm({ ...restoreForm, rawText: e.target.value })}
                placeholder="粘贴导出的 .json 备份文件内容..."
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
              />
            )}
            <div className="grid grid-cols-2 gap-3">
              <input
                type="password"
                value={restoreForm.passphrase}
                onChange={(e) => setRestoreForm({ ...restoreForm, passphrase: e.target.value })}
                placeholder="解密口令 (若加密)"
                className="px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
              />
              <select
                value={restoreForm.mode}
                onChange={(e) => setRestoreForm({ ...restoreForm, mode: e.target.value as 'merge' | 'replace' })}
                className="px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
              >
                <option value="merge">增量合并 (推荐)</option>
                <option value="replace">完全覆盖现有配置</option>
              </select>
            </div>
            {inspectedInfo && (
              <pre className="p-2.5 rounded-lg bg-slate-950 text-emerald-300 font-mono max-h-36 overflow-auto">
                {JSON.stringify(inspectedInfo, null, 2)}
              </pre>
            )}
            <div className="flex justify-end gap-2 pt-2">
              <button
                onClick={handleInspectBackup}
                disabled={busy === 'inspect-bk'}
                className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700"
              >
                预检备份
              </button>
              <button
                onClick={handleRestoreBackup}
                disabled={busy === 'restore-bk'}
                className="px-4 py-1.5 font-medium rounded-lg bg-indigo-600 text-white"
              >
                确认恢复
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Backup Schedule Modal */}
      {bSchedModal && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 w-full max-w-md p-5 space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <h3 className="font-semibold text-sm text-slate-900 dark:text-white">新增自动备份计划</h3>
              <button onClick={() => setBSchedModal(false)} className="text-slate-400">
                <X className="w-4 h-4" />
              </button>
            </div>
            <input
              value={bSchedForm.name}
              onChange={(e) => setBSchedForm({ ...bSchedForm, name: e.target.value })}
              placeholder="计划名称"
              className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
            />
            <div className="grid grid-cols-2 gap-3">
              <input
                value={bSchedForm.cronExpression}
                onChange={(e) => setBSchedForm({ ...bSchedForm, cronExpression: e.target.value })}
                placeholder="0 3 * * *"
                className="px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
              />
              <input
                type="number"
                value={bSchedForm.retentionCount}
                onChange={(e) => setBSchedForm({ ...bSchedForm, retentionCount: Number(e.target.value) })}
                placeholder="保留份数"
                className="px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
              />
            </div>
            <div className="flex justify-end gap-2">
              <button
                onClick={() => setBSchedModal(false)}
                className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700"
              >
                取消
              </button>
              <button
                onClick={handleSaveBackupSchedule}
                className="px-4 py-1.5 font-medium rounded-lg bg-indigo-600 text-white"
              >
                保存计划
              </button>
            </div>
          </div>
        </div>
      )}

      {/* MCP Token Modal */}
      {mcpTokenModal && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 w-full max-w-md p-5 space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <h3 className="font-semibold text-sm text-slate-900 dark:text-white">签发 MCP 访问令牌</h3>
              <button onClick={() => setMcpTokenModal(false)} className="text-slate-400">
                <X className="w-4 h-4" />
              </button>
            </div>
            {createdRawToken ? (
              <div className="space-y-2">
                <p className="text-amber-600 dark:text-amber-400 font-medium">
                  请立即复制此令牌，关闭后将不再完整显示：
                </p>
                <div className="flex items-center gap-2 bg-slate-950 text-emerald-300 p-3 rounded-lg font-mono break-all">
                  <span className="flex-1">{createdRawToken}</span>
                  <button
                    onClick={() => {
                      navigator.clipboard?.writeText(createdRawToken);
                      notify('success', '已复制 MCP Token');
                    }}
                    className="text-white"
                  >
                    <Copy className="w-4 h-4" />
                  </button>
                </div>
              </div>
            ) : (
              <>
                <input
                  value={mcpTokenForm.name}
                  onChange={(e) => setMcpTokenForm({ ...mcpTokenForm, name: e.target.value })}
                  placeholder="客户端名称 (例如 Cursor / Claude Desktop)"
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
                <div className="flex flex-wrap gap-2">
                  {(mcpInfo.scopes || ['read', 'ops', 'dns', 'database', 'backup', 'events']).map((sc) => (
                    <label
                      key={sc}
                      className="inline-flex items-center gap-1.5 px-2 py-1 rounded border border-slate-200 dark:border-slate-700 font-mono"
                    >
                      <input
                        type="checkbox"
                        checked={mcpTokenForm.scopes.includes(sc)}
                        onChange={(e) => {
                          const next = e.target.checked
                            ? [...mcpTokenForm.scopes, sc]
                            : mcpTokenForm.scopes.filter((x) => x !== sc);
                          setMcpTokenForm({ ...mcpTokenForm, scopes: next });
                        }}
                      />
                      {sc}
                    </label>
                  ))}
                </div>
                <div className="flex justify-end gap-2 pt-2">
                  <button
                    onClick={() => setMcpTokenModal(false)}
                    className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700"
                  >
                    取消
                  </button>
                  <button
                    onClick={handleCreateMcpToken}
                    disabled={busy === 'create-mcp-tok'}
                    className="px-4 py-1.5 font-medium rounded-lg bg-indigo-600 text-white"
                  >
                    立即签发
                  </button>
                </div>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
