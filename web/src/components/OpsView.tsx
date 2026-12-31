import React, { useEffect, useState, useCallback, useMemo, useRef } from 'react';
import { useConfirm } from './ConfirmModal';
import {
  Activity,
  Bell,
  Clock,
  Radio,
  Plus,
  RefreshCw,
  Trash2,
  Edit3,
  Play,
  Send,
  CheckCircle2,
  CheckCheck,
  X,
  Sparkles,
  Info,
  FolderOpen,
  ExternalLink,
  AlertTriangle,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import type {
  CloudHost,
  CronJobItem,
  NavSection,
  NotificationChannel,
  ServiceMonitor,
  SmtpConfigItem,
  SystemEventRecord,
  SystemEventRule,
} from '../types';
import { FloatingNotice } from './FloatingNotice';

type OpsTab = 'monitors' | 'cron' | 'channels' | 'events';

interface OpsViewProps {
  mode?: 'ops' | 'monitors' | 'notifications';
  onNavigate?: (section: NavSection) => void;
}

const CRON_TYPES = [
  { value: 'oci_ip_dns_policy', label: '云主机弹性 IP 轮换 & DNS 同步策略' },
  { value: 'dns_batch_sync', label: 'DNS 规则批量同步' },
  { value: 'oci_sniper_sweep', label: 'OCI 抢机巡检' },
  { value: 'cloud_ip_refresh', label: '云主机状态与 IP 刷新' },
  { value: 'monitor_sweep', label: '可用性监控全量巡检' },
  { value: 'backup_schedule', label: '定时备份策略' },
  { value: 'docker_auto_update', label: '容器定时自动更新' },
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
  { value: 'notify', label: 'Wimotek/Notify' },
  { value: 'telegram', label: 'Telegram Bot' },
  { value: 'email', label: 'SMTP 邮件（复用系统设置）' },
  { value: 'bark', label: 'Bark (iOS)' },
  { value: 'discord', label: 'Discord Webhook' },
  { value: 'dingtalk', label: '钉钉机器人' },
  { value: 'wecom', label: '企业微信机器人' },
  { value: 'feishu', label: '飞书机器人' },
  { value: 'webhook', label: '通用 Webhook' },
];

export const OpsView: React.FC<OpsViewProps> = ({ mode = 'ops', onNavigate }) => {
  const { confirm, confirmDialog } = useConfirm();
  const [tab, setTab] = useState<OpsTab>(
    mode === 'monitors' ? 'monitors' : mode === 'notifications' ? 'channels' : 'cron'
  );
  useEffect(() => {
    setTab(mode === 'monitors' ? 'monitors' : mode === 'notifications' ? 'channels' : 'cron');
  }, [mode]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ type: 'success' | 'error' | 'info'; msg: string } | null>(null);

  // Core data
  const [monitors, setMonitors] = useState<ServiceMonitor[]>([]);
  const [jobs, setJobs] = useState<CronJobItem[]>([]);
  const [channels, setChannels] = useState<NotificationChannel[]>([]);
  const [hosts, setHosts] = useState<CloudHost[]>([]);

  // Event center
  const [eventCatalog, setEventCatalog] = useState<Array<{ id: string; event?: string; name?: string; label?: string; description?: string; category?: string }>>([]);
  const [eventRules, setEventRules] = useState<SystemEventRule[]>([]);
  const [eventHistory, setEventHistory] = useState<SystemEventRecord[]>([]);
  const [eventStats, setEventStats] = useState<{ total?: number; unacknowledged?: number; failed?: number }>({});

  // Global SMTP readiness (reused by email notification channels)
  const [smtpConfig, setSmtpConfig] = useState<SmtpConfigItem | null>(null);
  const smtpReady = Boolean(
    smtpConfig?.enabled && smtpConfig?.host?.trim() && smtpConfig?.fromAddress?.trim()
  );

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
    notifyOnDown: true,
    notifyOnRecover: true,
    notifyChannelIds: [] as string[],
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
    type: 'notify',
    enabled: true,
    target: '',
    secret: '',
    emailTo: '',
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



  const notify = (type: 'success' | 'error' | 'info', msg: string) => setFeedback({ type, msg });

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [monRes, cronRes, chRes, hostsRes, evMeta, evRulesRes, evHistRes, smtpRes] =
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
          apiRequest<{ config?: SmtpConfigItem } & Partial<SmtpConfigItem>>('/api/system/smtp/config').catch(() => null),
        ]);

      setMonitors(Array.isArray(monRes) ? monRes : monRes?.monitors || []);
      setJobs(Array.isArray(cronRes) ? cronRes : cronRes?.jobs || []);
      setChannels(Array.isArray(chRes) ? chRes : chRes?.channels || []);
      setHosts(Array.isArray(hostsRes) ? hostsRes : []);

      setEventCatalog(
        (evMeta?.events || []).map((ev: any, idx: number) => ({
          ...ev,
          id: String(ev?.id || ev?.event || `event-${idx}`),
        }))
      );
      setEventRules(evRulesRes?.rules || []);
      setEventHistory(evHistRes?.history || []);
      setEventStats(evHistRes?.stats || {});

      if (smtpRes) {
        const cfg = smtpRes.config || (smtpRes as SmtpConfigItem);
        setSmtpConfig(cfg?.host !== undefined ? cfg : null);
      }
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
        notifyOnDown: m.notifyOnDown ?? true,
        notifyOnRecover: m.notifyOnRecover ?? true,
        notifyChannelIds: Array.isArray(m.notifyChannelIds) ? m.notifyChannelIds : [],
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
        notifyOnDown: true,
        notifyOnRecover: true,
        notifyChannelIds: [],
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
    if (!(await confirm(`确认删除监控项「${m.name}」？`))) return;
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
    if (!(await confirm(`确认删除定时任务「${job.name}」？`))) return;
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
        emailTo: ch.emailTo || '',
      });
    } else {
      setEditingCh(null);
      setChForm({
        name: '',
        type: 'notify',
        enabled: true,
        target: '',
        secret: '',
        emailTo: '',
      });
    }
    setChModalOpen(true);
  };

  const handleSaveChannel = async () => {
    if (chForm.type === 'email' && chForm.enabled && !smtpReady) {
      notify('error', '请先在「系统与审计 → 设置 → SMTP 邮件」中启用并完成 SMTP 配置');
      return;
    }
    if (chForm.type === 'notify') {
      if (!chForm.target.trim()) {
        notify('error', '请填写 Notify Base URL');
        return;
      }
      if (!editingCh?.hasSecret && !chForm.secret.trim()) {
        notify('error', '请填写 Push SendKey');
        return;
      }
    }
    setBusy('save-ch');
    try {
      const payload: Record<string, any> = {
        name: chForm.name.trim(),
        type: chForm.type,
        enabled: chForm.enabled,
        target: chForm.target.trim(),
        emailTo: chForm.emailTo.trim(),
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
    if (!(await confirm(`确认删除通知渠道「${ch.name}」？`))) return;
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
    if (!(await confirm('确认清空全部历史事件记录？'))) return;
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



  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-900 dark:text-white tracking-tight">
            {mode === 'monitors'
              ? '可用性监控'
              : mode === 'notifications'
              ? '通知渠道'
              : '自动化任务与事件中心'}
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400 mt-0.5">
            {mode === 'monitors'
              ? 'HTTP / HTTPS / TCP / DNS 拨测探活、TLS 证书到期检测与单监控项独立告警通知路由'
              : mode === 'notifications'
              ? '支持 Wimotek/Notify、Telegram、SMTP 邮件（复用系统设置）、Bark、钉钉、企业微信、飞书与通用 Webhook'
              : 'Cron 计划任务（含定时备份与容器自动更新）· 系统事件通知路由矩阵'}
          </p>
        </div>
        <button
          onClick={() => void loadAll()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 self-start"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} /> 刷新数据
        </button>
      </div>

      <FloatingNotice
        message={feedback?.msg}
        type={feedback?.type || 'info'}
        onClose={() => setFeedback(null)}
      />

      {/* Tabs (only shown in ops mode for cron + events) */}
      {mode === 'ops' && (
        <div className="flex flex-wrap items-center gap-1 border-b border-slate-200 dark:border-slate-800">
          {[
            { id: 'cron' as const, label: `定时调度 / 计划任务 (${jobs.length})`, icon: Clock },
            {
              id: 'events' as const,
              label: `事件中心 (${eventStats.unacknowledged || 0} 未确认)`,
              icon: Radio,
            },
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
      )}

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

                    {/* Per-monitor notification summary */}
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500 border-t border-slate-100 dark:border-slate-800 pt-3">
                      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                        <span className="inline-flex items-center gap-1 font-medium text-slate-700 dark:text-slate-200">
                          <Bell className="w-3.5 h-3.5 text-indigo-500" />
                          告警通知:
                        </span>
                        {!selectedMonitor.notifyOnAlert ? (
                          <span className="text-slate-400">已关闭</span>
                        ) : (
                          <>
                            <span>
                              触发条件:{' '}
                              <strong className="text-slate-700 dark:text-slate-200">
                                {[
                                  (selectedMonitor.notifyOnDown ?? true) && '故障告警',
                                  (selectedMonitor.notifyOnRecover ?? true) && '恢复通知',
                                ]
                                  .filter(Boolean)
                                  .join(' / ') || '无'}
                              </strong>
                            </span>
                            <span>
                              通知渠道:{' '}
                              <strong className="text-slate-700 dark:text-slate-200">
                                {selectedMonitor.notifyChannelIds && selectedMonitor.notifyChannelIds.length > 0
                                  ? selectedMonitor.notifyChannelIds
                                      .map((cid) => channels.find((c) => c.id === cid)?.name || cid)
                                      .join(', ')
                                  : '全部已启用渠道（默认）'}
                              </strong>
                            </span>
                          </>
                        )}
                      </div>
                      <button
                        type="button"
                        onClick={() => openMonModal(selectedMonitor)}
                        className="text-indigo-600 dark:text-indigo-400 hover:underline shrink-0"
                      >
                        配置通知 →
                      </button>
                    </div>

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
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-xs text-slate-500">
              支持 Wimotek/Notify、Telegram、SMTP 邮件（复用设置中的 SMTP 配置）、Bark、Discord、钉钉、企业微信、飞书与通用 Webhook
            </p>
            <button
              onClick={() => openChModal()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500"
            >
              <Plus className="w-3.5 h-3.5" /> 新增通知渠道
            </button>
          </div>
          <div
            className={`rounded-lg border px-3.5 py-2.5 text-xs flex flex-wrap items-center justify-between gap-2 ${
              smtpReady
                ? 'border-emerald-200 dark:border-emerald-900/60 bg-emerald-50/70 dark:bg-emerald-950/20 text-emerald-700 dark:text-emerald-300'
                : 'border-amber-200 dark:border-amber-900/60 bg-amber-50/70 dark:bg-amber-950/20 text-amber-700 dark:text-amber-300'
            }`}
          >
            <span className="inline-flex items-center gap-1.5">
              {smtpReady ? <CheckCircle2 className="w-3.5 h-3.5 shrink-0" /> : <AlertTriangle className="w-3.5 h-3.5 shrink-0" />}
              {smtpReady
                ? `全局 SMTP 已就绪（${smtpConfig?.host}:${smtpConfig?.port} · 发件人 ${smtpConfig?.fromAddress}），邮件通知渠道将直接复用此配置。`
                : '全局 SMTP 尚未启用或未配置完整；启用邮件通知渠道前，请先前往「系统与审计 → 设置 → SMTP 邮件」完成配置。'}
            </span>
            {onNavigate && (
              <button
                type="button"
                onClick={() => onNavigate('security')}
                className="inline-flex items-center gap-1 underline font-medium shrink-0"
              >
                前往 SMTP 设置 <ExternalLink className="w-3 h-3" />
              </button>
            )}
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
                        <span
                          className={`text-xs font-mono text-indigo-600 dark:text-indigo-400 ${
                            ch.type === 'notify' ? '' : 'uppercase'
                          }`}
                        >
                          {ch.type === 'notify' ? 'Wimotek/Notify' : ch.type}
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
                          ? `复用全局 SMTP -> ${ch.emailTo || '(未填收件人)'}`
                          : ch.type === 'notify'
                          ? `${ch.target || '(未填 Base URL)'} · ${ch.hasSecret ? ch.secretPreview || '已配置 SendKey' : '(未配置 SendKey)'}`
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
                    {eventCatalog.map((ev, evIdx) => {
                      const evKey = ev.id || ev.event || `ev-${evIdx}`;
                      return (
                        <tr key={evKey}>
                          <td className="py-2 px-3">
                            <div className="font-medium text-slate-800 dark:text-slate-200">
                              {ev.label || ev.name || evKey}
                            </div>
                            <div className="font-mono text-[11px] text-slate-400">{evKey}</div>
                          </td>
                          {channels.map((ch) => {
                            const checked = (ch.events || []).includes(evKey);
                            return (
                              <td key={`${evKey}-${ch.id}`} className="py-2 px-3 text-center">
                                <input
                                  type="checkbox"
                                  checked={checked}
                                  onChange={() => void handleToggleEventChannelRouting(evKey, ch.id)}
                                />
                              </td>
                            );
                          })}
                        </tr>
                      );
                    })}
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
                {eventRules.map((r, rIdx) => (
                  <div key={r.id || `rule-${rIdx}`} className="flex items-center justify-between py-2">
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
                {eventHistory.map((ev, evIdx) => (
                  <div key={ev.id || `hist-${evIdx}`} className="py-2.5 flex items-start justify-between gap-3">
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

            {monForm.notifyOnAlert && (
              <div className="rounded-lg bg-slate-50 dark:bg-slate-950/70 border border-slate-200 dark:border-slate-800 p-3 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-medium text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5">
                    <Bell className="w-3.5 h-3.5 text-indigo-500" />
                    通知规则设置
                  </span>
                  <div className="flex items-center gap-3">
                    <label className="inline-flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={monForm.notifyOnDown}
                        onChange={(e) => setMonForm({ ...monForm, notifyOnDown: e.target.checked })}
                      />
                      故障时通知
                    </label>
                    <label className="inline-flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={monForm.notifyOnRecover}
                        onChange={(e) => setMonForm({ ...monForm, notifyOnRecover: e.target.checked })}
                      />
                      恢复时通知
                    </label>
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-slate-500 mb-1.5">
                    指定告警通知渠道（不勾选则默认推送至所有已启用渠道）
                  </div>
                  {channels.length === 0 ? (
                    <div className="text-[11px] text-amber-600 dark:text-amber-400">
                      尚未创建通知渠道，请前往「系统与审计 → 通知渠道」添加。
                    </div>
                  ) : (
                    <div className="flex flex-wrap gap-2">
                      {channels.map((ch) => {
                        const checked = monForm.notifyChannelIds.includes(ch.id);
                        return (
                          <label
                            key={ch.id}
                            className={`inline-flex items-center gap-1.5 px-2 py-1 rounded border cursor-pointer ${
                              checked
                                ? 'border-indigo-400 bg-indigo-50 dark:bg-indigo-950/40 text-indigo-700 dark:text-indigo-300'
                                : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300'
                            }`}
                          >
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={(e) => {
                                const next = e.target.checked
                                  ? [...monForm.notifyChannelIds, ch.id]
                                  : monForm.notifyChannelIds.filter((x) => x !== ch.id);
                                setMonForm({ ...monForm, notifyChannelIds: next });
                              }}
                            />
                            <span>{ch.name}</span>
                            <span className="text-[10px] font-mono opacity-70">{ch.type}</span>
                          </label>
                        );
                      })}
                    </div>
                  )}
                </div>
              </div>
            )}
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
              <div className="space-y-3">
                <div
                  className={`rounded-lg border px-3 py-2 text-[11px] flex flex-wrap items-center justify-between gap-2 ${
                    smtpReady
                      ? 'border-emerald-200 dark:border-emerald-900/60 bg-emerald-50/70 dark:bg-emerald-950/20 text-emerald-700 dark:text-emerald-300'
                      : 'border-amber-200 dark:border-amber-900/60 bg-amber-50/70 dark:bg-amber-950/20 text-amber-700 dark:text-amber-300'
                  }`}
                >
                  <span>
                    {smtpReady
                      ? `将复用系统设置中的 SMTP：${smtpConfig?.host}:${smtpConfig?.port} (${smtpConfig?.fromAddress})`
                      : '系统设置中的 SMTP 尚未启用或配置不完整，启用前请先完成配置。'}
                  </span>
                  {onNavigate && (
                    <button
                      type="button"
                      onClick={() => {
                        setChModalOpen(false);
                        onNavigate('security');
                      }}
                      className="underline font-medium shrink-0"
                    >
                      去配置 SMTP →
                    </button>
                  )}
                </div>
                <div>
                  <label className="block text-slate-500 mb-1">收件人邮箱（多个用逗号分隔）</label>
                  <input
                    value={chForm.emailTo}
                    onChange={(e) => setChForm({ ...chForm, emailTo: e.target.value })}
                    placeholder="ops@example.com"
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  />
                </div>
              </div>
            ) : chForm.type === 'notify' ? (
              <div className="space-y-3">
                <div className="rounded-lg bg-slate-50 dark:bg-slate-950/70 border border-slate-200 dark:border-slate-800 px-3 py-2 text-[11px] text-slate-500 leading-relaxed">
                  通过 <span className="font-mono">POST &#123;BaseURL&#125;/send/&#123;SendKey&#125;</span> 投递 JSON，无需硬编码目标路由（Wimotek/Notify 将按规则自动分发）。
                </div>
                <div>
                  <label className="block text-slate-500 mb-1">Notify Base URL</label>
                  <input
                    value={chForm.target}
                    onChange={(e) => setChForm({ ...chForm, target: e.target.value })}
                    placeholder="https://ntfy.wimotek.com"
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-slate-500 mb-1">Push SendKey</label>
                  <input
                    type="password"
                    value={chForm.secret}
                    onChange={(e) => setChForm({ ...chForm, secret: e.target.value })}
                    placeholder={editingCh?.hasSecret ? '留空保持已保存的 Key' : '请输入 Push SendKey'}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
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
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={chForm.enabled}
                onChange={(e) => setChForm({ ...chForm, enabled: e.target.checked })}
              />
              立即启用该通知渠道
            </label>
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
              {eventCatalog.map((ev, idx) => {
                const evKey = ev.id || ev.event || `ev-${idx}`;
                return (
                  <option key={evKey} value={evKey}>
                    {ev.label || ev.name || evKey}
                  </option>
                );
              })}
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
              {eventCatalog.map((ev, idx) => {
                const evKey = ev.id || ev.event || `ev-${idx}`;
                return (
                  <option key={evKey} value={evKey}>
                    {ev.label || ev.name || evKey}
                  </option>
                );
              })}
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

      {confirmDialog}
    </div>
  );
};
