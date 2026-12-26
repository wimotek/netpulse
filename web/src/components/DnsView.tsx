import React, { useEffect, useState, useCallback, useMemo } from 'react';
import {
  Globe,
  Plus,
  RefreshCw,
  Play,
  Radio,
  CheckCircle2,
  Edit3,
  UploadCloud,
  DownloadCloud,
  History,
  Filter,
  Search,
  Layers,
  X,
  RotateCcw,
  Link2,
  ChevronRight,
  ArrowLeft,
  Cloud,
  CloudOff,
  Zap,
  Trash2,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import type {
  DnsProvider,
  DnsRule,
  DnsIPv6Target,
  ManagedDomain,
  DnsRecordItem,
  DnsPullPolicy,
  DnsPullSnapshot,
  OciProfile,
  OciVnicSummary,
  CloudHost,
} from '../types';
import { FloatingNotice } from './FloatingNotice';

type DnsTab = 'records' | 'providers' | 'bound';

interface DomainRowSummary {
  key: string;
  domain: string;
  providerId: string;
  provider?: DnsProvider;
  managedDomain?: ManagedDomain;
  zoneId?: string;
  recordCount: number;
  breakdown: Array<[string, number]>;
  lastPulledAt?: string;
  groups: string[];
}

const DNS_PROVIDER_TYPES = [
  { id: 'cloudflare', label: 'Cloudflare' },
  { id: 'tencent', label: '腾讯云 DNSPod (API v3)' },
  { id: 'dnspod', label: 'DNSPod (旧版 Token)' },
  { id: 'aliyun', label: '阿里云 DNS' },
  { id: 'route53', label: 'AWS Route53' },
  { id: 'huawei', label: '华为云 DNS' },
  { id: 'porkbun', label: 'Porkbun' },
  { id: 'namecheap', label: 'Namecheap' },
  { id: 'webhook', label: '自定义 Webhook' },
];

const RECORD_TYPES = ['A', 'AAAA', 'CNAME', 'TXT', 'MX', 'NS', 'SRV', 'CAA', 'PTR'];

function formatShortTime(iso?: string): string {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '-';
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${pad(d.getMonth() + 1)}/${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function recordTypeColorClass(type: string): string {
  switch (type.toUpperCase()) {
    case 'A':
      return 'text-blue-600 dark:text-blue-400';
    case 'AAAA':
      return 'text-indigo-600 dark:text-indigo-400';
    case 'CNAME':
      return 'text-emerald-600 dark:text-emerald-400';
    case 'TXT':
      return 'text-amber-600 dark:text-amber-400';
    case 'MX':
      return 'text-rose-600 dark:text-rose-400';
    default:
      return 'text-slate-600 dark:text-slate-300';
  }
}

export const DnsView: React.FC = () => {
  const [tab, setTab] = useState<DnsTab>('records');
  const [providers, setProviders] = useState<DnsProvider[]>([]);
  const [rules, setRules] = useState<DnsRule[]>([]);
  const [domains, setDomains] = useState<ManagedDomain[]>([]);
  const [records, setRecords] = useState<DnsRecordItem[]>([]);
  const [allSnapshots, setAllSnapshots] = useState<DnsPullSnapshot[]>([]);
  const [ociProfiles, setOciProfiles] = useState<OciProfile[]>([]);
  const [cloudHosts, setCloudHosts] = useState<CloudHost[]>([]);
  const [publicIp, setPublicIp] = useState<{ ipv4?: string; ipv6?: string }>({});
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState('');

  // Level 1: Domain list filters
  const [domainListSearch, setDomainListSearch] = useState('');
  const [providerFilter, setProviderFilter] = useState('');

  // Level 2: Active drilled-in domain (null = Domain List, object = Domain DNS Records detail)
  const [activeDomainCtx, setActiveDomainCtx] = useState<{ providerId: string; domain: string } | null>(null);
  const [recordTypeFilter, setRecordTypeFilter] = useState('ALL');
  const [recordGroupFilter, setRecordGroupFilter] = useState('all');
  const [recordSearch, setRecordSearch] = useState('');
  const [selectedRecordIds, setSelectedRecordIds] = useState<Set<string>>(new Set());
  const [batchGroupInput, setBatchGroupInput] = useState('');
  const [quickAdd, setQuickAdd] = useState({
    type: 'A',
    name: '@',
    content: '',
    ttl: 120,
    proxied: false,
  });

  // Add Domain Modal
  const [addDomainModalOpen, setAddDomainModalOpen] = useState(false);
  const [newDomain, setNewDomain] = useState({ providerId: '', domain: '', notes: '' });

  // Pull Policy Modal
  const [policyModalOpen, setPolicyModalOpen] = useState(false);
  const [policyTarget, setPolicyTarget] = useState<{ providerId: string; domain: string }>({ providerId: '', domain: '' });
  const [pullPolicy, setPullPolicy] = useState<DnsPullPolicy>({
    filterMode: 'none',
    patterns: [],
    whitelistPatterns: [],
    blacklistPatterns: [],
    recordTypes: [],
  });
  const [policyWhitelistText, setPolicyWhitelistText] = useState('');
  const [policyBlacklistText, setPolicyBlacklistText] = useState('');

  // Snapshots Modal
  const [snapshotsModalOpen, setSnapshotsModalOpen] = useState(false);
  const [modalSnapshots, setModalSnapshots] = useState<DnsPullSnapshot[]>([]);
  const [snapshotsTitleDomain, setSnapshotsTitleDomain] = useState('');

  // Record Create / Edit Modal
  const [recordModalOpen, setRecordModalOpen] = useState(false);
  const [editingRecordId, setEditingRecordId] = useState<string | null>(null);
  const [recForm, setRecForm] = useState({
    providerId: '',
    domain: '',
    name: '@',
    type: 'A',
    content: '',
    ttl: 120,
    proxied: false,
    priority: '',
    line: '',
    groupName: '默认分组',
    notes: '',
    syncRemote: true,
  });

  // Rule Create / Edit Modal (Bound Domains / DDNS)
  const [ruleModalOpen, setRuleModalOpen] = useState(false);
  const [editingRuleId, setEditingRuleId] = useState<string | null>(null);
  const [ruleForm, setRuleForm] = useState({
    name: '',
    providerId: '',
    domain: '',
    recordName: '@',
    ttl: 120,
    proxied: false,
    line: '',
    syncIpv4: true,
    ipv4Source: 'manual',
    ipv4Address: '',
    syncIpv6: false,
    ipv6Mode: 'round_robin',
    ipv6Targets: [] as Array<{ id?: string; recordName: string; address: string; proxied: boolean; enabled: boolean; ociIpv6Id?: string }>,
    linkedHostId: '',
    dryRun: false,
    enabled: true,
  });

  // OCI VNIC Bind Modal
  const [vnicBindRule, setVnicBindRule] = useState<DnsRule | null>(null);
  const [vnicProfileId, setVnicProfileId] = useState('');
  const [vnicList, setVnicList] = useState<OciVnicSummary[]>([]);
  const [vnicLoading, setVnicLoading] = useState(false);
  const [selectedVnicId, setSelectedVnicId] = useState('');
  const [vnicSyncDnsNow, setVnicSyncDnsNow] = useState(true);

  // Provider Create / Edit Modal
  const [provModalOpen, setProvModalOpen] = useState(false);
  const [editingProvId, setEditingProvId] = useState<string | null>(null);
  const [provForm, setProvForm] = useState({
    name: '',
    type: 'cloudflare',
    secretId: '',
    secret: '',
    zoneId: '',
    domain: '',
    accountEmail: '',
    endpointUrl: '',
  });

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [p, r, d, rec, snapsRaw, oci, hosts] = await Promise.all([
        apiRequest<DnsProvider[]>('/api/dns/providers').catch(() => []),
        apiRequest<DnsRule[]>('/api/dns/rules').catch(() => []),
        apiRequest<ManagedDomain[]>('/api/dns/domains').catch(() => []),
        apiRequest<DnsRecordItem[]>('/api/dns/records').catch(() => []),
        apiRequest<DnsPullSnapshot[] | { snapshots?: DnsPullSnapshot[] }>('/api/dns/pull-snapshots').catch(() => []),
        apiRequest<OciProfile[]>('/api/oci/profiles').catch(() => []),
        apiRequest<CloudHost[]>('/api/clouds/hosts').catch(() => []),
      ]);
      setProviders(Array.isArray(p) ? p : []);
      setRules(Array.isArray(r) ? r : []);
      setDomains(Array.isArray(d) ? d : []);
      setRecords(Array.isArray(rec) ? rec : []);
      const snapList = Array.isArray(snapsRaw) ? snapsRaw : Array.isArray(snapsRaw?.snapshots) ? snapsRaw.snapshots : [];
      setAllSnapshots(snapList);
      setOciProfiles(Array.isArray(oci) ? oci : []);
      setCloudHosts(Array.isArray(hosts) ? hosts : []);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const providerMap = useMemo(() => {
    const m = new Map<string, DnsProvider>();
    providers.forEach((p) => m.set(p.id, p));
    return m;
  }, [providers]);

  const configuredProvidersCount = useMemo(
    () => providers.filter((p) => (p.hasSecret ?? p.hasCredentials) !== false).length,
    [providers]
  );

  // Build aggregated Domain List rows (combining ManagedDomains + Records)
  const domainRows = useMemo<DomainRowSummary[]>(() => {
    const map = new Map<string, {
      domain: string;
      providerId: string;
      managedDomain?: ManagedDomain;
      zoneId?: string;
      recordCount: number;
      typeCounts: Map<string, number>;
      lastPulledAt?: string;
      groups: Set<string>;
    }>();

    const ensure = (providerId: string, domain: string) => {
      const normDom = domain.trim().toLowerCase();
      const key = `${providerId}::${normDom}`;
      let entry = map.get(key);
      if (!entry) {
        entry = {
          domain: normDom,
          providerId,
          recordCount: 0,
          typeCounts: new Map<string, number>(),
          groups: new Set<string>(),
        };
        map.set(key, entry);
      }
      return entry;
    };

    domains.forEach((d) => {
      if (!d.domain) return;
      const entry = ensure(d.providerId, d.domain);
      entry.managedDomain = d;
      if (d.zoneId) entry.zoneId = d.zoneId;
      if (d.updatedAt && (!entry.lastPulledAt || d.updatedAt > entry.lastPulledAt)) {
        entry.lastPulledAt = d.updatedAt;
      }
    });

    records.forEach((r) => {
      if (!r.domain) return;
      const entry = ensure(r.providerId, r.domain);
      entry.recordCount += 1;
      const t = (r.type || 'A').toUpperCase();
      entry.typeCounts.set(t, (entry.typeCounts.get(t) || 0) + 1);
      if (r.zoneId && !entry.zoneId) entry.zoneId = r.zoneId;
      if (r.groupName) entry.groups.add(r.groupName);
      const ts = r.lastSyncedAt || r.updatedAt;
      if (ts && (!entry.lastPulledAt || ts > entry.lastPulledAt)) {
        entry.lastPulledAt = ts;
      }
    });

    allSnapshots.forEach((snap) => {
      const dom = (snap.domain || '').trim().toLowerCase();
      if (!dom) return;
      const key = `${snap.providerId}::${dom}`;
      const entry = map.get(key);
      if (entry && snap.createdAt && (!entry.lastPulledAt || snap.createdAt > entry.lastPulledAt)) {
        entry.lastPulledAt = snap.createdAt;
      }
    });

    const out: DomainRowSummary[] = [];
    map.forEach((entry, key) => {
      const prov = providerMap.get(entry.providerId);
      const breakdown = Array.from(entry.typeCounts.entries()).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
      out.push({
        key,
        domain: entry.domain,
        providerId: entry.providerId,
        provider: prov,
        managedDomain: entry.managedDomain,
        zoneId: entry.zoneId || prov?.zoneId,
        recordCount: entry.recordCount,
        breakdown,
        lastPulledAt: entry.lastPulledAt,
        groups: Array.from(entry.groups),
      });
    });

    return out.sort((a, b) => a.domain.localeCompare(b.domain));
  }, [domains, records, allSnapshots, providerMap]);

  const filteredDomainRows = useMemo(() => {
    const q = domainListSearch.trim().toLowerCase();
    return domainRows.filter((row) => {
      if (providerFilter && row.providerId !== providerFilter) return false;
      if (q) {
        const hay = `${row.domain} ${row.provider?.name || ''} ${row.provider?.type || ''} ${row.zoneId || ''} ${row.groups.join(' ')}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [domainRows, providerFilter, domainListSearch]);

  const filteredDomainRecordTotal = useMemo(
    () => filteredDomainRows.reduce((sum, r) => sum + r.recordCount, 0),
    [filteredDomainRows]
  );

  // Level 2: Active domain detail memos
  const activeDomainRow = useMemo(() => {
    if (!activeDomainCtx) return null;
    return (
      domainRows.find(
        (r) =>
          r.providerId === activeDomainCtx.providerId &&
          r.domain.toLowerCase() === activeDomainCtx.domain.toLowerCase()
      ) || null
    );
  }, [domainRows, activeDomainCtx]);

  const activeDomainRecords = useMemo(() => {
    if (!activeDomainCtx) return [];
    return records.filter(
      (rec) =>
        rec.providerId === activeDomainCtx.providerId &&
        rec.domain.toLowerCase() === activeDomainCtx.domain.toLowerCase()
    );
  }, [records, activeDomainCtx]);

  const recordTypeCounts = useMemo(() => {
    const counts: Record<string, number> = { ALL: activeDomainRecords.length };
    activeDomainRecords.forEach((rec) => {
      counts[rec.type] = (counts[rec.type] || 0) + 1;
    });
    return counts;
  }, [activeDomainRecords]);

  const activeRecordGroups = useMemo(() => {
    const set = new Set<string>();
    activeDomainRecords.forEach((r) => set.add(r.groupName || '默认分组'));
    return Array.from(set).sort();
  }, [activeDomainRecords]);

  const filteredActiveRecords = useMemo(() => {
    const q = recordSearch.trim().toLowerCase();
    return activeDomainRecords.filter((rec) => {
      if (recordTypeFilter !== 'ALL' && rec.type !== recordTypeFilter) return false;
      if (recordGroupFilter !== 'all' && (rec.groupName || '默认分组') !== recordGroupFilter) return false;
      if (q) {
        const hay = `${rec.fqdn || ''} ${rec.name} ${rec.domain} ${rec.type} ${rec.content || rec.value || ''} ${rec.groupName || ''} ${rec.notes || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [activeDomainRecords, recordTypeFilter, recordGroupFilter, recordSearch]);

  const enterDomainRecords = (providerId: string, domain: string) => {
    setActiveDomainCtx({ providerId, domain });
    setRecordTypeFilter('ALL');
    setRecordGroupFilter('all');
    setRecordSearch('');
    setSelectedRecordIds(new Set());
    setTab('records');
  };

  // ==================== Actions: Pull, Policy, Snapshots ====================

  const pullDomainRecords = async (providerId: string, domain: string) => {
    if (!providerId || !domain) return;
    setBusy(true);
    setFeedback(`正在从云端拉取 ${domain} 的实时 DNS 记录...`);
    try {
      const res = await apiRequest<{ total?: number; addedCount?: number; updatedCount?: number; removedCount?: number; filteredOutCount?: number }>(
        '/api/dns/records/pull',
        {
          method: 'POST',
          body: JSON.stringify({ providerId, domain }),
        }
      );
      setFeedback(
        `拉取完成 (${domain})：共 ${res.total ?? 0} 条（新增 ${res.addedCount ?? 0} / 更新 ${res.updatedCount ?? 0} / 清理 ${res.removedCount ?? 0} / 策略过滤 ${res.filteredOutCount ?? 0}）`
      );
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '拉取域名记录失败');
    } finally {
      setBusy(false);
    }
  };

  const pullFromProvider = async (specificProvId?: string) => {
    const targetIds = specificProvId
      ? [specificProvId]
      : providerFilter
        ? [providerFilter]
        : providers.map((p) => p.id);
    if (targetIds.length === 0) {
      setFeedback('请先在「DNS 服务商」中添加至少一个服务商');
      return;
    }
    setBusy(true);
    setFeedback(targetIds.length === 1 ? '正在从服务商拉取全部域名与解析记录...' : `正在从 ${targetIds.length} 个 DNS 服务商拉取全部域名记录...`);
    try {
      let totalDomains = 0;
      let totalRecords = 0;
      let added = 0;
      let updated = 0;
      for (const pid of targetIds) {
        const res = await apiRequest<{ domainCount?: number; totalRecords?: number; addedCount?: number; updatedCount?: number }>(
          '/api/dns/records/pull-all',
          {
            method: 'POST',
            body: JSON.stringify({ providerId: pid }),
          }
        );
        totalDomains += res.domainCount ?? 0;
        totalRecords += res.totalRecords ?? 0;
        added += res.addedCount ?? 0;
        updated += res.updatedCount ?? 0;
      }
      setFeedback(`拉取完成：覆盖 ${totalDomains} 个域名，共 ${totalRecords} 条记录（新增 ${added} / 更新 ${updated}）`);
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '从服务商拉取失败');
    } finally {
      setBusy(false);
    }
  };

  const loadPullPolicyForTarget = async (provId: string, dom: string) => {
    setPolicyTarget({ providerId: provId, domain: dom });
    if (!provId || !dom) {
      setPullPolicy({ filterMode: 'none', patterns: [], whitelistPatterns: [], blacklistPatterns: [], recordTypes: [] });
      setPolicyWhitelistText('');
      setPolicyBlacklistText('');
      return;
    }
    try {
      const raw = await apiRequest<DnsPullPolicy | { policy?: DnsPullPolicy }>(
        `/api/dns/pull-policy?providerId=${encodeURIComponent(provId)}&domain=${encodeURIComponent(dom)}`
      );
      const pol: DnsPullPolicy = ('policy' in raw && raw.policy ? raw.policy : raw) as DnsPullPolicy;
      setPullPolicy({
        filterMode: pol.filterMode || 'none',
        patterns: pol.patterns || [],
        whitelistPatterns: pol.whitelistPatterns || [],
        blacklistPatterns: pol.blacklistPatterns || [],
        recordTypes: pol.recordTypes || [],
      });
      setPolicyWhitelistText((pol.whitelistPatterns || (pol.filterMode === 'whitelist' ? pol.patterns : []) || []).join('\n'));
      setPolicyBlacklistText((pol.blacklistPatterns || (pol.filterMode === 'blacklist' ? pol.patterns : []) || []).join('\n'));
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '读取拉取策略失败');
    }
  };

  const openPullPolicyModal = async (override?: { providerId: string; domain: string }) => {
    const target =
      override ||
      activeDomainCtx ||
      (filteredDomainRows[0] ? { providerId: filteredDomainRows[0].providerId, domain: filteredDomainRows[0].domain } : null) ||
      (domainRows[0] ? { providerId: domainRows[0].providerId, domain: domainRows[0].domain } : null);
    if (!target) {
      setFeedback('暂无域名，请先添加域名或从服务商拉取');
      return;
    }
    await loadPullPolicyForTarget(target.providerId, target.domain);
    setPolicyModalOpen(true);
  };

  const savePullPolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!policyTarget.providerId || !policyTarget.domain) {
      setFeedback('请选择目标域名');
      return;
    }
    const wl = policyWhitelistText.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
    const bl = policyBlacklistText.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
    if (wl.length > 0 && bl.length > 0) {
      setFeedback('黑白名单只能二选一：请清空其中一项后再保存');
      return;
    }
    setBusy(true);
    try {
      const updated = await apiRequest<DnsPullPolicy>('/api/dns/pull-policy', {
        method: 'PUT',
        body: JSON.stringify({
          providerId: policyTarget.providerId,
          domain: policyTarget.domain,
          filterMode: wl.length > 0 ? 'whitelist' : bl.length > 0 ? 'blacklist' : 'none',
          whitelistPatterns: wl,
          blacklistPatterns: bl,
          recordTypes: pullPolicy.recordTypes,
        }),
      });
      setPullPolicy(updated);
      setPolicyModalOpen(false);
      setFeedback(`已保存 ${policyTarget.domain} 的拉取过滤策略`);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '保存拉取策略失败');
    } finally {
      setBusy(false);
    }
  };

  const openSnapshotsModal = async (override?: { providerId: string; domain: string } | null) => {
    const target = override !== undefined ? override : activeDomainCtx;
    try {
      const url = target
        ? `/api/dns/pull-snapshots?providerId=${encodeURIComponent(target.providerId)}&domain=${encodeURIComponent(target.domain)}`
        : '/api/dns/pull-snapshots';
      const raw = await apiRequest<DnsPullSnapshot[] | { snapshots?: DnsPullSnapshot[] }>(url);
      const list = Array.isArray(raw) ? raw : Array.isArray(raw?.snapshots) ? raw.snapshots : [];
      setModalSnapshots(list);
      setSnapshotsTitleDomain(target?.domain || '全部域名');
      setSnapshotsModalOpen(true);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '读取历史快照失败');
    }
  };

  const restoreSnapshot = async (snap: DnsPullSnapshot) => {
    setBusy(true);
    try {
      const res = await apiRequest<{ message?: string }>(`/api/dns/pull-snapshots/${encodeURIComponent(snap.id)}/restore`, {
        method: 'POST',
        body: JSON.stringify({ domain: activeDomainCtx?.domain || snap.domain || '' }),
      });
      setFeedback(res.message || '历史快照已恢复');
      setSnapshotsModalOpen(false);
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '恢复快照失败');
    } finally {
      setBusy(false);
    }
  };

  // ==================== Actions: Add Domain & NS Check ====================

  const createDomain = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newDomain.providerId || !newDomain.domain.trim()) {
      setFeedback('请选择 DNS 服务商并填写根域名');
      return;
    }
    setBusy(true);
    try {
      await apiRequest('/api/dns/domains', {
        method: 'POST',
        body: JSON.stringify({
          providerId: newDomain.providerId,
          domain: newDomain.domain.trim(),
          notes: newDomain.notes.trim(),
        }),
      });
      setAddDomainModalOpen(false);
      setNewDomain({ providerId: providers[0]?.id || '', domain: '', notes: '' });
      setFeedback(`已接入域名 ${newDomain.domain.trim()}`);
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '添加域名失败');
    } finally {
      setBusy(false);
    }
  };

  const checkNs = async (id: string) => {
    setBusy(true);
    setFeedback('正在校验域名权威 NS 记录...');
    try {
      await apiRequest(`/api/dns/domains/${encodeURIComponent(id)}/check-ns`, { method: 'POST', body: '{}' });
      setFeedback('NS 委派校验已完成');
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : 'NS 校验失败');
    } finally {
      setBusy(false);
    }
  };

  const deleteDomain = async (id: string) => {
    setBusy(true);
    try {
      await apiRequest(`/api/dns/domains/${encodeURIComponent(id)}`, { method: 'DELETE' });
      setFeedback('已移除托管域名');
      if (activeDomainRow?.managedDomain?.id === id) setActiveDomainCtx(null);
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '删除域名失败');
    } finally {
      setBusy(false);
    }
  };

  // ==================== Actions: Records CRUD ====================

  const openCreateRecordModal = () => {
    setEditingRecordId(null);
    setRecForm({
      providerId: activeDomainCtx?.providerId || providerFilter || providers[0]?.id || '',
      domain: activeDomainCtx?.domain || '',
      name: '@',
      type: 'A',
      content: '',
      ttl: 120,
      proxied: false,
      priority: '',
      line: '',
      groupName: activeDomainCtx?.domain || '默认分组',
      notes: '',
      syncRemote: true,
    });
    setRecordModalOpen(true);
  };

  const openEditRecordModal = (rec: DnsRecordItem) => {
    setEditingRecordId(rec.id);
    setRecForm({
      providerId: rec.providerId,
      domain: rec.domain,
      name: rec.name,
      type: rec.type,
      content: rec.content || rec.value || '',
      ttl: rec.ttl || 120,
      proxied: Boolean(rec.proxied),
      priority: rec.priority !== undefined && rec.priority !== null ? String(rec.priority) : '',
      line: rec.line || '',
      groupName: rec.groupName || '默认分组',
      notes: rec.notes || '',
      syncRemote: true,
    });
    setRecordModalOpen(true);
  };

  const saveRecord = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!recForm.providerId || !recForm.domain.trim() || !recForm.content.trim()) {
      setFeedback('请完整填写服务商、域名与记录值');
      return;
    }
    setBusy(true);
    try {
      const payload = {
        providerId: recForm.providerId,
        domain: recForm.domain.trim(),
        name: recForm.name.trim() || '@',
        type: recForm.type,
        content: recForm.content.trim(),
        ttl: Number(recForm.ttl) || 120,
        proxied: recForm.proxied,
        priority: recForm.priority.trim() !== '' ? Number(recForm.priority) : undefined,
        line: recForm.line.trim(),
        groupName: recForm.groupName.trim() || '默认分组',
        notes: recForm.notes.trim(),
        syncRemote: recForm.syncRemote,
      };
      if (editingRecordId) {
        const res = await apiRequest<{ message?: string }>(`/api/dns/records/${encodeURIComponent(editingRecordId)}`, {
          method: 'PUT',
          body: JSON.stringify(payload),
        });
        setFeedback(res.message || 'DNS 记录已更新');
      } else {
        const res = await apiRequest<{ message?: string }>('/api/dns/records', {
          method: 'POST',
          body: JSON.stringify(payload),
        });
        setFeedback(res.message || 'DNS 记录已创建');
      }
      setRecordModalOpen(false);
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '保存 DNS 记录失败');
    } finally {
      setBusy(false);
    }
  };

  const handleQuickAddRecord = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeDomainCtx) return;
    if (!quickAdd.content.trim()) {
      setFeedback('请输入记录值');
      return;
    }
    setBusy(true);
    try {
      const res = await apiRequest<{ message?: string }>('/api/dns/records', {
        method: 'POST',
        body: JSON.stringify({
          providerId: activeDomainCtx.providerId,
          domain: activeDomainCtx.domain,
          name: quickAdd.name.trim() || '@',
          type: quickAdd.type,
          content: quickAdd.content.trim(),
          ttl: Number(quickAdd.ttl) || 120,
          proxied: quickAdd.proxied,
          groupName: activeDomainCtx.domain,
          syncRemote: true,
        }),
      });
      setQuickAdd((prev) => ({ ...prev, name: '@', content: '' }));
      setFeedback(res.message || `已新增 ${quickAdd.type} 记录`);
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '快速添加记录失败');
    } finally {
      setBusy(false);
    }
  };

  const toggleRecordProxy = async (rec: DnsRecordItem) => {
    setBusy(true);
    try {
      const nextProxied = !rec.proxied;
      await apiRequest(`/api/dns/records/${encodeURIComponent(rec.id)}`, {
        method: 'PUT',
        body: JSON.stringify({
          providerId: rec.providerId,
          domain: rec.domain,
          name: rec.name,
          type: rec.type,
          content: rec.content || rec.value || '',
          ttl: rec.ttl || 120,
          proxied: nextProxied,
          priority: rec.priority,
          line: rec.line || '',
          groupName: rec.groupName || '默认分组',
          notes: rec.notes || '',
          syncRemote: true,
        }),
      });
      setFeedback(`已${nextProxied ? '开启' : '关闭'} ${rec.fqdn || rec.name} 的 Cloudflare 代理`);
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '切换代理状态失败');
    } finally {
      setBusy(false);
    }
  };

  const pushRecord = async (rec: DnsRecordItem) => {
    setBusy(true);
    try {
      const res = await apiRequest<{ message?: string }>(`/api/dns/records/${encodeURIComponent(rec.id)}/push`, {
        method: 'POST',
        body: '{}',
      });
      setFeedback(res.message || `已推送 ${rec.fqdn || rec.name} 至云端`);
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '推送记录失败');
    } finally {
      setBusy(false);
    }
  };

  const deleteRecord = async (rec: DnsRecordItem, deleteRemote: boolean) => {
    setBusy(true);
    try {
      const res = await apiRequest<{ message?: string }>(
        `/api/dns/records/${encodeURIComponent(rec.id)}?deleteRemote=${deleteRemote ? 'true' : 'false'}`,
        { method: 'DELETE' }
      );
      setFeedback(res.message || '记录已删除');
      setSelectedRecordIds((prev) => {
        const next = new Set(prev);
        next.delete(rec.id);
        return next;
      });
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '删除记录失败');
    } finally {
      setBusy(false);
    }
  };

  const applyBatchGroup = async () => {
    const ids = Array.from(selectedRecordIds);
    if (ids.length === 0 || !batchGroupInput.trim()) return;
    setBusy(true);
    try {
      await apiRequest('/api/dns/records/batch-group', {
        method: 'POST',
        body: JSON.stringify({ ids, groupName: batchGroupInput.trim() }),
      });
      setFeedback(`已将 ${ids.length} 条记录归入分组「${batchGroupInput.trim()}」`);
      setSelectedRecordIds(new Set());
      setBatchGroupInput('');
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '批量分组失败');
    } finally {
      setBusy(false);
    }
  };

  // ==================== Actions: Providers ====================

  const openCreateProviderModal = () => {
    setEditingProvId(null);
    setProvForm({ name: '', type: 'cloudflare', secretId: '', secret: '', zoneId: '', domain: '', accountEmail: '', endpointUrl: '' });
    setProvModalOpen(true);
  };

  const openEditProviderModal = (p: DnsProvider) => {
    setEditingProvId(p.id);
    setProvForm({
      name: p.name,
      type: p.type,
      secretId: '',
      secret: '',
      zoneId: p.zoneId || '',
      domain: p.domain || '',
      accountEmail: p.accountEmail || '',
      endpointUrl: p.endpointUrl || '',
    });
    setProvModalOpen(true);
  };

  const saveProvider = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!provForm.name.trim()) return;
    setBusy(true);
    try {
      if (editingProvId) {
        await apiRequest(`/api/dns/providers/${encodeURIComponent(editingProvId)}`, {
          method: 'PUT',
          body: JSON.stringify(provForm),
        });
        setFeedback('DNS 服务商已更新');
      } else {
        await apiRequest('/api/dns/providers', {
          method: 'POST',
          body: JSON.stringify(provForm),
        });
        setFeedback('DNS 服务商已添加');
      }
      setProvModalOpen(false);
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '保存服务商失败');
    } finally {
      setBusy(false);
    }
  };

  const deleteProvider = async (id: string) => {
    try {
      await apiRequest(`/api/dns/providers/${encodeURIComponent(id)}`, { method: 'DELETE' });
      setFeedback('已删除服务商');
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '删除失败');
    }
  };

  // ==================== Actions: Bound Domains Overview (DDNS + OCI) ====================

  const detectIp = async () => {
    setFeedback('正在探测当前出口公网 IP...');
    try {
      const res = await apiRequest<{ ipv4?: string; ipv6?: string }>('/api/dns/detect-ip');
      setPublicIp(res);
      setFeedback(`出口公网 IP：IPv4 = ${res.ipv4 || '无'} / IPv6 = ${res.ipv6 || '无'}`);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '公网 IP 探测失败');
    }
  };

  const triggerRuleSync = async (ruleIds?: string[]) => {
    setBusy(true);
    setFeedback(ruleIds?.length ? '正在同步所选绑定域名...' : '正在执行全量绑定域名同步...');
    try {
      const res = await apiRequest<{ reports?: Array<{ status?: string; message?: string }> }>('/api/dns/sync', {
        method: 'POST',
        body: JSON.stringify(ruleIds?.length ? { ruleIds } : {}),
      });
      setFeedback(`同步完成，共执行 ${res.reports?.length ?? 0} 条规则`);
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '同步失败');
    } finally {
      setBusy(false);
    }
  };

  const openCreateRuleModal = () => {
    setEditingRuleId(null);
    setRuleForm({
      name: '',
      providerId: providerFilter || providers[0]?.id || '',
      domain: activeDomainCtx?.domain || domainRows[0]?.domain || '',
      recordName: '@',
      ttl: 120,
      proxied: false,
      line: '',
      syncIpv4: true,
      ipv4Source: 'auto_public',
      ipv4Address: publicIp.ipv4 || '',
      syncIpv6: false,
      ipv6Mode: 'round_robin',
      ipv6Targets: [],
      linkedHostId: '',
      dryRun: false,
      enabled: true,
    });
    setRuleModalOpen(true);
  };

  const openEditRuleModal = (r: DnsRule) => {
    setEditingRuleId(r.id);
    setRuleForm({
      name: r.name,
      providerId: r.providerId,
      domain: r.domain,
      recordName: r.recordName || '@',
      ttl: r.ttl || 120,
      proxied: Boolean(r.proxied),
      line: r.line || '',
      syncIpv4: Boolean(r.syncIpv4),
      ipv4Source: r.ipv4Source || 'manual',
      ipv4Address: r.ipv4Address || '',
      syncIpv6: Boolean(r.syncIpv6),
      ipv6Mode: r.ipv6Mode || 'round_robin',
      ipv6Targets: (r.ipv6Targets || []).map((t) => ({
        id: t.id,
        recordName: t.recordName || r.recordName || '@',
        address: t.address,
        proxied: Boolean(t.proxied),
        enabled: t.enabled !== false,
        ociIpv6Id: t.ociIpv6Id,
      })),
      linkedHostId: r.linkedHostId || '',
      dryRun: Boolean(r.dryRun),
      enabled: r.enabled !== false,
    });
    setRuleModalOpen(true);
  };

  const saveRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ruleForm.providerId || !ruleForm.domain.trim()) {
      setFeedback('请选择服务商并填写主域名');
      return;
    }
    setBusy(true);
    try {
      const payload = {
        name: ruleForm.name.trim(),
        providerId: ruleForm.providerId,
        domain: ruleForm.domain.trim(),
        recordName: ruleForm.recordName.trim() || '@',
        ttl: Number(ruleForm.ttl) || 120,
        proxied: ruleForm.proxied,
        line: ruleForm.line.trim(),
        syncIpv4: ruleForm.syncIpv4,
        ipv4Source: ruleForm.ipv4Source,
        ipv4Address: ruleForm.ipv4Address.trim(),
        syncIpv6: ruleForm.syncIpv6,
        ipv6Mode: ruleForm.ipv6Mode,
        ipv6Targets: ruleForm.ipv6Targets.filter((t) => t.address.trim() !== ''),
        linkedHostId: ruleForm.linkedHostId,
        dryRun: ruleForm.dryRun,
        enabled: ruleForm.enabled,
      };
      if (editingRuleId) {
        await apiRequest(`/api/dns/rules/${encodeURIComponent(editingRuleId)}`, {
          method: 'PUT',
          body: JSON.stringify(payload),
        });
        setFeedback('绑定规则已更新');
      } else {
        await apiRequest('/api/dns/rules', {
          method: 'POST',
          body: JSON.stringify(payload),
        });
        setFeedback('绑定规则已创建');
      }
      setRuleModalOpen(false);
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '保存规则失败');
    } finally {
      setBusy(false);
    }
  };

  const deleteRule = async (id: string) => {
    try {
      await apiRequest(`/api/dns/rules/${encodeURIComponent(id)}`, { method: 'DELETE' });
      setFeedback('已删除绑定规则');
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '删除失败');
    }
  };

  const openVnicBindModal = async (rule: DnsRule) => {
    setVnicBindRule(rule);
    const defaultProf = rule.ociProfileId || ociProfiles[0]?.id || '';
    setVnicProfileId(defaultProf);
    setSelectedVnicId(rule.ociVnicId || '');
    setVnicList([]);
    if (defaultProf) {
      setVnicLoading(true);
      try {
        const res = await apiRequest<{ vnics?: OciVnicSummary[] }>(`/api/oci/profiles/${encodeURIComponent(defaultProf)}/vnics`);
        setVnicList(res.vnics || []);
      } catch {
        setVnicList([]);
      } finally {
        setVnicLoading(false);
      }
    }
  };

  const loadProfileVnics = async (profId: string) => {
    setVnicProfileId(profId);
    setSelectedVnicId('');
    if (!profId) {
      setVnicList([]);
      return;
    }
    setVnicLoading(true);
    try {
      const res = await apiRequest<{ vnics?: OciVnicSummary[] }>(`/api/oci/profiles/${encodeURIComponent(profId)}/vnics`);
      setVnicList(res.vnics || []);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '加载 OCI VNIC 列表失败');
      setVnicList([]);
    } finally {
      setVnicLoading(false);
    }
  };

  const submitVnicBind = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!vnicBindRule || !vnicProfileId || !selectedVnicId) return;
    const picked = vnicList.find((v) => v.vnicId === selectedVnicId);
    setBusy(true);
    try {
      await apiRequest(`/api/oci/domains/${encodeURIComponent(vnicBindRule.id)}/bind-vnic`, {
        method: 'POST',
        body: JSON.stringify({
          profileId: vnicProfileId,
          vnicId: selectedVnicId,
          instanceId: picked?.instanceId || '',
          instanceName: picked?.instanceName || picked?.vnicName || '',
          syncFromOci: true,
          syncDnsNow: vnicSyncDnsNow,
        }),
      });
      setFeedback(`已将规则 ${vnicBindRule.name} 绑定至 OCI VNIC`);
      setVnicBindRule(null);
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '绑定 OCI VNIC 失败');
    } finally {
      setBusy(false);
    }
  };

  const runOciRuleOp = async (rule: DnsRule, op: 'sync-ips' | 'swap-ipv4' | 'add-ipv6' | 'swap-ipv6', extra?: Record<string, unknown>) => {
    setBusy(true);
    setFeedback(`正在执行 OCI IP 操作 (${op})...`);
    try {
      await apiRequest(`/api/oci/domains/${encodeURIComponent(rule.id)}/${op}`, {
        method: 'POST',
        body: JSON.stringify({ syncDnsNow: true, ...extra }),
      });
      setFeedback(`OCI 操作 ${op} 已完成并同步 DNS`);
      await loadAll();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : `OCI 操作 ${op} 失败`);
    } finally {
      setBusy(false);
    }
  };

  const activeProvObj = activeDomainCtx ? providerMap.get(activeDomainCtx.providerId) : undefined;
  const activeProvIsCf = activeProvObj?.type === 'cloudflare';

  return (
    <div className="space-y-4">
      {/* Top 3-Tab Segmented Switcher (Exact Original 3 Tabs) */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex items-center p-1 rounded-xl bg-slate-100 dark:bg-slate-800/80 border border-slate-200/70 dark:border-slate-700/60 overflow-x-auto max-w-full">
          {([
            { id: 'records', label: `域名 DNS 解析 (${records.length})` },
            { id: 'providers', label: `DNS 服务商 (${configuredProvidersCount}/${providers.length})` },
            { id: 'bound', label: `已绑定域名总览 (${rules.length})` },
          ] as const).map((item) => {
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setTab(item.id);
                  if (item.id === 'records' && active) {
                    setActiveDomainCtx(null);
                  }
                }}
                className={`px-3.5 py-1.5 rounded-lg text-xs whitespace-nowrap transition-all ${
                  active
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 font-semibold shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200 font-medium'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </div>
      </div>

      <FloatingNotice
        message={feedback}
        type="auto"
        onClose={() => setFeedback('')}
      />

      {/* ==================== TAB 1: DOMAIN DNS RECORDS (LEVEL 1: DOMAIN LIST / LEVEL 2: RECORDS) ==================== */}
      {tab === 'records' && !activeDomainCtx && (
        <div className="space-y-4">
          {/* Toolbar matching original clean layout */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-3.5 py-3 flex flex-wrap items-center gap-2.5">
            <div className="relative w-full sm:w-64">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                value={domainListSearch}
                onChange={(e) => setDomainListSearch(e.target.value)}
                placeholder="搜索域名、服务商或分组..."
                className="w-full h-9 pl-8 pr-3 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50/70 dark:bg-slate-950 text-xs focus:outline-none focus:border-blue-500"
              />
            </div>

            <select
              value={providerFilter}
              onChange={(e) => setProviderFilter(e.target.value)}
              className="h-9 px-3 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs min-w-[160px]"
            >
              <option value="">全部服务商</option>
              {providers.map((p) => (
                <option key={p.id} value={p.id}>{p.name}</option>
              ))}
            </select>

            <span className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums px-1">
              {filteredDomainRows.length} 个域名 · {filteredDomainRecordTotal} 条记录
            </span>

            <div className="flex items-center gap-2 ml-auto flex-wrap">
              <button
                type="button"
                onClick={() => void openPullPolicyModal()}
                className="h-9 px-3 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap"
              >
                <Filter className="w-3.5 h-3.5 text-slate-500" />
                拉取策略
              </button>
              <button
                type="button"
                onClick={() => void openSnapshotsModal(null)}
                className="h-9 px-3 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap font-mono tabular-nums"
              >
                <History className="w-3.5 h-3.5 text-slate-500" />
                历史快照 ({allSnapshots.length})
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => void pullFromProvider()}
                className="h-9 px-3 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap"
              >
                <DownloadCloud className="w-3.5 h-3.5 text-slate-500" />
                从服务商拉取
              </button>
              <button
                type="button"
                onClick={() => {
                  setNewDomain({ providerId: providerFilter || providers[0]?.id || '', domain: '', notes: '' });
                  setAddDomainModalOpen(true);
                }}
                className="h-9 px-3.5 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap"
              >
                <Plus className="w-3.5 h-3.5" />
                添加域名
              </button>
            </div>
          </div>

          {/* Domain List Table (Exact columns from original screenshot) */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                <tr>
                  <th className="py-3 px-4 font-medium">域名</th>
                  <th className="py-3 px-4 font-medium">服务商</th>
                  <th className="py-3 px-4 font-medium">记录分布</th>
                  <th className="py-3 px-4 font-medium">NS 委派</th>
                  <th className="py-3 px-4 font-medium">最近拉取</th>
                  <th className="py-3 px-4 font-medium text-right">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {filteredDomainRows.map((row) => {
                  const visibleTypes = row.breakdown.slice(0, 5);
                  const extraTypes = row.breakdown.length - visibleTypes.length;
                  const nsStatus = row.managedDomain
                    ? row.managedDomain.nsVerified === true || row.managedDomain.status === 'active'
                      ? { text: 'Active', cls: 'text-emerald-600 dark:text-emerald-400' }
                      : { text: '待校验', cls: 'text-amber-600 dark:text-amber-400' }
                    : { text: 'Active', cls: 'text-slate-500 dark:text-slate-400' };

                  return (
                    <tr
                      key={row.key}
                      onDoubleClick={(e) => {
                        const el = e.target as HTMLElement | null;
                        if (el?.closest('button, a, input, select')) return;
                        enterDomainRecords(row.providerId, row.domain);
                      }}
                      className="hover:bg-slate-50/80 dark:hover:bg-slate-800/30 transition-colors"
                    >
                      <td className="py-3.5 px-4">
                        <button
                          type="button"
                          onClick={() => enterDomainRecords(row.providerId, row.domain)}
                          className="flex items-center gap-2.5 text-left group"
                        >
                          <Globe className="w-4 h-4 text-blue-600 dark:text-blue-400 shrink-0" />
                          <div className="min-w-0">
                            <div className="font-mono font-semibold text-[13px] text-slate-900 dark:text-slate-100 group-hover:text-blue-600 dark:group-hover:text-blue-400">
                              {row.domain}
                            </div>
                            {row.zoneId && (
                              <div className="text-[11px] font-mono text-slate-400 truncate max-w-[240px]">
                                Zone: {row.zoneId}
                              </div>
                            )}
                          </div>
                        </button>
                      </td>
                      <td className="py-3.5 px-4">
                        <div className="font-semibold text-slate-800 dark:text-slate-200">
                          {row.provider?.name || row.providerId}
                        </div>
                        <div className="text-[11px] font-mono uppercase text-slate-400 mt-0.5">
                          {row.provider?.type || 'DNS'}
                        </div>
                      </td>
                      <td className="py-3.5 px-4 font-mono tabular-nums">
                        <div className="flex items-center flex-wrap gap-x-2.5 gap-y-1">
                          <span className="font-semibold text-slate-800 dark:text-slate-100">
                            {row.recordCount} rec
                          </span>
                          {visibleTypes.length > 0 && (
                            <>
                              <span className="text-slate-300 dark:text-slate-700">|</span>
                              {visibleTypes.map(([type, count]) => (
                                <span key={type} className={`text-[11px] font-medium ${recordTypeColorClass(type)}`}>
                                  {type}: {count}
                                </span>
                              ))}
                              {extraTypes > 0 && (
                                <span className="text-[11px] text-slate-400">+{extraTypes}</span>
                              )}
                            </>
                          )}
                        </div>
                      </td>
                      <td className="py-3.5 px-4 whitespace-nowrap">
                        <div className="flex items-center gap-2">
                          <span className={`font-medium ${nsStatus.cls}`}>{nsStatus.text}</span>
                          {row.managedDomain && (
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => void checkNs(row.managedDomain!.id)}
                              className="text-[11px] text-slate-400 hover:text-blue-600 dark:hover:text-blue-400 hover:underline"
                            >
                              校验
                            </button>
                          )}
                        </div>
                      </td>
                      <td className="py-3.5 px-4 font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                        {formatShortTime(row.lastPulledAt)}
                      </td>
                      <td className="py-3.5 px-4 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-2">
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void pullDomainRecords(row.providerId, row.domain)}
                            className="h-8 px-2.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 text-xs font-medium inline-flex items-center gap-1.5"
                          >
                            <DownloadCloud className="w-3.5 h-3.5 text-slate-500" />
                            拉取
                          </button>
                          <button
                            type="button"
                            onClick={() => enterDomainRecords(row.providerId, row.domain)}
                            className="h-8 px-3 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center gap-1"
                          >
                            解析记录
                            <ChevronRight className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
                {!loading && filteredDomainRows.length === 0 && (
                  <tr>
                    <td colSpan={6} className="py-12 text-center text-slate-400">
                      暂无域名记录。请点击「从服务商拉取」同步云端域名，或点击「+ 添加域名」。
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* ==================== TAB 1 LEVEL 2: DRILLED-IN DOMAIN DNS RECORDS ==================== */}
      {tab === 'records' && activeDomainCtx && (
        <div className="space-y-3">
          {/* Breadcrumb & Domain Actions Header */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-3.5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-3 min-w-0">
                <button
                  type="button"
                  onClick={() => setActiveDomainCtx(null)}
                  className="h-8 px-2.5 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium inline-flex items-center gap-1 shrink-0"
                >
                  <ArrowLeft className="w-3.5 h-3.5" />
                  域名列表
                </button>
                <div className="min-w-0">
                  <div className="flex items-center gap-2 flex-wrap">
                    <Globe className="w-4 h-4 text-blue-600 dark:text-blue-400 shrink-0" />
                    <h3 className="text-sm font-semibold font-mono truncate">{activeDomainCtx.domain}</h3>
                    <span className="text-xs text-slate-500 dark:text-slate-400">
                      {activeProvObj?.name || activeDomainCtx.providerId} ({(activeProvObj?.type || 'DNS').toUpperCase()})
                    </span>
                    <span className="text-xs text-slate-400 font-mono tabular-nums">
                      · {filteredActiveRecords.length} 条记录
                    </span>
                  </div>
                  {activeDomainRow?.managedDomain && (
                    <div className="mt-0.5 text-[11px] text-slate-500 flex items-center gap-2 flex-wrap">
                      <span>NS 委派：</span>
                      <span className={activeDomainRow.managedDomain.nsVerified ? 'text-emerald-600 dark:text-emerald-400 font-medium' : 'text-amber-600'}>
                        {activeDomainRow.managedDomain.nsVerified ? '已生效' : '待校验'}
                      </span>
                      {(activeDomainRow.managedDomain.nameServers || []).length > 0 && (
                        <span className="font-mono text-slate-400">
                          ({activeDomainRow.managedDomain.nameServers.join(', ')})
                        </span>
                      )}
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => void checkNs(activeDomainRow.managedDomain!.id)}
                        className="text-blue-600 dark:text-blue-400 hover:underline"
                      >
                        校验 NS
                      </button>
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => void deleteDomain(activeDomainRow.managedDomain!.id)}
                        className="text-red-500 hover:underline ml-1"
                      >
                        移除托管
                      </button>
                    </div>
                  )}
                </div>
              </div>

              <div className="flex items-center gap-2 flex-wrap">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void pullDomainRecords(activeDomainCtx.providerId, activeDomainCtx.domain)}
                  className="h-8 px-2.5 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 text-xs font-medium inline-flex items-center gap-1.5"
                >
                  <DownloadCloud className="w-3.5 h-3.5" />
                  拉取记录
                </button>
                <button
                  type="button"
                  onClick={() => void openPullPolicyModal(activeDomainCtx)}
                  className="h-8 px-2.5 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium inline-flex items-center gap-1.5"
                >
                  <Filter className="w-3.5 h-3.5" />
                  拉取策略
                </button>
                <button
                  type="button"
                  onClick={() => void openSnapshotsModal(activeDomainCtx)}
                  className="h-8 px-2.5 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium inline-flex items-center gap-1.5"
                >
                  <History className="w-3.5 h-3.5" />
                  历史快照
                </button>
                <button
                  type="button"
                  onClick={openCreateRecordModal}
                  className="h-8 px-3 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center gap-1.5"
                >
                  <Plus className="w-3.5 h-3.5" />
                  新增记录
                </button>
              </div>
            </div>

            {/* Inline Quick-Add Record Bar */}
            <form
              onSubmit={handleQuickAddRecord}
              className="pt-2.5 border-t border-slate-100 dark:border-slate-800 flex flex-wrap items-center gap-2"
            >
              <span className="text-[11px] font-medium text-slate-500 inline-flex items-center gap-1 shrink-0">
                <Zap className="w-3 h-3 text-blue-600 dark:text-blue-400" />
                快速添加
              </span>
              <select
                value={quickAdd.type}
                onChange={(e) => setQuickAdd({ ...quickAdd, type: e.target.value })}
                className="h-8 px-2 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
              >
                {RECORD_TYPES.map((t) => (
                  <option key={t} value={t}>{t}</option>
                ))}
              </select>
              <input
                value={quickAdd.name}
                onChange={(e) => setQuickAdd({ ...quickAdd, name: e.target.value })}
                placeholder="主机 (@/www)"
                className="h-8 w-28 px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
              />
              <input
                value={quickAdd.content}
                onChange={(e) => setQuickAdd({ ...quickAdd, content: e.target.value })}
                placeholder="记录值 (IPv4 / IPv6 / CNAME / TXT)"
                className="h-8 flex-1 min-w-[200px] px-2.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
              />
              <input
                type="number"
                min={1}
                value={quickAdd.ttl}
                onChange={(e) => setQuickAdd({ ...quickAdd, ttl: Number(e.target.value) })}
                title="TTL (秒)"
                className="h-8 w-20 px-2 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono tabular-nums"
              />
              {activeProvIsCf && (
                <label className="h-8 px-2 rounded-md border border-slate-200 dark:border-slate-800 inline-flex items-center gap-1.5 text-xs text-slate-600 dark:text-slate-300 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={quickAdd.proxied}
                    onChange={(e) => setQuickAdd({ ...quickAdd, proxied: e.target.checked })}
                  />
                  CF 代理
                </label>
              )}
              <button
                type="submit"
                disabled={busy}
                className="h-8 px-3 rounded-md bg-slate-900 dark:bg-slate-100 hover:bg-slate-800 dark:hover:bg-white text-white dark:text-slate-900 disabled:opacity-40 text-xs font-medium whitespace-nowrap"
              >
                添加
              </button>
            </form>

            {/* Segmented Type Filter + Search + Group + Batch Group */}
            <div className="pt-2.5 border-t border-slate-100 dark:border-slate-800 flex flex-wrap items-center gap-2">
              <div className="inline-flex items-center rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-0.5 overflow-x-auto max-w-full">
                {(['ALL', 'A', 'AAAA', 'CNAME', 'TXT', 'MX', 'NS', 'SRV', 'CAA'] as const).map((t) => {
                  const count = recordTypeCounts[t] || 0;
                  const active = recordTypeFilter === t;
                  return (
                    <button
                      key={t}
                      type="button"
                      onClick={() => setRecordTypeFilter(t)}
                      className={`px-2 py-1 rounded-md text-[11px] font-mono transition-colors whitespace-nowrap ${
                        active
                          ? 'bg-white dark:bg-slate-800 text-blue-600 dark:text-blue-400 font-semibold shadow-xs'
                          : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
                      }`}
                    >
                      {t === 'ALL' ? '全部' : t}
                      {count > 0 ? <span className="ml-1 opacity-60 tabular-nums">{count}</span> : null}
                    </button>
                  );
                })}
              </div>

              <div className="relative flex-1 min-w-[180px]">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                <input
                  value={recordSearch}
                  onChange={(e) => setRecordSearch(e.target.value)}
                  placeholder="搜索主机记录、记录值、备注..."
                  className="w-full h-8 pl-8 pr-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-950 text-xs"
                />
              </div>

              <select
                value={recordGroupFilter}
                onChange={(e) => setRecordGroupFilter(e.target.value)}
                className="h-8 px-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-950 text-xs"
              >
                <option value="all">全部分组</option>
                {activeRecordGroups.map((g) => (
                  <option key={g} value={g}>{g}</option>
                ))}
              </select>

              {selectedRecordIds.size > 0 && (
                <div className="flex items-center gap-1.5 ml-auto">
                  <span className="text-xs text-slate-500 font-mono tabular-nums">已选 {selectedRecordIds.size}</span>
                  <input
                    value={batchGroupInput}
                    onChange={(e) => setBatchGroupInput(e.target.value)}
                    placeholder="新分组名"
                    className="h-8 w-28 px-2 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
                  />
                  <button
                    type="button"
                    onClick={() => void applyBatchGroup()}
                    className="h-8 px-2.5 rounded-md bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 text-xs font-medium inline-flex items-center gap-1"
                  >
                    <Layers className="w-3 h-3" /> 批量分组
                  </button>
                </div>
              )}
            </div>
          </div>

          {/* Domain Records Table */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800">
                <tr>
                  <th className="py-2.5 pl-3 pr-1 w-8">
                    <input
                      type="checkbox"
                      checked={filteredActiveRecords.length > 0 && selectedRecordIds.size === filteredActiveRecords.length}
                      onChange={(e) => {
                        if (e.target.checked) setSelectedRecordIds(new Set(filteredActiveRecords.map((r) => r.id)));
                        else setSelectedRecordIds(new Set());
                      }}
                    />
                  </th>
                  <th className="py-2.5 px-3 font-medium">类型</th>
                  <th className="py-2.5 px-3 font-medium">主机记录 / FQDN</th>
                  <th className="py-2.5 px-3 font-medium">记录值 (Content)</th>
                  <th className="py-2.5 px-3 font-medium">TTL / 代理</th>
                  <th className="py-2.5 px-3 font-medium">同步状态</th>
                  <th className="py-2.5 px-3 font-medium text-right">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {filteredActiveRecords.map((rec) => {
                  const val = rec.content || rec.value || '-';
                  const canProxy = activeProvIsCf && ['A', 'AAAA', 'CNAME'].includes(rec.type);
                  return (
                    <tr
                      key={rec.id}
                      title="双击行可直接编辑该解析记录"
                      onDoubleClick={(e) => {
                        const el = e.target as HTMLElement | null;
                        if (el?.closest('button, a, input, select, textarea, label')) return;
                        openEditRecordModal(rec);
                      }}
                      className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30 cursor-pointer"
                    >
                      <td className="py-2.5 pl-3 pr-1">
                        <input
                          type="checkbox"
                          checked={selectedRecordIds.has(rec.id)}
                          onChange={(e) => {
                            setSelectedRecordIds((prev) => {
                              const next = new Set(prev);
                              if (e.target.checked) next.add(rec.id);
                              else next.delete(rec.id);
                              return next;
                            });
                          }}
                        />
                      </td>
                      <td className={`py-2.5 px-3 font-mono font-semibold ${recordTypeColorClass(rec.type)}`}>
                        {rec.type}
                      </td>
                      <td className="py-2.5 px-3">
                        <div className="font-mono font-medium text-slate-900 dark:text-slate-100">
                          {rec.fqdn || (rec.name === '@' ? rec.domain : `${rec.name}.${rec.domain}`)}
                        </div>
                        <div className="text-[11px] text-slate-500">
                          主机 {rec.name}
                          {rec.line ? ` · 线路 ${rec.line}` : ''}
                          {rec.groupName && rec.groupName !== rec.domain ? ` · ${rec.groupName}` : ''}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 font-mono text-slate-700 dark:text-slate-200 max-w-sm break-all">
                        {val}
                        {rec.priority !== undefined && rec.priority !== null && (
                          <span className="ml-2 text-slate-400">MX:{rec.priority}</span>
                        )}
                      </td>
                      <td className="py-2.5 px-3 font-mono tabular-nums whitespace-nowrap">
                        <div className="flex items-center gap-2">
                          <span>{rec.ttl}s</span>
                          {canProxy && (
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => void toggleRecordProxy(rec)}
                              title={rec.proxied ? '点击关闭 Cloudflare 代理' : '点击开启 Cloudflare 代理'}
                              className={`inline-flex items-center gap-1 text-[11px] font-sans hover:underline ${
                                rec.proxied
                                  ? 'text-amber-600 dark:text-amber-400 font-medium'
                                  : 'text-slate-400 hover:text-slate-600 dark:hover:text-slate-200'
                              }`}
                            >
                              {rec.proxied ? <Cloud className="w-3.5 h-3.5" /> : <CloudOff className="w-3.5 h-3.5" />}
                              {rec.proxied ? '代理已开' : '仅 DNS'}
                            </button>
                          )}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <span
                          className={`text-[11px] font-medium ${
                            rec.syncState === 'error'
                              ? 'text-red-600 dark:text-red-400'
                              : rec.syncState === 'local_only'
                                ? 'text-amber-600 dark:text-amber-400'
                                : 'text-emerald-600 dark:text-emerald-400'
                          }`}
                        >
                          {rec.syncState === 'local_only' ? '仅本地（待推送）' : rec.syncState === 'error' ? '同步失败' : '已同步云端'}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 text-right whitespace-nowrap space-x-2">
                        <button type="button" onClick={() => openEditRecordModal(rec)} className="text-blue-600 dark:text-blue-400 hover:underline">
                          编辑
                        </button>
                        <button type="button" onClick={() => void pushRecord(rec)} className="text-emerald-600 dark:text-emerald-400 hover:underline inline-flex items-center gap-0.5">
                          <UploadCloud className="w-3 h-3" /> 推送
                        </button>
                        <button type="button" onClick={() => void deleteRecord(rec, true)} className="text-red-600 dark:text-red-400 hover:underline">
                          删云端
                        </button>
                        <button type="button" onClick={() => void deleteRecord(rec, false)} className="text-slate-500 hover:underline">
                          仅删本地
                        </button>
                      </td>
                    </tr>
                  );
                })}
                {!loading && filteredActiveRecords.length === 0 && (
                  <tr>
                    <td colSpan={7} className="py-10 text-center text-slate-400">
                      该域名下暂无匹配的解析记录。可点击「拉取记录」同步云端记录，或使用上方快速添加栏新增。
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* ==================== TAB 2: DNS PROVIDERS ==================== */}
      {tab === 'providers' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs text-slate-500">所有 API 密钥均由后端加密落盘，前端仅显示掩码预览</span>
            <button
              type="button"
              onClick={openCreateProviderModal}
              className="h-9 px-3.5 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center gap-1.5"
            >
              <Plus className="w-3.5 h-3.5" /> 新增 DNS 服务商
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {providers.map((p) => {
              const provDomainCount = domainRows.filter((r) => r.providerId === p.id).length;
              const provRecCount = records.filter((r) => r.providerId === p.id).length;
              return (
                <div key={p.id} className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 flex flex-col justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <Globe className="w-4 h-4 text-blue-600 dark:text-blue-400 shrink-0" />
                        <span className="font-semibold text-sm truncate">{p.name}</span>
                      </div>
                      <span className="text-[11px] font-mono uppercase text-slate-400">{p.type}</span>
                    </div>
                    <div className="mt-2 text-xs text-slate-500 dark:text-slate-400 font-mono space-y-0.5 tabular-nums">
                      <div>{provDomainCount} 个域名 · {provRecCount} 条记录</div>
                      {p.zoneId && <div className="truncate">Zone: {p.zoneId}</div>}
                      {p.domain && <div>默认域名: {p.domain}</div>}
                      {p.accountEmail && <div>账号邮箱: {p.accountEmail}</div>}
                      {p.endpointUrl && <div className="truncate">Webhook: {p.endpointUrl}</div>}
                    </div>
                    <div className="mt-2.5 text-xs text-emerald-600 dark:text-emerald-400 flex items-center gap-1">
                      <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                      {(p.hasSecret ?? p.hasCredentials)
                        ? `凭据已加密 (${p.secretPreview || 'AES-256-GCM'})`
                        : '未配置密钥（DryRun）'}
                    </div>
                  </div>
                  <div className="pt-2.5 border-t border-slate-100 dark:border-slate-800 flex items-center justify-between text-xs">
                    <div className="flex items-center gap-3">
                      <button
                        type="button"
                        onClick={() => {
                          setProviderFilter(p.id);
                          setActiveDomainCtx(null);
                          setTab('records');
                        }}
                        className="text-blue-600 dark:text-blue-400 hover:underline font-medium"
                      >
                        查看域名
                      </button>
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => void pullFromProvider(p.id)}
                        className="text-slate-600 dark:text-slate-300 hover:underline inline-flex items-center gap-1"
                      >
                        <RefreshCw className="w-3 h-3" /> 拉取
                      </button>
                    </div>
                    <div className="flex items-center gap-2.5">
                      <button type="button" onClick={() => openEditProviderModal(p)} className="text-slate-600 dark:text-slate-300 hover:underline">
                        编辑
                      </button>
                      <button type="button" onClick={() => void deleteProvider(p.id)} className="text-red-600 hover:underline">
                        删除
                      </button>
                    </div>
                  </div>
                </div>
              );
            })}
            {!loading && providers.length === 0 && (
              <div className="col-span-full rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 py-10 text-center text-xs text-slate-400">
                暂无 DNS 服务商，点击右上角「新增 DNS 服务商」开始接入。
              </div>
            )}
          </div>
        </div>
      )}

      {/* ==================== TAB 3: BOUND DOMAINS OVERVIEW ==================== */}
      {tab === 'bound' && (
        <div className="space-y-4">
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-3.5 py-3 flex flex-wrap items-center justify-between gap-2.5">
            <div className="text-xs text-slate-500 dark:text-slate-400">
              管理已绑定云主机 / DDNS 双栈同步规则与 OCI VNIC 实时弹性 IP 联动
            </div>
            <div className="flex items-center gap-2 flex-wrap">
              <button
                type="button"
                onClick={() => void detectIp()}
                className="h-8 px-3 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium inline-flex items-center gap-1.5"
              >
                <Radio className="w-3.5 h-3.5" />
                探测公网 IP
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => void triggerRuleSync()}
                className="h-8 px-3 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 text-xs font-medium inline-flex items-center gap-1.5"
              >
                <Play className="w-3.5 h-3.5" />
                全量同步
              </button>
              <button
                type="button"
                onClick={openCreateRuleModal}
                className="h-8 px-3 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center gap-1.5"
              >
                <Plus className="w-3.5 h-3.5" />
                新建绑定规则
              </button>
            </div>
          </div>

          {(publicIp.ipv4 || publicIp.ipv6) && (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-4 py-2.5 text-xs font-mono flex flex-wrap gap-6 tabular-nums">
              <span>出口 IPv4: <strong>{publicIp.ipv4 || '-'}</strong></span>
              <span>出口 IPv6: <strong>{publicIp.ipv6 || '-'}</strong></span>
            </div>
          )}

          <div className="space-y-3">
            {rules.map((r) => {
              const prov = providerMap.get(r.providerId);
              const fqdn = r.recordName === '@' ? r.domain : `${r.recordName}.${r.domain}`;
              const hasOci = Boolean(r.ociProfileId && r.ociVnicId);
              const host = cloudHosts.find((h) => h.id === r.linkedHostId);
              return (
                <div key={r.id} className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-3">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2 text-sm font-semibold">
                        <span>{r.name}</span>
                        <button
                          type="button"
                          onClick={() => enterDomainRecords(r.providerId, r.domain)}
                          className="font-mono text-xs text-blue-600 dark:text-blue-400 hover:underline"
                        >
                          {fqdn}
                        </button>
                        <span className="text-xs font-normal text-slate-500">
                          {prov?.name || r.providerId} · TTL {r.ttl}s{r.proxied ? ' · CF 代理' : ''}{host ? ` · 主机 ${host.name}` : ''}
                        </span>
                      </div>
                      <div className="text-xs text-slate-500 flex flex-wrap gap-4 font-mono tabular-nums">
                        <span>
                          IPv4 ({r.syncIpv4 ? r.ipv4Source : '关闭'}): <strong className="text-slate-700 dark:text-slate-200">{r.ipv4Address || (r.ipv4Source === 'auto_public' ? '自动探测' : '-')}</strong>
                        </span>
                        <span>
                          IPv6 ({r.syncIpv6 ? r.ipv6Mode : '关闭'}): <strong className="text-slate-700 dark:text-slate-200">{r.ipv6Targets?.length || 0} 个目标</strong>
                        </span>
                        <span className={r.lastStatus === 'failed' ? 'text-red-600' : 'text-emerald-600 dark:text-emerald-400'}>
                          状态: {r.lastStatus || 'pending'}{r.lastMessage ? ` (${r.lastMessage})` : ''}
                        </span>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => void triggerRuleSync([r.id])}
                        className="h-7 px-2.5 rounded-lg bg-blue-600 hover:bg-blue-700 text-white font-medium inline-flex items-center gap-1"
                      >
                        <Play className="w-3 h-3" /> 同步
                      </button>
                      <button
                        type="button"
                        onClick={() => openEditRuleModal(r)}
                        className="h-7 px-2.5 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 inline-flex items-center gap-1"
                      >
                        <Edit3 className="w-3 h-3" /> 编辑
                      </button>
                      <button
                        type="button"
                        onClick={() => void openVnicBindModal(r)}
                        className="h-7 px-2.5 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 inline-flex items-center gap-1"
                      >
                        <Link2 className="w-3 h-3" /> {hasOci ? '重绑 OCI' : '绑定 OCI'}
                      </button>
                      <button
                        type="button"
                        onClick={() => void deleteRule(r.id)}
                        className="h-7 px-2 rounded-lg text-red-600 hover:bg-red-50 dark:hover:bg-red-950/30 inline-flex items-center gap-1"
                      >
                        <Trash2 className="w-3 h-3" /> 删除
                      </button>
                    </div>
                  </div>

                  {r.ipv6Targets && r.ipv6Targets.length > 0 && (
                    <div className="pt-2 border-t border-slate-100 dark:border-slate-800 flex flex-wrap gap-x-4 gap-y-1 text-xs font-mono text-slate-600 dark:text-slate-300">
                      {r.ipv6Targets.map((t: DnsIPv6Target) => (
                        <span key={t.id} className="inline-flex items-center gap-1.5">
                          <span className="text-slate-400">{t.recordName}:</span>
                          <span>{t.address}</span>
                          {hasOci && t.ociIpv6Id && (
                            <button
                              type="button"
                              onClick={() => void runOciRuleOp(r, 'swap-ipv6', { ipv6Id: t.ociIpv6Id, address: t.address })}
                              className="text-blue-600 hover:underline text-[11px]"
                            >
                              换此v6
                            </button>
                          )}
                        </span>
                      ))}
                    </div>
                  )}

                  {hasOci && (
                    <div className="pt-2 border-t border-slate-100 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2 text-xs">
                      <span className="text-slate-500 font-mono">
                        OCI VNIC: {r.ociInstanceName || r.ociVnicId}
                      </span>
                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void runOciRuleOp(r, 'sync-ips')}
                          className="px-2.5 py-1 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
                        >
                          同步 VNIC IP
                        </button>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void runOciRuleOp(r, 'swap-ipv4')}
                          className="px-2.5 py-1 rounded-md border border-amber-300 dark:border-amber-800 text-amber-700 dark:text-amber-300 hover:bg-amber-50 dark:hover:bg-amber-950/30"
                        >
                          更换公网 IPv4
                        </button>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void runOciRuleOp(r, 'add-ipv6')}
                          className="px-2.5 py-1 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
                        >
                          新增 IPv6
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
            {!loading && rules.length === 0 && (
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 py-10 text-center text-xs text-slate-400">
                暂无已绑定域名规则，可在多云实例处绑定域名，或点击右上角「新建绑定规则」。
              </div>
            )}
          </div>
        </div>
      )}

      {/* ==================== MODAL: ADD DOMAIN ==================== */}
      {addDomainModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-950/50 backdrop-blur-xs flex items-center justify-center p-4">
          <form onSubmit={createDomain} className="w-full max-w-md rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold">添加域名到 DNS 服务商</h3>
              <button type="button" onClick={() => setAddDomainModalOpen(false)} className="text-slate-400 hover:text-slate-600"><X className="w-4 h-4" /></button>
            </div>
            <div className="space-y-3 text-xs">
              <div>
                <label className="block text-slate-500 mb-1">DNS 服务商</label>
                <select
                  value={newDomain.providerId}
                  onChange={(e) => setNewDomain({ ...newDomain, providerId: e.target.value })}
                  className="w-full h-9 px-2.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  required
                >
                  <option value="">选择目标服务商</option>
                  {providers.map((p) => <option key={p.id} value={p.id}>{p.name} ({p.type})</option>)}
                </select>
              </div>
              <div>
                <label className="block text-slate-500 mb-1">根域名</label>
                <input
                  value={newDomain.domain}
                  onChange={(e) => setNewDomain({ ...newDomain, domain: e.target.value })}
                  placeholder="例如 example.com"
                  className="w-full h-9 px-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  required
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">备注（可选）</label>
                <input
                  value={newDomain.notes}
                  onChange={(e) => setNewDomain({ ...newDomain, notes: e.target.value })}
                  placeholder="例如 生产主站域名"
                  className="w-full h-9 px-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button type="button" onClick={() => setAddDomainModalOpen(false)} className="h-8 px-3 rounded-lg border border-slate-200 dark:border-slate-700 text-xs">取消</button>
              <button type="submit" disabled={busy} className="h-8 px-4 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium">添加域名</button>
            </div>
          </form>
        </div>
      )}

      {/* ==================== MODAL: CREATE / EDIT RECORD ==================== */}
      {recordModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-950/50 backdrop-blur-xs flex items-center justify-center p-4">
          <form onSubmit={saveRecord} className="w-full max-w-lg rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold">{editingRecordId ? '编辑 DNS 解析记录' : '新增 DNS 解析记录'}</h3>
              <button type="button" onClick={() => setRecordModalOpen(false)} className="text-slate-400 hover:text-slate-600"><X className="w-4 h-4" /></button>
            </div>
            <div className="grid grid-cols-2 gap-3 text-xs">
              <div>
                <label className="block text-slate-500 mb-1">DNS 服务商</label>
                <select
                  value={recForm.providerId}
                  onChange={(e) => setRecForm({ ...recForm, providerId: e.target.value })}
                  className="w-full h-9 px-2.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  required
                >
                  <option value="">选择服务商</option>
                  {providers.map((p) => <option key={p.id} value={p.id}>{p.name} ({p.type})</option>)}
                </select>
              </div>
              <div>
                <label className="block text-slate-500 mb-1">主域名</label>
                <input
                  value={recForm.domain}
                  onChange={(e) => setRecForm({ ...recForm, domain: e.target.value })}
                  placeholder="example.com"
                  className="w-full h-9 px-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  required
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">记录类型</label>
                <select
                  value={recForm.type}
                  onChange={(e) => setRecForm({ ...recForm, type: e.target.value })}
                  className="w-full h-9 px-2.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                >
                  {RECORD_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
                </select>
              </div>
              <div>
                <label className="block text-slate-500 mb-1">主机记录 (Name)</label>
                <input
                  value={recForm.name}
                  onChange={(e) => setRecForm({ ...recForm, name: e.target.value })}
                  placeholder="@ / www / api"
                  className="w-full h-9 px-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
              <div className="col-span-2">
                <label className="block text-slate-500 mb-1">记录值 (Content)</label>
                <input
                  value={recForm.content}
                  onChange={(e) => setRecForm({ ...recForm, content: e.target.value })}
                  placeholder="IPv4 / IPv6 / CNAME 目标 / TXT 内容"
                  className="w-full h-9 px-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  required
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">TTL (秒)</label>
                <input
                  type="number"
                  value={recForm.ttl}
                  onChange={(e) => setRecForm({ ...recForm, ttl: Number(e.target.value) })}
                  className="w-full h-9 px-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">分组名称</label>
                <input
                  value={recForm.groupName}
                  onChange={(e) => setRecForm({ ...recForm, groupName: e.target.value })}
                  className="w-full h-9 px-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">优先级 (MX/SRV 可选)</label>
                <input
                  value={recForm.priority}
                  onChange={(e) => setRecForm({ ...recForm, priority: e.target.value })}
                  placeholder="例如 10"
                  className="w-full h-9 px-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">解析线路 (DNSPod 可选)</label>
                <input
                  value={recForm.line}
                  onChange={(e) => setRecForm({ ...recForm, line: e.target.value })}
                  placeholder="默认 / 电信 / 联通"
                  className="w-full h-9 px-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
              </div>
              <div className="col-span-2 flex items-center gap-5 pt-1">
                <label className="inline-flex items-center gap-1.5">
                  <input type="checkbox" checked={recForm.proxied} onChange={(e) => setRecForm({ ...recForm, proxied: e.target.checked })} />
                  Cloudflare 代理 (小黄云)
                </label>
                <label className="inline-flex items-center gap-1.5">
                  <input type="checkbox" checked={recForm.syncRemote} onChange={(e) => setRecForm({ ...recForm, syncRemote: e.target.checked })} />
                  立即同步到云端服务商
                </label>
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button type="button" onClick={() => setRecordModalOpen(false)} className="h-8 px-3 rounded-lg border border-slate-200 dark:border-slate-700 text-xs">取消</button>
              <button type="submit" disabled={busy} className="h-8 px-4 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium">保存记录</button>
            </div>
          </form>
        </div>
      )}

      {/* ==================== MODAL: PULL POLICY ==================== */}
      {policyModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-950/50 backdrop-blur-xs flex items-center justify-center p-4">
          <form onSubmit={savePullPolicy} className="w-full max-w-lg rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold">拉取过滤策略</h3>
              <button type="button" onClick={() => setPolicyModalOpen(false)} className="text-slate-400 hover:text-slate-600"><X className="w-4 h-4" /></button>
            </div>
            <div className="space-y-3 text-xs">
              <div>
                <label className="block text-slate-500 mb-1">目标域名</label>
                <select
                  value={`${policyTarget.providerId}::${policyTarget.domain}`}
                  onChange={(e) => {
                    const [pid, dom] = e.target.value.split('::');
                    void loadPullPolicyForTarget(pid || '', dom || '');
                  }}
                  className="w-full h-9 px-2.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                >
                  {domainRows.map((row) => (
                    <option key={row.key} value={row.key}>
                      {row.domain} ({row.provider?.name || row.providerId})
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-slate-500 mb-1.5">允许拉取的记录类型（留空表示全部类型）</label>
                <div className="flex flex-wrap gap-2">
                  {RECORD_TYPES.map((t) => {
                    const checked = (pullPolicy.recordTypes || []).includes(t);
                    return (
                      <label key={t} className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-200 dark:border-slate-700 font-mono">
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={(e) => {
                            const next = e.target.checked
                              ? [...(pullPolicy.recordTypes || []), t]
                              : (pullPolicy.recordTypes || []).filter((x) => x !== t);
                            setPullPolicy({ ...pullPolicy, recordTypes: next });
                          }}
                        />
                        {t}
                      </label>
                    );
                  })}
                </div>
              </div>
              <div>
                <label className="block text-slate-500 mb-1">白名单主机匹配规则（每行一个，与黑名单二选一）</label>
                <textarea
                  rows={3}
                  value={policyWhitelistText}
                  onChange={(e) => setPolicyWhitelistText(e.target.value)}
                  className="w-full p-2.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-xs"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">黑名单排除规则（每行一个，与白名单二选一）</label>
                <textarea
                  rows={3}
                  value={policyBlacklistText}
                  onChange={(e) => setPolicyBlacklistText(e.target.value)}
                  className="w-full p-2.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-xs"
                />
              </div>
            </div>
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setPolicyModalOpen(false)} className="h-8 px-3 rounded-lg border border-slate-200 dark:border-slate-700 text-xs">取消</button>
              <button type="submit" disabled={busy} className="h-8 px-4 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium">保存策略</button>
            </div>
          </form>
        </div>
      )}

      {/* ==================== MODAL: PULL SNAPSHOTS ==================== */}
      {snapshotsModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-950/50 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="w-full max-w-lg rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold">历史拉取快照 · {snapshotsTitleDomain}</h3>
              <button type="button" onClick={() => setSnapshotsModalOpen(false)} className="text-slate-400 hover:text-slate-600"><X className="w-4 h-4" /></button>
            </div>
            <div className="space-y-2 max-h-80 overflow-y-auto text-xs">
              {modalSnapshots.map((snap) => (
                <div key={snap.id} className="rounded-lg border border-slate-200 dark:border-slate-800 p-3 flex items-center justify-between gap-3">
                  <div>
                    <div className="font-mono font-medium">
                      {snap.domain ? `${snap.domain} · ` : ''}{new Date(snap.createdAt).toLocaleString()}
                    </div>
                    <div className="text-slate-500 mt-0.5">
                      共 {snap.recordCount} 条记录{snap.filterSummary ? ` · ${snap.filterSummary}` : ''}
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void restoreSnapshot(snap)}
                    className="h-7 px-2.5 rounded-lg border border-blue-300 dark:border-blue-800 text-blue-600 dark:text-blue-400 hover:bg-blue-50 dark:hover:bg-blue-950/30 inline-flex items-center gap-1 shrink-0"
                  >
                    <RotateCcw className="w-3 h-3" /> 恢复快照
                  </button>
                </div>
              ))}
              {modalSnapshots.length === 0 && <div className="py-6 text-center text-slate-400">暂无历史拉取快照</div>}
            </div>
          </div>
        </div>
      )}

      {/* ==================== MODAL: CREATE / EDIT PROVIDER ==================== */}
      {provModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-950/50 backdrop-blur-xs flex items-center justify-center p-4">
          <form onSubmit={saveProvider} className="w-full max-w-lg rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold">{editingProvId ? '编辑 DNS 服务商' : '新增 DNS 服务商'}</h3>
              <button type="button" onClick={() => setProvModalOpen(false)} className="text-slate-400 hover:text-slate-600"><X className="w-4 h-4" /></button>
            </div>
            <div className="grid grid-cols-2 gap-3 text-xs">
              <div>
                <label className="block text-slate-500 mb-1">显示名称</label>
                <input value={provForm.name} onChange={(e) => setProvForm({ ...provForm, name: e.target.value })} placeholder="例如 Cloudflare 主账号" className="w-full h-9 px-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950" required />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">厂商类型</label>
                <select value={provForm.type} onChange={(e) => setProvForm({ ...provForm, type: e.target.value })} className="w-full h-9 px-2.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950">
                  {DNS_PROVIDER_TYPES.map((t) => <option key={t.id} value={t.id}>{t.label}</option>)}
                </select>
              </div>
              <div>
                <label className="block text-slate-500 mb-1">
                  {provForm.type === 'tencent'
                    ? '腾讯云 SecretId'
                    : provForm.type === 'dnspod'
                      ? 'DNSPod Token ID'
                      : 'Secret ID / Key ID（可选）'}
                </label>
                <input
                  value={provForm.secretId}
                  onChange={(e) => setProvForm({ ...provForm, secretId: e.target.value })}
                  placeholder={
                    editingProvId
                      ? '留空保持原密钥'
                      : provForm.type === 'tencent'
                        ? 'AKID...'
                        : 'DNSPod/Aliyun/AWS KeyId'
                  }
                  className="w-full h-9 px-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">
                  {provForm.type === 'tencent' ? '腾讯云 SecretKey' : 'API Token / Secret Key'}
                </label>
                <input
                  type="password"
                  value={provForm.secret}
                  onChange={(e) => setProvForm({ ...provForm, secret: e.target.value })}
                  placeholder={editingProvId ? '留空保持原密钥' : '输入 API Token / Secret'}
                  className="w-full h-9 px-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">默认 Zone ID（可选）</label>
                <input value={provForm.zoneId} onChange={(e) => setProvForm({ ...provForm, zoneId: e.target.value })} className="w-full h-9 px-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono" />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">默认域名（可选）</label>
                <input value={provForm.domain} onChange={(e) => setProvForm({ ...provForm, domain: e.target.value })} className="w-full h-9 px-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono" />
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button type="button" onClick={() => setProvModalOpen(false)} className="h-8 px-3 rounded-lg border border-slate-200 dark:border-slate-700 text-xs">取消</button>
              <button type="submit" disabled={busy} className="h-8 px-4 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium">保存服务商</button>
            </div>
          </form>
        </div>
      )}

      {/* ==================== MODAL: CREATE / EDIT BOUND RULE ==================== */}
      {ruleModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-950/50 backdrop-blur-xs flex items-center justify-center p-4">
          <form onSubmit={saveRule} className="w-full max-w-2xl max-h-[90vh] overflow-y-auto rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold">{editingRuleId ? '编辑绑定域名规则' : '新建绑定域名规则'}</h3>
              <button type="button" onClick={() => setRuleModalOpen(false)} className="text-slate-400 hover:text-slate-600"><X className="w-4 h-4" /></button>
            </div>
            <div className="grid grid-cols-2 gap-3 text-xs">
              <div>
                <label className="block text-slate-500 mb-1">规则名称</label>
                <input value={ruleForm.name} onChange={(e) => setRuleForm({ ...ruleForm, name: e.target.value })} placeholder="留空自动按域名命名" className="w-full h-9 px-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950" />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">DNS 服务商</label>
                <select value={ruleForm.providerId} onChange={(e) => setRuleForm({ ...ruleForm, providerId: e.target.value })} className="w-full h-9 px-2.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950" required>
                  <option value="">选择服务商</option>
                  {providers.map((p) => <option key={p.id} value={p.id}>{p.name} ({p.type})</option>)}
                </select>
              </div>
              <div>
                <label className="block text-slate-500 mb-1">主域名</label>
                <input value={ruleForm.domain} onChange={(e) => setRuleForm({ ...ruleForm, domain: e.target.value })} placeholder="example.com" className="w-full h-9 px-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono" required />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">主机记录</label>
                <input value={ruleForm.recordName} onChange={(e) => setRuleForm({ ...ruleForm, recordName: e.target.value })} placeholder="@ / edge" className="w-full h-9 px-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono" />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">TTL (秒)</label>
                <input type="number" value={ruleForm.ttl} onChange={(e) => setRuleForm({ ...ruleForm, ttl: Number(e.target.value) })} className="w-full h-9 px-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono" />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">关联云主机（可选）</label>
                <select value={ruleForm.linkedHostId} onChange={(e) => setRuleForm({ ...ruleForm, linkedHostId: e.target.value })} className="w-full h-9 px-2.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950">
                  <option value="">不关联</option>
                  {cloudHosts.map((h) => <option key={h.id} value={h.id}>{h.name} ({h.ipv4 || h.provider})</option>)}
                </select>
              </div>

              <div className="col-span-2 pt-2 border-t border-slate-100 dark:border-slate-800 space-y-2">
                <div className="flex items-center justify-between">
                  <label className="inline-flex items-center gap-1.5 font-medium">
                    <input type="checkbox" checked={ruleForm.syncIpv4} onChange={(e) => setRuleForm({ ...ruleForm, syncIpv4: e.target.checked })} />
                    启用 IPv4 (A 记录) 同步
                  </label>
                  <select value={ruleForm.ipv4Source} onChange={(e) => setRuleForm({ ...ruleForm, ipv4Source: e.target.value })} className="h-8 px-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950">
                    <option value="manual">手动指定 IPv4</option>
                    <option value="auto_public">自动探测本机公网 IPv4</option>
                    <option value="cloud_host">跟随关联云主机 IPv4</option>
                  </select>
                </div>
                {ruleForm.syncIpv4 && (
                  <input value={ruleForm.ipv4Address} onChange={(e) => setRuleForm({ ...ruleForm, ipv4Address: e.target.value })} placeholder="例如 138.2.45.109（auto_public 可留空）" className="w-full h-9 px-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono" />
                )}
              </div>

              <div className="col-span-2 pt-2 border-t border-slate-100 dark:border-slate-800 space-y-2">
                <div className="flex items-center justify-between">
                  <label className="inline-flex items-center gap-1.5 font-medium">
                    <input type="checkbox" checked={ruleForm.syncIpv6} onChange={(e) => setRuleForm({ ...ruleForm, syncIpv6: e.target.checked })} />
                    启用 IPv6 (AAAA 多目标) 同步
                  </label>
                  <button
                    type="button"
                    onClick={() =>
                      setRuleForm({
                        ...ruleForm,
                        ipv6Targets: [...ruleForm.ipv6Targets, { recordName: ruleForm.recordName || '@', address: '', proxied: false, enabled: true }],
                      })
                    }
                    className="h-7 px-2.5 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
                  >
                    + 新增 IPv6 目标
                  </button>
                </div>
                {ruleForm.ipv6Targets.map((t, idx) => (
                  <div key={idx} className="flex items-center gap-2">
                    <input
                      value={t.recordName}
                      onChange={(e) => {
                        const next = [...ruleForm.ipv6Targets];
                        next[idx] = { ...next[idx], recordName: e.target.value };
                        setRuleForm({ ...ruleForm, ipv6Targets: next });
                      }}
                      placeholder="主机"
                      className="w-24 h-8 px-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    />
                    <input
                      value={t.address}
                      onChange={(e) => {
                        const next = [...ruleForm.ipv6Targets];
                        next[idx] = { ...next[idx], address: e.target.value };
                        setRuleForm({ ...ruleForm, ipv6Targets: next });
                      }}
                      placeholder="IPv6 地址"
                      className="flex-1 h-8 px-2.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    />
                    <button
                      type="button"
                      onClick={() => setRuleForm({ ...ruleForm, ipv6Targets: ruleForm.ipv6Targets.filter((_, i) => i !== idx) })}
                      className="text-red-500 hover:underline px-1"
                    >
                      移除
                    </button>
                  </div>
                ))}
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button type="button" onClick={() => setRuleModalOpen(false)} className="h-8 px-3 rounded-lg border border-slate-200 dark:border-slate-700 text-xs">取消</button>
              <button type="submit" disabled={busy} className="h-8 px-4 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium">保存规则</button>
            </div>
          </form>
        </div>
      )}

      {/* ==================== MODAL: OCI VNIC BIND ==================== */}
      {vnicBindRule && (
        <div className="fixed inset-0 z-50 bg-slate-950/50 backdrop-blur-xs flex items-center justify-center p-4">
          <form onSubmit={submitVnicBind} className="w-full max-w-md rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold">绑定 OCI VNIC · {vnicBindRule.name}</h3>
              <button type="button" onClick={() => setVnicBindRule(null)} className="text-slate-400 hover:text-slate-600"><X className="w-4 h-4" /></button>
            </div>
            <div className="space-y-3 text-xs">
              <div>
                <label className="block text-slate-500 mb-1">OCI 配置账号</label>
                <select value={vnicProfileId} onChange={(e) => void loadProfileVnics(e.target.value)} className="w-full h-9 px-2.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950" required>
                  <option value="">选择 OCI Profile</option>
                  {ociProfiles.map((p) => <option key={p.id} value={p.id}>{p.name} ({p.region})</option>)}
                </select>
              </div>
              <div>
                <label className="block text-slate-500 mb-1">目标 VNIC 网卡</label>
                <select value={selectedVnicId} onChange={(e) => setSelectedVnicId(e.target.value)} disabled={vnicLoading} className="w-full h-9 px-2.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono" required>
                  <option value="">{vnicLoading ? '加载中...' : '选择 VNIC'}</option>
                  {vnicList.map((v) => <option key={v.vnicId} value={v.vnicId}>{v.instanceName || v.vnicName || v.vnicId} ({v.publicIp || '无IPv4'})</option>)}
                </select>
              </div>
              <label className="inline-flex items-center gap-1.5">
                <input type="checkbox" checked={vnicSyncDnsNow} onChange={(e) => setVnicSyncDnsNow(e.target.checked)} />
                绑定后立即同步 DNS 记录
              </label>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button type="button" onClick={() => setVnicBindRule(null)} className="h-8 px-3 rounded-lg border border-slate-200 dark:border-slate-700 text-xs">取消</button>
              <button type="submit" disabled={busy || !selectedVnicId} className="h-8 px-4 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium">确认绑定</button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
