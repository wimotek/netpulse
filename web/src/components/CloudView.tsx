import React, { useEffect, useMemo, useState } from 'react';
import { useConfirm } from './ConfirmModal';
import {
  Cloud,
  Cpu,
  Edit3,
  KeyRound,
  Link2,
  Play,
  Plus,
  Power,
  RefreshCw,
  Search,
  Server,
  Sparkles,
  Square,
  Terminal,
  Trash2,
  X,
  CheckCircle2,
  AlertTriangle,
  Download,
  Code2,
  Copy,
  Globe,
  Shield,
  Zap,
  Unlink,
  Radio,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import {
  CloudAccount,
  CloudHost,
  DnsProvider,
  DnsRule,
  OciProfile,
  SniperTask,
} from '../types';
import { FloatingNotice } from './FloatingNotice';

type CloudTab = 'hosts' | 'sniper' | 'oci' | 'accounts';

interface Props {
  onToast?: (type: 'success' | 'error' | 'info', msg: string) => void;
}

interface DiscoveredInstance {
  instanceId: string;
  displayName?: string;
  name?: string;
  region?: string;
  zone?: string;
  architecture?: string;
  specs?: string;
  shape?: string;
  publicIp?: string;
  ipv4?: string;
  ipv6List?: string[];
  lifecycleState?: string;
  vnicId?: string;
  primaryPrivateIpId?: string;
  publicIpId?: string;
  publicIpLifetime?: string;
  ipv6Entries?: Array<{ id: string; ipAddress: string }>;
  availabilityDomain?: string;
  networkInterfaceId?: string;
  eipAllocationId?: string;
  eipAssociationId?: string;
  alreadyImported?: boolean;
  importedHostId?: string;
}

const PROVIDER_LABELS: Record<string, string> = {
  oracle: 'Oracle OCI',
  aws: 'AWS EC2',
  aliyun: '阿里云 ECS',
  tencent: '腾讯云 CVM / 轻量',
  gcp: 'Google Cloud',
};

const CLOUD_REGION_PRESETS: Record<string, Array<{ id: string; label: string }>> = {
  tencent: [
    { id: 'ap-guangzhou', label: '广州' },
    { id: 'ap-shanghai', label: '上海' },
    { id: 'ap-beijing', label: '北京' },
    { id: 'ap-chengdu', label: '成都' },
    { id: 'ap-nanjing', label: '南京' },
    { id: 'ap-hongkong', label: '中国香港' },
    { id: 'ap-singapore', label: '新加坡' },
    { id: 'ap-tokyo', label: '东京' },
    { id: 'ap-seoul', label: '首尔' },
    { id: 'na-siliconvalley', label: '硅谷' },
    { id: 'eu-frankfurt', label: '法兰克福' },
  ],
  aliyun: [
    { id: 'cn-hongkong', label: '中国香港' },
    { id: 'cn-shanghai', label: '上海' },
    { id: 'cn-beijing', label: '北京' },
    { id: 'cn-shenzhen', label: '深圳' },
    { id: 'ap-southeast-1', label: '新加坡' },
    { id: 'ap-northeast-1', label: '东京' },
  ],
  aws: [
    { id: 'ap-northeast-1', label: '东京' },
    { id: 'ap-southeast-1', label: '新加坡' },
    { id: 'ap-east-1', label: '香港' },
    { id: 'us-west-2', label: '俄勒冈' },
    { id: 'us-east-1', label: '弗吉尼亚' },
    { id: 'eu-central-1', label: '法兰克福' },
  ],
};

const OS_PRESETS = [
  'Ubuntu 24.04 Minimal aarch64',
  'Ubuntu 22.04 Minimal aarch64',
  'Oracle Linux 9 aarch64',
  'Oracle Linux 8 aarch64',
  'Ubuntu 24.04 Minimal x86_64',
];

export const CloudView: React.FC<Props> = ({ onToast: externalToast }) => {
  const { confirm, confirmDialog } = useConfirm();
  const [tab, setTab] = useState<CloudTab>('hosts');
  const [loading, setLoading] = useState(true);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [banner, setBanner] = useState<{ type: 'success' | 'error' | 'info'; msg: string } | null>(null);

  const onToast = (type: 'success' | 'error' | 'info', msg: string) => {
    if (externalToast) {
      externalToast(type, msg);
    } else {
      setBanner({ type, msg });
    }
  };

  const [hosts, setHosts] = useState<CloudHost[]>([]);
  const [ociProfiles, setOciProfiles] = useState<OciProfile[]>([]);
  const [accounts, setAccounts] = useState<CloudAccount[]>([]);
  const [snipers, setSnipers] = useState<SniperTask[]>([]);
  const [dnsRules, setDnsRules] = useState<DnsRule[]>([]);
  const [dnsProviders, setDnsProviders] = useState<DnsProvider[]>([]);

  // Filters
  const [hostSearch, setHostSearch] = useState('');
  const [hostProviderFilter, setHostProviderFilter] = useState('all');
  const [hostGroupFilter, setHostGroupFilter] = useState('all');

  // Import modal (OCI or AWS/Aliyun/GCP)
  const [importOpen, setImportOpen] = useState(false);
  const [importSourceType, setImportSourceType] = useState<'oci' | 'cloud'>('oci');
  const [importSourceId, setImportSourceId] = useState('');
  const [importGroupName, setImportGroupName] = useState('');
  const [discoveredInstances, setDiscoveredInstances] = useState<DiscoveredInstance[]>([]);
  const [selectedImportIds, setSelectedImportIds] = useState<Set<string>>(new Set());
  const [discoveringInstances, setDiscoveringInstances] = useState(false);

  // Host Create/Edit modal
  const [hostModalOpen, setHostModalOpen] = useState(false);
  const [editingHost, setEditingHost] = useState<CloudHost | null>(null);
  const [hostForm, setHostForm] = useState({
    name: '',
    groupName: '',
    provider: 'oracle',
    region: '',
    instanceId: '',
    architecture: 'arm64',
    specs: '',
    ipv4: '',
    ipv6Raw: '',
    sshPort: 22,
    sshUser: 'ubuntu',
    ociProfileId: '',
    cloudAccountId: '',
    notes: '',
  });

  // Add IPv6 modal
  const [addV6Host, setAddV6Host] = useState<CloudHost | null>(null);
  const [addV6Input, setAddV6Input] = useState('');
  const [v6PrefixHint, setV6PrefixHint] = useState('');

  // Bind DNS Domain modal
  const [bindHost, setBindHost] = useState<CloudHost | null>(null);
  const [bindMode, setBindMode] = useState<'existing' | 'create'>('existing');
  const [bindRuleId, setBindRuleId] = useState('');
  const [bindSyncNow, setBindSyncNow] = useState(true);
  const [bindCreateForm, setBindCreateForm] = useState({
    providerId: '',
    domain: '',
    recordName: '',
    name: '',
    ttl: 120,
    proxied: false,
    ipv6Mode: 'round_robin',
  });

  // Sniper Create/Edit modal
  const [sniperModalOpen, setSniperModalOpen] = useState(false);
  const [editingSniper, setEditingSniper] = useState<SniperTask | null>(null);
  const [sniperForm, setSniperForm] = useState({
    name: '',
    profileId: '',
    displayName: 'arm-node-01',
    shape: 'VM.Standard.A1.Flex',
    ocpus: 4,
    memoryInGBs: 24,
    bootVolumeSizeInGBs: 100,
    osPreset: 'Ubuntu 24.04 Minimal aarch64',
    imageOcid: '',
    sshPublicKey: '',
    availabilityDomainsRaw: 'AD-1',
    assignPublicIp: true,
    assignIpv6: true,
    adaptiveInterval: true,
    minIntervalSeconds: 20,
    intervalSeconds: 30,
    maxIntervalSeconds: 120,
    jitterPercent: 15,
    backoffOn429Seconds: 60,
    maxAttempts: 0,
    autoStopOnSuccess: true,
    autoBindDnsRuleId: '',
    useSystemNotifications: true,
  });
  const [generatedPrivateKey, setGeneratedPrivateKey] = useState<string>('');
  const [resolvedSniperImages, setResolvedSniperImages] = useState<Array<{ id: string; displayName: string }>>([]);

  // Sniper Script Modal
  const [scriptModal, setScriptModal] = useState<{
    taskName: string;
    format: 'bash' | 'python';
    filename: string;
    content: string;
    taskId: string;
  } | null>(null);

  // OCI Profile Create/Edit modal
  const [ociModalOpen, setOciModalOpen] = useState(false);
  const [editingOci, setEditingOci] = useState<OciProfile | null>(null);
  const [ociForm, setOciForm] = useState({
    name: '',
    region: 'ap-tokyo-1',
    homeRegion: '',
    tenancyOcid: '',
    userOcid: '',
    compartmentOcid: '',
    subnetOcid: '',
    availabilityDomainsRaw: '',
    fingerprint: '',
    privateKeyPem: '',
    notes: '',
  });
  const [ociDiscoveredSubnets, setOciDiscoveredSubnets] = useState<Array<{ id: string; displayName: string; cidrBlock?: string }>>([]);

  // Multi-Cloud Account Create/Edit modal
  const [acctModalOpen, setAcctModalOpen] = useState(false);
  const [editingAcct, setEditingAcct] = useState<CloudAccount | null>(null);
  const [acctForm, setAcctForm] = useState({
    name: '',
    provider: 'aws',
    region: 'ap-northeast-1',
    zone: '',
    accessKeyId: '',
    secretKey: '',
    serviceAccountJson: '',
    parsedProjectId: '',
    parsedClientEmail: '',
    notes: '',
  });

  const loadAll = async () => {
    setLoading(true);
    try {
      const [h, o, a, s, r, p] = await Promise.all([
        apiRequest<CloudHost[]>('/api/clouds/hosts').catch(() => []),
        apiRequest<OciProfile[]>('/api/oci/profiles').catch(() => []),
        apiRequest<CloudAccount[]>('/api/clouds/accounts').catch(() => []),
        apiRequest<SniperTask[]>('/api/oci/sniper').catch(() => []),
        apiRequest<DnsRule[]>('/api/dns/rules').catch(() => []),
        apiRequest<DnsProvider[]>('/api/dns/providers').catch(() => []),
      ]);
      setHosts(Array.isArray(h) ? h : []);
      setOciProfiles(Array.isArray(o) ? o : []);
      setAccounts(Array.isArray(a) ? a : []);
      setSnipers(Array.isArray(s) ? s : []);
      setDnsRules(Array.isArray(r) ? r : []);
      setDnsProviders(Array.isArray(p) ? p : []);
    } catch (e: any) {
      onToast('error', e?.message || '加载多云数据失败');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAll();
  }, []);

  const hostGroups = useMemo(() => {
    const s = new Set<string>();
    hosts.forEach((h) => s.add(h.groupName || '默认分组'));
    return Array.from(s).sort();
  }, [hosts]);

  const filteredHosts = useMemo(() => {
    const q = hostSearch.trim().toLowerCase();
    return hosts.filter((h) => {
      if (hostProviderFilter !== 'all' && h.provider !== hostProviderFilter) return false;
      if (hostGroupFilter !== 'all' && (h.groupName || '默认分组') !== hostGroupFilter) return false;
      if (!q) return true;
      return (
        h.name.toLowerCase().includes(q) ||
        (h.ipv4 || '').toLowerCase().includes(q) ||
        (h.ipv6List || []).some((v) => v.toLowerCase().includes(q)) ||
        (h.region || '').toLowerCase().includes(q) ||
        (h.instanceId || '').toLowerCase().includes(q)
      );
    });
  }, [hosts, hostSearch, hostProviderFilter, hostGroupFilter]);

  const ruleMap = useMemo(() => {
    const m = new Map<string, DnsRule>();
    dnsRules.forEach((r) => m.set(r.id, r));
    return m;
  }, [dnsRules]);

  const ociMap = useMemo(() => {
    const m = new Map<string, OciProfile>();
    ociProfiles.forEach((p) => m.set(p.id, p));
    return m;
  }, [ociProfiles]);

  // ==================== Host Actions ====================

  const handleSyncAllClouds = async () => {
    setBusyKey('sync-all');
    try {
      const res = await apiRequest<{
        importedCount: number;
        updatedCount: number;
        profilesScanned: number;
        errors?: string[];
      }>('/api/clouds/hosts/sync-all', { method: 'POST' });
      const errNote = res.errors && res.errors.length > 0 ? `，${res.errors.length} 个账号报错` : '';
      onToast(
        res.errors?.length ? 'info' : 'success',
        `已扫描 ${res.profilesScanned} 个云凭据：新增 ${res.importedCount} 台，刷新 ${res.updatedCount} 台${errNote}`
      );
      await loadAll();
    } catch (e: any) {
      onToast('error', e?.message || '同步全部云主机失败');
    } finally {
      setBusyKey(null);
    }
  };

  const openImportModal = (sourceType?: 'oci' | 'cloud', sourceId?: string) => {
    const st = sourceType || (ociProfiles.length > 0 ? 'oci' : 'cloud');
    const sid =
      sourceId ||
      (st === 'oci' ? ociProfiles[0]?.id || '' : accounts[0]?.id || '');
    setImportSourceType(st);
    setImportSourceId(sid);
    setImportGroupName('');
    setDiscoveredInstances([]);
    setSelectedImportIds(new Set());
    setImportOpen(true);
    if (sid) {
      setTimeout(() => fetchDiscoveredInstances(st, sid), 50);
    }
  };

  const fetchDiscoveredInstances = async (sourceType: 'oci' | 'cloud', sourceId: string) => {
    if (!sourceId) return;
    setDiscoveringInstances(true);
    setDiscoveredInstances([]);
    setSelectedImportIds(new Set());
    try {
      const endpoint =
        sourceType === 'oci'
          ? `/api/oci/profiles/${encodeURIComponent(sourceId)}/instances`
          : `/api/clouds/accounts/${encodeURIComponent(sourceId)}/instances`;
      const res = await apiRequest<{ instances: DiscoveredInstance[] }>(endpoint);
      const list = Array.isArray(res?.instances) ? res.instances : [];
      setDiscoveredInstances(list);
      const autoSel = new Set<string>();
      list.forEach((it) => {
        if (!it.alreadyImported) autoSel.add(it.instanceId);
      });
      setSelectedImportIds(autoSel);
      onToast('info', `拉取到 ${list.length} 台云端实例`);
    } catch (e: any) {
      onToast('error', e?.message || '拉取云端实例失败');
    } finally {
      setDiscoveringInstances(false);
    }
  };

  const handleConfirmImport = async () => {
    const selected = discoveredInstances.filter((it) => selectedImportIds.has(it.instanceId));
    if (selected.length === 0) {
      onToast('error', '请至少选择一台待导入实例');
      return;
    }
    setBusyKey('import-hosts');
    try {
      const endpoint =
        importSourceType === 'oci' ? '/api/clouds/hosts/import-oci' : '/api/clouds/hosts/import-cloud';
      const payload =
        importSourceType === 'oci'
          ? { profileId: importSourceId, groupName: importGroupName.trim(), instances: selected }
          : { accountId: importSourceId, groupName: importGroupName.trim(), instances: selected };
      const res = await apiRequest<{ added: CloudHost[]; skippedCount: number }>(endpoint, {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      onToast('success', `成功导入 ${res.added?.length || 0} 台主机（跳过 ${res.skippedCount || 0} 台重复）`);
      setImportOpen(false);
      await loadAll();
    } catch (e: any) {
      onToast('error', e?.message || '导入失败');
    } finally {
      setBusyKey(null);
    }
  };

  const openHostModal = (host?: CloudHost) => {
    if (host) {
      setEditingHost(host);
      setHostForm({
        name: host.name,
        groupName: host.groupName || '',
        provider: host.provider,
        region: host.region || '',
        instanceId: host.instanceId || '',
        architecture: host.architecture || 'x86_64',
        specs: host.specs || '',
        ipv4: host.ipv4 || '',
        ipv6Raw: (host.ipv6List || []).join('\n'),
        sshPort: host.sshPort || 22,
        sshUser: host.sshUser || 'ubuntu',
        ociProfileId: host.ociProfileId || '',
        cloudAccountId: host.cloudAccountId || '',
        notes: host.notes || '',
      });
    } else {
      setEditingHost(null);
      setHostForm({
        name: '',
        groupName: '默认分组',
        provider: 'oracle',
        region: ociProfiles[0]?.region || 'ap-tokyo-1',
        instanceId: '',
        architecture: 'arm64',
        specs: '4C / 24G',
        ipv4: '',
        ipv6Raw: '',
        sshPort: 22,
        sshUser: 'ubuntu',
        ociProfileId: ociProfiles[0]?.id || '',
        cloudAccountId: accounts[0]?.id || '',
        notes: '',
      });
    }
    setHostModalOpen(true);
  };

  const handleSaveHost = async () => {
    setBusyKey('save-host');
    try {
      if (editingHost) {
        await apiRequest(`/api/clouds/hosts/${encodeURIComponent(editingHost.id)}`, {
          method: 'PUT',
          body: JSON.stringify({
            name: hostForm.name.trim(),
            groupName: hostForm.groupName.trim(),
            sshPort: Number(hostForm.sshPort) || 22,
            sshUser: hostForm.sshUser.trim() || 'ubuntu',
            notes: hostForm.notes.trim(),
          }),
        });
        onToast('success', '云主机信息已更新');
      } else {
        const ipv6List = hostForm.ipv6Raw
          .split(/[\n,;]+/)
          .map((s) => s.trim())
          .filter(Boolean);
        await apiRequest('/api/clouds/hosts', {
          method: 'POST',
          body: JSON.stringify({
            name: hostForm.name.trim(),
            groupName: hostForm.groupName.trim(),
            provider: hostForm.provider,
            region: hostForm.region.trim(),
            instanceId: hostForm.instanceId.trim(),
            architecture: hostForm.architecture,
            specs: hostForm.specs.trim(),
            ipv4: hostForm.ipv4.trim(),
            ipv6List,
            sshPort: Number(hostForm.sshPort) || 22,
            sshUser: hostForm.sshUser.trim() || 'ubuntu',
            ociProfileId: hostForm.provider === 'oracle' ? hostForm.ociProfileId : undefined,
            cloudAccountId: hostForm.provider !== 'oracle' ? hostForm.cloudAccountId : undefined,
            notes: hostForm.notes.trim(),
          }),
        });
        onToast('success', '云主机已添加');
      }
      setHostModalOpen(false);
      await loadAll();
    } catch (e: any) {
      onToast('error', e?.message || '保存云主机失败');
    } finally {
      setBusyKey(null);
    }
  };

  const handleDeleteHost = async (host: CloudHost) => {
    if (!(await confirm(`确认从资产清单中移除「${host.name}」？（不会销毁云端实例）`))) return;
    setBusyKey(`del-host-${host.id}`);
    try {
      await apiRequest(`/api/clouds/hosts/${encodeURIComponent(host.id)}`, { method: 'DELETE' });
      onToast('success', `已移除 ${host.name}`);
      await loadAll();
    } catch (e: any) {
      onToast('error', e?.message || '删除失败');
    } finally {
      setBusyKey(null);
    }
  };

  const handleRefreshHost = async (host: CloudHost) => {
    setBusyKey(`refresh-${host.id}`);
    try {
      const res = await apiRequest<{ ociRefreshed?: boolean; ociError?: string; probe?: { status: string; latencyMs: number } }>(
        `/api/clouds/hosts/${encodeURIComponent(host.id)}/refresh-status`,
        { method: 'POST' }
      );
      if (res.ociError) {
        onToast('info', `${host.name} 探活完成，云端状态提示：${res.ociError}`);
      } else {
        onToast('success', `${host.name} 状态与 IP 已刷新${res.probe ? ` (${res.probe.latencyMs}ms)` : ''}`);
      }
      await loadAll();
    } catch (e: any) {
      onToast('error', e?.message || '刷新失败');
    } finally {
      setBusyKey(null);
    }
  };

  const handleProbeHost = async (host: CloudHost) => {
    setBusyKey(`probe-${host.id}`);
    try {
      const res = await apiRequest<{ monitor?: { status: string; lastLatencyMs: number; lastMessage: string } }>(
        `/api/clouds/hosts/${encodeURIComponent(host.id)}/monitor`,
        { method: 'POST' }
      );
      onToast(
        res.monitor?.status === 'up' ? 'success' : 'error',
        `TCP 探活 ${host.name}:${host.sshPort} -> ${res.monitor?.status?.toUpperCase()} (${res.monitor?.lastLatencyMs ?? 0}ms)`
      );
      await loadAll();
    } catch (e: any) {
      onToast('error', e?.message || '探活失败');
    } finally {
      setBusyKey(null);
    }
  };

  const handlePowerAction = async (host: CloudHost, action: 'START' | 'SOFTRESET' | 'SOFTSTOP' | 'STOP' | 'RESET') => {
    const labels: Record<string, string> = {
      START: '开机',
      SOFTRESET: '软重启',
      SOFTSTOP: '软关机',
      STOP: '强制关机',
      RESET: '强制重启',
    };
    if (!(await confirm(`确认对 ${host.name} (${host.provider.toUpperCase()}) 执行「${labels[action]}」操作？`))) return;
    setBusyKey(`power-${host.id}`);
    try {
      const res = await apiRequest<{ lifecycleState?: string }>(
        `/api/clouds/hosts/${encodeURIComponent(host.id)}/power`,
        {
          method: 'POST',
          body: JSON.stringify({ action }),
        }
      );
      onToast('success', `${host.name} 已下发 ${labels[action]}（状态：${res.lifecycleState || 'PENDING'}）`);
      await loadAll();
    } catch (e: any) {
      onToast('error', e?.message || '电源指令执行失败');
    } finally {
      setBusyKey(null);
    }
  };

  const handleImportHostToSsh = async (host: CloudHost) => {
    setBusyKey(`ssh-${host.id}`);
    try {
      await apiRequest(`/api/terminal/profiles/import-host/${encodeURIComponent(host.id)}`, {
        method: 'POST',
      });
      onToast('success', `已将「${host.name}」导入到 WebSSH 终端资产列表`);
    } catch (e: any) {
      onToast('error', e?.message || '导入终端失败');
    } finally {
      setBusyKey(null);
    }
  };

  const handleHostIPAdd = async (host: CloudHost, version: 'ipv4' | 'ipv6', address?: string) => {
    setBusyKey(`ip-add-${host.id}-${version}`);
    try {
      const res = await apiRequest<{ address?: string }>(
        `/api/clouds/hosts/${encodeURIComponent(host.id)}/ips/add`,
        {
          method: 'POST',
          body: JSON.stringify({ version, address: address || '' }),
        }
      );
      onToast('success', `${host.name} 已分配 ${version.toUpperCase()}: ${res.address || 'OK'}（关联 DNS 已自动级联）`);
      setAddV6Host(null);
      setAddV6Input('');
      await loadAll();
    } catch (e: any) {
      onToast('error', e?.message || `分配 ${version.toUpperCase()} 失败`);
    } finally {
      setBusyKey(null);
    }
  };

  const handleHostIPSwap = async (host: CloudHost, version: 'ipv4' | 'ipv6', address?: string) => {
    if (!(await confirm(`确认更换 ${host.name} 的 ${version.toUpperCase()}${address ? ` (${address})` : ''}？关联 DNS 规则将自动级联同步。`))) return;
    setBusyKey(`ip-swap-${host.id}-${address || version}`);
    try {
      const res = await apiRequest<{ oldAddress?: string; newAddress?: string }>(
        `/api/clouds/hosts/${encodeURIComponent(host.id)}/ips/swap`,
        {
          method: 'POST',
          body: JSON.stringify({ version, address: address || '' }),
        }
      );
      onToast('success', `已更换 ${version.toUpperCase()}：${res.oldAddress || '旧地址'} -> ${res.newAddress || '新地址'}`);
      await loadAll();
    } catch (e: any) {
      onToast('error', e?.message || `更换 ${version.toUpperCase()} 失败`);
    } finally {
      setBusyKey(null);
    }
  };

  const handleHostIPDelete = async (host: CloudHost, version: 'ipv4' | 'ipv6', address: string) => {
    if (!(await confirm(`确认释放/删除 ${host.name} 的 ${version.toUpperCase()} (${address})？`))) return;
    setBusyKey(`ip-del-${host.id}-${address}`);
    try {
      await apiRequest(`/api/clouds/hosts/${encodeURIComponent(host.id)}/ips/delete`, {
        method: 'POST',
        body: JSON.stringify({ version, address }),
      });
      onToast('success', `已释放 ${address}`);
      await loadAll();
    } catch (e: any) {
      onToast('error', e?.message || `删除 ${version.toUpperCase()} 失败`);
    } finally {
      setBusyKey(null);
    }
  };

  const openAddIPv6Modal = async (host: CloudHost) => {
    setAddV6Host(host);
    setAddV6Input('');
    setV6PrefixHint('');
    try {
      const res = await apiRequest<{ cidr?: string; prefix?: string }>(
        `/api/clouds/hosts/${encodeURIComponent(host.id)}/ipv6-prefix`
      );
      if (res?.cidr || res?.prefix) {
        setV6PrefixHint(res.cidr || `${res.prefix}/64`);
      }
    } catch {
      // ignore optional hint failure
    }
  };

  const openBindDomainModal = (host: CloudHost) => {
    setBindHost(host);
    setBindMode(dnsRules.length > 0 ? 'existing' : 'create');
    setBindRuleId(dnsRules[0]?.id || '');
    setBindSyncNow(true);
    setBindCreateForm({
      providerId: dnsProviders[0]?.id || '',
      domain: dnsProviders[0]?.domain || '',
      recordName: host.name.toLowerCase().replace(/[^a-z0-9-]/g, '-').slice(0, 24) || 'node',
      name: `${host.name} 自动解析`,
      ttl: 120,
      proxied: false,
      ipv6Mode: 'round_robin',
    });
  };

  const handleBindDomain = async () => {
    if (!bindHost) return;
    setBusyKey('bind-domain');
    try {
      const payload =
        bindMode === 'existing'
          ? { ruleId: bindRuleId, syncNow: bindSyncNow }
          : {
              syncNow: bindSyncNow,
              createRule: {
                providerId: bindCreateForm.providerId,
                domain: bindCreateForm.domain.trim(),
                recordName: bindCreateForm.recordName.trim() || '@',
                name: bindCreateForm.name.trim(),
                ttl: Number(bindCreateForm.ttl) || 120,
                proxied: bindCreateForm.proxied,
                ipv6Mode: bindCreateForm.ipv6Mode,
              },
            };
      await apiRequest(`/api/clouds/hosts/${encodeURIComponent(bindHost.id)}/bind-domain`, {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      onToast('success', '域名绑定成功' + (bindSyncNow ? '，已触发 DNS 推送' : ''));
      setBindHost(null);
      await loadAll();
    } catch (e: any) {
      onToast('error', e?.message || '绑定域名失败');
    } finally {
      setBusyKey(null);
    }
  };

  const handleUnbindDomain = async (host: CloudHost, ruleId: string) => {
    setBusyKey(`unbind-${host.id}-${ruleId}`);
    try {
      await apiRequest(`/api/clouds/hosts/${encodeURIComponent(host.id)}/bind-domain`, {
        method: 'POST',
        body: JSON.stringify({ unbind: true, ruleId }),
      });
      onToast('success', '已解绑该域名规则');
      await loadAll();
    } catch (e: any) {
      onToast('error', e?.message || '解绑失败');
    } finally {
      setBusyKey(null);
    }
  };

  const handlePushDns = async (host: CloudHost) => {
    setBusyKey(`push-dns-${host.id}`);
    try {
      await apiRequest(`/api/clouds/hosts/${encodeURIComponent(host.id)}/push-dns`, {
        method: 'POST',
        body: JSON.stringify({}),
      });
      onToast('success', `已将 ${host.name} 的最新 IP 推送至所有绑定域名`);
      await loadAll();
    } catch (e: any) {
      onToast('error', e?.message || '推送 DNS 失败');
    } finally {
      setBusyKey(null);
    }
  };

  // ==================== OCI Sniper Actions ====================

  const openSniperModal = (task?: SniperTask) => {
    setGeneratedPrivateKey('');
    setResolvedSniperImages([]);
    if (task) {
      setEditingSniper(task);
      setSniperForm({
        name: task.name,
        profileId: task.profileId,
        displayName: task.displayName,
        shape: task.shape || 'VM.Standard.A1.Flex',
        ocpus: task.ocpus || 4,
        memoryInGBs: task.memoryInGBs || 24,
        bootVolumeSizeInGBs: task.bootVolumeSizeInGBs || 100,
        osPreset: task.osPreset || 'Ubuntu 24.04 Minimal aarch64',
        imageOcid: task.imageOcid || '',
        sshPublicKey: task.sshPublicKey || '',
        availabilityDomainsRaw: (task.availabilityDomains || ['AD-1']).join(', '),
        assignPublicIp: task.assignPublicIp ?? true,
        assignIpv6: task.assignIpv6 ?? true,
        adaptiveInterval: task.adaptiveInterval ?? true,
        minIntervalSeconds: task.minIntervalSeconds || 20,
        intervalSeconds: task.intervalSeconds || 30,
        maxIntervalSeconds: task.maxIntervalSeconds || 120,
        jitterPercent: task.jitterPercent ?? 15,
        backoffOn429Seconds: task.backoffOn429Seconds || 60,
        maxAttempts: task.maxAttempts || 0,
        autoStopOnSuccess: task.autoStopOnSuccess ?? true,
        autoBindDnsRuleId: task.autoBindDnsRuleId || '',
        useSystemNotifications: task.useSystemNotifications ?? true,
      });
    } else {
      setEditingSniper(null);
      setSniperForm({
        name: '',
        profileId: ociProfiles[0]?.id || '',
        displayName: 'oci-arm-node',
        shape: 'VM.Standard.A1.Flex',
        ocpus: 4,
        memoryInGBs: 24,
        bootVolumeSizeInGBs: 100,
        osPreset: 'Ubuntu 24.04 Minimal aarch64',
        imageOcid: '',
        sshPublicKey: '',
        availabilityDomainsRaw: (ociProfiles[0]?.availabilityDomains || ['AD-1']).join(', '),
        assignPublicIp: true,
        assignIpv6: true,
        adaptiveInterval: true,
        minIntervalSeconds: 20,
        intervalSeconds: 30,
        maxIntervalSeconds: 120,
        jitterPercent: 15,
        backoffOn429Seconds: 60,
        maxAttempts: 0,
        autoStopOnSuccess: true,
        autoBindDnsRuleId: '',
        useSystemNotifications: true,
      });
    }
    setSniperModalOpen(true);
  };

  const handleSniperAutoResolve = async () => {
    if (!sniperForm.profileId) {
      onToast('error', '请先选择 OCI 区域凭据');
      return;
    }
    setBusyKey('sniper-resolve');
    try {
      const res = await apiRequest<{
        availabilityDomains?: string[];
        recommendedImageId?: string;
        recommendedImageName?: string;
        images?: Array<{ id: string; displayName: string }>;
      }>('/api/oci/sniper/auto-resolve', {
        method: 'POST',
        body: JSON.stringify({
          profileId: sniperForm.profileId,
          shape: sniperForm.shape,
          osHint: sniperForm.osPreset,
          assignIpv6: sniperForm.assignIpv6,
        }),
      });
      setResolvedSniperImages(res.images || []);
      setSniperForm((prev) => ({
        ...prev,
        availabilityDomainsRaw:
          res.availabilityDomains && res.availabilityDomains.length > 0
            ? res.availabilityDomains.join(', ')
            : prev.availabilityDomainsRaw,
        imageOcid: res.recommendedImageId || res.images?.[0]?.id || prev.imageOcid,
        osPreset: res.recommendedImageName || prev.osPreset,
      }));
      onToast('success', `自动解析完成：发现 ${res.availabilityDomains?.length || 0} 个可用域、${res.images?.length || 0} 个匹配镜像`);
    } catch (e: any) {
      onToast('error', e?.message || '自动解析失败');
    } finally {
      setBusyKey(null);
    }
  };

  const handleGenerateSshKey = async () => {
    setBusyKey('gen-ssh');
    try {
      const res = await apiRequest<{ publicKey: string; privateKeyPem: string; fingerprint: string }>(
        '/api/oci/sniper/generate-ssh-key',
        {
          method: 'POST',
          body: JSON.stringify({ comment: sniperForm.displayName || 'netpulse-oci-arm' }),
        }
      );
      setSniperForm((prev) => ({ ...prev, sshPublicKey: res.publicKey }));
      setGeneratedPrivateKey(res.privateKeyPem);
      onToast('success', `已生成 Ed25519 密钥对（指纹 ${res.fingerprint}），请妥善保存私钥`);
    } catch (e: any) {
      onToast('error', e?.message || '生成密钥失败');
    } finally {
      setBusyKey(null);
    }
  };

  const handleSaveSniper = async () => {
    const ads = sniperForm.availabilityDomainsRaw
      .split(/[\n,;]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    setBusyKey('save-sniper');
    try {
      const payload = {
        name: sniperForm.name.trim(),
        profileId: sniperForm.profileId,
        displayName: sniperForm.displayName.trim(),
        shape: sniperForm.shape,
        ocpus: Number(sniperForm.ocpus) || 4,
        memoryInGBs: Number(sniperForm.memoryInGBs) || 24,
        bootVolumeSizeInGBs: Number(sniperForm.bootVolumeSizeInGBs) || 100,
        osPreset: sniperForm.osPreset.trim(),
        imageOcid: sniperForm.imageOcid.trim(),
        sshPublicKey: sniperForm.sshPublicKey.trim(),
        availabilityDomains: ads.length > 0 ? ads : ['AD-1'],
        assignPublicIp: sniperForm.assignPublicIp,
        assignIpv6: sniperForm.assignIpv6,
        adaptiveInterval: sniperForm.adaptiveInterval,
        minIntervalSeconds: Number(sniperForm.minIntervalSeconds) || 20,
        intervalSeconds: Number(sniperForm.intervalSeconds) || 30,
        maxIntervalSeconds: Number(sniperForm.maxIntervalSeconds) || 120,
        jitterPercent: Number(sniperForm.jitterPercent) || 15,
        backoffOn429Seconds: Number(sniperForm.backoffOn429Seconds) || 60,
        maxAttempts: Number(sniperForm.maxAttempts) || 0,
        autoStopOnSuccess: sniperForm.autoStopOnSuccess,
        autoBindDnsRuleId: sniperForm.autoBindDnsRuleId,
        useSystemNotifications: sniperForm.useSystemNotifications,
      };
      if (editingSniper) {
        await apiRequest(`/api/oci/sniper/${encodeURIComponent(editingSniper.id)}`, {
          method: 'PUT',
          body: JSON.stringify(payload),
        });
        onToast('success', '抢机任务已更新');
      } else {
        await apiRequest('/api/oci/sniper', {
          method: 'POST',
          body: JSON.stringify(payload),
        });
        onToast('success', '抢机任务已创建（默认暂停，可手动启动）');
      }
      setSniperModalOpen(false);
      await loadAll();
    } catch (e: any) {
      onToast('error', e?.message || '保存抢机任务失败');
    } finally {
      setBusyKey(null);
    }
  };

  const handleToggleSniper = async (task: SniperTask) => {
    const nextStatus = task.status === 'running' ? 'paused' : 'running';
    setBusyKey(`sniper-toggle-${task.id}`);
    try {
      await apiRequest(`/api/oci/sniper/${encodeURIComponent(task.id)}`, {
        method: 'PUT',
        body: JSON.stringify({ status: nextStatus }),
      });
      onToast('success', nextStatus === 'running' ? `已启动抢机任务「${task.name}」` : `已暂停「${task.name}」`);
      await loadAll();
    } catch (e: any) {
      onToast('error', e?.message || '切换状态失败');
    } finally {
      setBusyKey(null);
    }
  };

  const handleSniperRunOnce = async (task: SniperTask) => {
    setBusyKey(`sniper-once-${task.id}`);
    try {
      const res = await apiRequest<{ result?: { ok?: boolean; message?: string; statusCode?: number } }>(
        `/api/oci/sniper/${encodeURIComponent(task.id)}/run-once`,
        { method: 'POST' }
      );
      onToast(
        res.result?.ok ? 'success' : 'info',
        res.result?.message || `执行完成 (HTTP ${res.result?.statusCode ?? '-'})`
      );
      await loadAll();
    } catch (e: any) {
      onToast('error', e?.message || '试抢失败');
    } finally {
      setBusyKey(null);
    }
  };

  const handleOpenSniperScript = async (task: SniperTask, format: 'bash' | 'python' = 'bash') => {
    setBusyKey(`script-${task.id}`);
    try {
      const res = await apiRequest<{ filename?: string; script?: string; content?: string }>(
        `/api/oci/sniper/${encodeURIComponent(task.id)}/script?format=${format}`
      );
      setScriptModal({
        taskId: task.id,
        taskName: task.name,
        format,
        filename: res.filename || `oci-sniper-${task.displayName}.${format === 'python' ? 'py' : 'sh'}`,
        content: res.script || res.content || '',
      });
    } catch (e: any) {
      onToast('error', e?.message || '导出脚本失败');
    } finally {
      setBusyKey(null);
    }
  };

  const handleDeleteSniper = async (task: SniperTask) => {
    if (!(await confirm(`确认删除抢机任务「${task.name}」？`))) return;
    setBusyKey(`del-sniper-${task.id}`);
    try {
      await apiRequest(`/api/oci/sniper/${encodeURIComponent(task.id)}`, { method: 'DELETE' });
      onToast('success', '已删除抢机任务');
      await loadAll();
    } catch (e: any) {
      onToast('error', e?.message || '删除失败');
    } finally {
      setBusyKey(null);
    }
  };

  // ==================== OCI Profile Actions ====================

  const openOciModal = (prof?: OciProfile) => {
    setOciDiscoveredSubnets([]);
    if (prof) {
      setEditingOci(prof);
      setOciForm({
        name: prof.name,
        region: prof.region,
        homeRegion: prof.homeRegion || '',
        tenancyOcid: prof.tenancyOcid,
        userOcid: prof.userOcid,
        compartmentOcid: prof.compartmentOcid || '',
        subnetOcid: prof.subnetOcid || '',
        availabilityDomainsRaw: (prof.availabilityDomains || []).join(', '),
        fingerprint: prof.fingerprint || '',
        privateKeyPem: '',
        notes: prof.notes || '',
      });
    } else {
      setEditingOci(null);
      setOciForm({
        name: '',
        region: 'ap-tokyo-1',
        homeRegion: '',
        tenancyOcid: '',
        userOcid: '',
        compartmentOcid: '',
        subnetOcid: '',
        availabilityDomainsRaw: '',
        fingerprint: '',
        privateKeyPem: '',
        notes: '',
      });
    }
    setOciModalOpen(true);
  };

  const handleComputeFingerprint = async () => {
    if (!ociForm.privateKeyPem.trim()) {
      onToast('error', '请先粘贴 OCI API PEM 私钥');
      return;
    }
    setBusyKey('oci-fp');
    try {
      const res = await apiRequest<{ fingerprint: string }>('/api/oci/compute-fingerprint', {
        method: 'POST',
        body: JSON.stringify({ privateKeyPem: ociForm.privateKeyPem }),
      });
      setOciForm((prev) => ({ ...prev, fingerprint: res.fingerprint }));
      onToast('success', `PEM 指纹计算成功：${res.fingerprint}`);
    } catch (e: any) {
      onToast('error', e?.message || 'PEM 格式无效');
    } finally {
      setBusyKey(null);
    }
  };

  const handleDiscoverOciInModal = async () => {
    setBusyKey('oci-discover');
    try {
      const res = await apiRequest<{
        fingerprint?: string;
        homeRegion?: string;
        availabilityDomains?: string[];
        subnets?: Array<{ id: string; displayName: string; cidrBlock?: string }>;
        instanceCount?: number;
      }>('/api/oci/profiles/discover', {
        method: 'POST',
        body: JSON.stringify({
          profileId: editingOci?.id || '',
          region: ociForm.region.trim(),
          tenancyOcid: ociForm.tenancyOcid.trim(),
          userOcid: ociForm.userOcid.trim(),
          compartmentOcid: ociForm.compartmentOcid.trim(),
          privateKeyPem: ociForm.privateKeyPem.trim(),
        }),
      });
      setOciDiscoveredSubnets(res.subnets || []);
      setOciForm((prev) => ({
        ...prev,
        fingerprint: res.fingerprint || prev.fingerprint,
        homeRegion: res.homeRegion || prev.homeRegion,
        availabilityDomainsRaw:
          res.availabilityDomains && res.availabilityDomains.length > 0
            ? res.availabilityDomains.join(', ')
            : prev.availabilityDomainsRaw,
        subnetOcid: prev.subnetOcid || res.subnets?.[0]?.id || '',
      }));
      onToast(
        'success',
        `探测成功：${res.availabilityDomains?.length || 0} 个 AD、${res.subnets?.length || 0} 个子网、${res.instanceCount || 0} 台实例`
      );
    } catch (e: any) {
      onToast('error', e?.message || 'OCI 自动探测失败');
    } finally {
      setBusyKey(null);
    }
  };

  const handleDiscoverOciProfileCard = async (prof: OciProfile) => {
    setBusyKey(`discover-${prof.id}`);
    try {
      const res = await apiRequest<{ availabilityDomains?: string[]; subnets?: any[]; instanceCount?: number }>(
        '/api/oci/profiles/discover',
        {
          method: 'POST',
          body: JSON.stringify({ profileId: prof.id }),
        }
      );
      onToast(
        'success',
        `${prof.name} 连通正常：${res.availabilityDomains?.length || 0} AD · ${res.subnets?.length || 0} 子网 · ${res.instanceCount || 0} 实例`
      );
      await loadAll();
    } catch (e: any) {
      onToast('error', e?.message || '探测失败');
    } finally {
      setBusyKey(null);
    }
  };

  const handleSaveOciProfile = async () => {
    const ads = ociForm.availabilityDomainsRaw
      .split(/[\n,;]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    setBusyKey('save-oci');
    try {
      const payload: Record<string, any> = {
        name: ociForm.name.trim(),
        region: ociForm.region.trim(),
        homeRegion: ociForm.homeRegion.trim(),
        tenancyOcid: ociForm.tenancyOcid.trim(),
        userOcid: ociForm.userOcid.trim(),
        compartmentOcid: ociForm.compartmentOcid.trim(),
        subnetOcid: ociForm.subnetOcid.trim(),
        availabilityDomains: ads,
        notes: ociForm.notes.trim(),
      };
      if (ociForm.privateKeyPem.trim()) {
        payload.privateKeyPem = ociForm.privateKeyPem.trim();
      }
      if (editingOci) {
        await apiRequest(`/api/oci/profiles/${encodeURIComponent(editingOci.id)}`, {
          method: 'PUT',
          body: JSON.stringify(payload),
        });
        onToast('success', 'OCI 区域凭据已更新');
      } else {
        await apiRequest('/api/oci/profiles', {
          method: 'POST',
          body: JSON.stringify(payload),
        });
        onToast('success', 'OCI 区域凭据已创建');
      }
      setOciModalOpen(false);
      await loadAll();
    } catch (e: any) {
      onToast('error', e?.message || '保存 OCI 凭据失败');
    } finally {
      setBusyKey(null);
    }
  };

  const handleDeleteOciProfile = async (prof: OciProfile) => {
    if (!(await confirm(`确认删除 OCI 凭据「${prof.name}」？`))) return;
    setBusyKey(`del-oci-${prof.id}`);
    try {
      await apiRequest(`/api/oci/profiles/${encodeURIComponent(prof.id)}`, { method: 'DELETE' });
      onToast('success', '已删除 OCI 凭据');
      await loadAll();
    } catch (e: any) {
      onToast('error', e?.message || '删除失败');
    } finally {
      setBusyKey(null);
    }
  };

  // ==================== Multi-Cloud Accounts Actions ====================

  const openAcctModal = (acct?: CloudAccount) => {
    if (acct) {
      setEditingAcct(acct);
      setAcctForm({
        name: acct.name,
        provider: acct.provider,
        region: acct.region,
        zone: acct.zone || '',
        accessKeyId: '',
        secretKey: '',
        serviceAccountJson: '',
        parsedProjectId: acct.projectId || '',
        parsedClientEmail: acct.clientEmail || '',
        notes: acct.notes || '',
      });
    } else {
      setEditingAcct(null);
      setAcctForm({
        name: '',
        provider: 'aws',
        region: 'ap-northeast-1',
        zone: '',
        accessKeyId: '',
        secretKey: '',
        serviceAccountJson: '',
        parsedProjectId: '',
        parsedClientEmail: '',
        notes: '',
      });
    }
    setAcctModalOpen(true);
  };

  const handleParseGcpJson = async () => {
    if (!acctForm.serviceAccountJson.trim()) {
      onToast('error', '请先粘贴 GCP Service Account JSON');
      return;
    }
    setBusyKey('parse-gcp');
    try {
      const res = await apiRequest<{ projectId: string; clientEmail: string }>(
        '/api/clouds/accounts/parse-gcp-json',
        {
          method: 'POST',
          body: JSON.stringify({ serviceAccountJson: acctForm.serviceAccountJson }),
        }
      );
      setAcctForm((prev) => ({
        ...prev,
        parsedProjectId: res.projectId,
        parsedClientEmail: res.clientEmail,
      }));
      onToast('success', `解析成功：Project=${res.projectId}`);
    } catch (e: any) {
      onToast('error', e?.message || 'GCP JSON 无效');
    } finally {
      setBusyKey(null);
    }
  };

  const handleSaveAcct = async () => {
    setBusyKey('save-acct');
    try {
      const payload: Record<string, any> = {
        name: acctForm.name.trim(),
        provider: acctForm.provider,
        region: acctForm.region.trim(),
        zone: acctForm.zone.trim(),
        notes: acctForm.notes.trim(),
      };
      if (acctForm.provider === 'gcp') {
        if (acctForm.serviceAccountJson.trim()) {
          payload.serviceAccountJson = acctForm.serviceAccountJson.trim();
        }
      } else {
        if (acctForm.accessKeyId.trim()) payload.accessKeyId = acctForm.accessKeyId.trim();
        if (acctForm.secretKey.trim()) payload.secretKey = acctForm.secretKey.trim();
      }
      if (editingAcct) {
        await apiRequest(`/api/clouds/accounts/${encodeURIComponent(editingAcct.id)}`, {
          method: 'PUT',
          body: JSON.stringify(payload),
        });
        onToast('success', '多云账号已更新');
      } else {
        await apiRequest('/api/clouds/accounts', {
          method: 'POST',
          body: JSON.stringify(payload),
        });
        onToast('success', '多云账号已创建');
      }
      setAcctModalOpen(false);
      await loadAll();
    } catch (e: any) {
      onToast('error', e?.message || '保存云账号失败');
    } finally {
      setBusyKey(null);
    }
  };

  const handleTestAcct = async (acct: CloudAccount) => {
    setBusyKey(`test-acct-${acct.id}`);
    try {
      const res = await apiRequest<{ instanceCount: number }>(
        `/api/clouds/accounts/${encodeURIComponent(acct.id)}/test`,
        { method: 'POST' }
      );
      onToast('success', `${acct.name} 鉴权通过，发现 ${res.instanceCount ?? 0} 台实例`);
      await loadAll();
    } catch (e: any) {
      onToast('error', e?.message || '连通测试失败');
    } finally {
      setBusyKey(null);
    }
  };

  const handleDeleteAcct = async (acct: CloudAccount) => {
    if (!(await confirm(`确认删除云账号「${acct.name}」？`))) return;
    setBusyKey(`del-acct-${acct.id}`);
    try {
      await apiRequest(`/api/clouds/accounts/${encodeURIComponent(acct.id)}`, { method: 'DELETE' });
      onToast('success', '已删除云账号');
      await loadAll();
    } catch (e: any) {
      onToast('error', e?.message || '删除失败');
    } finally {
      setBusyKey(null);
    }
  };

  const copyText = (text: string, label: string) => {
    navigator.clipboard?.writeText(text);
    onToast('success', `已复制${label}`);
  };

  const downloadText = (filename: string, content: string) => {
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const statusTone = (status?: string) => {
    const s = (status || '').toLowerCase();
    if (s === 'online' || s === 'active' || s === 'running' || s === 'succeeded') {
      return 'text-emerald-600 dark:text-emerald-400';
    }
    if (s === 'degraded' || s === 'provisioning' || s === 'paused' || s === 'unverified') {
      return 'text-amber-600 dark:text-amber-400';
    }
    return 'text-rose-600 dark:text-rose-400';
  };

  return (
    <div className="space-y-5">
      <FloatingNotice
        message={banner?.msg}
        type={banner?.type || 'info'}
        onClose={() => setBanner(null)}
      />
      {/* Header & Tabs */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-900 dark:text-white tracking-tight">
            多云主机与 OCI 实控中心
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400 mt-0.5">
            Oracle OCI · AWS EC2 · 阿里云 ECS · 腾讯云 CVM / 轻量 · GCP 实例导入、电源控制、弹性 IP 换绑、DNS 级联推送与 OCI ARM 狙击抢机
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={handleSyncAllClouds}
            disabled={busyKey === 'sync-all'}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${busyKey === 'sync-all' ? 'animate-spin' : ''}`} />
            一键同步全部云主机
          </button>
          <button
            onClick={() => openImportModal()}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500"
          >
            <Download className="w-3.5 h-3.5" />
            从云端导入实例
          </button>
        </div>
      </div>

      {/* Sub-navigation Tabs */}
      <div className="flex flex-wrap items-center gap-1 border-b border-slate-200 dark:border-slate-800">
        {[
          { id: 'hosts' as const, label: `云主机资产 (${hosts.length})`, icon: Server },
          { id: 'sniper' as const, label: `OCI 抢机狙击 (${snipers.length})`, icon: Cpu },
          { id: 'oci' as const, label: `OCI 区域凭据 (${ociProfiles.length})`, icon: Shield },
          { id: 'accounts' as const, label: `AWS / 阿里云 / 腾讯云 / GCP (${accounts.length})`, icon: Cloud },
        ].map((item) => {
          const Icon = item.icon;
          const active = tab === item.id;
          return (
            <button
              key={item.id}
              onClick={() => setTab(item.id)}
              className={`inline-flex items-center gap-1.5 px-3.5 py-2.5 text-sm font-medium border-b-2 transition-colors ${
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

      {/* ==================== TAB 1: HOSTS ==================== */}
      {tab === 'hosts' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative">
                <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  value={hostSearch}
                  onChange={(e) => setHostSearch(e.target.value)}
                  placeholder="搜索主机名 / IP / 区域 / 实例 ID"
                  className="pl-9 pr-3 py-1.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 w-64"
                />
              </div>
              <select
                value={hostProviderFilter}
                onChange={(e) => setHostProviderFilter(e.target.value)}
                className="px-3 py-1.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-200"
              >
                <option value="all">全部云商</option>
                <option value="oracle">Oracle OCI</option>
                <option value="aws">AWS EC2</option>
                <option value="aliyun">阿里云 ECS</option>
                <option value="tencent">腾讯云 CVM / 轻量</option>
                <option value="gcp">Google Cloud</option>
              </select>
              <select
                value={hostGroupFilter}
                onChange={(e) => setHostGroupFilter(e.target.value)}
                className="px-3 py-1.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-200"
              >
                <option value="all">全部分组</option>
                {hostGroups.map((g) => (
                  <option key={g} value={g}>
                    {g}
                  </option>
                ))}
              </select>
            </div>
            <button
              onClick={() => openHostModal()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
            >
              <Plus className="w-3.5 h-3.5" />
              手动录入主机
            </button>
          </div>

          {loading ? (
            <div className="py-16 text-center text-sm text-slate-500">加载云主机资产...</div>
          ) : filteredHosts.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-300 dark:border-slate-700 p-12 text-center">
              <Server className="w-8 h-8 text-slate-400 mx-auto mb-2" />
              <p className="text-sm font-medium text-slate-700 dark:text-slate-300">暂无云主机资产</p>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                请先在「OCI 区域凭据」或「AWS / 阿里云 / 腾讯云 / GCP」中添加云账号，再点击「从云端导入实例」或「一键同步」。
              </p>
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-4">
              {filteredHosts.map((host) => {
                const linkedRuleIds = Array.from(
                  new Set([
                    ...(host.linkedDnsRuleIds || []),
                    ...(host.linkedDnsRuleId ? [host.linkedDnsRuleId] : []),
                  ])
                );
                return (
                  <div
                    key={host.id}
                    className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-4 space-y-3"
                  >
                    {/* Top row */}
                    <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-base font-semibold text-slate-900 dark:text-white">
                            {host.name}
                          </span>
                          <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
                            {PROVIDER_LABELS[host.provider] || host.provider.toUpperCase()} · {host.region}
                          </span>
                          {host.groupName && (
                            <span className="text-xs text-slate-500 dark:text-slate-400">
                              [{host.groupName}]
                            </span>
                          )}
                          <span className={`text-xs font-medium uppercase ${statusTone(host.status)}`}>
                            ● {host.ociLifecycleState || host.status}
                          </span>
                          {typeof host.lastLatencyMs === 'number' && (
                            <span className="text-xs font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                              TCP {host.lastLatencyMs}ms
                            </span>
                          )}
                        </div>
                        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-500 dark:text-slate-400 mt-1 font-mono">
                          <span>规格: {host.specs || '-'} ({host.architecture || 'x86_64'})</span>
                          <span>SSH: {host.sshUser || 'ubuntu'}@:{host.sshPort || 22}</span>
                          <span className="truncate max-w-md" title={host.instanceId}>
                            ID: {host.instanceId}
                          </span>
                        </div>
                      </div>

                      {/* Primary Host Actions */}
                      <div className="flex flex-wrap items-center gap-1.5">
                        <button
                          onClick={() => handleRefreshHost(host)}
                          disabled={busyKey === `refresh-${host.id}`}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
                          title="同步云端实例状态、弹性 IP 并探活"
                        >
                          <RefreshCw className={`w-3.5 h-3.5 ${busyKey === `refresh-${host.id}` ? 'animate-spin' : ''}`} />
                          检测刷新
                        </button>
                        <button
                          onClick={() => handleProbeHost(host)}
                          disabled={busyKey === `probe-${host.id}`}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
                        >
                          <Radio className="w-3.5 h-3.5" />
                          TCP 探活
                        </button>
                        <button
                          onClick={() => handleImportHostToSsh(host)}
                          disabled={busyKey === `ssh-${host.id}`}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
                        >
                          <Terminal className="w-3.5 h-3.5" />
                          导入 SSH
                        </button>
                        <button
                          onClick={() => openHostModal(host)}
                          className="p-1.5 rounded-md border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800"
                          title="编辑主机信息"
                        >
                          <Edit3 className="w-3.5 h-3.5" />
                        </button>
                        <button
                          onClick={() => handleDeleteHost(host)}
                          className="p-1.5 rounded-md border border-slate-200 dark:border-slate-700 text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/30"
                          title="移除主机"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>

                    {/* IP & Power & DNS Grid */}
                    <div className="grid grid-cols-1 lg:grid-cols-3 gap-3 pt-2 border-t border-slate-100 dark:border-slate-800">
                      {/* IPv4 & Power */}
                      <div className="space-y-2">
                        <div className="flex items-center justify-between">
                          <span className="text-xs font-medium text-slate-500 dark:text-slate-400">公网 IPv4</span>
                          <div className="flex items-center gap-1">
                            {host.ipv4 ? (
                              <>
                                <button
                                  onClick={() => handleHostIPSwap(host, 'ipv4', host.ipv4)}
                                  disabled={!!busyKey}
                                  className="px-2 py-0.5 text-[11px] rounded border border-indigo-200 dark:border-indigo-800 text-indigo-600 dark:text-indigo-400 hover:bg-indigo-50 dark:hover:bg-indigo-950/40"
                                >
                                  换 IPv4
                                </button>
                                <button
                                  onClick={() => handleHostIPDelete(host, 'ipv4', host.ipv4)}
                                  disabled={!!busyKey}
                                  className="px-2 py-0.5 text-[11px] rounded border border-rose-200 dark:border-rose-900 text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/40"
                                >
                                  释放
                                </button>
                              </>
                            ) : (
                              <button
                                onClick={() => handleHostIPAdd(host, 'ipv4')}
                                disabled={!!busyKey}
                                className="px-2 py-0.5 text-[11px] rounded border border-emerald-200 dark:border-emerald-800 text-emerald-600 dark:text-emerald-400 hover:bg-emerald-50 dark:hover:bg-emerald-950/40"
                              >
                                + 分配 IPv4
                              </button>
                            )}
                          </div>
                        </div>
                        <div className="flex items-center justify-between bg-slate-50 dark:bg-slate-950/70 rounded-lg px-2.5 py-1.5 font-mono text-xs text-slate-800 dark:text-slate-200">
                          <span>{host.ipv4 || '未分配公网 IPv4'}</span>
                          {host.ipv4 && (
                            <button
                              onClick={() => copyText(host.ipv4, 'IPv4')}
                              className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                            >
                              <Copy className="w-3 h-3" />
                            </button>
                          )}
                        </div>
                        {/* Power controls */}
                        <div className="flex flex-wrap items-center gap-1 pt-1">
                          <span className="text-[11px] text-slate-400 mr-1 inline-flex items-center gap-0.5">
                            <Power className="w-3 h-3" /> 电源:
                          </span>
                          {(
                            [
                              ['START', '开机'],
                              ['SOFTRESET', '重启'],
                              ['SOFTSTOP', '关机'],
                              ['RESET', '强启'],
                            ] as const
                          ).map(([act, label]) => (
                            <button
                              key={act}
                              onClick={() => handlePowerAction(host, act)}
                              disabled={busyKey === `power-${host.id}`}
                              className="px-2 py-0.5 text-[11px] rounded border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                            >
                              {label}
                            </button>
                          ))}
                        </div>
                      </div>

                      {/* IPv6 list */}
                      <div className="space-y-2">
                        <div className="flex items-center justify-between">
                          <span className="text-xs font-medium text-slate-500 dark:text-slate-400">
                            IPv6 地址 ({host.ipv6List?.length || 0})
                          </span>
                          <button
                            onClick={() => openAddIPv6Modal(host)}
                            disabled={!!busyKey}
                            className="px-2 py-0.5 text-[11px] rounded border border-emerald-200 dark:border-emerald-800 text-emerald-600 dark:text-emerald-400 hover:bg-emerald-50 dark:hover:bg-emerald-950/40"
                          >
                            + 新增 IPv6
                          </button>
                        </div>
                        <div className="space-y-1 max-h-24 overflow-y-auto">
                          {(host.ipv6List || []).length === 0 ? (
                            <div className="text-xs text-slate-400 py-1.5 px-2 bg-slate-50 dark:bg-slate-950/70 rounded-lg">
                              暂无 IPv6 地址
                            </div>
                          ) : (
                            host.ipv6List.map((v6) => (
                              <div
                                key={v6}
                                className="flex items-center justify-between gap-2 bg-slate-50 dark:bg-slate-950/70 rounded-lg px-2.5 py-1 text-xs font-mono"
                              >
                                <span className="truncate text-slate-700 dark:text-slate-200" title={v6}>
                                  {v6}
                                </span>
                                <div className="flex items-center gap-1 shrink-0">
                                  <button
                                    onClick={() => copyText(v6, 'IPv6')}
                                    className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                                    title="复制"
                                  >
                                    <Copy className="w-3 h-3" />
                                  </button>
                                  <button
                                    onClick={() => handleHostIPSwap(host, 'ipv6', v6)}
                                    disabled={!!busyKey}
                                    className="text-[11px] text-indigo-600 dark:text-indigo-400 hover:underline"
                                  >
                                    换
                                  </button>
                                  <button
                                    onClick={() => handleHostIPDelete(host, 'ipv6', v6)}
                                    disabled={!!busyKey}
                                    className="text-[11px] text-rose-600 dark:text-rose-400 hover:underline"
                                  >
                                    删
                                  </button>
                                </div>
                              </div>
                            ))
                          )}
                        </div>
                      </div>

                      {/* DNS Binding & Push */}
                      <div className="space-y-2">
                        <div className="flex items-center justify-between">
                          <span className="text-xs font-medium text-slate-500 dark:text-slate-400">
                            联动域名解析 ({linkedRuleIds.length})
                          </span>
                          <div className="flex items-center gap-1">
                            <button
                              onClick={() => openBindDomainModal(host)}
                              className="inline-flex items-center gap-0.5 px-2 py-0.5 text-[11px] rounded border border-indigo-200 dark:border-indigo-800 text-indigo-600 dark:text-indigo-400 hover:bg-indigo-50 dark:hover:bg-indigo-950/40"
                            >
                              <Link2 className="w-3 h-3" /> 绑定域名
                            </button>
                            {linkedRuleIds.length > 0 && (
                              <button
                                onClick={() => handlePushDns(host)}
                                disabled={busyKey === `push-dns-${host.id}`}
                                className="inline-flex items-center gap-0.5 px-2 py-0.5 text-[11px] rounded bg-indigo-600 text-white hover:bg-indigo-500"
                              >
                                <Zap className="w-3 h-3" /> 推送 DNS
                              </button>
                            )}
                          </div>
                        </div>
                        <div className="space-y-1 max-h-24 overflow-y-auto">
                          {linkedRuleIds.length === 0 ? (
                            <div className="text-xs text-slate-400 py-1.5 px-2 bg-slate-50 dark:bg-slate-950/70 rounded-lg">
                              未绑定 DDNS 规则（换 IP 时自动级联推送）
                            </div>
                          ) : (
                            linkedRuleIds.map((rid) => {
                              const rule = ruleMap.get(rid);
                              const fqdn = rule
                                ? rule.recordName === '@'
                                  ? rule.domain
                                  : `${rule.recordName}.${rule.domain}`
                                : rid;
                              return (
                                <div
                                  key={rid}
                                  className="flex items-center justify-between gap-2 bg-slate-50 dark:bg-slate-950/70 rounded-lg px-2.5 py-1 text-xs"
                                >
                                  <span className="font-mono text-slate-700 dark:text-slate-200 truncate">
                                    <Globe className="w-3 h-3 inline mr-1 text-indigo-500" />
                                    {fqdn}
                                  </span>
                                  <button
                                    onClick={() => handleUnbindDomain(host, rid)}
                                    className="text-slate-400 hover:text-rose-500"
                                    title="解绑"
                                  >
                                    <Unlink className="w-3 h-3" />
                                  </button>
                                </div>
                              );
                            })
                          )}
                        </div>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* ==================== TAB 2: OCI SNIPER ==================== */}
      {tab === 'sniper' && (
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <p className="text-xs text-slate-500 dark:text-slate-400">
              零 main.tf 依赖的原生 OCI ARM (A1.Flex) / Micro 抢机引擎，支持 429 自适应退避、多 AD 轮询、成功后自动绑定 DNS 与独立脚本导出。
            </p>
            <button
              onClick={() => openSniperModal()}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500"
            >
              <Plus className="w-3.5 h-3.5" />
              新建抢机任务
            </button>
          </div>

          {snipers.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-300 dark:border-slate-700 p-12 text-center">
              <Cpu className="w-8 h-8 text-slate-400 mx-auto mb-2" />
              <p className="text-sm font-medium text-slate-700 dark:text-slate-300">尚未创建 OCI 抢机任务</p>
              <p className="text-xs text-slate-500 mt-1">支持自动解析区域镜像与可用域、一键生成 Ed25519 SSH 密钥</p>
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-4">
              {snipers.map((task) => {
                const prof = ociMap.get(task.profileId);
                return (
                  <div
                    key={task.id}
                    className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-4 space-y-3"
                  >
                    <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
                      <div>
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-base font-semibold text-slate-900 dark:text-white">
                            {task.name}
                          </span>
                          <span className={`text-xs font-medium uppercase ${statusTone(task.status)}`}>
                            ● {task.status}
                          </span>
                          <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
                            {prof ? `${prof.name} (${prof.region})` : task.profileId}
                          </span>
                        </div>
                        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-500 dark:text-slate-400 mt-1 font-mono">
                          <span>
                            {task.shape} · {task.ocpus}C / {task.memoryInGBs}G / {task.bootVolumeSizeInGBs}G
                          </span>
                          <span>实例名: {task.displayName}</span>
                          <span>系统: {task.osPreset || '-'}</span>
                          <span>AD: {(task.availabilityDomains || []).join(', ')}</span>
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5">
                        <button
                          onClick={() => handleToggleSniper(task)}
                          disabled={busyKey === `sniper-toggle-${task.id}`}
                          className={`inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded-md ${
                            task.status === 'running'
                              ? 'bg-amber-600 text-white hover:bg-amber-500'
                              : 'bg-emerald-600 text-white hover:bg-emerald-500'
                          }`}
                        >
                          {task.status === 'running' ? (
                            <>
                              <Square className="w-3 h-3" /> 暂停
                            </>
                          ) : (
                            <>
                              <Play className="w-3 h-3" /> 启动
                            </>
                          )}
                        </button>
                        <button
                          onClick={() => handleSniperRunOnce(task)}
                          disabled={busyKey === `sniper-once-${task.id}`}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
                        >
                          <Zap className="w-3.5 h-3.5" /> 试抢一次
                        </button>
                        <button
                          onClick={() => handleOpenSniperScript(task, 'bash')}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
                        >
                          <Code2 className="w-3.5 h-3.5" /> 导出脚本
                        </button>
                        <button
                          onClick={() => openSniperModal(task)}
                          className="p-1.5 rounded-md border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800"
                        >
                          <Edit3 className="w-3.5 h-3.5" />
                        </button>
                        <button
                          onClick={() => handleDeleteSniper(task)}
                          className="p-1.5 rounded-md border border-slate-200 dark:border-slate-700 text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/30"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>

                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-2 border-t border-slate-100 dark:border-slate-800 text-xs">
                      <div>
                        <span className="text-slate-400 block">累计尝试</span>
                        <span className="font-mono font-semibold text-slate-900 dark:text-white tabular-nums">
                          {task.attempts || 0} {task.maxAttempts ? `/ ${task.maxAttempts}` : '次'}
                        </span>
                      </div>
                      <div>
                        <span className="text-slate-400 block">当前间隔 / 自适应</span>
                        <span className="font-mono text-slate-800 dark:text-slate-200 tabular-nums">
                          {task.currentIntervalSeconds || task.intervalSeconds}s (
                          {task.adaptiveInterval !== false
                            ? `${task.minIntervalSeconds || 20}-${task.maxIntervalSeconds || 120}s`
                            : '固定'}
                          )
                        </span>
                      </div>
                      <div>
                        <span className="text-slate-400 block">上次状态码</span>
                        <span className="font-mono text-slate-800 dark:text-slate-200 tabular-nums">
                          {task.lastResponseCode || '-'}
                        </span>
                      </div>
                      <div>
                        <span className="text-slate-400 block">公网 / IPv6</span>
                        <span className="font-mono text-slate-800 dark:text-slate-200">
                          {task.assignPublicIp ? 'IPv4' : '无v4'} · {task.assignIpv6 ? 'IPv6' : '无v6'}
                        </span>
                      </div>
                    </div>
                    {(task.lastMessage || task.createdInstanceId) && (
                      <div className="text-xs font-mono bg-slate-50 dark:bg-slate-950/70 rounded-lg px-3 py-2 text-slate-600 dark:text-slate-300">
                        {task.createdInstanceId && (
                          <div className="text-emerald-600 dark:text-emerald-400 mb-0.5">
                            已抢到实例 OCID: {task.createdInstanceId}
                          </div>
                        )}
                        {task.lastMessage}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* ==================== TAB 3: OCI PROFILES ==================== */}
      {tab === 'oci' && (
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <p className="text-xs text-slate-500 dark:text-slate-400">
              PEM 私钥采用 AES-256-GCM 加密持久化，支持自动计算指纹与一键发现区域 AD、子网与实例。
            </p>
            <button
              onClick={() => openOciModal()}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500"
            >
              <Plus className="w-3.5 h-3.5" />
              新增 OCI 区域凭据
            </button>
          </div>

          {ociProfiles.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-300 dark:border-slate-700 p-12 text-center">
              <Shield className="w-8 h-8 text-slate-400 mx-auto mb-2" />
              <p className="text-sm font-medium text-slate-700 dark:text-slate-300">暂无 OCI 区域凭据</p>
            </div>
          ) : (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              {ociProfiles.map((prof) => (
                <div
                  key={prof.id}
                  className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-4 space-y-3"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-semibold text-slate-900 dark:text-white">{prof.name}</span>
                        <span className="text-xs font-mono text-indigo-600 dark:text-indigo-400">
                          {prof.region}
                        </span>
                        <span className={`text-xs uppercase ${statusTone(prof.status)}`}>
                          ● {prof.status || 'unverified'}
                        </span>
                      </div>
                      <p className="text-xs font-mono text-slate-500 mt-1">
                        指纹: {prof.fingerprint || '未计算'} · 私钥: {prof.hasPrivateKey ? '已加密保存' : '未上传'}
                      </p>
                    </div>
                    <div className="flex items-center gap-1">
                      <button
                        onClick={() => openOciModal(prof)}
                        className="p-1.5 rounded-md border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800"
                      >
                        <Edit3 className="w-3.5 h-3.5" />
                      </button>
                      <button
                        onClick={() => handleDeleteOciProfile(prof)}
                        className="p-1.5 rounded-md border border-slate-200 dark:border-slate-700 text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/30"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                  <div className="text-xs font-mono text-slate-500 dark:text-slate-400 space-y-1 bg-slate-50 dark:bg-slate-950/70 rounded-lg p-2.5">
                    <div className="truncate">Tenancy: {prof.tenancyOcid}</div>
                    <div className="truncate">User: {prof.userOcid}</div>
                    {prof.subnetOcid && <div className="truncate">Subnet: {prof.subnetOcid}</div>}
                    <div>
                      ADs: {(prof.availabilityDomains || []).join(', ') || '未探测'} · 实例数: {prof.instanceCount ?? 0}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      onClick={() => handleDiscoverOciProfileCard(prof)}
                      disabled={busyKey === `discover-${prof.id}`}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
                    >
                      <Sparkles className="w-3.5 h-3.5" />
                      探测 AD / 子网
                    </button>
                    <button
                      onClick={() => openImportModal('oci', prof.id)}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs rounded-md bg-indigo-600 text-white hover:bg-indigo-500"
                    >
                      <Download className="w-3.5 h-3.5" />
                      拉取并导入实例
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* ==================== TAB 4: MULTI-CLOUD ACCOUNTS ==================== */}
      {tab === 'accounts' && (
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <p className="text-xs text-slate-500 dark:text-slate-400">
              管理 AWS EC2、阿里云 ECS、腾讯云 CVM / 轻量应用服务器与 Google Cloud (GCP) API 凭据，用于主机资产同步、电源控制与弹性 IP 换绑。
            </p>
            <button
              onClick={() => openAcctModal()}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500"
            >
              <Plus className="w-3.5 h-3.5" />
              新增多云账号
            </button>
          </div>

          {accounts.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-300 dark:border-slate-700 p-12 text-center">
              <Cloud className="w-8 h-8 text-slate-400 mx-auto mb-2" />
              <p className="text-sm font-medium text-slate-700 dark:text-slate-300">暂无 AWS / 阿里云 / 腾讯云 / GCP 账号</p>
            </div>
          ) : (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              {accounts.map((acct) => (
                <div
                  key={acct.id}
                  className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/80 p-4 space-y-3"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-semibold text-slate-900 dark:text-white">{acct.name}</span>
                        <span className="text-xs font-mono uppercase text-indigo-600 dark:text-indigo-400">
                          {PROVIDER_LABELS[acct.provider] || acct.provider}
                        </span>
                        <span className={`text-xs uppercase ${statusTone(acct.status)}`}>
                          ● {acct.status || 'unverified'}
                        </span>
                      </div>
                      <p className="text-xs font-mono text-slate-500 mt-1">
                        区域: {acct.region} {acct.zone ? `· Zone: ${acct.zone}` : ''} · 实例数: {acct.instanceCount ?? 0}
                      </p>
                    </div>
                    <div className="flex items-center gap-1">
                      <button
                        onClick={() => openAcctModal(acct)}
                        className="p-1.5 rounded-md border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800"
                      >
                        <Edit3 className="w-3.5 h-3.5" />
                      </button>
                      <button
                        onClick={() => handleDeleteAcct(acct)}
                        className="p-1.5 rounded-md border border-slate-200 dark:border-slate-700 text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/30"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                  <div className="text-xs font-mono text-slate-500 dark:text-slate-400 bg-slate-50 dark:bg-slate-950/70 rounded-lg p-2.5 space-y-1">
                    {acct.provider === 'gcp' ? (
                      <>
                        <div>Project ID: {acct.projectId || '-'}</div>
                        <div className="truncate">Service Account: {acct.clientEmail || '-'}</div>
                      </>
                    ) : (
                      <div>
                        {acct.provider === 'tencent' ? 'SecretId' : 'AccessKey'}:{' '}
                        {acct.accessKeyIdPreview || (acct.hasCredentials ? '已加密保存' : '未配置')}
                      </div>
                    )}
                    {acct.notes && <div>备注: {acct.notes}</div>}
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      onClick={() => handleTestAcct(acct)}
                      disabled={busyKey === `test-acct-${acct.id}`}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
                    >
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      连通测试
                    </button>
                    <button
                      onClick={() => openImportModal('cloud', acct.id)}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs rounded-md bg-indigo-600 text-white hover:bg-indigo-500"
                    >
                      <Download className="w-3.5 h-3.5" />
                      拉取并导入实例
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* ==================== MODAL: IMPORT CLOUD INSTANCES ==================== */}
      {importOpen && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 w-full max-w-3xl max-h-[85vh] flex flex-col">
            <div className="flex items-center justify-between px-5 py-3.5 border-b border-slate-200 dark:border-slate-800">
              <h3 className="font-semibold text-slate-900 dark:text-white">从云端发现并导入实例</h3>
              <button onClick={() => setImportOpen(false)} className="text-slate-400 hover:text-slate-600">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-5 space-y-4 overflow-y-auto flex-1">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">来源类型</label>
                  <select
                    value={importSourceType}
                    onChange={(e) => {
                      const next = e.target.value as 'oci' | 'cloud';
                      setImportSourceType(next);
                      const firstId = next === 'oci' ? ociProfiles[0]?.id || '' : accounts[0]?.id || '';
                      setImportSourceId(firstId);
                      setDiscoveredInstances([]);
                    }}
                    className="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  >
                    <option value="oci">Oracle OCI 凭据</option>
                    <option value="cloud">AWS / 阿里云 / GCP 账号</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">选择凭据</label>
                  <select
                    value={importSourceId}
                    onChange={(e) => setImportSourceId(e.target.value)}
                    className="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  >
                    <option value="">请选择...</option>
                    {importSourceType === 'oci'
                      ? ociProfiles.map((p) => (
                          <option key={p.id} value={p.id}>
                            {p.name} ({p.region})
                          </option>
                        ))
                      : accounts.map((a) => (
                          <option key={a.id} value={a.id}>
                            {a.name} ({a.provider.toUpperCase()} / {a.region})
                          </option>
                        ))}
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">导入分组（可选）</label>
                  <input
                    value={importGroupName}
                    onChange={(e) => setImportGroupName(e.target.value)}
                    placeholder="默认使用凭据名称"
                    className="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  />
                </div>
              </div>
              <div className="flex justify-end">
                <button
                  onClick={() => fetchDiscoveredInstances(importSourceType, importSourceId)}
                  disabled={!importSourceId || discoveringInstances}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-indigo-300 dark:border-indigo-800 text-indigo-600 dark:text-indigo-400 hover:bg-indigo-50 dark:hover:bg-indigo-950/40 disabled:opacity-50"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${discoveringInstances ? 'animate-spin' : ''}`} />
                  拉取云端实例列表
                </button>
              </div>

              {discoveredInstances.length > 0 && (
                <div className="border border-slate-200 dark:border-slate-800 rounded-lg divide-y divide-slate-200 dark:divide-slate-800">
                  {discoveredInstances.map((it) => {
                    const checked = selectedImportIds.has(it.instanceId);
                    return (
                      <label
                        key={it.instanceId}
                        className="flex items-center justify-between gap-3 px-3.5 py-2.5 text-xs hover:bg-slate-50 dark:hover:bg-slate-800/50 cursor-pointer"
                      >
                        <div className="flex items-center gap-3 min-w-0">
                          <input
                            type="checkbox"
                            disabled={it.alreadyImported}
                            checked={checked}
                            onChange={(e) => {
                              const next = new Set(selectedImportIds);
                              if (e.target.checked) next.add(it.instanceId);
                              else next.delete(it.instanceId);
                              setSelectedImportIds(next);
                            }}
                          />
                          <div className="min-w-0">
                            <div className="font-medium text-slate-900 dark:text-white truncate">
                              {it.displayName || it.name || it.instanceId}
                              {it.alreadyImported && (
                                <span className="ml-2 text-emerald-600 dark:text-emerald-400">(已导入)</span>
                              )}
                            </div>
                            <div className="font-mono text-slate-500 truncate">
                              {it.specs || it.shape || '-'} · IPv4: {it.publicIp || it.ipv4 || '无'} · IPv6: {it.ipv6List?.length || 0} 个
                            </div>
                          </div>
                        </div>
                        <span className="font-mono text-slate-500 shrink-0">{it.lifecycleState || 'RUNNING'}</span>
                      </label>
                    );
                  })}
                </div>
              )}
            </div>
            <div className="flex items-center justify-end gap-2 px-5 py-3 border-t border-slate-200 dark:border-slate-800">
              <button
                onClick={() => setImportOpen(false)}
                className="px-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700"
              >
                取消
              </button>
              <button
                onClick={handleConfirmImport}
                disabled={selectedImportIds.size === 0 || busyKey === 'import-hosts'}
                className="px-4 py-1.5 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500 disabled:opacity-50"
              >
                导入已选 ({selectedImportIds.size})
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ==================== MODAL: HOST CREATE / EDIT ==================== */}
      {hostModalOpen && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 w-full max-w-xl">
            <div className="flex items-center justify-between px-5 py-3.5 border-b border-slate-200 dark:border-slate-800">
              <h3 className="font-semibold text-slate-900 dark:text-white">
                {editingHost ? '编辑云主机' : '手动录入云主机'}
              </h3>
              <button onClick={() => setHostModalOpen(false)} className="text-slate-400">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-5 space-y-3 text-sm">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs text-slate-500 mb-1">主机名称</label>
                  <input
                    value={hostForm.name}
                    onChange={(e) => setHostForm({ ...hostForm, name: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  />
                </div>
                <div>
                  <label className="block text-xs text-slate-500 mb-1">所属分组</label>
                  <input
                    value={hostForm.groupName}
                    onChange={(e) => setHostForm({ ...hostForm, groupName: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  />
                </div>
              </div>

              {!editingHost && (
                <>
                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <label className="block text-xs text-slate-500 mb-1">云服务商</label>
                      <select
                        value={hostForm.provider}
                        onChange={(e) => setHostForm({ ...hostForm, provider: e.target.value })}
                        className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                      >
                        <option value="oracle">Oracle OCI</option>
                        <option value="aws">AWS EC2</option>
                        <option value="aliyun">阿里云 ECS</option>
                        <option value="tencent">腾讯云 CVM / 轻量</option>
                        <option value="gcp">Google Cloud</option>
                      </select>
                    </div>
                    <div>
                      <label className="block text-xs text-slate-500 mb-1">关联云凭据</label>
                      {hostForm.provider === 'oracle' ? (
                        <select
                          value={hostForm.ociProfileId}
                          onChange={(e) => setHostForm({ ...hostForm, ociProfileId: e.target.value })}
                          className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                        >
                          <option value="">选择 OCI 凭据</option>
                          {ociProfiles.map((p) => (
                            <option key={p.id} value={p.id}>
                              {p.name} ({p.region})
                            </option>
                          ))}
                        </select>
                      ) : (
                        <select
                          value={hostForm.cloudAccountId}
                          onChange={(e) => setHostForm({ ...hostForm, cloudAccountId: e.target.value })}
                          className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                        >
                          <option value="">选择多云账号</option>
                          {accounts
                            .filter((a) => a.provider === hostForm.provider)
                            .map((a) => (
                              <option key={a.id} value={a.id}>
                                {a.name} ({a.region})
                              </option>
                            ))}
                        </select>
                      )}
                    </div>
                  </div>
                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <label className="block text-xs text-slate-500 mb-1">实例 ID / OCID</label>
                      <input
                        value={hostForm.instanceId}
                        onChange={(e) => setHostForm({ ...hostForm, instanceId: e.target.value })}
                        placeholder="ocid1.instance... 或 i-..."
                        className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-xs"
                      />
                    </div>
                    <div>
                      <label className="block text-xs text-slate-500 mb-1">区域 (Region)</label>
                      <input
                        value={hostForm.region}
                        onChange={(e) => setHostForm({ ...hostForm, region: e.target.value })}
                        className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-xs"
                      />
                    </div>
                  </div>
                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <label className="block text-xs text-slate-500 mb-1">公网 IPv4</label>
                      <input
                        value={hostForm.ipv4}
                        onChange={(e) => setHostForm({ ...hostForm, ipv4: e.target.value })}
                        className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-xs"
                      />
                    </div>
                    <div>
                      <label className="block text-xs text-slate-500 mb-1">规格</label>
                      <input
                        value={hostForm.specs}
                        onChange={(e) => setHostForm({ ...hostForm, specs: e.target.value })}
                        className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
                      />
                    </div>
                  </div>
                </>
              )}

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs text-slate-500 mb-1">SSH 用户名</label>
                  <input
                    value={hostForm.sshUser}
                    onChange={(e) => setHostForm({ ...hostForm, sshUser: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-xs"
                  />
                </div>
                <div>
                  <label className="block text-xs text-slate-500 mb-1">SSH 端口</label>
                  <input
                    type="number"
                    value={hostForm.sshPort}
                    onChange={(e) => setHostForm({ ...hostForm, sshPort: Number(e.target.value) })}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-xs"
                  />
                </div>
              </div>
              <div>
                <label className="block text-xs text-slate-500 mb-1">备注</label>
                <input
                  value={hostForm.notes}
                  onChange={(e) => setHostForm({ ...hostForm, notes: e.target.value })}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs"
                />
              </div>
            </div>
            <div className="flex justify-end gap-2 px-5 py-3 border-t border-slate-200 dark:border-slate-800">
              <button
                onClick={() => setHostModalOpen(false)}
                className="px-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700"
              >
                取消
              </button>
              <button
                onClick={handleSaveHost}
                disabled={busyKey === 'save-host'}
                className="px-4 py-1.5 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500"
              >
                保存
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ==================== MODAL: ADD IPV6 ==================== */}
      {addV6Host && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 w-full max-w-md p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="font-semibold text-slate-900 dark:text-white">
                为 {addV6Host.name} 新增 IPv6 地址
              </h3>
              <button onClick={() => setAddV6Host(null)} className="text-slate-400">
                <X className="w-4 h-4" />
              </button>
            </div>
            {v6PrefixHint && (
              <div className="text-xs font-mono bg-slate-50 dark:bg-slate-950 rounded-lg px-3 py-2 text-slate-600 dark:text-slate-300">
                检测到子网 IPv6 前缀：{v6PrefixHint}
              </div>
            )}
            <div>
              <label className="block text-xs text-slate-500 mb-1">指定 IPv6 地址（留空由云商自动随机分配）</label>
              <input
                value={addV6Input}
                onChange={(e) => setAddV6Input(e.target.value)}
                placeholder="留空自动分配，或填写子网内 IPv6"
                className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
              />
            </div>
            <div className="flex justify-end gap-2">
              <button
                onClick={() => setAddV6Host(null)}
                className="px-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700"
              >
                取消
              </button>
              <button
                onClick={() => handleHostIPAdd(addV6Host, 'ipv6', addV6Input.trim())}
                disabled={!!busyKey}
                className="px-4 py-1.5 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500"
              >
                确认分配
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ==================== MODAL: BIND DNS DOMAIN ==================== */}
      {bindHost && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 w-full max-w-lg p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="font-semibold text-slate-900 dark:text-white">
                绑定域名解析 · {bindHost.name}
              </h3>
              <button onClick={() => setBindHost(null)} className="text-slate-400">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="flex gap-2">
              <button
                onClick={() => setBindMode('existing')}
                className={`flex-1 py-1.5 text-xs font-medium rounded-lg border ${
                  bindMode === 'existing'
                    ? 'border-indigo-500 bg-indigo-50 dark:bg-indigo-950/40 text-indigo-600 dark:text-indigo-400'
                    : 'border-slate-200 dark:border-slate-700'
                }`}
              >
                绑定已有 DDNS 规则
              </button>
              <button
                onClick={() => setBindMode('create')}
                className={`flex-1 py-1.5 text-xs font-medium rounded-lg border ${
                  bindMode === 'create'
                    ? 'border-indigo-500 bg-indigo-50 dark:bg-indigo-950/40 text-indigo-600 dark:text-indigo-400'
                    : 'border-slate-200 dark:border-slate-700'
                }`}
              >
                新建规则并绑定
              </button>
            </div>

            {bindMode === 'existing' ? (
              <div>
                <label className="block text-xs text-slate-500 mb-1">选择 DDNS 规则</label>
                <select
                  value={bindRuleId}
                  onChange={(e) => setBindRuleId(e.target.value)}
                  className="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                >
                  <option value="">请选择...</option>
                  {dnsRules.map((r) => (
                    <option key={r.id} value={r.id}>
                      {r.name} ({r.recordName}.{r.domain})
                    </option>
                  ))}
                </select>
              </div>
            ) : (
              <div className="space-y-3 text-xs">
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-slate-500 mb-1">DNS 服务商</label>
                    <select
                      value={bindCreateForm.providerId}
                      onChange={(e) => setBindCreateForm({ ...bindCreateForm, providerId: e.target.value })}
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                    >
                      <option value="">请选择...</option>
                      {dnsProviders.map((p) => (
                        <option key={p.id} value={p.id}>
                          {p.name} ({p.type})
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label className="block text-slate-500 mb-1">主域名</label>
                    <input
                      value={bindCreateForm.domain}
                      onChange={(e) => setBindCreateForm({ ...bindCreateForm, domain: e.target.value })}
                      placeholder="example.com"
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    />
                  </div>
                </div>
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-slate-500 mb-1">主机记录 (@ / 子域名)</label>
                    <input
                      value={bindCreateForm.recordName}
                      onChange={(e) => setBindCreateForm({ ...bindCreateForm, recordName: e.target.value })}
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    />
                  </div>
                  <div>
                    <label className="block text-slate-500 mb-1">IPv6 模式</label>
                    <select
                      value={bindCreateForm.ipv6Mode}
                      onChange={(e) => setBindCreateForm({ ...bindCreateForm, ipv6Mode: e.target.value })}
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                    >
                      <option value="round_robin">同主机多 AAAA 轮询</option>
                      <option value="per_host">按子域分别映射 (v6-1/v6-2)</option>
                    </select>
                  </div>
                </div>
                <label className="inline-flex items-center gap-2 text-slate-700 dark:text-slate-300">
                  <input
                    type="checkbox"
                    checked={bindCreateForm.proxied}
                    onChange={(e) => setBindCreateForm({ ...bindCreateForm, proxied: e.target.checked })}
                  />
                  启用 Cloudflare 代理小云朵 (Proxied)
                </label>
              </div>
            )}

            <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300">
              <input
                type="checkbox"
                checked={bindSyncNow}
                onChange={(e) => setBindSyncNow(e.target.checked)}
              />
              绑定后立即将当前公网 IPv4 / IPv6 推送至 DNS 服务商
            </label>

            <div className="flex justify-end gap-2">
              <button
                onClick={() => setBindHost(null)}
                className="px-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700"
              >
                取消
              </button>
              <button
                onClick={handleBindDomain}
                disabled={busyKey === 'bind-domain'}
                className="px-4 py-1.5 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500"
              >
                确认绑定
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ==================== MODAL: SNIPER CREATE / EDIT ==================== */}
      {sniperModalOpen && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 w-full max-w-2xl max-h-[90vh] flex flex-col">
            <div className="flex items-center justify-between px-5 py-3.5 border-b border-slate-200 dark:border-slate-800">
              <h3 className="font-semibold text-slate-900 dark:text-white">
                {editingSniper ? '编辑 OCI 抢机任务' : '新建 OCI ARM / Micro 抢机任务'}
              </h3>
              <button onClick={() => setSniperModalOpen(false)} className="text-slate-400">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-5 space-y-4 overflow-y-auto flex-1 text-xs">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-500 mb-1">任务名称</label>
                  <input
                    value={sniperForm.name}
                    onChange={(e) => setSniperForm({ ...sniperForm, name: e.target.value })}
                    placeholder="东京 4C24G 狙击"
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  />
                </div>
                <div>
                  <label className="block text-slate-500 mb-1">OCI 区域凭据</label>
                  <select
                    value={sniperForm.profileId}
                    onChange={(e) => setSniperForm({ ...sniperForm, profileId: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  >
                    <option value="">请选择 OCI 凭据</option>
                    {ociProfiles.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name} ({p.region})
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2 bg-indigo-50/70 dark:bg-indigo-950/30 border border-indigo-200/70 dark:border-indigo-900 rounded-lg p-3">
                <span className="text-indigo-700 dark:text-indigo-300 flex-1">
                  零手填 OCID：自动向 OCI 区域查询可用域 (AD)、子网与最新系统镜像
                </span>
                <button
                  onClick={handleSniperAutoResolve}
                  disabled={!sniperForm.profileId || busyKey === 'sniper-resolve'}
                  className="inline-flex items-center gap-1 px-3 py-1.5 rounded-md bg-indigo-600 text-white hover:bg-indigo-500 disabled:opacity-50"
                >
                  <Sparkles className="w-3.5 h-3.5" />
                  一键解析 AD 与镜像
                </button>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                <div className="col-span-2">
                  <label className="block text-slate-500 mb-1">实例显示名 (DisplayName)</label>
                  <input
                    value={sniperForm.displayName}
                    onChange={(e) => setSniperForm({ ...sniperForm, displayName: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
                <div className="col-span-2">
                  <label className="block text-slate-500 mb-1">机型 Shape</label>
                  <select
                    value={sniperForm.shape}
                    onChange={(e) => setSniperForm({ ...sniperForm, shape: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  >
                    <option value="VM.Standard.A1.Flex">VM.Standard.A1.Flex (ARM)</option>
                    <option value="VM.Standard.E2.1.Micro">VM.Standard.E2.1.Micro (AMD)</option>
                  </select>
                </div>
                <div>
                  <label className="block text-slate-500 mb-1">OCPUs (1-4)</label>
                  <input
                    type="number"
                    min={1}
                    max={4}
                    value={sniperForm.ocpus}
                    onChange={(e) => setSniperForm({ ...sniperForm, ocpus: Number(e.target.value) })}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-slate-500 mb-1">内存 GB (1-24)</label>
                  <input
                    type="number"
                    min={1}
                    max={24}
                    value={sniperForm.memoryInGBs}
                    onChange={(e) => setSniperForm({ ...sniperForm, memoryInGBs: Number(e.target.value) })}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-slate-500 mb-1">引导卷 GB (50-200)</label>
                  <input
                    type="number"
                    min={50}
                    max={200}
                    value={sniperForm.bootVolumeSizeInGBs}
                    onChange={(e) =>
                      setSniperForm({ ...sniperForm, bootVolumeSizeInGBs: Number(e.target.value) })
                    }
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-slate-500 mb-1">系统预设</label>
                  <select
                    value={sniperForm.osPreset}
                    onChange={(e) => setSniperForm({ ...sniperForm, osPreset: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  >
                    {OS_PRESETS.map((os) => (
                      <option key={os} value={os}>
                        {os}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-500 mb-1">镜像 Image OCID</label>
                  {resolvedSniperImages.length > 0 ? (
                    <select
                      value={sniperForm.imageOcid}
                      onChange={(e) => setSniperForm({ ...sniperForm, imageOcid: e.target.value })}
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    >
                      {resolvedSniperImages.map((img) => (
                        <option key={img.id} value={img.id}>
                          {img.displayName}
                        </option>
                      ))}
                    </select>
                  ) : (
                    <input
                      value={sniperForm.imageOcid}
                      onChange={(e) => setSniperForm({ ...sniperForm, imageOcid: e.target.value })}
                      placeholder="留空或点击上方一键解析"
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    />
                  )}
                </div>
                <div>
                  <label className="block text-slate-500 mb-1">可用域列表 (逗号分隔，轮询尝试)</label>
                  <input
                    value={sniperForm.availabilityDomainsRaw}
                    onChange={(e) =>
                      setSniperForm({ ...sniperForm, availabilityDomainsRaw: e.target.value })
                    }
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
              </div>

              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="text-slate-500">SSH 公钥 (authorized_keys)</label>
                  <button
                    type="button"
                    onClick={handleGenerateSshKey}
                    disabled={busyKey === 'gen-ssh'}
                    className="inline-flex items-center gap-1 text-indigo-600 dark:text-indigo-400 hover:underline"
                  >
                    <KeyRound className="w-3 h-3" /> 一键生成 Ed25519 密钥对
                  </button>
                </div>
                <textarea
                  rows={2}
                  value={sniperForm.sshPublicKey}
                  onChange={(e) => setSniperForm({ ...sniperForm, sshPublicKey: e.target.value })}
                  placeholder="ssh-ed25519 AAAA..."
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
                {generatedPrivateKey && (
                  <div className="mt-2 p-2.5 rounded-lg bg-amber-50 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-800 space-y-1.5">
                    <div className="flex items-center justify-between text-amber-800 dark:text-amber-300">
                      <span className="font-medium inline-flex items-center gap-1">
                        <AlertTriangle className="w-3.5 h-3.5" /> 私钥仅此一次显示，请立即下载保存
                      </span>
                      <button
                        type="button"
                        onClick={() => downloadText(`${sniperForm.displayName || 'oci-arm'}.key`, generatedPrivateKey)}
                        className="underline font-medium"
                      >
                        下载 .key 私钥
                      </button>
                    </div>
                  </div>
                )}
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                <div>
                  <label className="block text-slate-500 mb-1">初始间隔 (秒)</label>
                  <input
                    type="number"
                    value={sniperForm.intervalSeconds}
                    onChange={(e) =>
                      setSniperForm({ ...sniperForm, intervalSeconds: Number(e.target.value) })
                    }
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-slate-500 mb-1">最小间隔 (秒)</label>
                  <input
                    type="number"
                    value={sniperForm.minIntervalSeconds}
                    onChange={(e) =>
                      setSniperForm({ ...sniperForm, minIntervalSeconds: Number(e.target.value) })
                    }
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-slate-500 mb-1">最大间隔 (秒)</label>
                  <input
                    type="number"
                    value={sniperForm.maxIntervalSeconds}
                    onChange={(e) =>
                      setSniperForm({ ...sniperForm, maxIntervalSeconds: Number(e.target.value) })
                    }
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-slate-500 mb-1">429 退避 (秒)</label>
                  <input
                    type="number"
                    value={sniperForm.backoffOn429Seconds}
                    onChange={(e) =>
                      setSniperForm({ ...sniperForm, backoffOn429Seconds: Number(e.target.value) })
                    }
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-500 mb-1">成功后自动绑定 DDNS 规则（可选）</label>
                  <select
                    value={sniperForm.autoBindDnsRuleId}
                    onChange={(e) => setSniperForm({ ...sniperForm, autoBindDnsRuleId: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  >
                    <option value="">不自动绑定</option>
                    {dnsRules.map((r) => (
                      <option key={r.id} value={r.id}>
                        {r.name} ({r.recordName}.{r.domain})
                      </option>
                    ))}
                  </select>
                </div>
                <div className="flex flex-wrap items-center gap-3 pt-4">
                  <label className="inline-flex items-center gap-1.5">
                    <input
                      type="checkbox"
                      checked={sniperForm.assignPublicIp}
                      onChange={(e) => setSniperForm({ ...sniperForm, assignPublicIp: e.target.checked })}
                    />
                    分配公网 IPv4
                  </label>
                  <label className="inline-flex items-center gap-1.5">
                    <input
                      type="checkbox"
                      checked={sniperForm.assignIpv6}
                      onChange={(e) => setSniperForm({ ...sniperForm, assignIpv6: e.target.checked })}
                    />
                    分配 IPv6
                  </label>
                  <label className="inline-flex items-center gap-1.5">
                    <input
                      type="checkbox"
                      checked={sniperForm.adaptiveInterval}
                      onChange={(e) => setSniperForm({ ...sniperForm, adaptiveInterval: e.target.checked })}
                    />
                    自适应退避
                  </label>
                </div>
              </div>
            </div>
            <div className="flex justify-end gap-2 px-5 py-3 border-t border-slate-200 dark:border-slate-800">
              <button
                onClick={() => setSniperModalOpen(false)}
                className="px-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700"
              >
                取消
              </button>
              <button
                onClick={handleSaveSniper}
                disabled={busyKey === 'save-sniper'}
                className="px-4 py-1.5 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500"
              >
                保存任务
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ==================== MODAL: SNIPER SCRIPT EXPORT ==================== */}
      {scriptModal && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 w-full max-w-3xl max-h-[85vh] flex flex-col">
            <div className="flex items-center justify-between px-5 py-3.5 border-b border-slate-200 dark:border-slate-800">
              <div className="flex items-center gap-3">
                <h3 className="font-semibold text-slate-900 dark:text-white">
                  独立抢机脚本 · {scriptModal.taskName}
                </h3>
                <div className="flex items-center gap-1">
                  {(['bash', 'python'] as const).map((fmt) => (
                    <button
                      key={fmt}
                      onClick={() => {
                        const t = snipers.find((x) => x.id === scriptModal.taskId);
                        if (t) handleOpenSniperScript(t, fmt);
                      }}
                      className={`px-2 py-0.5 text-xs rounded ${
                        scriptModal.format === fmt
                          ? 'bg-indigo-600 text-white'
                          : 'border border-slate-300 dark:border-slate-700'
                      }`}
                    >
                      {fmt === 'bash' ? 'Bash (.sh)' : 'Python (.py)'}
                    </button>
                  ))}
                </div>
              </div>
              <button onClick={() => setScriptModal(null)} className="text-slate-400">
                <X className="w-4 h-4" />
              </button>
            </div>
            <pre className="p-4 text-xs font-mono bg-slate-950 text-slate-100 overflow-auto flex-1">
              {scriptModal.content}
            </pre>
            <div className="flex justify-end gap-2 px-5 py-3 border-t border-slate-200 dark:border-slate-800">
              <button
                onClick={() => copyText(scriptModal.content, '脚本文本')}
                className="inline-flex items-center gap-1 px-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700"
              >
                <Copy className="w-3.5 h-3.5" /> 复制
              </button>
              <button
                onClick={() => downloadText(scriptModal.filename, scriptModal.content)}
                className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium rounded-lg bg-indigo-600 text-white"
              >
                <Download className="w-3.5 h-3.5" /> 下载 {scriptModal.filename}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ==================== MODAL: OCI PROFILE CREATE / EDIT ==================== */}
      {ociModalOpen && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 w-full max-w-2xl max-h-[90vh] flex flex-col">
            <div className="flex items-center justify-between px-5 py-3.5 border-b border-slate-200 dark:border-slate-800">
              <h3 className="font-semibold text-slate-900 dark:text-white">
                {editingOci ? '编辑 OCI 区域凭据' : '新增 OCI 区域凭据'}
              </h3>
              <button onClick={() => setOciModalOpen(false)} className="text-slate-400">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-5 space-y-3 overflow-y-auto flex-1 text-xs">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div>
                  <label className="block text-slate-500 mb-1">凭据名称</label>
                  <input
                    value={ociForm.name}
                    onChange={(e) => setOciForm({ ...ociForm, name: e.target.value })}
                    placeholder="Tokyo 主号"
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  />
                </div>
                <div>
                  <label className="block text-slate-500 mb-1">目标 Region</label>
                  <input
                    value={ociForm.region}
                    onChange={(e) => setOciForm({ ...ociForm, region: e.target.value })}
                    placeholder="ap-tokyo-1"
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-slate-500 mb-1">Home Region (可选)</label>
                  <input
                    value={ociForm.homeRegion}
                    onChange={(e) => setOciForm({ ...ociForm, homeRegion: e.target.value })}
                    placeholder="自动探测"
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-500 mb-1">Tenancy OCID</label>
                  <input
                    value={ociForm.tenancyOcid}
                    onChange={(e) => setOciForm({ ...ociForm, tenancyOcid: e.target.value })}
                    placeholder="ocid1.tenancy.oc1..."
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-slate-500 mb-1">User OCID</label>
                  <input
                    value={ociForm.userOcid}
                    onChange={(e) => setOciForm({ ...ociForm, userOcid: e.target.value })}
                    placeholder="ocid1.user.oc1..."
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
              </div>
              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="text-slate-500">
                    API Private Key PEM {editingOci?.hasPrivateKey ? '(留空保留原私钥)' : ''}
                  </label>
                  <div className="flex items-center gap-3">
                    <button
                      type="button"
                      onClick={handleComputeFingerprint}
                      disabled={busyKey === 'oci-fp'}
                      className="text-indigo-600 dark:text-indigo-400 hover:underline"
                    >
                      计算 PEM 指纹
                    </button>
                    <button
                      type="button"
                      onClick={handleDiscoverOciInModal}
                      disabled={busyKey === 'oci-discover'}
                      className="text-emerald-600 dark:text-emerald-400 hover:underline font-medium"
                    >
                      自动探测 AD / 子网
                    </button>
                  </div>
                </div>
                <textarea
                  rows={4}
                  value={ociForm.privateKeyPem}
                  onChange={(e) => setOciForm({ ...ociForm, privateKeyPem: e.target.value })}
                  placeholder="-----BEGIN PRIVATE KEY-----"
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
                {ociForm.fingerprint && (
                  <p className="text-[11px] font-mono text-emerald-600 dark:text-emerald-400 mt-1">
                    Fingerprint: {ociForm.fingerprint}
                  </p>
                )}
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-500 mb-1">Compartment OCID (默认同 Tenancy)</label>
                  <input
                    value={ociForm.compartmentOcid}
                    onChange={(e) => setOciForm({ ...ociForm, compartmentOcid: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-slate-500 mb-1">Subnet OCID (抢机用)</label>
                  {ociDiscoveredSubnets.length > 0 ? (
                    <select
                      value={ociForm.subnetOcid}
                      onChange={(e) => setOciForm({ ...ociForm, subnetOcid: e.target.value })}
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    >
                      {ociDiscoveredSubnets.map((s) => (
                        <option key={s.id} value={s.id}>
                          {s.displayName} ({s.cidrBlock || s.id.slice(-8)})
                        </option>
                      ))}
                    </select>
                  ) : (
                    <input
                      value={ociForm.subnetOcid}
                      onChange={(e) => setOciForm({ ...ociForm, subnetOcid: e.target.value })}
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    />
                  )}
                </div>
              </div>
              <div>
                <label className="block text-slate-500 mb-1">可用域列表 (逗号分隔)</label>
                <input
                  value={ociForm.availabilityDomainsRaw}
                  onChange={(e) => setOciForm({ ...ociForm, availabilityDomainsRaw: e.target.value })}
                  placeholder="探测后自动填入"
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
            </div>
            <div className="flex justify-end gap-2 px-5 py-3 border-t border-slate-200 dark:border-slate-800">
              <button
                onClick={() => setOciModalOpen(false)}
                className="px-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700"
              >
                取消
              </button>
              <button
                onClick={handleSaveOciProfile}
                disabled={busyKey === 'save-oci'}
                className="px-4 py-1.5 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500"
              >
                保存凭据
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ==================== MODAL: MULTI-CLOUD ACCOUNT CREATE / EDIT ==================== */}
      {acctModalOpen && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <div className="bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 w-full max-w-xl">
            <div className="flex items-center justify-between px-5 py-3.5 border-b border-slate-200 dark:border-slate-800">
              <h3 className="font-semibold text-slate-900 dark:text-white">
                {editingAcct ? '编辑多云账号' : '新增 AWS / 阿里云 / 腾讯云 / GCP 账号'}
              </h3>
              <button onClick={() => setAcctModalOpen(false)} className="text-slate-400">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-5 space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-500 mb-1">云服务商</label>
                  <select
                    disabled={!!editingAcct}
                    value={acctForm.provider}
                    onChange={(e) => {
                      const p = e.target.value;
                      setAcctForm({
                        ...acctForm,
                        provider: p,
                        region:
                          p === 'aliyun'
                            ? 'cn-hongkong'
                            : p === 'tencent'
                              ? 'ap-guangzhou'
                              : p === 'gcp'
                                ? 'all'
                                : 'ap-northeast-1',
                      });
                    }}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  >
                    <option value="aws">AWS EC2</option>
                    <option value="aliyun">阿里云 ECS</option>
                    <option value="tencent">腾讯云 CVM / 轻量</option>
                    <option value="gcp">Google Cloud (GCP)</option>
                  </select>
                </div>
                <div>
                  <label className="block text-slate-500 mb-1">账号名称</label>
                  <input
                    value={acctForm.name}
                    onChange={(e) => setAcctForm({ ...acctForm, name: e.target.value })}
                    placeholder={
                      acctForm.provider === 'tencent'
                        ? '腾讯云广州主力'
                        : acctForm.provider === 'aliyun'
                          ? '阿里云香港生产'
                          : acctForm.provider === 'gcp'
                            ? 'GCP 台湾项目'
                            : 'AWS 东京生产'
                    }
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  />
                </div>
              </div>
              <div className="space-y-2">
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-slate-500 mb-1">区域 Region</label>
                    <input
                      value={acctForm.region}
                      onChange={(e) => setAcctForm({ ...acctForm, region: e.target.value })}
                      placeholder={
                        acctForm.provider === 'gcp'
                          ? 'all 或 asia-east1'
                          : acctForm.provider === 'tencent'
                            ? 'ap-guangzhou'
                            : acctForm.provider === 'aliyun'
                              ? 'cn-hongkong'
                              : 'ap-northeast-1'
                      }
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    />
                  </div>
                  {acctForm.provider === 'gcp' && (
                    <div>
                      <label className="block text-slate-500 mb-1">GCP Zone (可选)</label>
                      <input
                        value={acctForm.zone}
                        onChange={(e) => setAcctForm({ ...acctForm, zone: e.target.value })}
                        placeholder="asia-east1-b"
                        className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                      />
                    </div>
                  )}
                </div>
                {CLOUD_REGION_PRESETS[acctForm.provider] && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-[11px] text-slate-400">常用区域:</span>
                    {CLOUD_REGION_PRESETS[acctForm.provider].map((preset) => {
                      const active = acctForm.region.trim().toLowerCase() === preset.id;
                      return (
                        <button
                          key={preset.id}
                          type="button"
                          onClick={() => setAcctForm({ ...acctForm, region: preset.id })}
                          className={`px-2 py-0.5 text-[11px] rounded border transition-colors ${
                            active
                              ? 'border-indigo-500 bg-indigo-50 dark:bg-indigo-950/50 text-indigo-700 dark:text-indigo-300 font-medium'
                              : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800'
                          }`}
                        >
                          {preset.label} ({preset.id})
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>

              {acctForm.provider === 'tencent' && (
                <div className="rounded-lg border border-blue-200 dark:border-blue-900/60 bg-blue-50/70 dark:bg-blue-950/30 px-3 py-2 text-[11px] text-blue-800 dark:text-blue-200 leading-relaxed">
                  已支持腾讯云 <strong>TC3-HMAC-SHA256</strong> 原生签名，自动拉取同区域的 <strong>CVM 云服务器</strong> 与{' '}
                  <strong>轻量应用服务器 (Lighthouse)</strong>；CVM 支持电源控制、VPC EIP 弹性公网 IP 换绑及 ENI IPv6 管理。
                  建议在 CAM 创建子用户密钥，按最小权限授予 CVM / VPC / Lighthouse 相关策略。
                </div>
              )}

              {acctForm.provider === 'gcp' ? (
                <div>
                  <div className="flex items-center justify-between mb-1">
                    <label className="text-slate-500">
                      GCP Service Account JSON {editingAcct ? '(留空保留原凭据)' : ''}
                    </label>
                    <button
                      type="button"
                      onClick={handleParseGcpJson}
                      disabled={busyKey === 'parse-gcp'}
                      className="text-indigo-600 dark:text-indigo-400 hover:underline"
                    >
                      校验并解析 JSON
                    </button>
                  </div>
                  <textarea
                    rows={5}
                    value={acctForm.serviceAccountJson}
                    onChange={(e) => setAcctForm({ ...acctForm, serviceAccountJson: e.target.value })}
                    placeholder='{"type": "service_account", "project_id": "..."}'
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                  />
                  {acctForm.parsedProjectId && (
                    <p className="text-[11px] font-mono text-emerald-600 dark:text-emerald-400 mt-1">
                      Project: {acctForm.parsedProjectId} · {acctForm.parsedClientEmail}
                    </p>
                  )}
                </div>
              ) : (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label className="block text-slate-500 mb-1">
                      {acctForm.provider === 'tencent' ? 'SecretId' : 'AccessKey ID'}{' '}
                      {editingAcct ? '(留空保留)' : ''}
                    </label>
                    <input
                      value={acctForm.accessKeyId}
                      onChange={(e) => setAcctForm({ ...acctForm, accessKeyId: e.target.value })}
                      placeholder={acctForm.provider === 'tencent' ? 'AKID...' : ''}
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    />
                  </div>
                  <div>
                    <label className="block text-slate-500 mb-1">
                      {acctForm.provider === 'tencent' ? 'SecretKey' : 'AccessKey Secret'}{' '}
                      {editingAcct ? '(留空保留)' : ''}
                    </label>
                    <input
                      type="password"
                      value={acctForm.secretKey}
                      onChange={(e) => setAcctForm({ ...acctForm, secretKey: e.target.value })}
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                    />
                  </div>
                </div>
              )}

              <div>
                <label className="block text-slate-500 mb-1">备注</label>
                <input
                  value={acctForm.notes}
                  onChange={(e) => setAcctForm({ ...acctForm, notes: e.target.value })}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
              </div>
            </div>
            <div className="flex justify-end gap-2 px-5 py-3 border-t border-slate-200 dark:border-slate-800">
              <button
                onClick={() => setAcctModalOpen(false)}
                className="px-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700"
              >
                取消
              </button>
              <button
                onClick={handleSaveAcct}
                disabled={busyKey === 'save-acct'}
                className="px-4 py-1.5 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-500"
              >
                保存账号
              </button>
            </div>
          </div>
        </div>
      )}
      {confirmDialog}
    </div>
  );
};
